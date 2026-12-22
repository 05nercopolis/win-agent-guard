//! Action-bound single-use review approval gate (32-byte OS CSPRNG token, canonical SHA-256
//! `action_digest`, real monotonic 24 s TTL, 400 ms click-guard, and Win32 `LLKHF_INJECTED` /
//! `LLMHF_INJECTED` physical-approval flag verification).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Fail-closed review timeout cap (`24_000 ms`).
pub const MAX_REVIEW_TTL_MS: u64 = 24_000;
/// Accidental-click guard delay (`400 ms`) before approval can succeed.
pub const CLICK_GUARD_MS: u64 = 400;

/// Win32 `KBDLLHOOKSTRUCT::flags` bit `LLKHF_INJECTED` (`0x10`).
pub const LLKHF_INJECTED_BIT: u32 = 0x10;
/// Win32 `KBDLLHOOKSTRUCT::flags` bit `LLKHF_LOWER_IL_INJECTED` (`0x02`).
pub const LLKHF_LOWER_IL_INJECTED_BIT: u32 = 0x02;
/// Win32 `MSLLHOOKSTRUCT::flags` bit `LLMHF_INJECTED` (`0x01`).
pub const LLMHF_INJECTED_BIT: u32 = 0x01;
/// Win32 `MSLLHOOKSTRUCT::flags` bit `LLMHF_LOWER_IL_INJECTED` (`0x02`).
pub const LLMHF_LOWER_IL_INJECTED_BIT: u32 = 0x02;

/// Errors returned by [`ReviewApprovalGate`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReviewGateError {
    #[error("OS CSPRNG unavailable: {0}")]
    RandomFailed(String),
    #[error("unknown or already-consumed review request `{0}`")]
    UnknownOrReplayed(String),
    #[error("review token mismatch (constant-time check failed)")]
    TokenMismatch,
    #[error("action digest mismatch — approval cannot authorize a different action")]
    DigestMismatch,
    #[error("review prompt expired (fail-closed TTL exceeded)")]
    Expired,
    #[error("approval arrived inside 400 ms accidental-click guard")]
    ClickGuardActive,
    #[error("user denied review prompt")]
    Denied,
}

/// Errors returned when checking Win32 low-level hook flags for physical `HandOnly` approval.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PhysicalApprovalError {
    #[error("synthetic/injected keyboard event rejected (`flags={flags:#x}`)")]
    InjectedKeyboard { flags: u32 },
    #[error("synthetic/injected mouse event rejected (`flags={flags:#x}`)")]
    InjectedMouse { flags: u32 },
    #[error("agent-tagged input event rejected (`dwExtraInfo={extra_info:#x}`)")]
    OwnAgentTag { extra_info: usize },
}

/// Action-bound single-use review challenge issued before a risky step executes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewChallenge {
    pub request_id: String,
    pub review_token: String,
    pub action_digest: String,
    pub timeout_ms: u64,
}

/// Decision returned by the UI review sheet for a [`ReviewChallenge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDecision {
    pub request_id: String,
    pub review_token: String,
    pub action_digest: String,
    pub approved: bool,
}

struct PendingChallenge {
    review_token: String,
    action_digest: String,
    issued_at: Instant,
    ttl: Duration,
}

/// Single-use, monotonic-clock review gate binding every approval to one action digest.
#[derive(Default)]
pub struct ReviewApprovalGate {
    seq: u64,
    pending: BTreeMap<String, PendingChallenge>,
}

impl ReviewApprovalGate {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mints a 32-byte OS CSPRNG review token bound to `(canonical_command, target_id, frame_id)`.
    ///
    /// # Errors
    /// Returns [`ReviewGateError::RandomFailed`] if OS randomness fails.
    pub fn issue(
        &mut self,
        canonical_command: &str,
        target_element_id: &str,
        frame_id: &str,
        ttl_ms: u64,
    ) -> Result<ReviewChallenge, ReviewGateError> {
        self.seq = self.seq.saturating_add(1);
        let request_id = format!("req-{}", self.seq);
        let review_token = generate_review_token()?;
        let action_digest = compute_action_digest(canonical_command, target_element_id, frame_id);
        let clamped_ms = if ttl_ms == 0 {
            MAX_REVIEW_TTL_MS
        } else {
            ttl_ms.min(MAX_REVIEW_TTL_MS)
        };
        self.pending.insert(
            request_id.clone(),
            PendingChallenge {
                review_token: review_token.clone(),
                action_digest: action_digest.clone(),
                issued_at: Instant::now(),
                ttl: Duration::from_millis(clamped_ms),
            },
        );
        Ok(ReviewChallenge {
            request_id,
            review_token,
            action_digest,
            timeout_ms: clamped_ms,
        })
    }

    /// Consumes `decision` against `expected_digest` on the real monotonic clock (`Instant::now`).
    ///
    /// Single-use: the pending entry is removed on consumption regardless of outcome.
    ///
    /// # Errors
    /// Returns [`ReviewGateError`] on replay, token mismatch, digest mismatch, expiry,
    /// active click-guard, or denial.
    pub fn consume(
        &mut self,
        decision: &ReviewDecision,
        expected_digest: &str,
        enforce_click_guard: bool,
    ) -> Result<(), ReviewGateError> {
        let Some(entry) = self.pending.remove(&decision.request_id) else {
            return Err(ReviewGateError::UnknownOrReplayed(
                decision.request_id.clone(),
            ));
        };
        if !ct_eq(
            entry.review_token.as_bytes(),
            decision.review_token.as_bytes(),
        ) {
            return Err(ReviewGateError::TokenMismatch);
        }
        if !ct_eq(
            entry.action_digest.as_bytes(),
            decision.action_digest.as_bytes(),
        ) || !ct_eq(entry.action_digest.as_bytes(), expected_digest.as_bytes())
        {
            return Err(ReviewGateError::DigestMismatch);
        }
        if !decision.approved {
            return Err(ReviewGateError::Denied);
        }
        let elapsed = entry.issued_at.elapsed();
        if elapsed > entry.ttl {
            return Err(ReviewGateError::Expired);
        }
        if enforce_click_guard && elapsed < Duration::from_millis(CLICK_GUARD_MS) {
            return Err(ReviewGateError::ClickGuardActive);
        }
        Ok(())
    }
}

/// Generates a 32-byte OS CSPRNG review token encoded as 64 lowercase hex characters.
///
/// # Errors
/// Returns [`ReviewGateError::RandomFailed`] if OS randomness fails.
pub fn generate_review_token() -> Result<String, ReviewGateError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| ReviewGateError::RandomFailed(err.to_string()))?;
    Ok(hex_lower(&bytes))
}

/// Computes the canonical SHA-256 hex digest binding `(command, target_element_id, frame_id)`.
#[must_use]
pub fn compute_action_digest(
    canonical_command: &str,
    target_element_id: &str,
    frame_id: &str,
) -> String {
    let mut hasher = Sha256::new();
    for field in [canonical_command, target_element_id, frame_id] {
        let len = u64::try_from(field.len()).unwrap_or(u64::MAX);
        hasher.update(len.to_le_bytes());
        hasher.update(field.as_bytes());
    }
    hex_lower(&hasher.finalize())
}

/// Validates Win32 `KBDLLHOOKSTRUCT` flags/extra-info so synthetic `SendInput` events cannot
/// satisfy `HandOnly` physical approval.
///
/// # Errors
/// Returns [`PhysicalApprovalError`] if `LLKHF_INJECTED`, `LLKHF_LOWER_IL_INJECTED`, or
/// `agent_event_tag` is set.
pub const fn validate_physical_keyboard_flags(
    flags: u32,
    extra_info: usize,
    agent_event_tag: usize,
) -> Result<(), PhysicalApprovalError> {
    if (flags & (LLKHF_INJECTED_BIT | LLKHF_LOWER_IL_INJECTED_BIT)) != 0 {
        return Err(PhysicalApprovalError::InjectedKeyboard { flags });
    }
    if agent_event_tag != 0 && extra_info == agent_event_tag {
        return Err(PhysicalApprovalError::OwnAgentTag { extra_info });
    }
    Ok(())
}

/// Validates Win32 `MSLLHOOKSTRUCT` flags/extra-info so synthetic mouse events cannot satisfy
/// `HandOnly` physical approval.
///
/// # Errors
/// Returns [`PhysicalApprovalError`] if `LLMHF_INJECTED`, `LLMHF_LOWER_IL_INJECTED`, or
/// `agent_event_tag` is set.
pub const fn validate_physical_mouse_flags(
    flags: u32,
    extra_info: usize,
    agent_event_tag: usize,
) -> Result<(), PhysicalApprovalError> {
    if (flags & (LLMHF_INJECTED_BIT | LLMHF_LOWER_IL_INJECTED_BIT)) != 0 {
        return Err(PhysicalApprovalError::InjectedMouse { flags });
    }
    if agent_event_tag != 0 && extra_info == agent_event_tag {
        return Err(PhysicalApprovalError::OwnAgentTag { extra_info });
    }
    Ok(())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
