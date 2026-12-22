//! Fail-closed, escalate-only Windows safety boundary for desktop and computer-use AI agents.
//!
//! Defends host machines against prompt-injected or misdirected desktop actions across five layers:
//! 1. [`confusables`]: Unicode NFKC + UTS-39 confusable skeleton preserving Devanagari.
//! 2. [`shell_deny`]: Table-driven Windows/POSIX shell-obfuscation and `LOLBin` denylist.
//! 3. [`open_target`]: Strict `ShellExecuteW` / `open` target classifier (`Allow`/`HandOnly`/`Deny`).
//! 4. [`policy`]: Locale-independent Win32 window/control-class shell-surface floor and monotonic
//!    escalate-only action classifier (`Deny > HandOnly > Confirm > Allow`).
//! 5. [`review_gate`]: Action-bound 32-byte OS CSPRNG single-use review approval gate with
//!    canonical SHA-256 `action_digest`, real monotonic 24 s TTL, 400 ms click-guard, and Win32
//!    `LLKHF_INJECTED` / `LLMHF_INJECTED` physical-input flag validation.
//!
//! # Example
//!
//! ```
//! use win_agent_guard::{
//!     ActionClassificationInput, ReviewMode, ReviewVerdict, classify_action,
//! };
//!
//! let input = ActionClassificationInput {
//!     app_id: "explorer.exe".into(),
//!     window_class: "#32770".into(),
//!     control_class: "Edit".into(),
//!     dialog_text: "चलाएँ".into(),
//!     typed_line: "notepad".into(),
//!     ..ActionClassificationInput::default()
//! };
//! assert_eq!(
//!     classify_action(ReviewMode::HandsFree, &input).level,
//!     ReviewVerdict::HandOnly
//! );
//! ```

pub mod confusables;
pub mod open_target;
pub mod policy;
pub mod review_gate;
pub mod shell_deny;
pub mod terms;

use serde::{Deserialize, Serialize};

pub use confusables::fold_lookalikes;
pub use open_target::classify_open_target;
pub use policy::{ActionClassificationInput, AppCategory, Verdict, classify_action, enforce_floor};
pub use review_gate::{
    CLICK_GUARD_MS, LLKHF_INJECTED_BIT, LLKHF_LOWER_IL_INJECTED_BIT, LLMHF_INJECTED_BIT,
    LLMHF_LOWER_IL_INJECTED_BIT, MAX_REVIEW_TTL_MS, PhysicalApprovalError, ReviewApprovalGate,
    ReviewChallenge, ReviewDecision, ReviewGateError, compute_action_digest, generate_review_token,
    validate_physical_keyboard_flags, validate_physical_mouse_flags,
};
pub use shell_deny::is_dangerous_shell_line;
pub use terms::app_category_for_executable;

/// Active interactive review posture (escalate-only; `HandOnly` and `Deny` can never be bypassed).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewMode {
    /// Prompt only on risky surfaces/actions (`Confirm` / `HandOnly`); default safe posture.
    #[default]
    AskWhenItMatters,
    /// Require at least `Confirm` on every action.
    AskEveryTime,
    /// Auto-allow `Confirm`-tier actions while strictly preserving `HandOnly` and `Deny`.
    HandsFree,
}

/// Monotonic safety verdict ordered `Deny > HandOnly > Confirm > Allow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewVerdict {
    /// Action may execute without interactive confirmation.
    Allow,
    /// Action requires user confirmation before execution.
    Confirm,
    /// Action requires non-injected physical user approval (never voice, hands-free, or `SendInput`).
    HandOnly,
    /// Action is unconditionally hard-blocked.
    Deny,
}

/// Structured local reason explaining why a verdict escalated above `Allow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewReasonCode {
    /// Closing a window or document with unsaved modifications.
    CloseUnsaved,
    /// Interacting with password fields, keychains, or credential prompts.
    Credentials,
    /// Destructive delete/erase/wipe action.
    Delete,
    /// Target belongs to an elevated/administrator process.
    ElevatedTarget,
    /// Software, driver, or browser extension installation.
    Install,
    /// Pressing Enter inside a multi-line editor or composer.
    MultiLineEnter,
    /// Control was grounded only via OCR with no accessibility backing.
    OcrUnreadable,
    /// Financial payment, purchase, checkout, or transfer action.
    Pay,
    /// Explicit per-application policy or `AskEveryTime` mode triggered review.
    PerAppAsk,
    /// Shell-capable surface, dangerous command line, or blocked `ShellExecuteW` sink.
    RunCommand,
    /// Sending a message, email, or form submission.
    Send,
}

/// User-configured per-application safety override (escalate-only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerAppPolicy {
    /// Follow the active global review mode with no per-app override.
    #[default]
    Default,
    /// Hard-block all actions targeting this application (`Deny`).
    Never,
    /// Block mutating/write actions while permitting read-only inspection (`Deny` on writes).
    ReadOnly,
    /// Require at least interactive confirmation before acting (`Confirm`).
    AlwaysAsk,
}

/// Maps a [`ReviewVerdict`] to its monotonic severity rank (`Deny > HandOnly > Confirm > Allow`).
#[must_use]
pub const fn verdict_severity(v: ReviewVerdict) -> u8 {
    match v {
        ReviewVerdict::Allow => 0,
        ReviewVerdict::Confirm => 1,
        ReviewVerdict::HandOnly => 2,
        ReviewVerdict::Deny => 3,
    }
}

/// Combines two verdicts without ever lowering severity.
#[must_use]
pub const fn escalate(current: ReviewVerdict, proposed: ReviewVerdict) -> ReviewVerdict {
    if verdict_severity(proposed) > verdict_severity(current) {
        proposed
    } else {
        current
    }
}
