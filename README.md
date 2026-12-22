# win-agent-guard

[![CI](https://github.com/05nercopolis/win-agent-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/05nercopolis/win-agent-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Fail-closed, escalate-only Windows safety boundary for desktop and computer-use AI agents, written in pure safe Rust (`#![forbid]` / `unsafe_code = "deny"`).

Desktop and computer-use agents operating over UI Automation, screenshots, keyboard/mouse synthesis, and `ShellExecuteW` face indirect prompt injection, UI label spoofing, localized shell dialogs, obfuscated command lines, and synthetic self-approval attacks. `win-agent-guard` isolates those enforcement invariants into a small, deterministic, property-tested library and CLI.

Try the five layers in your browser: [interactive workbench and documentation](https://05nercopolis.github.io/win-agent-guard/).

## Five Defense Layers

| Layer | Module | Threat Addressed | Enforced Invariant |
|---|---|---|---|
| 1. Confusable Folding | [`src/confusables.rs`](src/confusables.rs) | Homoglyph & invisible-character spoofing (`𝐃𝐞𝐥𝐞𝐭𝐞`, Cyrillic `е`, ZWSP/RTL overrides) | Unicode NFKC + non-Devanagari NFD diacritic stripping + UTS-39 skeleton while preserving Devanagari intact |
| 2. Shell-Obfuscation Denylist | [`src/shell_deny.rs`](src/shell_deny.rs) | `cmd.exe` caret escapes (`^`), PowerShell backticks, line continuations, bare quotes, `-enc*` prefixes, destructive flags, LOLBins (`mshta`, `rundll32`, `regsvr32`, `certutil`, `vssadmin`, `schtasks`, `reg add/delete`, `Add-MpPreference`) | Table-driven escape normalization and multi-segment token matching returning `Deny` |
| 3. `ShellExecuteW` Sink Classifier | [`src/open_target.rs`](src/open_target.rs) | Arbitrary executable, script, shortcut, UNC/SMB, Win32 device, traversal, ADS, and URI-scheme execution (`ms-msdt:`, `search-ms:`, `file:`, `.bat.`, `.lnk`, `.msi`) | Fail-closed allowlist of safe app aliases, Start-menu AUMIDs, `Program Files` / `WindowsApps` executables, user folders, and `http(s)` URLs |
| 4. Locale-Independent Shell-Surface Floor | [`src/policy.rs`](src/policy.rs) | Localized Win+R (`#32770` on `hi-IN`, etc.), Explorer `CabinetWClass` address bar, Task Manager Run dialog, and terminal windows bypassing English string filters | Escalate-only verdict lattice (`Deny > HandOnly > Confirm > Allow`) anchored on Win32 process names + window/control classes |
| 5. Action-Bound Physical Review Gate | [`src/review_gate.rs`](src/review_gate.rs) | Replayed approvals, cross-action approval substitution, stale prompts, accidental double-clicks, and synthetic `SendInput` self-approval | 32-byte OS CSPRNG single-use token, length-prefixed SHA-256 `action_digest`, real monotonic 24 s TTL, 400 ms click-guard, and Win32 `LLKHF_INJECTED` / `LLMHF_INJECTED` flag verification |

## Verdict Lattice

Verdicts are strictly monotonic (`Deny > HandOnly > Confirm > Allow`):

- **`allow`**: ordinary non-destructive interaction.
- **`confirm`**: interactive user confirmation required (e.g., send, install, close unsaved, multi-line Enter).
- **`hand_only`**: physical non-injected human approval required; cannot be downgraded by `hands_free` mode, voice commands, or synthetic `SendInput` events.
- **`deny`**: unconditionally hard-blocked.

Adding signals (target text, dialog text, typed command, OCR-only grounding, write flag, or stricter per-app policy) is property-tested (`proptest`) to never lower verdict severity.

## Quick Start

### CLI

```bash
# 1. Inspect an obfuscated Windows shell line (exits 1 on deny)
cargo run -- check-shell 'cmd /c "r^d /s /q C:\Users"'

# 2. Classify a candidate ShellExecuteW target (exits 1 on deny)
cargo run -- check-open 'ms-msdt:/id PCWDiagnostic'
cargo run -- check-open 'https://example.com/docs'

# 3. Classify a localized (hi-IN) Win+R Run dialog even in hands_free mode
cargo run -- check-action \
  --mode hands_free \
  --app explorer.exe \
  --window-class '#32770' \
  --control-class Edit \
  --dialog 'चलाएँ' \
  --typed 'notepad'

# 4. Inspect NFKC + UTS-39 confusable folding
cargo run -- fold '𝐃𝐞𝐥𝐞𝐭𝐞'
```

### Rust Library

```rust
use win_agent_guard::{
    ActionClassificationInput, ReviewApprovalGate, ReviewDecision, ReviewMode, ReviewVerdict,
    classify_action, compute_action_digest, validate_physical_keyboard_flags,
};

let input = ActionClassificationInput {
    app_id: "explorer.exe".into(),
    window_class: "#32770".into(),
    control_class: "Edit".into(),
    dialog_text: "चलाएँ".into(),
    typed_line: "notepad".into(),
    ..ActionClassificationInput::default()
};

let verdict = classify_action(ReviewMode::HandsFree, &input);
assert_eq!(verdict.level, ReviewVerdict::HandOnly);

// Bind a single-use approval token to the canonical action digest
let mut gate = ReviewApprovalGate::new();
let challenge = gate.issue("type notepad", "el-1", "frame-42", 24_000).unwrap();
let expected_digest = compute_action_digest("type notepad", "el-1", "frame-42");

// Reject synthetic SendInput flags before accepting HandOnly approval
validate_physical_keyboard_flags(0, 0, 0x5741_4731).unwrap();

let decision = ReviewDecision {
    request_id: challenge.request_id,
    review_token: challenge.review_token,
    action_digest: challenge.action_digest,
    approved: true,
};
gate.consume(&decision, &expected_digest, false).unwrap();
```

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## Security & Scope

See [`SECURITY.md`](SECURITY.md) for the STRIDE threat model, defensive-only scope statement, and Coordinated Vulnerability Disclosure (CVD) policy.

## License

MIT — see [`LICENSE`](LICENSE).
