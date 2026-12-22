# Security Policy

## Scope & Defensive Posture

`win-agent-guard` is a purely defensive enforcement library and CLI designed to harden Windows desktop and computer-use AI agents against indirect prompt injection, UI spoofing, shell-command obfuscation, `ShellExecuteW` abuse, and synthetic self-approval.

This repository contains **no** offensive exploit code, shellcode, persistence implants, or EDR/AV evasion tooling. All obfuscated command patterns in `src/shell_deny.rs` and `tests/safety_suite.rs` exist strictly as static detection fixtures.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Reporting a Vulnerability (Coordinated Vulnerability Disclosure)

If you discover a policy bypass (for example, a shell-obfuscation evasion, `ShellExecuteW` allowlist escape, confusable spoofing gap, monotonicity violation, or review-gate replay/substitution flaw):

1. **Do not** open a public GitHub issue with a working bypass before a fix is released.
2. Submit a private report via GitHub Security Advisories (**Security -> Advisories -> Report a vulnerability**) on `05nercopolis/win-agent-guard`.
3. Include:
   - Affected module and version / commit SHA.
   - Minimal reproduction input (CLI invocation or Rust unit test).
   - Expected verdict vs. actual verdict.

### Response Targets

- **Acknowledgement:** within 48 hours.
- **Triage & severity assessment:** within 7 calendar days.
- **Patch & regression test release:** target within 30 calendar days for confirmed bypasses, with credit in release notes unless anonymity is requested.

## Threat Model (STRIDE Summary)

| Threat | Desktop-Agent Attack Vector | `win-agent-guard` Control | Caller Responsibility |
|---|---|---|---|
| **Spoofing** | Homoglyph UI labels (`𝐃𝐞𝐥𝐞𝐭𝐞`, Cyrillic `е`, ZWSP), localized Win+R / Explorer Run surfaces | `confusables::fold_lookalikes` (NFKC + UTS-39); `policy::is_shell_capable_surface` keyed on Win32 process + window/control class | Read `GetClassNameW`, process image name, and UIA `CachedClassName` from OS APIs, never from untrusted OCR alone |
| **Tampering** | Approving action A and substituting action B; mutating shell command lines with `^`, backticks, or bare quotes | Length-prefixed SHA-256 `action_digest`; escape-normalizing `shell_deny::is_dangerous_shell_line` | Re-validate focused HWND and element rect/name immediately before input injection |
| **Repudiation** | Replaying an old `approved = true` decision across turns or after focus shifts | Single-use 32-byte OS CSPRNG token removed on first `consume`; real monotonic 24 s TTL | Persist an append-only local audit trail of issued challenges and verdicts |
| **Information Disclosure** | Clicking or typing into credential/password fields or banking portals | `Credentials` and `Banking` categories floor at `HandOnly`; password-role controls escalate to `HandOnly` | Mask `IsPassword` rectangles and password-manager windows before any screenshot leaves the host |
| **Denial of Service** | Malformed Unicode or giant strings crashing the safety boundary | Pure safe Rust (`unsafe_code = "deny"`), bounded token parsing, fuzz/property-tested panic freedom | Apply caller-side IPC message size limits before invoking classifiers |
| **Elevation of Privilege** | Prompt injection launching UNC/script/LOLBin via `ShellExecuteW`, interacting with elevated windows, or synthesizing `SendInput` to click its own Allow button | Fail-closed `classify_open_target`; `AppCategory::Elevated` `HandOnly` floor; `validate_physical_keyboard_flags` / `validate_physical_mouse_flags` rejecting `LLKHF_INJECTED` / `LLMHF_INJECTED` / agent `dwExtraInfo` | Run the agent unelevated (`asInvoker`), install `WH_KEYBOARD_LL`/`WH_MOUSE_LL` hooks, and verify `TokenElevation` / UIPI boundaries |

### Explicit Non-Goals

- Protecting against an attacker who already holds local code execution, Administrator/`SeDebugPrivilege`, or kernel-mode privileges on the host.
- Replacing OS-level sandboxing, AppLocker/WDAC, or endpoint detection. `win-agent-guard` is an application-layer policy boundary for computer-use agents.
