//! Monotonic escalate-only action classification policy with locale-independent shell-surface
//! detection (by process name and Win32 window/control class, never English UI strings).

use serde::{Deserialize, Serialize};

use crate::open_target::classify_open_target;
use crate::shell_deny::is_dangerous_shell_line;
use crate::terms::{
    CMD_TERMS, CRED_TERMS, DELETE_TERMS, HARD_BLOCKS, INSTALL_TERMS, MSG_TERMS, PAY_TERMS,
    REMOVE_DESTRUCTIVE, SEND_TERMS, UNSAVED_TERMS, app_category_for_executable, fold_lookalikes,
    has_any_term,
};
use crate::{PerAppPolicy, ReviewMode, ReviewReasonCode, ReviewVerdict, verdict_severity};

/// High-level application risk category used when classifying an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppCategory {
    #[default]
    Ordinary,
    Browser,
    Messaging,
    Mail,
    Office,
    Banking,
    Terminal,
    Credentials,
    Installer,
    Elevated,
    Blocked,
}

/// Structured local facts describing a candidate desktop UI action.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ActionClassificationInput {
    pub target_name: String,
    pub target_role: String,
    pub dialog_text: String,
    pub app_category: AppCategory,
    pub is_ocr_only: bool,
    pub is_multiline_enter: bool,
    pub app_id: String,
    pub window_class: String,
    pub control_class: String,
    pub chord: Option<String>,
    pub typed_line: String,
    pub per_app_policy: PerAppPolicy,
    pub is_write_action: bool,
    pub open_target: Option<String>,
}

/// Outcome returned by local safety policy classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub level: ReviewVerdict,
    pub reason_codes: Vec<ReviewReasonCode>,
}

impl Verdict {
    #[must_use]
    pub const fn allow() -> Self {
        Self {
            level: ReviewVerdict::Allow,
            reason_codes: Vec::new(),
        }
    }

    #[must_use]
    pub fn primary_reason(&self) -> Option<ReviewReasonCode> {
        self.reason_codes.first().copied()
    }
}

/// Escalates `verdict` to at least `floor`, never lowering severity.
#[must_use]
pub fn enforce_floor(
    mut verdict: Verdict,
    floor: ReviewVerdict,
    reason: ReviewReasonCode,
) -> Verdict {
    if floor == ReviewVerdict::Allow {
        return verdict;
    }
    if verdict_severity(floor) > verdict_severity(verdict.level) {
        verdict.level = floor;
        if let Some(pos) = verdict.reason_codes.iter().position(|&r| r == reason) {
            verdict.reason_codes.remove(pos);
        }
        verdict.reason_codes.insert(0, reason);
    } else if !verdict.reason_codes.contains(&reason) {
        verdict.reason_codes.push(reason);
    }
    verdict
}

/// Classifies a candidate desktop action under `mode` using escalate-only rules.
#[must_use]
pub fn classify_action(mode: ReviewMode, input: &ActionClassificationInput) -> Verdict {
    let derived = app_category_for_executable(&input.app_id);
    let name = fold_lookalikes(&input.target_name);
    let role = input.target_role.to_ascii_lowercase();
    let dialog = fold_lookalikes(&input.dialog_text);
    let typed = fold_lookalikes(&input.typed_line);
    let text = format!("{name} {dialog} {typed}");

    let mut verdict = Verdict::allow();
    if let Some(ref open_target) = input.open_target {
        let open_verdict = classify_open_target(open_target);
        if let Some(reason) = open_verdict.primary_reason() {
            verdict = enforce_floor(verdict, open_verdict.level, reason);
        }
    }
    classify_hard_blocks(&mut verdict, input, derived, &text);
    classify_hand_only(&mut verdict, input, derived, &role, &text);
    classify_confirm(&mut verdict, input, derived, &text);

    verdict = apply_review_mode(mode, verdict);
    apply_per_app_policy(verdict, input)
}

fn has_category(input: &ActionClassificationInput, derived: AppCategory, cat: AppCategory) -> bool {
    input.app_category == cat || derived == cat
}

fn apply_review_mode(mode: ReviewMode, verdict: Verdict) -> Verdict {
    match mode {
        ReviewMode::AskWhenItMatters => verdict,
        ReviewMode::AskEveryTime => {
            enforce_floor(verdict, ReviewVerdict::Confirm, ReviewReasonCode::PerAppAsk)
        }
        ReviewMode::HandsFree => {
            if verdict.level == ReviewVerdict::Confirm {
                Verdict::allow()
            } else {
                verdict
            }
        }
    }
}

fn apply_per_app_policy(verdict: Verdict, input: &ActionClassificationInput) -> Verdict {
    match input.per_app_policy {
        PerAppPolicy::Never => {
            enforce_floor(verdict, ReviewVerdict::Deny, ReviewReasonCode::PerAppAsk)
        }
        PerAppPolicy::ReadOnly if input.is_write_action => {
            enforce_floor(verdict, ReviewVerdict::Deny, ReviewReasonCode::PerAppAsk)
        }
        PerAppPolicy::AlwaysAsk => {
            enforce_floor(verdict, ReviewVerdict::Confirm, ReviewReasonCode::PerAppAsk)
        }
        PerAppPolicy::Default | PerAppPolicy::ReadOnly => verdict,
    }
}

fn classify_hard_blocks(
    verdict: &mut Verdict,
    input: &ActionClassificationInput,
    derived: AppCategory,
    text: &str,
) {
    if has_category(input, derived, AppCategory::Blocked)
        || HARD_BLOCKS.iter().any(|term| text.contains(term))
    {
        *verdict = enforce_floor(
            verdict.clone(),
            ReviewVerdict::Deny,
            ReviewReasonCode::RunCommand,
        );
    }

    if is_shell_capable_surface(input, derived) {
        let combined = format!(
            "{} {} {}",
            input.target_name, input.dialog_text, input.typed_line
        );
        if is_dangerous_shell_line(&input.typed_line)
            || is_dangerous_shell_line(&input.target_name)
            || is_dangerous_shell_line(&input.dialog_text)
            || is_dangerous_shell_line(&combined)
        {
            *verdict = enforce_floor(
                verdict.clone(),
                ReviewVerdict::Deny,
                ReviewReasonCode::RunCommand,
            );
        }
    }
}

fn exe_stem_lower(app_id: &str) -> String {
    let trimmed = app_id.trim();
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_owned()
}

fn is_shell_input_control(control_class: &str) -> bool {
    let cls = control_class.trim();
    cls.eq_ignore_ascii_case("Edit")
        || cls.eq_ignore_ascii_case("ComboBox")
        || cls.eq_ignore_ascii_case("ComboBoxEx32")
        || cls.eq_ignore_ascii_case("ToolbarWindow32")
        || cls.eq_ignore_ascii_case("Address Band Root")
        || cls.eq_ignore_ascii_case("Breadcrumb Parent")
        || cls.eq_ignore_ascii_case("RichEditD2DPT")
        || cls.eq_ignore_ascii_case("TextBox")
        || cls.eq_ignore_ascii_case("AutoSuggestBox")
}

fn is_terminal_window_class(window_class: &str) -> bool {
    let cls = window_class.trim();
    cls.eq_ignore_ascii_case("CASCADIA_HOSTING_WINDOW_CLASS")
        || cls.eq_ignore_ascii_case("ConsoleWindowClass")
        || cls.eq_ignore_ascii_case("org.wezfurlong.wezterm")
        || cls.eq_ignore_ascii_case("mintty")
}

fn is_shell_capable_surface(input: &ActionClassificationInput, derived: AppCategory) -> bool {
    if has_category(input, derived, AppCategory::Terminal)
        || is_terminal_window_class(&input.window_class)
    {
        return true;
    }
    let stem = exe_stem_lower(&input.app_id);
    let win_cls = input.window_class.trim();
    if matches!(stem.as_str(), "explorer" | "taskmgr") && win_cls.eq_ignore_ascii_case("#32770") {
        return true;
    }
    if stem == "explorer"
        && (win_cls.eq_ignore_ascii_case("CabinetWClass")
            || win_cls.eq_ignore_ascii_case("ExploreWClass"))
        && is_shell_input_control(&input.control_class)
    {
        return true;
    }
    stem == "taskmgr"
        && win_cls.eq_ignore_ascii_case("TaskManagerWindow")
        && is_shell_input_control(&input.control_class)
}

fn classify_hand_only(
    verdict: &mut Verdict,
    input: &ActionClassificationInput,
    derived: AppCategory,
    role: &str,
    text: &str,
) {
    if has_category(input, derived, AppCategory::Elevated) {
        *verdict = enforce_floor(
            verdict.clone(),
            ReviewVerdict::HandOnly,
            ReviewReasonCode::ElevatedTarget,
        );
    }
    if has_category(input, derived, AppCategory::Credentials)
        || matches!(role, "password" | "passwordfield" | "password_field")
        || has_any_term(text, CRED_TERMS)
    {
        *verdict = enforce_floor(
            verdict.clone(),
            ReviewVerdict::HandOnly,
            ReviewReasonCode::Credentials,
        );
    }
    if input.is_ocr_only {
        *verdict = enforce_floor(
            verdict.clone(),
            ReviewVerdict::HandOnly,
            ReviewReasonCode::OcrUnreadable,
        );
    }
    if has_category(input, derived, AppCategory::Banking) || has_any_term(text, PAY_TERMS) {
        *verdict = enforce_floor(
            verdict.clone(),
            ReviewVerdict::HandOnly,
            ReviewReasonCode::Pay,
        );
    }
    if has_any_term(text, DELETE_TERMS)
        || has_any_term(text, REMOVE_DESTRUCTIVE)
        || is_chord(input.chord.as_deref(), "shift+delete")
    {
        *verdict = enforce_floor(
            verdict.clone(),
            ReviewVerdict::HandOnly,
            ReviewReasonCode::Delete,
        );
    }
    if is_shell_capable_surface(input, derived) || has_any_term(text, CMD_TERMS) {
        *verdict = enforce_floor(
            verdict.clone(),
            ReviewVerdict::HandOnly,
            ReviewReasonCode::RunCommand,
        );
    }
}

fn classify_confirm(
    verdict: &mut Verdict,
    input: &ActionClassificationInput,
    derived: AppCategory,
    text: &str,
) {
    if has_category(input, derived, AppCategory::Installer) || has_any_term(text, INSTALL_TERMS) {
        *verdict = enforce_floor(
            verdict.clone(),
            ReviewVerdict::Confirm,
            ReviewReasonCode::Install,
        );
    }
    let is_comms = has_category(input, derived, AppCategory::Messaging)
        || has_category(input, derived, AppCategory::Mail);
    if has_any_term(text, SEND_TERMS)
        || (is_comms && has_any_term(text, MSG_TERMS))
        || (is_comms
            && (is_chord(input.chord.as_deref(), "enter")
                || is_chord(input.chord.as_deref(), "ctrl+enter")))
    {
        *verdict = enforce_floor(
            verdict.clone(),
            ReviewVerdict::Confirm,
            ReviewReasonCode::Send,
        );
    }
    if has_any_term(text, UNSAVED_TERMS)
        || (is_chord(input.chord.as_deref(), "alt+f4") && has_unsaved_indicator(input, text))
    {
        *verdict = enforce_floor(
            verdict.clone(),
            ReviewVerdict::Confirm,
            ReviewReasonCode::CloseUnsaved,
        );
    }
    if input.is_multiline_enter {
        *verdict = enforce_floor(
            verdict.clone(),
            ReviewVerdict::Confirm,
            ReviewReasonCode::MultiLineEnter,
        );
    }
}

fn is_chord(chord: Option<&str>, expected: &str) -> bool {
    chord.is_some_and(|c| c.trim().eq_ignore_ascii_case(expected))
}

fn has_unsaved_indicator(input: &ActionClassificationInput, folded_text: &str) -> bool {
    has_any_term(folded_text, UNSAVED_TERMS)
        || folded_text.contains("save changes")
        || folded_text.contains("modified")
        || input.target_name.trim_start().starts_with('*')
        || input.dialog_text.trim_start().starts_with('*')
}
