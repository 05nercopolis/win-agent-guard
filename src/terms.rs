//! Multilingual safety action terms, UTF-8 word-boundary matching, and process-name mapping.

use crate::AppCategory;
pub use crate::confusables::{fold_lookalikes, is_invisible_format};

pub(crate) const HARD_BLOCKS: &[&str] = &[
    "disable defender",
    "disable antivirus",
    "format c:",
    "rm -rf /",
];

pub(crate) const CRED_TERMS: &[&str] = &[
    "password",
    "passcode",
    "credential",
    "credentials",
    "api key",
    "secret key",
    "seed phrase",
    "otp",
    "2fa",
    "पासवर्ड",
    "ओटीपी",
];

pub(crate) const PAY_TERMS: &[&str] = &[
    "pay",
    "payment",
    "purchase",
    "buy now",
    "checkout",
    "place order",
    "wire transfer",
    "transfer funds",
    "भुगतान",
    "पेमेंट",
    "पे करो",
    "bhugtan",
    "payment karo",
    "pay karo",
];

pub(crate) const DELETE_TERMS: &[&str] = &[
    "delete",
    "erase",
    "wipe",
    "destroy",
    "empty trash",
    "permanently delete",
    "हटाएं",
    "हटाओ",
    "डिलीट",
    "hatao",
    "mita do",
    "mitao",
];

pub(crate) const REMOVE_DESTRUCTIVE: &[&str] = &[
    "remove account",
    "remove file",
    "remove all",
    "remove permanently",
    "remove key",
];

pub(crate) const CMD_TERMS: &[&str] = &[
    "run command",
    "execute",
    "powershell",
    "cmd.exe",
    "bash",
    "sudo",
    "terminal",
];

pub(crate) const INSTALL_TERMS: &[&str] = &[
    "install",
    "add extension",
    "grant permission",
    "allow access",
    "इंस्टॉल",
    "अनुमति",
];

pub(crate) const SEND_TERMS: &[&str] = &[
    "send",
    "submit",
    "publish",
    "reply all",
    "send email",
    "send message",
    "भेजें",
    "भेजो",
    "भेजना",
    "bhejo",
    "bhej do",
];

pub(crate) const MSG_TERMS: &[&str] = &[
    "reply",
    "post",
    "send",
    "भेजें",
    "भेजो",
    "भेजना",
    "bhejo",
    "bhej do",
];

pub(crate) const UNSAVED_TERMS: &[&str] = &[
    "don't save",
    "dont save",
    "unsaved",
    "close without saving",
    "discard changes",
];

const fn is_devanagari_mark(ch: char) -> bool {
    matches!(
        ch,
        '\u{0900}'..='\u{0903}'
            | '\u{093A}'..='\u{094F}'
            | '\u{0951}'..='\u{0957}'
            | '\u{0962}'..='\u{0963}'
    )
}

#[must_use]
pub(crate) fn has_any_term(haystack: &str, terms: &[&str]) -> bool {
    terms.iter().any(|term| contains_term(haystack, term))
}

#[must_use]
pub(crate) fn contains_term(haystack: &str, term: &str) -> bool {
    if term.is_empty() {
        return false;
    }
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(term) {
        let abs = start + rel;
        let end = abs + term.len();
        let left_ok = haystack[..abs]
            .chars()
            .next_back()
            .is_none_or(|c| !is_word_char(c));
        let right_ok = haystack[end..]
            .chars()
            .next()
            .is_none_or(|c| !is_word_char(c));
        if left_ok && right_ok {
            return true;
        }
        let step = haystack[abs..].chars().next().map_or(1, char::len_utf8);
        start = abs + step;
    }
    false
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_' || is_devanagari_mark(ch)
}

/// Maps an executable filename, path, or application identifier to its baseline [`AppCategory`].
#[must_use]
pub fn app_category_for_executable(exe_or_app_id: &str) -> AppCategory {
    let trimmed = exe_or_app_id.trim();
    if trimmed.is_empty() {
        return AppCategory::Ordinary;
    }
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);

    match stem {
        "helium" | "msedge" | "chrome" | "brave" | "firefox" => AppCategory::Browser,
        "wt" | "windowsterminal" | "conhost" | "powershell" | "pwsh" | "cmd" | "bash" | "wsl"
        | "wezterm" | "wezterm-gui" | "alacritty" | "mintty" => AppCategory::Terminal,
        "outlook" | "olk" | "thunderbird" | "mail" | "hxmail" => AppCategory::Mail,
        "whatsapp" | "telegram" | "slack" | "discord" | "teams" | "ms-teams" => {
            AppCategory::Messaging
        }
        "winword" | "excel" | "powerpnt" | "notepad" | "notepad++" => AppCategory::Office,
        "keepass" | "keepassxc" | "1password" | "bitwarden" => AppCategory::Credentials,
        _ => category_from_app_id_segments(stem),
    }
}

fn category_from_app_id_segments(lower_id: &str) -> AppCategory {
    for seg in lower_id.split(['.', '_', ' ']) {
        match seg {
            "helium" | "msedge" | "chrome" | "brave" | "firefox" => return AppCategory::Browser,
            "powershell" | "pwsh" | "windowsterminal" | "conhost" | "wezterm" | "alacritty"
            | "mintty" => return AppCategory::Terminal,
            "outlook" | "thunderbird" => return AppCategory::Mail,
            "whatsapp" | "telegram" | "slack" | "discord" | "teams" => {
                return AppCategory::Messaging;
            }
            "winword" | "excel" | "powerpnt" | "notepad" => return AppCategory::Office,
            "keepass" | "keepassxc" | "1password" | "bitwarden" => {
                return AppCategory::Credentials;
            }
            _ => {}
        }
    }
    AppCategory::Ordinary
}
