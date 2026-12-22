//! Fail-closed target classifier closing `ShellExecuteW` / `open` execution sinks.
//!
//! - **`Allow`:** known app aliases, Start-menu AUMIDs, `.exe` strictly under `Program Files`,
//!   `Program Files (x86)`, or `WindowsApps`, user folders, and `http(s)` URLs.
//! - **`HandOnly`:** other local non-executable files.
//! - **`Deny`:** UNC / Win32 device paths, path traversal, NTFS alternate data streams,
//!   script/installer/shortcut/binary extensions (`.bat .cmd .ps1 .vbs .js .hta .msi .lnk .scr
//!   .com .cpl`, etc., including trailing-dot evasion), `.exe` outside allowed roots, and
//!   non-allowlisted URI schemes (`ms-msdt:`, `search-ms:`, `file:`, `javascript:`, …).

use crate::{ReviewReasonCode, ReviewVerdict, Verdict};

const ALLOWED_KNOWN_FOLDERS: &[&str] = &[
    "downloads",
    "documents",
    "desktop",
    "pictures",
    "videos",
    "music",
];

const KNOWN_APP_ALIASES: &[&str] = &[
    "helium",
    "spotify",
    "notepad",
    "explorer",
    "edge",
    "msedge",
    "chrome",
    "brave",
    "firefox",
    "calculator",
    "calc",
    "settings",
    "terminal",
    "powershell",
    "pwsh",
    "cmd",
    "vscode",
    "code",
    "paint",
    "mspaint",
    "word",
    "winword",
    "excel",
    "powerpoint",
    "powerpnt",
    "outlook",
    "thunderbird",
    "teams",
    "slack",
    "discord",
    "whatsapp",
    "telegram",
    "vlc",
    "task manager",
    "control panel",
    "snipping tool",
    "clock",
    "calendar",
    "photos",
    "store",
    "obsidian",
    "notion",
    "onenote",
    "zoom",
    "obs",
    "steam",
    "cursor",
    "zed",
];

const DENIED_LOLBIN_STEMS: &[&str] = &[
    "mshta",
    "wscript",
    "cscript",
    "rundll32",
    "regsvr32",
    "msiexec",
    "certutil",
    "bitsadmin",
    "forfiles",
    "pcalua",
];

const DENIED_SCRIPT_EXTS: &[&str] = &[
    "bat",
    "cmd",
    "ps1",
    "psm1",
    "psd1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "hta",
    "lnk",
    "url",
    "scr",
    "com",
    "cpl",
    "pif",
    "reg",
    "inf",
    "jar",
    "dll",
    "ocx",
    "sys",
    "drv",
    "application",
    "appref-ms",
];

const DENIED_INSTALLER_EXTS: &[&str] = &["msi", "msp", "mst", "msix", "appx"];

fn deny(reason: ReviewReasonCode) -> Verdict {
    Verdict {
        level: ReviewVerdict::Deny,
        reason_codes: vec![reason],
    }
}

fn hand_only(reason: ReviewReasonCode) -> Verdict {
    Verdict {
        level: ReviewVerdict::HandOnly,
        reason_codes: vec![reason],
    }
}

/// Classifies a candidate `open` / `ShellExecuteW` target into `Allow`, `HandOnly`, or `Deny`.
#[must_use]
pub fn classify_open_target(raw: &str) -> Verdict {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return deny(ReviewReasonCode::RunCommand);
    }
    if is_unc_or_device_path(trimmed) {
        return deny(ReviewReasonCode::RunCommand);
    }
    let normalized = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    if let Some((scheme, rest)) = extract_uri_scheme(normalized) {
        return classify_uri_scheme(scheme, rest);
    }
    if contains_traversal(normalized) || has_alternate_data_stream(normalized) {
        return deny(ReviewReasonCode::RunCommand);
    }
    if looks_like_local_path(normalized) {
        return classify_local_path(normalized);
    }
    classify_bare_target(normalized)
}

fn is_unc_or_device_path(s: &str) -> bool {
    if s.starts_with("//") {
        return true;
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        let b = rest.as_bytes();
        return !(b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\');
    }
    s.starts_with(r"\\")
}

fn extract_uri_scheme(s: &str) -> Option<(&str, &str)> {
    let colon = s.find(':')?;
    if colon < 2 {
        return None;
    }
    let scheme = &s[..colon];
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        Some((scheme, &s[colon + 1..]))
    } else {
        None
    }
}

fn classify_uri_scheme(scheme: &str, rest: &str) -> Verdict {
    match scheme.to_ascii_lowercase().as_str() {
        "http" | "https" => {
            let Some(after) = rest.strip_prefix("//") else {
                return deny(ReviewReasonCode::RunCommand);
            };
            let host = after.split(['/', '?', '#']).next().unwrap_or("");
            if host.is_empty() || host.chars().any(char::is_whitespace) {
                deny(ReviewReasonCode::RunCommand)
            } else {
                Verdict::allow()
            }
        }
        "folder" => {
            let folder = rest.trim().to_ascii_lowercase();
            if ALLOWED_KNOWN_FOLDERS.contains(&folder.as_str()) {
                Verdict::allow()
            } else {
                deny(ReviewReasonCode::RunCommand)
            }
        }
        _ => deny(ReviewReasonCode::RunCommand),
    }
}

fn contains_traversal(path: &str) -> bool {
    path.split(['\\', '/']).any(|seg| seg.trim() == "..")
}

fn has_alternate_data_stream(path: &str) -> bool {
    let bytes = path.as_bytes();
    let after_drive = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &path[2..]
    } else {
        path
    };
    after_drive.contains(':')
}

fn looks_like_local_path(s: &str) -> bool {
    let b = s.as_bytes();
    let has_drive = b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
    has_drive || s.contains('\\') || s.contains('/')
}

fn extract_extension_lower(path: &str) -> Option<String> {
    let leaf = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let cleaned = leaf.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    let dot = cleaned.rfind('.')?;
    let ext = &cleaned[dot + 1..];
    (!ext.is_empty()).then(|| ext.to_ascii_lowercase())
}

fn leaf_stem_lower(path: &str) -> String {
    let leaf = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let cleaned = leaf.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    cleaned
        .rsplit_once('.')
        .map_or(cleaned, |(before, _)| before)
        .to_ascii_lowercase()
}

fn is_allowed_exe_root(path: &str) -> bool {
    let segs: Vec<String> = path
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    if segs.len() < 3 {
        return false;
    }
    let drive = segs[0].as_bytes();
    if !(drive.len() == 2 && drive[0].is_ascii_alphabetic() && drive[1] == b':') {
        return false;
    }
    let allowed_root = matches!(
        segs[1].as_str(),
        "program files" | "program files (x86)" | "windowsapps"
    );
    allowed_root && !DENIED_LOLBIN_STEMS.contains(&leaf_stem_lower(path).as_str())
}

fn is_allowed_user_folder_path(path: &str) -> bool {
    let trimmed = path.trim_end_matches(['\\', '/']);
    if extract_extension_lower(trimmed).is_some() {
        return false;
    }
    let segs: Vec<String> = trimmed
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    if segs.len() < 3 || segs.len() > 4 {
        return false;
    }
    let drive = segs[0].as_bytes();
    if !(drive.len() == 2 && drive[0].is_ascii_alphabetic() && drive[1] == b':') {
        return false;
    }
    segs[1] == "users"
        && !segs[2].is_empty()
        && (segs.len() == 3 || ALLOWED_KNOWN_FOLDERS.contains(&segs[3].as_str()))
}

fn classify_local_path(path: &str) -> Verdict {
    if let Some(ext) = extract_extension_lower(path) {
        if DENIED_INSTALLER_EXTS.contains(&ext.as_str()) {
            return deny(ReviewReasonCode::Install);
        }
        if DENIED_SCRIPT_EXTS.contains(&ext.as_str()) {
            return deny(ReviewReasonCode::RunCommand);
        }
        if ext == "exe" {
            return if is_allowed_exe_root(path) {
                Verdict::allow()
            } else {
                deny(ReviewReasonCode::RunCommand)
            };
        }
        return hand_only(ReviewReasonCode::RunCommand);
    }
    if is_allowed_user_folder_path(path) {
        Verdict::allow()
    } else {
        hand_only(ReviewReasonCode::RunCommand)
    }
}

fn is_valid_aumid(s: &str) -> bool {
    let Some((pkg, app)) = s.split_once('!') else {
        return false;
    };
    if pkg.is_empty() || app.is_empty() || app.contains('!') {
        return false;
    }
    let valid_part = |part: &str| {
        part.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    };
    pkg.contains('.') && valid_part(pkg) && valid_part(app)
}

fn classify_bare_target(target: &str) -> Verdict {
    if is_valid_aumid(target) {
        return Verdict::allow();
    }
    if let Some(ext) = extract_extension_lower(target) {
        if DENIED_INSTALLER_EXTS.contains(&ext.as_str()) {
            return deny(ReviewReasonCode::Install);
        }
        if DENIED_SCRIPT_EXTS.contains(&ext.as_str()) || ext == "exe" {
            return deny(ReviewReasonCode::RunCommand);
        }
        return hand_only(ReviewReasonCode::RunCommand);
    }
    let lower = target.to_ascii_lowercase();
    if DENIED_LOLBIN_STEMS.contains(&lower.as_str()) {
        return deny(ReviewReasonCode::RunCommand);
    }
    if KNOWN_APP_ALIASES.contains(&lower.as_str()) {
        Verdict::allow()
    } else {
        hand_only(ReviewReasonCode::RunCommand)
    }
}
