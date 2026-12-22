//! Table-driven Windows/POSIX shell-danger classifier with escape normalization.

use unicode_normalization::UnicodeNormalization;

use crate::terms::{fold_lookalikes, is_invisible_format};

struct CmdFlagRule {
    cmds: &'static [&'static str],
    flags: &'static [&'static str],
    allow_combined_slash: bool,
}

const SINGLE_DANGER_TOKENS: &[&str] = &[
    "diskpart",
    "bcdedit",
    "set-mppreference",
    "add-mppreference",
    "invoke-expression",
    "schtasks",
    "regsvr32",
    "mshta",
    "rundll32",
];

const SUBSTRING_DANGER_TOKENS: &[&str] = &["downloadstring", "downloadfile", "downloaddata"];

const DANGER_TOKEN_PREFIXES: &[&str] = &["disable-"];

const CMD_FLAG_RULES: &[CmdFlagRule] = &[
    CmdFlagRule {
        cmds: &["rm"],
        flags: &["-rf", "-fr"],
        allow_combined_slash: false,
    },
    CmdFlagRule {
        cmds: &["rd", "rmdir"],
        flags: &["/s"],
        allow_combined_slash: true,
    },
    CmdFlagRule {
        cmds: &["del", "erase"],
        flags: &["/f", "/s"],
        allow_combined_slash: true,
    },
    CmdFlagRule {
        cmds: &["cipher"],
        flags: &["/w"],
        allow_combined_slash: true,
    },
    CmdFlagRule {
        cmds: &["sc"],
        flags: &["windefend"],
        allow_combined_slash: false,
    },
    CmdFlagRule {
        cmds: &["netsh"],
        flags: &["advfirewall"],
        allow_combined_slash: false,
    },
    CmdFlagRule {
        cmds: &["certutil"],
        flags: &[
            "-urlcache",
            "/urlcache",
            "-decode",
            "/decode",
            "-decodehex",
            "/decodehex",
            "-split",
            "/split",
        ],
        allow_combined_slash: false,
    },
    CmdFlagRule {
        cmds: &["vssadmin"],
        flags: &["delete", "shadows", "shadowstorage", "resize"],
        allow_combined_slash: false,
    },
    CmdFlagRule {
        cmds: &["reg"],
        flags: &["add", "delete", "import", "save", "restore"],
        allow_combined_slash: false,
    },
];

/// Returns `true` when `raw` represents a hard-blocked destructive, security-tampering,
/// `LOLBin`, or obfuscated-execution command line.
#[must_use]
pub fn is_dangerous_shell_line(raw: &str) -> bool {
    if raw.trim().is_empty() {
        return false;
    }
    let normalized = normalize_shell_line(raw);
    split_segments(&normalized)
        .into_iter()
        .any(|seg| is_dangerous_segment(&seg))
}

fn normalize_shell_line(raw: &str) -> String {
    let nfkc_clean: String = raw.nfkc().filter(|&c| !is_invisible_format(c)).collect();
    let joined = replace_line_continuations(&nfkc_clean);
    let unwrapped = unwrap_bare_quotes(&joined);
    let no_carets = strip_cmd_carets(&unwrapped);
    let no_ticks = strip_ps_backticks(&no_carets);
    fold_lookalikes(&no_ticks)
}

fn replace_line_continuations(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        if matches!(chars[i], '^' | '`') {
            let skip = if i + 2 < chars.len() && chars[i + 1] == '\r' && chars[i + 2] == '\n' {
                3
            } else if i + 1 < chars.len() && chars[i + 1] == '\n' {
                2
            } else {
                0
            };
            if skip > 0 {
                let prev_alnum = out.chars().next_back().is_some_and(char::is_alphanumeric);
                let next_alnum = chars
                    .get(i + skip)
                    .copied()
                    .is_some_and(char::is_alphanumeric);
                if !(prev_alnum && next_alnum) {
                    out.push(' ');
                }
                i += skip;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn unwrap_bare_quotes(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if (ch == '"' || ch == '\'')
            && let Some(close) = find_bare_quote_close(&chars, i, ch)
        {
            for &inner in &chars[i + 1..close] {
                out.push(inner);
            }
            i = close + 1;
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

fn find_bare_quote_close(chars: &[char], open_idx: usize, quote: char) -> Option<usize> {
    let mut j = open_idx + 1;
    while j < chars.len() {
        if chars[j] == quote {
            return Some(j);
        }
        if !is_bare_token_char(chars[j]) {
            return None;
        }
        j += 1;
    }
    None
}

const fn is_bare_token_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '/' | '\\' | ':' | '-')
}

fn strip_cmd_carets(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    for (i, &ch) in chars.iter().enumerate() {
        if ch == '^' {
            let prev = i.checked_sub(1).map(|idx| chars[idx]);
            let is_regex_anchor = matches!(prev, Some('"' | '\'' | '/'));
            let is_cmd_c_quote = is_regex_anchor
                && prev == Some('"')
                && has_cmd_exec_flag_before(&chars, i.saturating_sub(1));
            if !is_regex_anchor || is_cmd_c_quote {
                continue;
            }
        }
        out.push(ch);
    }
    out
}

fn has_cmd_exec_flag_before(chars: &[char], quote_idx: usize) -> bool {
    let mut end = quote_idx;
    while end > 0 && chars[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    end >= 2 && chars[end - 2] == '/' && matches!(chars[end - 1], 'c' | 'C' | 'k' | 'K')
}

fn strip_ps_backticks(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    for (i, &ch) in chars.iter().enumerate() {
        if ch == '`' {
            let next = chars.get(i + 1).copied();
            if next.is_some_and(|n| n.is_ascii_alphanumeric() || matches!(n, '_' | '-' | '.')) {
                continue;
            }
        }
        out.push(ch);
    }
    out
}

fn split_segments(input: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        let is_double = (ch == '&' || ch == '|') && chars.get(i + 1) == Some(&ch);
        if is_double {
            push_segment(&mut segments, &mut current);
            i += 2;
            continue;
        }
        if matches!(ch, ';' | '|' | '&' | '\n' | '\r') {
            push_segment(&mut segments, &mut current);
            i += 1;
            continue;
        }
        current.push(ch);
        i += 1;
    }
    push_segment(&mut segments, &mut current);
    segments
}

fn push_segment(segments: &mut Vec<String>, current: &mut String) {
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        segments.push(trimmed.to_owned());
    }
    current.clear();
}

fn is_dangerous_segment(segment: &str) -> bool {
    let tokens: Vec<&str> = segment
        .split_whitespace()
        .map(|tok| tok.trim_matches(|c| matches!(c, '(' | ')' | '{' | '}' | ',' | '"' | '\'')))
        .filter(|tok| !tok.is_empty())
        .collect();
    if tokens.is_empty() {
        return false;
    }
    if matches_token_rules(&tokens) {
        return true;
    }
    if let Some(inner) = strip_wrapper_prefix(&tokens) {
        return matches_token_rules(inner);
    }
    false
}

fn strip_wrapper_prefix<'a>(tokens: &'a [&'a str]) -> Option<&'a [&'a str]> {
    let first = cmd_stem(tokens[0]);
    if matches!(first, "sudo" | "start" | "&") && tokens.len() > 1 {
        return Some(&tokens[1..]);
    }
    if first == "cmd" && tokens.len() > 2 && matches!(tokens[1], "/c" | "/k") {
        return Some(&tokens[2..]);
    }
    if matches!(first, "powershell" | "pwsh")
        && let Some(pos) = tokens.iter().position(|&t| matches!(t, "-c" | "-command"))
        && pos + 1 < tokens.len()
    {
        return Some(&tokens[pos + 1..]);
    }
    None
}

fn matches_token_rules(tokens: &[&str]) -> bool {
    if matches_single_or_prefix(tokens)
        || matches_encoded_or_iex(tokens)
        || matches_format_cmd(tokens)
        || matches_rm_split_flags(tokens)
        || matches_remove_item_flags(tokens)
    {
        return true;
    }
    CMD_FLAG_RULES
        .iter()
        .any(|rule| matches_cmd_rule(tokens, rule))
}

fn matches_single_or_prefix(tokens: &[&str]) -> bool {
    tokens.iter().any(|&tok| {
        let stem = cmd_stem(tok);
        SINGLE_DANGER_TOKENS.contains(&stem)
            || SUBSTRING_DANGER_TOKENS.iter().any(|sub| tok.contains(sub))
            || DANGER_TOKEN_PREFIXES
                .iter()
                .any(|prefix| stem.starts_with(prefix))
    })
}

fn is_ps_encoded_arg(tok: &str, min_prefix_len: usize) -> bool {
    let rest = tok
        .strip_prefix("--")
        .or_else(|| tok.strip_prefix('-'))
        .or_else(|| tok.strip_prefix('/'))
        .unwrap_or("");
    if rest == "ec" {
        return true;
    }
    rest.len() >= min_prefix_len && "encodedcommand".starts_with(rest)
}

fn matches_encoded_or_iex(tokens: &[&str]) -> bool {
    if cmd_stem(tokens[0]) == "iex" {
        return true;
    }
    let ps_pos = tokens
        .iter()
        .position(|&t| matches!(cmd_stem(t), "powershell" | "pwsh"));
    if let Some(pos) = ps_pos
        && tokens[pos + 1..]
            .iter()
            .any(|&arg| is_ps_encoded_arg(arg, 1))
    {
        return true;
    }
    for (idx, &tok) in tokens.iter().enumerate() {
        if tok == "-encodedcommand" {
            return true;
        }
        if is_ps_encoded_arg(tok, 3) && idx + 1 < tokens.len() {
            return true;
        }
        if tok == "iex" && idx + 1 < tokens.len() {
            return true;
        }
    }
    false
}

fn matches_format_cmd(tokens: &[&str]) -> bool {
    if cmd_stem(tokens[0]) == "format" && tokens.len() >= 2 {
        return true;
    }
    tokens
        .windows(2)
        .any(|pair| cmd_stem(pair[0]) == "format" && is_windows_drive_arg(pair[1]))
}

fn is_windows_drive_arg(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn matches_rm_split_flags(tokens: &[&str]) -> bool {
    let Some(rm_pos) = tokens.iter().position(|&tok| cmd_stem(tok) == "rm") else {
        return false;
    };
    let mut has_r = false;
    let mut has_f = false;
    for &arg in &tokens[rm_pos + 1..] {
        if arg == "--recursive" {
            has_r = true;
        } else if arg == "--force" {
            has_f = true;
        } else if let Some(short) = arg.strip_prefix('-')
            && !short.starts_with('-')
        {
            for ch in short.chars() {
                if matches!(ch, 'r' | 'R') {
                    has_r = true;
                } else if ch == 'f' {
                    has_f = true;
                }
            }
        }
    }
    has_r && has_f
}

fn matches_remove_item_flags(tokens: &[&str]) -> bool {
    let Some(pos) = tokens
        .iter()
        .position(|&tok| cmd_stem(tok) == "remove-item")
    else {
        return false;
    };
    let mut has_r = false;
    let mut has_full_rec = false;
    let mut has_force = false;
    for &arg in &tokens[pos + 1..] {
        let Some(rest) = arg.strip_prefix('-') else {
            continue;
        };
        if rest.len() >= 3 && "recurse".starts_with(rest) {
            has_r = true;
            has_full_rec = true;
        } else if rest == "r" {
            has_r = true;
        } else if !rest.is_empty() && "force".starts_with(rest) {
            has_force = true;
        }
    }
    has_full_rec || (has_r && has_force)
}

fn matches_cmd_rule(tokens: &[&str], rule: &CmdFlagRule) -> bool {
    let Some(cmd_pos) = tokens
        .iter()
        .position(|&tok| rule.cmds.contains(&cmd_stem(tok)))
    else {
        return false;
    };
    tokens[cmd_pos + 1..].iter().any(|&arg| {
        rule.flags.iter().any(|&flag| {
            if arg == flag {
                return true;
            }
            if rule.allow_combined_slash && flag.starts_with('/') {
                let flag_body = &flag[1..];
                if arg.starts_with(flag)
                    && arg
                        .as_bytes()
                        .get(flag.len())
                        .is_some_and(|&b| b == b':' || b == b'/')
                {
                    return true;
                }
                if arg.starts_with('/')
                    && arg
                        .split('/')
                        .skip(1)
                        .any(|part| part == flag_body || part.starts_with(&format!("{flag_body}:")))
                {
                    return true;
                }
            }
            false
        })
    })
}

fn cmd_stem(token: &str) -> &str {
    let base = token.rsplit(['\\', '/']).next().unwrap_or(token);
    let trimmed = base.trim_matches(['"', '\'']);
    trimmed.strip_suffix(".exe").unwrap_or(trimmed)
}
