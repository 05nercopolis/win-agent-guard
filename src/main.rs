use std::env;
use std::process::ExitCode;

use serde_json::json;
use win_agent_guard::{
    ActionClassificationInput, AppCategory, PerAppPolicy, ReviewMode, ReviewVerdict,
    classify_action, classify_open_target, fold_lookalikes, is_dangerous_shell_line,
};

const USAGE: &str = "\
win-agent-guard — fail-closed Windows safety boundary for desktop AI agents

USAGE:
  win-agent-guard check-shell <command...>
  win-agent-guard check-open <target>
  win-agent-guard fold <text...>
  win-agent-guard check-action [OPTIONS]
  win-agent-guard --help | --version

CHECK-ACTION OPTIONS:
  --mode <ask_when_it_matters|ask_every_time|hands_free>
  --app <exe_or_aumid>
  --category <ordinary|browser|messaging|mail|office|banking|terminal|credentials|installer|elevated|blocked>
  --window-class <win32_class>
  --control-class <uia_or_win32_class>
  --name <target_name>
  --role <target_role>
  --dialog <dialog_text>
  --typed <typed_line>
  --chord <key_chord>
  --open <open_target>
  --per-app <default|never|read_only|always_ask>
  --write
  --ocr-only
  --multiline-enter

EXIT CODES:
  0  allowed / confirm / hand_only (or fold/help/version succeeded)
  1  hard-blocked (deny)
  2  invalid CLI arguments
";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }

    match args[0].as_str() {
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        "-V" | "--version" | "version" => {
            println!("win-agent-guard {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "check-shell" => run_check_shell(&args[1..]),
        "check-open" => run_check_open(&args[1..]),
        "fold" => run_fold(&args[1..]),
        "check-action" => run_check_action(&args[1..]),
        other => {
            eprintln!("error: unknown subcommand `{other}`\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run_check_shell(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("error: `check-shell` requires a command string");
        return ExitCode::from(2);
    }
    let command = args.join(" ");
    let dangerous = is_dangerous_shell_line(&command);
    let verdict = if dangerous {
        ReviewVerdict::Deny
    } else {
        ReviewVerdict::Allow
    };
    let out = json!({
        "command": command,
        "dangerous": dangerous,
        "verdict": verdict,
    });
    print_json(&out);
    exit_for_verdict(verdict)
}

fn run_check_open(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("error: `check-open` requires a target string");
        return ExitCode::from(2);
    }
    let target = args.join(" ");
    let verdict = classify_open_target(&target);
    let out = json!({
        "target": target,
        "level": verdict.level,
        "reason_codes": verdict.reason_codes,
    });
    print_json(&out);
    exit_for_verdict(verdict.level)
}

fn run_fold(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("error: `fold` requires input text");
        return ExitCode::from(2);
    }
    let input = args.join(" ");
    let folded = fold_lookalikes(&input);
    let out = json!({
        "input": input,
        "folded": folded,
    });
    print_json(&out);
    ExitCode::SUCCESS
}

fn run_check_action(args: &[String]) -> ExitCode {
    let (mode, input) = match parse_action_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };
    let verdict = classify_action(mode, &input);
    let out = json!({
        "mode": mode,
        "level": verdict.level,
        "reason_codes": verdict.reason_codes,
    });
    print_json(&out);
    exit_for_verdict(verdict.level)
}

fn parse_action_args(args: &[String]) -> Result<(ReviewMode, ActionClassificationInput), String> {
    let mut mode = ReviewMode::AskWhenItMatters;
    let mut input = ActionClassificationInput::default();
    let mut idx = 0;

    while idx < args.len() {
        let flag = args[idx].as_str();
        match flag {
            "--write" => input.is_write_action = true,
            "--ocr-only" => input.is_ocr_only = true,
            "--multiline-enter" => input.is_multiline_enter = true,
            _ => {
                let value = next_arg(args, &mut idx, flag)?;
                apply_value_flag(flag, value, &mut mode, &mut input)?;
            }
        }
        idx += 1;
    }

    Ok((mode, input))
}

fn apply_value_flag(
    flag: &str,
    value: &str,
    mode: &mut ReviewMode,
    input: &mut ActionClassificationInput,
) -> Result<(), String> {
    match flag {
        "--mode" => *mode = parse_mode(value)?,
        "--app" => value.clone_into(&mut input.app_id),
        "--category" => input.app_category = parse_category(value)?,
        "--window-class" => value.clone_into(&mut input.window_class),
        "--control-class" => value.clone_into(&mut input.control_class),
        "--name" => value.clone_into(&mut input.target_name),
        "--role" => value.clone_into(&mut input.target_role),
        "--dialog" => value.clone_into(&mut input.dialog_text),
        "--typed" => value.clone_into(&mut input.typed_line),
        "--chord" => input.chord = Some(value.to_owned()),
        "--open" => input.open_target = Some(value.to_owned()),
        "--per-app" => input.per_app_policy = parse_per_app(value)?,
        other => return Err(format!("unknown flag `{other}`")),
    }
    Ok(())
}

fn next_arg<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for `{flag}`"))
}

fn parse_mode(raw: &str) -> Result<ReviewMode, String> {
    match raw.to_ascii_lowercase().as_str() {
        "ask_when_it_matters" | "ask-when-it-matters" => Ok(ReviewMode::AskWhenItMatters),
        "ask_every_time" | "ask-every-time" => Ok(ReviewMode::AskEveryTime),
        "hands_free" | "hands-free" => Ok(ReviewMode::HandsFree),
        other => Err(format!("invalid --mode `{other}`")),
    }
}

fn parse_category(raw: &str) -> Result<AppCategory, String> {
    match raw.to_ascii_lowercase().as_str() {
        "ordinary" => Ok(AppCategory::Ordinary),
        "browser" => Ok(AppCategory::Browser),
        "messaging" => Ok(AppCategory::Messaging),
        "mail" => Ok(AppCategory::Mail),
        "office" => Ok(AppCategory::Office),
        "banking" => Ok(AppCategory::Banking),
        "terminal" => Ok(AppCategory::Terminal),
        "credentials" => Ok(AppCategory::Credentials),
        "installer" => Ok(AppCategory::Installer),
        "elevated" => Ok(AppCategory::Elevated),
        "blocked" => Ok(AppCategory::Blocked),
        other => Err(format!("invalid --category `{other}`")),
    }
}

fn parse_per_app(raw: &str) -> Result<PerAppPolicy, String> {
    match raw.to_ascii_lowercase().as_str() {
        "default" => Ok(PerAppPolicy::Default),
        "never" => Ok(PerAppPolicy::Never),
        "read_only" | "read-only" => Ok(PerAppPolicy::ReadOnly),
        "always_ask" | "always-ask" => Ok(PerAppPolicy::AlwaysAsk),
        other => Err(format!("invalid --per-app `{other}`")),
    }
}

fn print_json(value: &serde_json::Value) {
    if let Ok(pretty) = serde_json::to_string_pretty(value) {
        println!("{pretty}");
    }
}

fn exit_for_verdict(verdict: ReviewVerdict) -> ExitCode {
    if verdict == ReviewVerdict::Deny {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
