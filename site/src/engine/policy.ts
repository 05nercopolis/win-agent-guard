// Port of src/policy.rs
import { foldLookalikes } from './confusables';
import { classifyOpenTarget } from './openTarget';
import { isDangerousShellLine } from './shellDeny';
import {
  CMD_TERMS, CRED_TERMS, DELETE_TERMS, HARD_BLOCKS, INSTALL_TERMS, MSG_TERMS, PAY_TERMS, REMOVE_DESTRUCTIVE,
  SEND_TERMS, UNSAVED_TERMS,
} from './tables';
import { appCategoryForExecutable, exeStemLower, hasAnyTerm } from './terms';
import { asciiLower, trim } from './text';
import {
  type AppCategory, type PerAppPolicy, type ReviewMode, type ReviewReasonCode, type ReviewVerdict, type Verdict,
  verdictSeverity,
} from './types';

export interface ActionInput {
  target_name: string;
  target_role: string;
  dialog_text: string;
  app_category: AppCategory;
  is_ocr_only: boolean;
  is_multiline_enter: boolean;
  app_id: string;
  window_class: string;
  control_class: string;
  /** Empty stands for Rust `None`; an empty chord matches no rule either way. */
  chord: string;
  typed_line: string;
  per_app_policy: PerAppPolicy;
  is_write_action: boolean;
  /** `null` stands for Rust `None`; an empty string is a real, denied target. */
  open_target: string | null;
}

export const DEFAULT_INPUT: ActionInput = {
  target_name: '', target_role: '', dialog_text: '', app_category: 'ordinary', is_ocr_only: false,
  is_multiline_enter: false, app_id: '', window_class: '', control_class: '', chord: '', typed_line: '',
  per_app_policy: 'default', is_write_action: false, open_target: null,
};

export function enforceFloor(verdict: Verdict, floor: ReviewVerdict, reason: ReviewReasonCode): Verdict {
  if (floor === 'allow') return verdict;
  if (verdictSeverity(floor) > verdictSeverity(verdict.level)) {
    return { level: floor, reason_codes: [reason, ...verdict.reason_codes.filter((r) => r !== reason)] };
  }
  if (verdict.reason_codes.includes(reason)) return verdict;
  return { level: verdict.level, reason_codes: [...verdict.reason_codes, reason] };
}

export function classifyAction(mode: ReviewMode, input: ActionInput): Verdict {
  const derived = appCategoryForExecutable(input.app_id);
  const isCat = (cat: AppCategory) => input.app_category === cat || derived === cat;
  const role = asciiLower(input.target_role);
  const text = [input.target_name, input.dialog_text, input.typed_line].map(foldLookalikes).join(' ');
  const has = (terms: readonly string[]) => hasAnyTerm(text, terms);
  const chord = asciiLower(trim(input.chord));
  const shell = isShellCapableSurface(input);

  let v: Verdict = { level: 'allow', reason_codes: [] };
  const floorIf = (when: boolean, level: ReviewVerdict, reason: ReviewReasonCode) => {
    if (when) v = enforceFloor(v, level, reason);
  };

  if (input.open_target !== null) {
    const open = classifyOpenTarget(input.open_target);
    if (open.reason_codes[0]) v = enforceFloor(v, open.level, open.reason_codes[0]);
  }

  // classify_hard_blocks
  floorIf(isCat('blocked') || HARD_BLOCKS.some((t) => text.includes(t)), 'deny', 'run_command');
  const shellLines = [
    input.typed_line,
    input.target_name,
    input.dialog_text,
    `${input.target_name} ${input.dialog_text} ${input.typed_line}`,
  ];
  floorIf(shell && shellLines.some(isDangerousShellLine), 'deny', 'run_command');

  // classify_hand_only
  const isPasswordRole = ['password', 'passwordfield', 'password_field'].includes(role);
  floorIf(isCat('elevated'), 'hand_only', 'elevated_target');
  floorIf(isCat('credentials') || isPasswordRole || has(CRED_TERMS), 'hand_only', 'credentials');
  floorIf(input.is_ocr_only, 'hand_only', 'ocr_unreadable');
  floorIf(isCat('banking') || has(PAY_TERMS), 'hand_only', 'pay');
  floorIf(has(DELETE_TERMS) || has(REMOVE_DESTRUCTIVE) || chord === 'shift+delete', 'hand_only', 'delete');
  floorIf(shell || has(CMD_TERMS), 'hand_only', 'run_command');

  // classify_confirm
  const isComms = isCat('messaging') || isCat('mail');
  const commsSend = isComms && (has(MSG_TERMS) || chord === 'enter' || chord === 'ctrl+enter');
  const unsavedHint =
    text.includes('save changes') ||
    text.includes('modified') ||
    [input.target_name, input.dialog_text].some((s) => trim(s).startsWith('*'));
  floorIf(isCat('installer') || has(INSTALL_TERMS), 'confirm', 'install');
  floorIf(has(SEND_TERMS) || commsSend, 'confirm', 'send');
  floorIf(has(UNSAVED_TERMS) || (chord === 'alt+f4' && unsavedHint), 'confirm', 'close_unsaved');
  floorIf(input.is_multiline_enter, 'confirm', 'multi_line_enter');

  // apply_review_mode
  floorIf(mode === 'ask_every_time', 'confirm', 'per_app_ask');
  if (mode === 'hands_free' && v.level === 'confirm') v = { level: 'allow', reason_codes: [] };

  // apply_per_app_policy
  const policy = input.per_app_policy;
  floorIf(policy === 'never' || (policy === 'read_only' && input.is_write_action), 'deny', 'per_app_ask');
  floorIf(policy === 'always_ask', 'confirm', 'per_app_ask');
  return v;
}

const SHELL_INPUT_CONTROLS = [
  'edit', 'combobox', 'comboboxex32', 'toolbarwindow32', 'address band root', 'breadcrumb parent',
  'richeditd2dpt', 'textbox', 'autosuggestbox',
];
const TERMINAL_WINDOW_CLASSES = [
  'cascadia_hosting_window_class', 'consolewindowclass', 'org.wezfurlong.wezterm', 'mintty',
];

/** Decides from the process name and Win32 classes only; no UI text is read. */
export function isShellCapableSurface(input: ActionInput): boolean {
  if (input.app_category === 'terminal' || appCategoryForExecutable(input.app_id) === 'terminal') return true;
  const win = asciiLower(trim(input.window_class));
  if (TERMINAL_WINDOW_CLASSES.includes(win)) return true;
  const stem = exeStemLower(input.app_id);
  if ((stem === 'explorer' || stem === 'taskmgr') && win === '#32770') return true;
  if (!SHELL_INPUT_CONTROLS.includes(asciiLower(trim(input.control_class)))) return false;
  return (
    (stem === 'explorer' && (win === 'cabinetwclass' || win === 'explorewclass')) ||
    (stem === 'taskmgr' && win === 'taskmanagerwindow')
  );
}
