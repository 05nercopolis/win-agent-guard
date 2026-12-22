export const REVIEW_MODES = ['ask_when_it_matters', 'ask_every_time', 'hands_free'] as const;
export type ReviewMode = (typeof REVIEW_MODES)[number];

/** Ordered by severity: the index is `verdict_severity`. */
export const VERDICTS = ['allow', 'confirm', 'hand_only', 'deny'] as const;
export type ReviewVerdict = (typeof VERDICTS)[number];

export const REASON_CODES = [
  'close_unsaved', 'credentials', 'delete', 'elevated_target', 'install', 'multi_line_enter',
  'ocr_unreadable', 'pay', 'per_app_ask', 'run_command', 'send',
] as const;
export type ReviewReasonCode = (typeof REASON_CODES)[number];

export const PER_APP_POLICIES = ['default', 'never', 'read_only', 'always_ask'] as const;
export type PerAppPolicy = (typeof PER_APP_POLICIES)[number];

export const APP_CATEGORIES = [
  'ordinary', 'browser', 'messaging', 'mail', 'office', 'banking', 'terminal', 'credentials',
  'installer', 'elevated', 'blocked',
] as const;
export type AppCategory = (typeof APP_CATEGORIES)[number];

export interface Verdict {
  level: ReviewVerdict;
  reason_codes: ReviewReasonCode[];
}

export const verdictSeverity = (v: ReviewVerdict): number => VERDICTS.indexOf(v);
