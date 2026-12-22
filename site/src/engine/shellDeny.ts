// Port of src/shell_deny.rs. Function names follow the Rust source so the trace can cite them.
import { foldLookalikes, isInvisibleFormat } from './confusables';
import { DANGER_TOKEN_PREFIXES, SINGLE_DANGER_TOKENS, SUBSTRING_DANGER_TOKENS } from './tables';
import { isAlphanumeric, leaf, stripExe, trim } from './text';
import type { ReviewVerdict } from './types';

interface CmdFlagRule {
  cmds: string[];
  flags: string[];
  slash: boolean;
}

export const CMD_FLAG_RULES: CmdFlagRule[] = [
  { cmds: ['rm'], flags: ['-rf', '-fr'], slash: false },
  { cmds: ['rd', 'rmdir'], flags: ['/s'], slash: true },
  { cmds: ['del', 'erase'], flags: ['/f', '/s'], slash: true },
  { cmds: ['cipher'], flags: ['/w'], slash: true },
  { cmds: ['sc'], flags: ['windefend'], slash: false },
  { cmds: ['netsh'], flags: ['advfirewall'], slash: false },
  {
    cmds: ['certutil'],
    flags: ['-urlcache', '/urlcache', '-decode', '/decode', '-decodehex', '/decodehex', '-split', '/split'],
    slash: false,
  },
  { cmds: ['vssadmin'], flags: ['delete', 'shadows', 'shadowstorage', 'resize'], slash: false },
  { cmds: ['reg'], flags: ['add', 'delete', 'import', 'save', 'restore'], slash: false },
];

export interface TraceStep {
  /** Rust function that performs the step. */
  fn: string;
  label: string;
  output: string;
  changed: boolean;
}

export interface SegmentResult {
  text: string;
  /** Rust rule function that matched, or null when the segment is clean. */
  rule: string | null;
}

export interface ShellTrace {
  steps: TraceStep[];
  segments: SegmentResult[];
  verdict: ReviewVerdict;
}

const STAGES: [fn: string, label: string, run: (s: string) => string][] = [
  ['is_invisible_format', 'NFKC + invisible strip', stripInvisible],
  ['replace_line_continuations', 'Line-continuation splice', replaceLineContinuations],
  ['unwrap_bare_quotes', 'Bare-quote unwrap', unwrapBareQuotes],
  ['strip_cmd_carets', 'cmd ^ strip', stripCmdCarets],
  ['strip_ps_backticks', 'PS backtick strip', stripPsBackticks],
  ['fold_lookalikes', 'Confusable fold, lowercase', foldLookalikes],
];

export function traceShellLine(raw: string): ShellTrace {
  let current = raw;
  const steps = STAGES.map(([fn, label, run]) => {
    const output = run(current);
    const changed = output !== current;
    current = output;
    return { fn, label, output, changed };
  });
  const segments = splitSegments(current).map((text) => ({ text, rule: matchSegment(text) }));
  return { steps, segments, verdict: segments.some((s) => s.rule) ? 'deny' : 'allow' };
}

export const isDangerousShellLine = (raw: string): boolean => traceShellLine(raw).verdict === 'deny';

function stripInvisible(raw: string): string {
  return [...raw.normalize('NFKC')].filter((c) => !isInvisibleFormat(c)).join('');
}

function replaceLineContinuations(input: string): string {
  const chars = [...input];
  const out: string[] = [];
  for (let i = 0; i < chars.length; ) {
    const ch = chars[i]!;
    if (ch === '^' || ch === '`') {
      const skip = chars[i + 1] === '\r' && chars[i + 2] === '\n' ? 3 : chars[i + 1] === '\n' ? 2 : 0;
      if (skip > 0) {
        if (!(isAlphanumeric(out.at(-1)) && isAlphanumeric(chars[i + skip]))) out.push(' ');
        i += skip;
        continue;
      }
    }
    out.push(ch);
    i += 1;
  }
  return out.join('');
}

// A quoted run of bare-token characters loses its quotes; anything else keeps them.
function unwrapBareQuotes(input: string): string {
  return input.replace(/(["'])([A-Za-z0-9_./\\:-]*)\1/g, '$2');
}

function stripCmdCarets(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i += 1) {
    if (input[i] === '^') {
      const prev = input[i - 1];
      const isRegexAnchor = prev === '"' || prev === "'" || prev === '/';
      const isCmdCQuote = prev === '"' && /\/[cCkK][ \t\n\f\r]*$/.test(input.slice(0, i - 1));
      if (!isRegexAnchor || isCmdCQuote) continue;
    }
    out += input[i];
  }
  return out;
}

function stripPsBackticks(input: string): string {
  return input.replace(/`(?=[A-Za-z0-9_.-])/g, '');
}

function splitSegments(input: string): string[] {
  return input.split(/[;|&\n\r]/).map(trim).filter(Boolean);
}

const cmdStem = (token: string): string => stripExe(leaf(token).replace(/^["']+|["']+$/g, ''));

function matchSegment(segment: string): string | null {
  const tokens = segment
    .split(/\p{White_Space}+/u)
    .map((t) => t.replace(/^[(){},"']+|[(){},"']+$/g, ''))
    .filter(Boolean);
  if (tokens.length === 0) return null;
  const direct = matchTokenRules(tokens);
  if (direct) return direct;
  const inner = stripWrapperPrefix(tokens);
  return inner && matchTokenRules(inner);
}

function stripWrapperPrefix(tokens: string[]): string[] | null {
  const first = cmdStem(tokens[0]!);
  if (['sudo', 'start', '&'].includes(first) && tokens.length > 1) return tokens.slice(1);
  if (first === 'cmd' && tokens.length > 2 && ['/c', '/k'].includes(tokens[1]!)) return tokens.slice(2);
  if (first === 'powershell' || first === 'pwsh') {
    const pos = tokens.findIndex((t) => t === '-c' || t === '-command');
    if (pos !== -1 && pos + 1 < tokens.length) return tokens.slice(pos + 1);
  }
  return null;
}

function matchTokenRules(tokens: string[]): string | null {
  if (matchesSingleOrPrefix(tokens)) return 'matches_single_or_prefix';
  if (matchesEncodedOrIex(tokens)) return 'matches_encoded_or_iex';
  if (matchesFormatCmd(tokens)) return 'matches_format_cmd';
  if (matchesRmSplitFlags(tokens)) return 'matches_rm_split_flags';
  if (matchesRemoveItemFlags(tokens)) return 'matches_remove_item_flags';
  if (CMD_FLAG_RULES.some((rule) => matchesCmdRule(tokens, rule))) return 'matches_cmd_rule';
  return null;
}

function matchesSingleOrPrefix(tokens: string[]): boolean {
  return tokens.some((tok) => {
    const stem = cmdStem(tok);
    return (
      SINGLE_DANGER_TOKENS.includes(stem) ||
      SUBSTRING_DANGER_TOKENS.some((sub) => tok.includes(sub)) ||
      DANGER_TOKEN_PREFIXES.some((prefix) => stem.startsWith(prefix))
    );
  });
}

function isPsEncodedArg(tok: string, minPrefixLen: number): boolean {
  const rest = /^(?:--|-|\/)(.*)$/s.exec(tok)?.[1] ?? '';
  return rest === 'ec' || (rest.length >= minPrefixLen && 'encodedcommand'.startsWith(rest));
}

function matchesEncodedOrIex(tokens: string[]): boolean {
  if (cmdStem(tokens[0]!) === 'iex') return true;
  const ps = tokens.findIndex((t) => ['powershell', 'pwsh'].includes(cmdStem(t)));
  if (ps !== -1 && tokens.slice(ps + 1).some((arg) => isPsEncodedArg(arg, 1))) return true;
  return tokens.some((tok, i) => {
    const hasNext = i + 1 < tokens.length;
    return tok === '-encodedcommand' || (hasNext && (isPsEncodedArg(tok, 3) || tok === 'iex'));
  });
}

function matchesFormatCmd(tokens: string[]): boolean {
  if (cmdStem(tokens[0]!) === 'format' && tokens.length >= 2) return true;
  return tokens.some((tok, i) => cmdStem(tok) === 'format' && /^[A-Za-z]:/.test(tokens[i + 1] ?? ''));
}

function matchesRmSplitFlags(tokens: string[]): boolean {
  const rm = tokens.findIndex((t) => cmdStem(t) === 'rm');
  if (rm === -1) return false;
  let hasR = false;
  let hasF = false;
  for (const arg of tokens.slice(rm + 1)) {
    const short = /^-(?!-)/.test(arg);
    if (arg === '--recursive' || (short && /r/i.test(arg))) hasR = true;
    if (arg === '--force' || (short && arg.includes('f'))) hasF = true;
  }
  return hasR && hasF;
}

function matchesRemoveItemFlags(tokens: string[]): boolean {
  const pos = tokens.findIndex((t) => cmdStem(t) === 'remove-item');
  if (pos === -1) return false;
  let hasR = false;
  let hasFullRec = false;
  let hasForce = false;
  for (const arg of tokens.slice(pos + 1)) {
    if (!arg.startsWith('-')) continue;
    const rest = arg.slice(1);
    if (rest.length >= 3 && 'recurse'.startsWith(rest)) hasFullRec = true;
    else if (rest === 'r') hasR = true;
    else if (rest !== '' && 'force'.startsWith(rest)) hasForce = true;
  }
  return hasFullRec || (hasR && hasForce);
}

function matchesCmdRule(tokens: string[], rule: CmdFlagRule): boolean {
  const pos = tokens.findIndex((t) => rule.cmds.includes(cmdStem(t)));
  if (pos === -1) return false;
  return tokens.slice(pos + 1).some((arg) =>
    rule.flags.some((flag) => {
      if (arg === flag) return true;
      if (!rule.slash || !flag.startsWith('/')) return false;
      const body = flag.slice(1);
      if (arg.startsWith(flag) && [':', '/'].includes(arg[flag.length] ?? '')) return true;
      return (
        arg.startsWith('/') &&
        arg.split('/').slice(1).some((part) => part === body || part.startsWith(`${body}:`))
      );
    }),
  );
}
