// Port of src/terms.rs
import { asciiLower, leaf, stripExe, trim } from './text';
import type { AppCategory } from './types';

const WORD = '[\\p{Alphabetic}\\p{N}_\\u0900-\\u0903\\u093A-\\u094F\\u0951-\\u0957\\u0962\\u0963]';
const ENDS_WITH_WORD = new RegExp(`${WORD}$`, 'u');
const STARTS_WITH_WORD = new RegExp(`^${WORD}`, 'u');

function containsTerm(haystack: string, term: string): boolean {
  for (let at = haystack.indexOf(term); at !== -1; at = haystack.indexOf(term, at + 1)) {
    // Two code units are enough to see the neighbouring code point.
    const before = haystack.slice(Math.max(0, at - 2), at);
    const end = at + term.length;
    if (!ENDS_WITH_WORD.test(before) && !STARTS_WITH_WORD.test(haystack.slice(end, end + 2))) return true;
  }
  return false;
}

export const hasAnyTerm = (haystack: string, terms: readonly string[]): boolean =>
  terms.some((t) => containsTerm(haystack, t));

type CategoryTable = [AppCategory, string[]][];

const STEMS: CategoryTable = [
  ['browser', ['helium', 'msedge', 'chrome', 'brave', 'firefox']],
  ['terminal', [
    'wt', 'windowsterminal', 'conhost', 'powershell', 'pwsh', 'cmd', 'bash', 'wsl', 'wezterm',
    'wezterm-gui', 'alacritty', 'mintty',
  ]],
  ['mail', ['outlook', 'olk', 'thunderbird', 'mail', 'hxmail']],
  ['messaging', ['whatsapp', 'telegram', 'slack', 'discord', 'teams', 'ms-teams']],
  ['office', ['winword', 'excel', 'powerpnt', 'notepad', 'notepad++']],
  ['credentials', ['keepass', 'keepassxc', '1password', 'bitwarden']],
];

/** App-id segments match a narrower list than whole executable names. */
const SEGMENTS: CategoryTable = [
  ['browser', ['helium', 'msedge', 'chrome', 'brave', 'firefox']],
  ['terminal', ['powershell', 'pwsh', 'windowsterminal', 'conhost', 'wezterm', 'alacritty', 'mintty']],
  ['mail', ['outlook', 'thunderbird']],
  ['messaging', ['whatsapp', 'telegram', 'slack', 'discord', 'teams']],
  ['office', ['winword', 'excel', 'powerpnt', 'notepad']],
  ['credentials', ['keepass', 'keepassxc', '1password', 'bitwarden']],
];

const lookup = (table: CategoryTable, stem: string) => table.find(([, stems]) => stems.includes(stem))?.[0];

export const exeStemLower = (appId: string): string => stripExe(asciiLower(leaf(trim(appId))));

export function appCategoryForExecutable(appId: string): AppCategory {
  const stem = exeStemLower(appId);
  const whole = lookup(STEMS, stem);
  if (whole) return whole;
  for (const seg of stem.split(/[._ ]/)) {
    const cat = lookup(SEGMENTS, seg);
    if (cat) return cat;
  }
  return 'ordinary';
}
