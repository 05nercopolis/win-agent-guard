// Port of src/confusables.rs
import { CONFUSABLES } from './tables';

const SKELETON = new Map(CONFUSABLES.flatMap(([chars, to]) => [...chars].map((c) => [c, to] as const)));

const INVISIBLE =
  /^[\u{AD}\u{34F}\u{61C}\u{180E}\u{200B}-\u{200F}\u{202A}-\u{202E}\u{2060}-\u{206F}\u{FE00}-\u{FE0F}\u{FEFF}\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]$/u;
const DEVANAGARI = /^[\u{900}-\u{97F}\u{A8E0}-\u{A8FF}]$/u;
const COMBINING = /^[\u{300}-\u{36F}\u{1AB0}-\u{1AFF}\u{1DC0}-\u{1DFF}\u{20D0}-\u{20FF}\u{FE20}-\u{FE2F}]$/u;

export const isInvisibleFormat = (ch: string): boolean => INVISIBLE.test(ch);
export const isDevanagari = (ch: string): boolean => DEVANAGARI.test(ch);

export function foldLookalikes(input: string): string {
  let out = '';
  for (const ch of input.normalize('NFKC')) {
    if (isInvisibleFormat(ch)) continue;
    if (isDevanagari(ch)) {
      out += ch;
      continue;
    }
    for (const d of ch.normalize('NFD')) {
      if (isInvisibleFormat(d) || COMBINING.test(d)) continue;
      out += SKELETON.get(d) ?? d.toLowerCase();
    }
  }
  return out;
}
