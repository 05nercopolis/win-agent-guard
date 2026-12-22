// Rust `char`/`str` semantics that differ from the JavaScript built-ins of the same name.

/** `str::trim`: Unicode White_Space only (JS `trim` also eats U+FEFF and misses U+0085). */
export const trim = (s: string): string =>
  s.replace(/^\p{White_Space}+/u, '').replace(/\p{White_Space}+$/u, '');

/** `str::to_ascii_lowercase`. */
export const asciiLower = (s: string): string => s.replace(/[A-Z]+/g, (m) => m.toLowerCase());

/** `char::is_alphanumeric`. */
export const isAlphanumeric = (ch: string | undefined): boolean =>
  ch !== undefined && /^[\p{Alphabetic}\p{N}]$/u.test(ch);

/** Last component after `\` or `/`. */
export const leaf = (s: string): string => s.slice(Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/')) + 1);

export const stripExe = (s: string): string => (s.endsWith('.exe') ? s.slice(0, -4) : s);
