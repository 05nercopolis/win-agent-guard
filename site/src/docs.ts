// Everything the documentation sections show is parsed from the repository files, so it cannot drift.
import README from '../../README.md?raw';
import SECURITY from '../../SECURITY.md?raw';
import LIB from '../../src/lib.rs?raw';
import POLICY from '../../src/policy.rs?raw';
import GATE from '../../src/review_gate.rs?raw';

export const REPO_FILES = 'https://github.com/05nercopolis/win-agent-guard/blob/main/';

/** Relative links in the Markdown point at files on the main branch. */
export const resolveLink = (href: string): string => (/^https?:/.test(href) ? href : REPO_FILES + href);

export interface Entry {
  name: string;
  doc: string;
}

/** First match of `pattern` after `heading`; a missing piece fails the build check instead of rendering empty. */
function find(source: string, heading: string, pattern: RegExp): string {
  const text = source.replaceAll('\r\n', '\n');
  const at = text.indexOf(`${heading}\n`);
  const found = at === -1 ? null : pattern.exec(text.slice(at + heading.length));
  if (!found) throw new Error(`docs: nothing found under "${heading}"`);
  return found[1]!;
}

function table(source: string, heading: string): { head: string[]; rows: string[][] } {
  const [head, , ...rows] = find(source, heading, /((?:^\|.*\n)+)/m)
    .trim()
    .split('\n')
    .map((line) => line.split('|').slice(1, -1).map((cell) => cell.trim()));
  if (!head || rows.length === 0 || rows.some((r) => r.length !== head.length)) {
    throw new Error(`docs: malformed table under "${heading}"`);
  }
  return { head: head.map((h) => h.replaceAll('`', '')), rows };
}

const bullets = (source: string, heading: string): string[] =>
  find(source, heading, /((?:^- .*\n)+)/m).trim().split('\n').map((line) => line.slice(2));

const snake = (name: string): string => name.replace(/(?<=.)[A-Z]/g, '_$&').toLowerCase();

function enumVariants(source: string, name: string): Entry[] {
  const body = find(source, `pub enum ${name} {`, /^\n([\s\S]*?)\n\}/);
  return [...body.matchAll(/((?:^ *\/\/\/ .*\n)*)(?:^ *#\[.*\]\n)?^ *(\w+),/gm)].map((m) => ({
    name: snake(m[2]!),
    doc: m[1]!.replace(/^ *\/\/\/ /gm, '').trim().replaceAll('\n', ' '),
  }));
}

export const layers = table(README, '## Five Defense Layers');
export const stride = table(SECURITY, '## Threat Model (STRIDE Summary)');
export const nonGoals = bullets(SECURITY, '### Explicit Non-Goals');

export const verdicts: Entry[] = bullets(README, '## Verdict Lattice').map((line) => {
  const [, name, doc] = /^\*\*`(\w+)`\*\*: (.+)$/.exec(line) ?? [];
  if (!name || !doc) throw new Error(`docs: unexpected verdict bullet "${line}"`);
  return { name, doc };
});

export const cliCommands = find(README, '### CLI', /```bash\n([\s\S]*?)\n```/)
  .split('\n\n')
  .map((block) => {
    const [comment, ...code] = block.split('\n');
    return { title: comment!.replace(/^# \d+\. /, ''), code: code.join('\n') };
  });

export const rustSnippet = find(README, '### Rust Library', /```rust\n([\s\S]*?)\n```/);

export const reviewModes = enumVariants(LIB, 'ReviewMode');
export const perAppPolicies = enumVariants(LIB, 'PerAppPolicy');
export const reasonCodes = enumVariants(LIB, 'ReviewReasonCode');
export const appCategories = enumVariants(POLICY, 'AppCategory').map((v) => v.name);

export const constants = [
  ...GATE.replaceAll('\r\n', '\n').matchAll(/^\/\/\/ (.+)\npub const (\w+): u\d+ = (\w+);/gm),
].map(([, doc, name, value]) => ({ name: name!.replace(/_BIT$/, ''), value: value!, doc: doc! }));
