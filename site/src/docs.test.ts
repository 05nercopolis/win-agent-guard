import { expect, test } from 'vitest';
import * as docs from './docs';
import { PER_APP_POLICIES, REASON_CODES, REVIEW_MODES, VERDICTS } from './engine/types';

const names = (entries: docs.Entry[]) => entries.map((e) => e.name);

test('tables mirror README.md and SECURITY.md', () => {
  expect(docs.layers.head).toEqual(['Layer', 'Module', 'Threat Addressed', 'Enforced Invariant']);
  expect(docs.layers.rows).toHaveLength(5);
  expect(docs.stride.head).toHaveLength(4);
  expect(docs.stride.rows.map((r) => r[0]!.replaceAll('*', '')[0]).join('')).toBe('STRIDE');
  expect(docs.nonGoals).toHaveLength(2);
});

test('every layer links straight to its module on main', () => {
  const urls = docs.layers.rows.map((r) => docs.resolveLink(/\]\((.+)\)/.exec(r[1]!)![1]!));
  expect(urls).toEqual(
    ['confusables', 'shell_deny', 'open_target', 'policy', 'review_gate'].map(
      (m) => `https://github.com/05nercopolis/win-agent-guard/blob/main/src/${m}.rs`,
    ),
  );
  expect(docs.resolveLink('https://example.com')).toBe('https://example.com');
});

test('CLI and Rust examples are split from the README fences', () => {
  expect(docs.cliCommands.map((c) => /-- ([\w-]+)/.exec(c.code)![1])).toEqual([
    'check-shell', 'check-open', 'check-action', 'fold',
  ]);
  expect(docs.cliCommands.every((c) => !c.title.startsWith('#') && c.code.startsWith('cargo run'))).toBe(true);
  expect(docs.rustSnippet).toMatch(/^use win_agent_guard[\s\S]+unwrap\(\);$/);
});

test('vocabulary lists every variant with its description', () => {
  expect(names(docs.verdicts)).toEqual(VERDICTS);
  expect(names(docs.reviewModes)).toEqual(REVIEW_MODES);
  expect(names(docs.perAppPolicies)).toEqual(PER_APP_POLICIES);
  expect(names(docs.reasonCodes)).toEqual(REASON_CODES);
  expect(docs.appCategories).toHaveLength(11);
  const described = [docs.verdicts, docs.reviewModes, docs.perAppPolicies, docs.reasonCodes].flat();
  expect(described.every((e) => e.doc !== '')).toBe(true);
});

test('constants carry Win32 names and source values', () => {
  expect(docs.constants.map((c) => `${c.name} = ${c.value}`)).toEqual([
    'MAX_REVIEW_TTL_MS = 24_000', 'CLICK_GUARD_MS = 400', 'LLKHF_INJECTED = 0x10',
    'LLKHF_LOWER_IL_INJECTED = 0x02', 'LLMHF_INJECTED = 0x01', 'LLMHF_LOWER_IL_INJECTED = 0x02',
  ]);
});
