import { useEffect, useState } from 'react';
import { traceShellLine } from '../engine/shellDeny';
import type { ReviewVerdict } from '../engine/types';
import { Chip, CliEcho, Presets, VerdictPlate, Visible } from './common';

const PRESETS = [
  'cmd /c "^f^o^r^m^a^t c:"',
  'r^\nm -rf /',
  'R`e`m`o`v`e-Item -Rec C:\\Temp',
  'ms\u{200B}hta http://x/a.hta',
  'certutil -decode',
  'rg "^TODO" src/',
];

export function ShellTab({ onVerdict }: { onVerdict: (v: ReviewVerdict) => void }) {
  const [line, setLine] = useState(PRESETS[0]!);
  const { steps, segments, verdict } = traceShellLine(line);
  useEffect(() => onVerdict(verdict), [verdict, onVerdict]);
  const hit = segments.find((s) => s.rule);
  const changed = steps.filter((s) => s.changed).length;

  return (
    <div className="bench">
      <div>
        <label className="field">
          Command line
          <textarea rows={3} spellCheck={false} maxLength={4000} value={line} onChange={(e) => setLine(e.target.value)} />
        </label>
        <Presets
          items={PRESETS.map((p) => ({ label: <code><Visible text={p} /></code>, value: p }))}
          onPick={setLine}
          current={(p) => p === line}
        />
        <CliEcho
          args={['check-shell', line]}
          output={{ command: line, dangerous: verdict === 'deny', verdict }}
          deny={verdict === 'deny'}
        />
      </div>
      <div>
        <VerdictPlate level={verdict}>
          {hit ? (
            <>
              Blocked by <code>{hit.rule}</code> after {changed} of {steps.length} normalization steps changed the line.
            </>
          ) : (
            'No segment matches a denylist rule.'
          )}
        </VerdictPlate>
        <ol className="well trace" aria-label="Normalization trace">
          <li className="changed">
            <span className="trace-name">Input</span>
            <span className="trace-out"><Visible text={line} /></span>
          </li>
          {steps.map((s) => (
            <li key={s.fn} className={s.changed ? 'changed' : undefined}>
              <span className="trace-name">
                {s.label}
                <code>{s.fn}</code>
              </span>
              <span className="trace-out">{s.changed ? <Visible text={s.output} /> : 'no change'}</span>
            </li>
          ))}
          <li className="changed">
            <span className="trace-name">
              Segment split, verdict
              <code>split_segments</code>
            </span>
            <span className="trace-out segments">
              {segments.length === 0 && 'no segments'}
              {segments.map((s, i) => (
                <span key={i}>
                  <Chip v={s.rule ? 'deny' : 'allow'} /> {s.text}
                </span>
              ))}
            </span>
          </li>
        </ol>
      </div>
    </div>
  );
}
