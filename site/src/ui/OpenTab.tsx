import { useEffect, useState } from 'react';
import { classifyOpenTarget } from '../engine/openTarget';
import type { ReviewVerdict } from '../engine/types';
import { Chip, CliEcho, VerdictPlate } from './common';

const PRESETS = [
  '\\\\attacker\\share\\dropper.exe',
  'C:\\Users\\alice\\Downloads\\setup.bat.',
  'C:\\Program Files\\..\\Windows\\System32\\cmd.exe',
  'ms-msdt:/id PCWDiagnostic',
  'C:\\Users\\alice\\Documents\\notes.txt',
  'C:\\Program Files\\Mozilla Firefox\\firefox.exe',
  'Microsoft.WindowsCalculator_8wekyb3d8bbwe!App',
  'https://example.com/docs',
];

const MEANING: Record<ReviewVerdict, string> = {
  allow: 'On the allowlist. The target may open without confirmation.',
  confirm: '',
  hand_only: 'Local and not executable. A person must approve with physical input.',
  deny: 'Hard-blocked before it reaches ShellExecuteW.',
};

export function OpenTab({ onVerdict }: { onVerdict: (v: ReviewVerdict) => void }) {
  const [target, setTarget] = useState(PRESETS[0]!);
  const { level, reason_codes } = classifyOpenTarget(target);
  useEffect(() => onVerdict(level), [level, onVerdict]);

  return (
    <div className="bench">
      <div>
        <label className="field">
          Target
          <input type="text" spellCheck={false} maxLength={4000} value={target} onChange={(e) => setTarget(e.target.value)} />
        </label>
        <VerdictPlate level={level} reasons={reason_codes}>{MEANING[level]}</VerdictPlate>
        <CliEcho args={['check-open', target]} output={{ level, reason_codes, target }} deny={level === 'deny'} />
      </div>
      <div>
        <div className="group">
          <h2 className="h3">Pick a target to classify</h2>
          <ul className="well targets">
            {PRESETS.map((p) => {
              const v = classifyOpenTarget(p);
              return (
                <li key={p}>
                  <button type="button" aria-pressed={p === target} onClick={() => setTarget(p)}>
                    <code>{p}</code>
                    <Chip v={v.level} />
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
      </div>
    </div>
  );
}
