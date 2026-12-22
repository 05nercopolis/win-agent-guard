import { Fragment, type ReactNode, useEffect, useRef, useState } from 'react';
import { isInvisibleFormat } from '../engine/confusables';
import type { ReviewReasonCode, ReviewVerdict } from '../engine/types';

export const REPO = 'https://github.com/05nercopolis/win-agent-guard';

export const codepoint = (ch: string): string =>
  `U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`;

/** Filled verdict label. The only small-size use of verdict colours, so text always passes AA. */
export function Chip({ v }: { v: ReviewVerdict }) {
  return <span className={`chip v-${v}`}>{v}</span>;
}

/** Main result readout. Announces itself when the verdict changes. */
export function VerdictPlate({ level, reasons, children }: {
  level: ReviewVerdict;
  reasons?: ReviewReasonCode[];
  children: ReactNode;
}) {
  return (
    <div className={`plate v-${level}`} role="status">
      <strong className="plate-level">{level.toUpperCase()}</strong>
      <div className="plate-body">
        <p>{children}</p>
        {reasons && reasons.length > 0 && (
          <p className="reasons">
            <span className="muted">reason_codes</span>
            {reasons.map((r) => <code key={r}>{r}</code>)}
          </p>
        )}
      </div>
    </div>
  );
}

/** Text with invisible characters and line breaks drawn as code-point tags. */
export function Visible({ text }: { text: string }) {
  if (text === '') return <span className="muted">(empty)</span>;
  const parts: ReactNode[] = [];
  let plain = '';
  for (const ch of text) {
    const tag = ch === '\n' ? 'LF' : ch === '\r' ? 'CR' : ch === '\t' ? 'TAB' : isInvisibleFormat(ch) ? codepoint(ch) : null;
    if (tag === null) {
      plain += ch;
      continue;
    }
    parts.push(plain, <span className="cp">{tag}</span>);
    plain = '';
  }
  parts.push(plain);
  return <>{parts.map((p, i) => <Fragment key={i}>{p}</Fragment>)}</>;
}

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<'idle' | 'done' | 'failed'>('idle');
  const timer = useRef(0);
  useEffect(() => () => clearTimeout(timer.current), []);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setState('done');
    } catch {
      setState('failed');
    }
    clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setState('idle'), 2000);
  };
  return (
    <button type="button" className="btn btn-small" onClick={copy} aria-label={`Copy ${label}`}>
      <span aria-live="polite">{state === 'done' ? 'Copied' : state === 'failed' ? 'Select and copy' : 'Copy'}</span>
    </button>
  );
}

/** Code block with a caption and a copy button. */
export function CodeBlock({ code, title }: { code: string; title: string }) {
  return (
    <figure className="codeblock">
      <figcaption>
        <span>{title}</span>
        <CopyButton text={code} label={title} />
      </figcaption>
      <pre tabIndex={0} role="group" aria-label={title}><code>{code}</code></pre>
    </figure>
  );
}

const shQuote = (s: string): string => (/^[\w./:=-]+$/.test(s) ? s : `'${s.replaceAll("'", "'\\''")}'`);

/** The equivalent CLI call with the JSON the binary prints for it. */
export function CliEcho({ args, output, deny }: { args: string[]; output: object; deny: boolean }) {
  const command = `cargo run -- ${args.map(shQuote).join(' ')}`;
  return (
    <div className="cli-echo">
      <div className="cli-line">
        <code>{command}</code>
        <CopyButton text={command} label="CLI command" />
      </div>
      <pre tabIndex={0} role="group" aria-label="CLI output">{JSON.stringify(output, null, 2)}</pre>
      <p className="muted">Exit code <span className="num">{deny ? 1 : 0}</span></p>
    </div>
  );
}

export function Presets<T>({ items, onPick, current }: {
  items: { label: ReactNode; value: T }[];
  onPick: (value: T) => void;
  current: (value: T) => boolean;
}) {
  return (
    <div className="presets" role="group" aria-label="Presets">
      {items.map(({ label, value }, i) => (
        <button key={i} type="button" className="btn" aria-pressed={current(value)} onClick={() => onPick(value)}>
          {label}
        </button>
      ))}
    </div>
  );
}
