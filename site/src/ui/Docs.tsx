import { Fragment, type ReactNode } from 'react';
import {
  appCategories, cliCommands, constants, type Entry, layers, nonGoals, perAppPolicies, reasonCodes, resolveLink,
  reviewModes, rustSnippet, stride, verdicts,
} from '../docs';
import type { ReviewVerdict } from '../engine/types';
import { Chip, CodeBlock, REPO } from './common';
import './docs.css';

/** Inline Markdown used by the repository docs: code, bold and links. */
function Inline({ md }: { md: string }): ReactNode {
  const parts: ReactNode[] = [];
  let at = 0;
  for (const m of md.matchAll(/`([^`]+)`|\*\*(.+?)\*\*|\[([^\]]+)\]\(([^)]+)\)/g)) {
    parts.push(md.slice(at, m.index));
    if (m[1]) parts.push(<code>{m[1]}</code>);
    else if (m[2]) parts.push(<strong><Inline md={m[2]} /></strong>);
    else parts.push(<a href={resolveLink(m[4]!)}><Inline md={m[3]!} /></a>);
    at = m.index + m[0].length;
  }
  parts.push(md.slice(at));
  return parts.map((p, i) => <Fragment key={i}>{p}</Fragment>);
}

// The explicit roles keep table semantics when styles.css stacks rows on small screens.
function DocTable({ label, head, rows, className = '' }: {
  label: string;
  head: string[];
  rows: ReactNode[][];
  className?: string;
}) {
  return (
    <table className={`table ${className}`} role="table" aria-label={label}>
      <thead role="rowgroup">
        <tr role="row">
          {head.map((h) => <th key={h} role="columnheader" scope="col">{h}</th>)}
        </tr>
      </thead>
      <tbody role="rowgroup">
        {rows.map(([first, ...rest], i) => (
          <tr key={i} role="row">
            <th role="rowheader" scope="row">{first}</th>
            {rest.map((cell, j) => <td key={j} role="cell" data-label={head[j + 1]}>{cell}</td>)}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

const markdownRows = (rows: string[][]) => rows.map((row) => row.map((cell) => <Inline md={cell} />));

function Vocabulary({ title, entries, note }: { title: string; entries: Entry[]; note?: ReactNode }) {
  return (
    <div className="group">
      <h3>{title}</h3>
      {note && <p className="vocab-note">{note}</p>}
      <DocTable
        className="table-vocab"
        label={title}
        head={['Value', 'Meaning']}
        rows={entries.map((e) => [<code>{e.name}</code>, <Inline md={e.doc} />])}
      />
    </div>
  );
}

export function Docs() {
  return (
    <>
      <section className="section" id="layers" aria-labelledby="layers-title">
        <div className="wrap">
          <div className="section-intro">
            <h2 id="layers-title">Five defense layers</h2>
            <p>Each layer is one Rust module. Follow a module link to read the rules it enforces.</p>
          </div>
          <DocTable className="table-layers" label="Five defense layers" head={layers.head} rows={markdownRows(layers.rows)} />
        </div>
      </section>

      <section className="section" id="reference" aria-labelledby="reference-title">
        <div className="wrap">
          <div className="section-intro">
            <h2 id="reference-title">CLI and Rust integration</h2>
            <p>
              Run the commands from a clone of the repository. The CLI prints JSON and exits with 0 for{' '}
              <code>allow</code>, <code>confirm</code> and <code>hand_only</code>, 1 for <code>deny</code>, and 2 for
              invalid arguments.
            </p>
          </div>
          <div className="docs-code">
            <div className="docs-stack">
              {cliCommands.map((c) => <CodeBlock key={c.title} title={c.title} code={c.code} />)}
            </div>
            <CodeBlock title="Classify an action, then consume a bound approval" code={rustSnippet} />
          </div>
          <div className="docs-vocab">
            <div className="docs-stack">
              <div className="group">
                <h3>Verdicts</h3>
                <DocTable
                  className="table-vocab"
                  label="Verdicts"
                  head={['Value', 'Meaning']}
                  rows={verdicts.map((v) => [<Chip v={v.name as ReviewVerdict} />, <Inline md={v.doc} />])}
                />
              </div>
              <Vocabulary
                title="Review modes"
                entries={reviewModes}
                note={
                  <>
                    Only <code>hands_free</code> turns <code>confirm</code> into <code>allow</code>. The per-app policy
                    runs after the mode, so <code>always_ask</code> still returns <code>confirm</code>.
                  </>
                }
              />
              <Vocabulary title="Per-app policies" entries={perAppPolicies} />
              <div className="group">
                <h3>App categories</h3>
                <p className="vocab-list">
                  {appCategories.map((c) => <code key={c}>{c}</code>)}
                </p>
              </div>
            </div>
            <div className="docs-stack">
              <Vocabulary title="Reason codes" entries={reasonCodes} />
              <div className="group">
                <h3>Review gate and Win32 hook constants</h3>
                <DocTable
                  className="table-constants"
                  label="Review gate and Win32 hook constants"
                  head={['Constant', 'Value', 'Meaning']}
                  rows={constants.map((c) => [<code>{c.name}</code>, <code>{c.value}</code>, <Inline md={c.doc} />])}
                />
              </div>
            </div>
          </div>
        </div>
      </section>

      <footer className="section" id="threat-model" aria-labelledby="threat-title">
        <div className="wrap">
          <div className="section-intro">
            <h2 id="threat-title">STRIDE threat model</h2>
            <p>
              The library covers the control column. The agent that embeds it must cover the caller responsibility
              column.
            </p>
          </div>
          <DocTable className="table-stride" label="STRIDE threat model" head={stride.head} rows={markdownRows(stride.rows)} />
          <div className="docs-close">
            <div className="group">
              <h3>Explicit non-goals</h3>
              <ul className="docs-bullets">
                {nonGoals.map((g) => <li key={g}><Inline md={g} /></li>)}
              </ul>
            </div>
            <div className="group">
              <h3>Report a vulnerability</h3>
              <p>
                Do not open a public issue with a working bypass before a fix is released. Follow the private reporting
                steps in <a href={resolveLink('SECURITY.md')}>SECURITY.md</a>.
              </p>
            </div>
          </div>
          <p className="docs-legal">
            <a href={resolveLink('LICENSE')}>MIT License</a>
            <a href={REPO}>GitHub repository</a>
          </p>
        </div>
      </footer>
    </>
  );
}
