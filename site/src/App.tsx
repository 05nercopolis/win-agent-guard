import { type KeyboardEvent, type ReactNode, useCallback, useRef, useState } from 'react';
import { type ReviewVerdict, VERDICTS, verdictSeverity } from './engine/types';
import { ActionTab } from './ui/ActionTab';
import { REPO } from './ui/common';
import { Docs } from './ui/Docs';
import { GateTab } from './ui/GateTab';
import { OpenTab } from './ui/OpenTab';
import { ShellTab } from './ui/ShellTab';

const TABS = [
  { id: 'shell', label: 'Shell line', api: 'check-shell' },
  { id: 'open', label: 'Open target', api: 'check-open' },
  { id: 'action', label: 'Action and fold', api: 'check-action' },
  { id: 'gate', label: 'Review gate', api: 'review_gate' },
] as const;
type TabId = (typeof TABS)[number]['id'];

export function App() {
  const [tab, setTab] = useState<TabId>('shell');
  // The gate tab exists to approve one hand_only action, so its lattice level is fixed.
  const [verdict, setVerdict] = useState<ReviewVerdict>('deny');
  const onVerdict = useCallback((v: ReviewVerdict) => setVerdict(v), []);
  const level = tab === 'gate' ? 'hand_only' : verdict;

  const panels: Record<TabId, ReactNode> = {
    shell: <ShellTab onVerdict={onVerdict} />,
    open: <OpenTab onVerdict={onVerdict} />,
    action: <ActionTab onVerdict={onVerdict} />,
    gate: <GateTab />,
  };

  return (
    <>
      <a className="skip" href="#workbench">Skip to the workbench</a>
      <Header />
      <Lattice level={level} />
      <main>
        <section className="hero" id="workbench" aria-labelledby="title">
          <div className="wrap">
            <div className="hero-head">
              <h1 id="title">Fail-closed safety boundary for Windows desktop agents</h1>
              <p>
                Desktop agents act through UI Automation, synthetic input and <code>ShellExecuteW</code>.{' '}
                <span className="nowrap">win-agent-guard</span> classifies each action before it runs. Try to get something past it.
              </p>
            </div>
            <Tabs selected={tab} onSelect={setTab} />
            <div className="panel" role="tabpanel" id="panel" aria-labelledby={`tab-${tab}`} tabIndex={-1}>
              {panels[tab]}
            </div>
          </div>
        </section>
      </main>
      <Docs />
    </>
  );
}

function Header() {
  return (
    <header className="header">
      <div className="wrap">
        <a className="wordmark" href="#workbench">win-agent-guard</a>
        <p className="header-facts">
          <code>unsafe_code = "deny"</code>
          <span>MIT</span>
        </p>
        <nav aria-label="Main">
          <a href="#layers">Layers</a>
          <a href="#reference">CLI and Rust</a>
          <a href="#threat-model">Threat model</a>
          <a href={`${REPO}/blob/main/SECURITY.md`}>SECURITY.md</a>
          <a href={REPO}>GitHub</a>
        </nav>
      </div>
    </header>
  );
}

function Lattice({ level }: { level: ReviewVerdict }) {
  const rank = verdictSeverity(level);
  return (
    <section className="lattice" aria-label="Current verdict">
      <div className="wrap">
        <ol aria-label="Verdict lattice, least to most severe">
          {VERDICTS.map((v, i) => (
            <li
              key={v}
              className={`step n${i + 1} v-${v}${i <= rank ? ' reached' : ''}`}
              aria-current={v === level ? 'true' : undefined}
            >
              <span className="step-name">
                {v.toUpperCase()}
                {i < VERDICTS.length - 1 && <span aria-hidden="true">&lt;</span>}
              </span>
              <span className="step-bar" />
            </li>
          ))}
        </ol>
        <p className="lattice-note">
          Escalate-only. Within a review mode, adding a risk signal never lowers the verdict. Property-tested with
          proptest.
        </p>
      </div>
    </section>
  );
}

function Tabs({ selected, onSelect }: { selected: TabId; onSelect: (id: TabId) => void }) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const onKeyDown = (e: KeyboardEvent) => {
    const at = TABS.findIndex((t) => t.id === selected);
    const next = {
      ArrowRight: (at + 1) % TABS.length,
      ArrowLeft: (at + TABS.length - 1) % TABS.length,
      Home: 0,
      End: TABS.length - 1,
    }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    onSelect(TABS[next]!.id);
    refs.current[next]?.focus();
  };
  return (
    <div className="tabs" role="tablist" aria-label="Workbench" onKeyDown={onKeyDown}>
      {TABS.map((t, i) => (
        <button
          key={t.id}
          ref={(el) => {
            refs.current[i] = el;
          }}
          type="button"
          role="tab"
          id={`tab-${t.id}`}
          className="tab"
          aria-selected={t.id === selected}
          aria-controls="panel"
          tabIndex={t.id === selected ? 0 : -1}
          onClick={() => onSelect(t.id)}
        >
          {t.label}
          <code>{t.api}</code>
        </button>
      ))}
    </div>
  );
}
