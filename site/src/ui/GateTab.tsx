import { useEffect, useReducer, useRef, useState } from 'react';
import {
  CLICK_GUARD_MS, computeActionDigest, type GateError, LLKHF_INJECTED, LLKHF_LOWER_IL_INJECTED, LLMHF_INJECTED,
  LLMHF_LOWER_IL_INJECTED, MAX_REVIEW_TTL_MS, ReviewApprovalGate, type ReviewChallenge,
  validatePhysicalKeyboardFlags, validatePhysicalMouseFlags,
} from '../engine/reviewGate';
import './gate.css';

/** Same tag value as `AGENT_TAG` in tests/safety_suite.rs. */
const AGENT_TAG = 0x5741_4731;
const LOG_LIMIT = 20;

const HOOK_FLAGS = [
  { name: 'LLKHF_INJECTED', value: '0x10', keyboard: LLKHF_INJECTED, mouse: 0, extra: 0 },
  { name: 'LLKHF_LOWER_IL_INJECTED', value: '0x02', keyboard: LLKHF_LOWER_IL_INJECTED, mouse: 0, extra: 0 },
  { name: 'LLMHF_INJECTED', value: '0x01', keyboard: 0, mouse: LLMHF_INJECTED, extra: 0 },
  { name: 'LLMHF_LOWER_IL_INJECTED', value: '0x02', keyboard: 0, mouse: LLMHF_LOWER_IL_INJECTED, extra: 0 },
  { name: 'OwnAgentTag', value: 'dwExtraInfo 0x57414731', keyboard: 0, mouse: 0, extra: AGENT_TAG },
];

interface Attempt {
  action: string;
  error: GateError | null;
  /** What the attempt did to the challenge. */
  effect: string;
  digests?: { approved: string; expected: string };
}

interface Entry extends Attempt {
  id: number;
}

const hasWebCrypto = Boolean(globalThis.crypto?.subtle);
const burned = (id: string) => `${id} is consumed. Issue a new challenge to try again.`;

export function GateTab() {
  const [gate] = useState(() => new ReviewApprovalGate());
  const [action, setAction] = useState({ command: 'type notepad', target: 'el-1', frame: 'frame-42' });
  const [flags, setFlags] = useState<string[]>([]);
  const [challenge, setChallenge] = useState<ReviewChallenge | null>(null);
  const [log, setLog] = useState<Entry[]>([]);
  const [notice, setNotice] = useState('No attempt yet. Issue a challenge, or run an attack.');
  const nextId = useRef(0);

  const record = (attempt: Attempt) => {
    nextId.current += 1;
    const entry = { ...attempt, id: nextId.current };
    setNotice('');
    setLog((old) => [entry, ...old].slice(0, LOG_LIMIT));
  };

  const run = (task: () => Promise<void>) => () => {
    task().catch((err: unknown) => setNotice(`WebCrypto call failed: ${String(err)}. Reload the page and retry.`));
  };

  const issue = async () => {
    const ch = await gate.issue(action.command, action.target, action.frame, MAX_REVIEW_TTL_MS);
    setChallenge(ch);
    return ch;
  };

  const issueOnly = async () => {
    const ch = await issue();
    setNotice(`${ch.request_id} issued. It accepts one approval between 400 ms and 24 s from now.`);
  };

  const decide = async (approved: boolean) => {
    if (!challenge) return;
    const name = approved ? 'Approve' : 'Deny';
    if (approved) {
      const on = HOOK_FLAGS.filter((f) => flags.includes(f.name));
      const keyboard = on.reduce((bits, f) => bits | f.keyboard, 0);
      const mouse = on.reduce((bits, f) => bits | f.mouse, 0);
      const extra = on.reduce((bits, f) => bits | f.extra, 0);
      const error =
        validatePhysicalKeyboardFlags(keyboard, extra, AGENT_TAG) ??
        validatePhysicalMouseFlags(mouse, extra, AGENT_TAG);
      if (error) {
        record({ action: name, error, effect: 'Rejected before consume was called, so the challenge is unchanged.' });
        return;
      }
    }
    const expected = await computeActionDigest(action.command, action.target, action.frame);
    const error = gate.consume({ ...challenge, approved }, expected, true);
    record({ action: name, error, effect: burned(challenge.request_id) });
  };

  const attackEarly = async () => {
    const ch = await issue();
    const elapsed = gate.elapsed(ch.request_id) ?? 0;
    const error = gate.consume({ ...ch, approved: true }, ch.action_digest, true);
    record({
      action: 'Approve Inside 400ms',
      error,
      effect: `Approved ${elapsed.toFixed(1)} ms after issue. ${burned(ch.request_id)}`,
    });
  };

  const attackInjected = async () => {
    const pending = challenge && gate.elapsed(challenge.request_id) !== null ? challenge : await issue();
    record({
      action: 'Inject SendInput Flag',
      error: validatePhysicalKeyboardFlags(LLKHF_INJECTED, 0, AGENT_TAG),
      effect: `Rejected before consume was called, so ${pending.request_id} is still pending.`,
    });
  };

  const attackReplay = async () => {
    const ch = await issue();
    const decision = { ...ch, approved: true };
    record({
      action: 'Replay, first use (enforce_click_guard = false)',
      error: gate.consume(decision, ch.action_digest, false),
      effect: `${ch.request_id} is consumed.`,
    });
    record({
      action: 'Replay Consumed Token',
      error: gate.consume(decision, ch.action_digest, false),
      effect: 'The same decision was sent twice. Only the first one counted.',
    });
  };

  const attackSubstitute = async () => {
    const ch = await issue();
    const expected = await computeActionDigest(`${action.command} & calc.exe`, action.target, action.frame);
    record({
      action: 'Substitute Action Digest',
      error: gate.consume({ ...ch, approved: true }, expected, true),
      effect: `The command became "${action.command} & calc.exe" after approval. ${burned(ch.request_id)}`,
      digests: { approved: ch.action_digest, expected },
    });
  };

  const toggle = (name: string) =>
    setFlags((old) => (old.includes(name) ? old.filter((f) => f !== name) : [...old, name]));

  if (!hasWebCrypto) {
    return (
      <p role="alert">
        This tab needs WebCrypto (<code>crypto.subtle</code>), which browsers only expose on HTTPS or localhost. Open
        the page over HTTPS to use the review gate.
      </p>
    );
  }

  const [latest, ...older] = log;

  return (
    <div className="bench">
      <div>
        <div className="fields">
          <label className="field gate-command">
            <code>canonical_command</code>
            <input
              type="text"
              value={action.command}
              spellCheck={false}
              onChange={(e) => setAction({ ...action, command: e.target.value })}
            />
          </label>
          <label className="field">
            <code>target_element_id</code>
            <input
              type="text"
              value={action.target}
              spellCheck={false}
              onChange={(e) => setAction({ ...action, target: e.target.value })}
            />
          </label>
          <label className="field">
            <code>frame_id</code>
            <input
              type="text"
              value={action.frame}
              spellCheck={false}
              onChange={(e) => setAction({ ...action, frame: e.target.value })}
            />
          </label>
        </div>
        <div className="presets">
          <button type="button" className="btn btn-primary" onClick={run(issueOnly)}>Issue challenge</button>
          <button type="button" className="btn" disabled={!challenge} onClick={run(() => decide(true))}>Approve</button>
          <button type="button" className="btn" disabled={!challenge} onClick={run(() => decide(false))}>Deny</button>
        </div>

        <fieldset className="gate-flags">
          <legend>Hook event sent with Approve</legend>
          {HOOK_FLAGS.map((f) => (
            <label key={f.name} className="check">
              <input type="checkbox" checked={flags.includes(f.name)} onChange={() => toggle(f.name)} />
              <span>
                <code>{f.name}</code> <span className="muted num">{f.value}</span>
              </span>
            </label>
          ))}
          <p className="muted">Simulated here: a browser cannot read <code>KBDLLHOOKSTRUCT</code>.</p>
        </fieldset>

        <div className="group">
          <h2 className="h3">Attacks</h2>
          <div className="presets">
            <button type="button" className="btn" onClick={run(attackEarly)}>Approve Inside 400ms</button>
            <button type="button" className="btn" onClick={run(attackInjected)}>Inject SendInput Flag</button>
            <button type="button" className="btn" onClick={run(attackReplay)}>Replay Consumed Token</button>
            <button type="button" className="btn" onClick={run(attackSubstitute)}>Substitute Action Digest</button>
          </div>
        </div>
      </div>

      <div>
        <Challenge gate={gate} challenge={challenge} />
        <div role="status">
          {notice || !latest ? <p className="gate-notice">{notice}</p> : <LatestResult entry={latest} />}
        </div>
        {(notice ? log : older).length > 0 && (
          <div className="group">
            <h2 className="h3">Earlier attempts</h2>
            <ol className="well gate-log" tabIndex={0} aria-label="Earlier attempts, newest first">
              {(notice ? log : older).map((e) => (
                <li key={e.id}>
                  <span>{e.action}</span>
                  <Outcome error={e.error} />
                  {e.error && <span className="muted">{e.error.message}</span>}
                </li>
              ))}
            </ol>
          </div>
        )}
      </div>
    </div>
  );
}

const outcomeName = (error: GateError | null) => (error ? `${error.type}::${error.variant}` : 'Ok(())');

function Outcome({ error }: { error: GateError | null }) {
  return <span className={`chip ${error ? 'v-deny' : 'v-allow'}`}>{outcomeName(error)}</span>;
}

function LatestResult({ entry }: { entry: Entry }) {
  const { error, action, effect, digests } = entry;
  return (
    <div className={`plate ${error ? 'v-deny' : 'v-allow'}`}>
      <strong className="plate-level">{error ? 'REJECTED' : 'APPROVED'}</strong>
      <div className="plate-body">
        <p>{action}</p>
        <p><code className="gate-variant">{outcomeName(error)}</code></p>
        {error && <p>{error.message}</p>}
        <p className="muted">{effect}</p>
        {digests && (
          <dl className="gate-facts">
            <dt>approved</dt>
            <dd>{digests.approved}</dd>
            <dt>expected</dt>
            <dd>{digests.expected}</dd>
          </dl>
        )}
      </div>
    </div>
  );
}

function Challenge({ gate, challenge }: { gate: ReviewApprovalGate; challenge: ReviewChallenge | null }) {
  const elapsed = challenge && gate.elapsed(challenge.request_id);
  const ttl = challenge?.timeout_ms ?? MAX_REVIEW_TTL_MS;
  const ticking = elapsed !== null && elapsed <= ttl;
  const [, tick] = useReducer((n: number) => n + 1, 0);

  // Each frame re-reads the gate's own clock; the loop ends once the entry is consumed or expired.
  useEffect(() => {
    if (!ticking) return;
    let frame = requestAnimationFrame(function next() {
      tick();
      frame = requestAnimationFrame(next);
    });
    return () => cancelAnimationFrame(frame);
  }, [ticking]);

  const left = elapsed === null ? 0 : Math.max(0, ttl - elapsed);
  let state = 'No challenge issued';
  let guard = 'Issue one to start the 24 s window.';
  if (challenge && elapsed === null) {
    state = 'Consumed';
    guard = 'Single use: any consume call removes the challenge, even a rejected one.';
  } else if (elapsed !== null && !ticking) {
    state = 'Expired';
    guard = 'Approve now returns Expired.';
  } else if (elapsed !== null) {
    const active = elapsed < CLICK_GUARD_MS;
    state = 'Pending';
    guard = active
      ? `Click guard active, ${Math.ceil(CLICK_GUARD_MS - elapsed)} ms left. Approving now is rejected.`
      : 'Click guard passed (400 ms).';
  }

  return (
    <div className="well gate-challenge">
      <div className="gate-clock">
        <span role="timer" aria-live="off" aria-label="Time left to approve" className="gate-time">
          {elapsed === null ? '--.-' : (left / 1000).toFixed(1)} s
        </span>
        <p>
          <strong>{state}</strong>
          <span className="muted">{guard}</span>
        </p>
      </div>
      <div className="gate-bar" aria-hidden="true">
        <div style={{ transform: `scaleX(${left / ttl})` }} />
      </div>
      <dl className="gate-facts">
        <dt>request_id</dt>
        <dd>{challenge?.request_id ?? 'none'}</dd>
        <dt>review_token</dt>
        <dd>{challenge?.review_token ?? 'none'}</dd>
        <dt>action_digest</dt>
        <dd>{challenge?.action_digest ?? 'none'}</dd>
        <dt>timeout_ms</dt>
        <dd>{challenge?.timeout_ms ?? 'none'}</dd>
      </dl>
    </div>
  );
}
