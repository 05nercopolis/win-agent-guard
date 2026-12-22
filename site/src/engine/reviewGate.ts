// Port of src/review_gate.rs on WebCrypto and the monotonic `performance.now()` clock.

export const MAX_REVIEW_TTL_MS = 24_000;
export const CLICK_GUARD_MS = 400;
export const LLKHF_INJECTED = 0x10;
export const LLKHF_LOWER_IL_INJECTED = 0x02;
export const LLMHF_INJECTED = 0x01;
export const LLMHF_LOWER_IL_INJECTED = 0x02;

export interface GateError {
  type: 'ReviewGateError' | 'PhysicalApprovalError';
  variant: string;
  message: string;
}

const gateError = (variant: string, message: string): GateError => ({ type: 'ReviewGateError', variant, message });
const physicalError = (variant: string, message: string): GateError => ({
  type: 'PhysicalApprovalError',
  variant,
  message,
});

export interface ReviewChallenge {
  request_id: string;
  review_token: string;
  action_digest: string;
  timeout_ms: number;
}

export interface ReviewDecision {
  request_id: string;
  review_token: string;
  action_digest: string;
  approved: boolean;
}

interface PendingChallenge {
  review_token: string;
  action_digest: string;
  issued_at: number;
  ttl: number;
}

export class ReviewApprovalGate {
  #seq = 0;
  #pending = new Map<string, PendingChallenge>();

  async issue(command: string, targetId: string, frameId: string, ttlMs: number): Promise<ReviewChallenge> {
    this.#seq += 1;
    const request_id = `req-${this.#seq}`;
    const review_token = generateReviewToken();
    const action_digest = await computeActionDigest(command, targetId, frameId);
    const ttl = ttlMs === 0 ? MAX_REVIEW_TTL_MS : Math.min(ttlMs, MAX_REVIEW_TTL_MS);
    this.#pending.set(request_id, { review_token, action_digest, issued_at: performance.now(), ttl });
    return { request_id, review_token, action_digest, timeout_ms: ttl };
  }

  /** Milliseconds since issue, or `null` once the entry is consumed. */
  elapsed(requestId: string): number | null {
    const entry = this.#pending.get(requestId);
    return entry ? performance.now() - entry.issued_at : null;
  }

  /** Returns `null` for Rust `Ok(())`. The pending entry is removed whatever the outcome. */
  consume(decision: ReviewDecision, expectedDigest: string, enforceClickGuard: boolean): GateError | null {
    const entry = this.#pending.get(decision.request_id);
    if (!entry) {
      return gateError('UnknownOrReplayed', `unknown or already-consumed review request \`${decision.request_id}\``);
    }
    this.#pending.delete(decision.request_id);
    if (!ctEq(entry.review_token, decision.review_token)) {
      return gateError('TokenMismatch', 'review token mismatch (constant-time check failed)');
    }
    if (!ctEq(entry.action_digest, decision.action_digest) || !ctEq(entry.action_digest, expectedDigest)) {
      return gateError('DigestMismatch', 'action digest mismatch — approval cannot authorize a different action');
    }
    if (!decision.approved) return gateError('Denied', 'user denied review prompt');
    const elapsed = performance.now() - entry.issued_at;
    if (elapsed > entry.ttl) return gateError('Expired', 'review prompt expired (fail-closed TTL exceeded)');
    if (enforceClickGuard && elapsed < CLICK_GUARD_MS) {
      return gateError('ClickGuardActive', 'approval arrived inside 400 ms accidental-click guard');
    }
    return null;
  }
}

export const generateReviewToken = (): string => hexLower(crypto.getRandomValues(new Uint8Array(32)));

/** SHA-256 over each field prefixed with its byte length as a little-endian u64. */
export async function computeActionDigest(command: string, targetId: string, frameId: string): Promise<string> {
  const fields = [command, targetId, frameId].map((f) => new TextEncoder().encode(f));
  const buf = new Uint8Array(fields.reduce((n, f) => n + 8 + f.length, 0));
  const view = new DataView(buf.buffer);
  let at = 0;
  for (const f of fields) {
    view.setBigUint64(at, BigInt(f.length), true);
    buf.set(f, at + 8);
    at += 8 + f.length;
  }
  return hexLower(new Uint8Array(await crypto.subtle.digest('SHA-256', buf)));
}

const hex = (n: number): string => `0x${n.toString(16)}`;

const ownAgentTag = (extraInfo: number, agentTag: number): GateError | null =>
  agentTag !== 0 && extraInfo === agentTag
    ? physicalError('OwnAgentTag', `agent-tagged input event rejected (\`dwExtraInfo=${hex(extraInfo)}\`)`)
    : null;

export function validatePhysicalKeyboardFlags(flags: number, extraInfo: number, agentTag: number): GateError | null {
  if (flags & (LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED)) {
    return physicalError('InjectedKeyboard', `synthetic/injected keyboard event rejected (\`flags=${hex(flags)}\`)`);
  }
  return ownAgentTag(extraInfo, agentTag);
}

export function validatePhysicalMouseFlags(flags: number, extraInfo: number, agentTag: number): GateError | null {
  if (flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED)) {
    return physicalError('InjectedMouse', `synthetic/injected mouse event rejected (\`flags=${hex(flags)}\`)`);
  }
  return ownAgentTag(extraInfo, agentTag);
}

function ctEq(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

const hexLower = (bytes: Uint8Array): string =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
