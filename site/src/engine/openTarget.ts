// Port of src/open_target.rs
import {
  ALLOWED_KNOWN_FOLDERS, DENIED_INSTALLER_EXTS, DENIED_LOLBIN_STEMS, DENIED_SCRIPT_EXTS, KNOWN_APP_ALIASES,
} from './tables';
import { asciiLower, leaf, trim } from './text';
import type { ReviewReasonCode, Verdict } from './types';

const allow = (): Verdict => ({ level: 'allow', reason_codes: [] });
const deny = (reason: ReviewReasonCode = 'run_command'): Verdict => ({ level: 'deny', reason_codes: [reason] });
const handOnly = (): Verdict => ({ level: 'hand_only', reason_codes: ['run_command'] });

const VERBATIM = '\\\\?\\';
const DRIVE = /^[A-Za-z]:/;

export function classifyOpenTarget(raw: string): Verdict {
  const trimmed = trim(raw);
  if (trimmed === '' || /\p{Cc}/u.test(trimmed)) return deny();
  if (isUncOrDevicePath(trimmed)) return deny();
  const target = trimmed.startsWith(VERBATIM) ? trimmed.slice(VERBATIM.length) : trimmed;
  const uri = /^([A-Za-z][A-Za-z0-9+.-]+):(.*)$/s.exec(target);
  if (uri) return classifyUriScheme(uri[1]!, uri[2]!);
  if (target.split(/[\\/]/).some((seg) => trim(seg) === '..')) return deny();
  if (target.replace(DRIVE, '').includes(':')) return deny(); // NTFS alternate data stream
  if (DRIVE.test(target) || /[\\/]/.test(target)) return classifyLocalPath(target);
  return classifyBareTarget(target);
}

function isUncOrDevicePath(s: string): boolean {
  if (s.startsWith('//')) return true;
  if (s.startsWith(VERBATIM)) return !/^[A-Za-z]:\\/.test(s.slice(VERBATIM.length));
  return s.startsWith('\\\\');
}

function classifyUriScheme(scheme: string, rest: string): Verdict {
  switch (asciiLower(scheme)) {
    case 'http':
    case 'https': {
      if (!rest.startsWith('//')) return deny();
      const host = rest.slice(2).split(/[/?#]/)[0]!;
      return host === '' || /\p{White_Space}/u.test(host) ? deny() : allow();
    }
    case 'folder':
      return ALLOWED_KNOWN_FOLDERS.includes(asciiLower(trim(rest))) ? allow() : deny();
    default:
      return deny();
  }
}

/** Leaf name without the trailing dots and spaces Windows ignores. */
const cleanLeaf = (path: string): string => leaf(path).replace(/[.\p{White_Space}]+$/u, '');

function extensionLower(path: string): string | null {
  const name = cleanLeaf(path);
  const dot = name.lastIndexOf('.');
  return dot === -1 ? null : asciiLower(name.slice(dot + 1)) || null;
}

function stemLower(path: string): string {
  const name = cleanLeaf(path);
  const dot = name.lastIndexOf('.');
  return asciiLower(dot === -1 ? name : name.slice(0, dot));
}

const segmentsLower = (path: string): string[] => path.split(/[\\/]/).filter(Boolean).map(asciiLower);

function isAllowedExeRoot(path: string): boolean {
  const segs = segmentsLower(path);
  return (
    segs.length >= 3 &&
    /^[a-z]:$/.test(segs[0]!) &&
    ['program files', 'program files (x86)', 'windowsapps'].includes(segs[1]!) &&
    !DENIED_LOLBIN_STEMS.includes(stemLower(path))
  );
}

function isAllowedUserFolderPath(path: string): boolean {
  const trimmed = path.replace(/[\\/]+$/, '');
  if (extensionLower(trimmed) !== null) return false;
  const segs = segmentsLower(trimmed);
  return (
    (segs.length === 3 || (segs.length === 4 && ALLOWED_KNOWN_FOLDERS.includes(segs[3]!))) &&
    /^[a-z]:$/.test(segs[0]!) &&
    segs[1] === 'users'
  );
}

function classifyLocalPath(path: string): Verdict {
  const ext = extensionLower(path);
  if (ext === null) return isAllowedUserFolderPath(path) ? allow() : handOnly();
  if (DENIED_INSTALLER_EXTS.includes(ext)) return deny('install');
  if (DENIED_SCRIPT_EXTS.includes(ext)) return deny();
  if (ext === 'exe') return isAllowedExeRoot(path) ? allow() : deny();
  return handOnly();
}

const isValidAumid = (s: string): boolean =>
  /^[A-Za-z0-9._-]+![A-Za-z0-9._-]+$/.test(s) && s.slice(0, s.indexOf('!')).includes('.');

function classifyBareTarget(target: string): Verdict {
  if (isValidAumid(target)) return allow();
  const ext = extensionLower(target);
  if (ext !== null) {
    if (DENIED_INSTALLER_EXTS.includes(ext)) return deny('install');
    return DENIED_SCRIPT_EXTS.includes(ext) || ext === 'exe' ? deny() : handOnly();
  }
  const lower = asciiLower(target);
  if (DENIED_LOLBIN_STEMS.includes(lower)) return deny();
  return KNOWN_APP_ALIASES.includes(lower) ? allow() : handOnly();
}
