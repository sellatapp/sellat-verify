/**
 * Checking a Sellat Trace on your own machine, without trusting Sellat.
 *
 * A trace is a chain of records in the format of the IETF Internet-Draft
 * «Agent Audit Trail» (draft-sharif-agent-audit-trail-09): each record carries
 * the SHA-256 of the one before it (`prev_hash`), computed over the previous
 * record's RFC 8785 (JCS) bytes. This module recomputes every hash from the
 * records alone and walks the draft's verification procedure (§6.3): steps
 * 1, 2, 4, 5, 6, 9a and 10. It does not ask the server for its verdict.
 *
 * What it cannot check by itself: that each record was anchored at its date.
 * That is each record's own proof (`proof_id`): `sellat status <proof_id>`,
 * or sellat-verify on its proof.json.
 *
 * Zero dependencies, like the rest of the CLI. It must give the same answer
 * as sellat-app's `src/lib/trace/verify.ts`.
 */

import { createHash } from 'node:crypto';

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function text(value) {
  if (LONE_SURROGATE.test(value)) {
    throw new TypeError('canonical JSON cannot hold text that is not valid Unicode');
  }
  return JSON.stringify(value);
}

/** RFC 8785: members sorted by UTF-16 code unit, no whitespace, ECMAScript numbers and strings. */
export function jcs(value) {
  if (value === null || typeof value === 'boolean') return String(value);
  if (typeof value === 'string') return text(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('canonical JSON cannot hold a non-finite number');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(jcs).join(',')}]`;
  if (typeof value === 'object') {
    const members = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort()
      .map((key) => `${text(key)}:${jcs(value[key])}`);
    return `{${members.join(',')}}`;
  }
  throw new TypeError(`canonical JSON cannot hold a ${typeof value}`);
}

const sha256 = (data) => createHash('sha256').update(data).digest('hex');

/** `hex(SHA-256(JCS(record)))`, without the detached `batch` object (§6.1 step 1). */
export function recordHash(record) {
  const { batch: _batch, ...rest } = record;
  return sha256(Buffer.from(jcs(rest), 'utf8'));
}

/** §8.3: SHA-256 over the raw digests of every record before the close record. */
export function sessionHash(hexHashes) {
  return sha256(Buffer.concat(hexHashes.map((hex) => Buffer.from(hex, 'hex'))));
}

const MANDATORY_STRINGS = ['record_id', 'timestamp', 'agent_id', 'agent_version', 'session_id', 'action_type', 'outcome', 'trust_level', 'record_phase'];
const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

function hasShape(record) {
  return (
    MANDATORY_STRINGS.every((key) => typeof record[key] === 'string' && record[key] !== '') &&
    isObject(record.principal) &&
    isObject(record.action_detail) &&
    (record.parent_record_id === null || typeof record.parent_record_id === 'string') &&
    (record.prev_hash === null || typeof record.prev_hash === 'string') &&
    !Number.isNaN(Date.parse(record.timestamp))
  );
}

const event = (record) => (record.action_type === 'lifecycle' ? record.action_detail.event : null);

function phaseProblem({ action_type: type, outcome, record_phase: phase }) {
  const mustBeBefore = (type === 'decision' && (outcome === 'denied' || outcome === 'escalated')) || (type === 'delegation' && outcome === 'denied');
  return mustBeBefore && phase !== 'pre_execution';
}

/**
 * The verdict of a list of records, in order. Returns
 * `{ integrity: 'intact'|'broken', firstBroken: {index, problem}|null,
 *    completeness: 'closed'|'open', records, withheld, headSha256 }`.
 */
export function verifyRecords(records) {
  return verifyEntries(records.map((record) => ({ record })));
}

/**
 * The same, over entries: `{ record }`, or `{ withheld: { sequence_number,
 * record_sha256 } }` for a record its owner hid from a shared link — its
 * position and hash, not its content. The chain still holds through it: the
 * next record names that hash, and the close record commits to it.
 */
export function verifyEntries(entries) {
  let withheld = 0;
  const broken = (index, problem) => ({ integrity: 'broken', firstBroken: { index, problem }, completeness: 'open', records: entries.length, withheld, headSha256: null });
  if (!entries.length) return broken(0, 'empty');

  const hashes = [];
  const ids = new Set();
  let sessionId = null;
  let usesSequence = null;
  let lastTime = -Infinity;
  let closedAt = -1;

  let previous = null;
  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index];
    if (closedAt !== -1) return broken(index, 'after_close');
    if (isObject(entry) && 'withheld' in entry) {
      const { sequence_number: sequence, record_sha256: sha } = entry.withheld ?? {};
      if (index === 0) return broken(index, 'genesis');
      if (typeof sha !== 'string' || !/^[0-9a-f]{64}$/.test(sha)) return broken(index, 'shape');
      if (sequence !== index || usesSequence === false) return broken(index, 'sequence');
      withheld += 1;
      hashes.push(sha);
      previous = null;
      continue;
    }
    const record = isObject(entry) ? entry.record : undefined;
    if (!isObject(record) || !hasShape(record)) return broken(index, 'shape');

    if (index === 0) {
      if (record.parent_record_id !== null || record.prev_hash !== null || event(record) !== 'session_start' || record.record_phase !== 'concurrent') {
        return broken(index, 'genesis');
      }
      sessionId = record.session_id;
      usesSequence = 'sequence_number' in record;
    } else {
      if (record.prev_hash !== hashes[index - 1]) return broken(index, 'link');
      if (record.parent_record_id === null || (previous !== null && record.parent_record_id !== previous.record_id)) return broken(index, 'parent');
      if (record.session_id !== sessionId) return broken(index, 'session');
    }
    if (('sequence_number' in record) !== usesSequence || (usesSequence && record.sequence_number !== index)) return broken(index, 'sequence');

    const time = Date.parse(record.timestamp);
    if (time < lastTime) return broken(index, 'timestamp');
    lastTime = time;

    if (ids.has(record.record_id)) return broken(index, 'duplicate');
    ids.add(record.record_id);
    if (phaseProblem(record)) return broken(index, 'phase');

    if (event(record) === 'session_end') {
      if (record.record_phase !== 'post_execution' || record.action_detail.session_hash !== sessionHash(hashes)) return broken(index, 'close');
      closedAt = index;
    }
    hashes.push(recordHash(record));
    previous = record;
  }

  return {
    integrity: 'intact',
    firstBroken: null,
    completeness: closedAt === entries.length - 1 ? 'closed' : 'open',
    records: entries.length,
    withheld,
    headSha256: hashes[hashes.length - 1],
  };
}

/**
 * Checks what the server sent: every record hashes to the hash it was stored
 * with, and the chain holds. `traceView` is the body of GET /api/v2/traces/:id.
 */
export function verifyTraceView(traceView) {
  const list = traceView?.record_list ?? [];
  for (let index = 0; index < list.length; index += 1) {
    if (recordHash(list[index].record) !== list[index].record_sha256) {
      return { integrity: 'broken', firstBroken: { index, problem: 'stored_hash' }, completeness: 'open', records: list.length, withheld: 0, headSha256: null };
    }
  }
  return verifyRecords(list.map((row) => row.record));
}

/** The draft's primary export: one record per line (§10.1). */
export function toJsonl(traceView) {
  return (traceView?.record_list ?? []).map((row) => jcs(row.record)).join('\n') + '\n';
}

/**
 * Reads what a reader may hold: the `.jsonl` of `sellat trace show --out`
 * (records), or the `trace.json` a shared link downloads
 * (`sellat-trace-export/1`, entries that may be withheld). Returns entries.
 */
export function readTraceFile(text) {
  const trimmed = text.trim();
  if (trimmed.startsWith('{') && !trimmed.includes('\n{')) {
    const parsed = JSON.parse(trimmed);
    if (parsed?.format === 'sellat-trace-export/1' && Array.isArray(parsed.entries)) {
      return parsed.entries.map((entry) => ('withheld' in entry ? { withheld: entry.withheld } : { record: entry.record }));
    }
  }
  return fromJsonl(text).map((record) => ({ record }));
}

/** Reads a `.jsonl` export back into records. */
export function fromJsonl(text) {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}
