/**
 * Checking a Sellat Trace on your own machine, without trusting Sellat.
 *
 * A trace is a chain of records in the format of the IETF Internet-Draft
 * «Agent Audit Trail» (draft-sharif-agent-audit-trail-09): each record carries
 * the SHA-256 of the one before it (`prev_hash`), computed over the previous
 * record's RFC 8785 (JCS) bytes. This module recomputes every hash from the
 * records alone and walks the draft's verification procedure (§6.3): steps
 * 1, 2, 3, 4, 5, 6, 7, 9a and 10. It never takes a server's word for a verdict.
 *
 * SIGNATURES (§6.3 step 3). Since December 2026 Sellat signs every record of
 * a new trace when it arrives (§5.2 «independent recording»): `sig_alg`
 * (ES256), `signer_kid` (the RFC 7638 thumbprint of the key) and `signature`
 * (ECDSA P-256 over the record's JCS bytes without the signature itself, as
 * 64 bytes `r||s` in Base64url). The next record's `prev_hash` covers the
 * record with its signature. A signature is checked against a public key the
 * caller trusts (`options.keyOf`, see `trace-keys.mjs`): one that fails
 * breaks the chain; one whose key is not known is `unchecked`, never
 * «verified». THE FIRST RECORD DECIDES, both ways: signed, every record is
 * signed, by the same recorder; unsigned, none is. A trace is never part
 * signed — one genuine signed record among others that are not would
 * otherwise lend them its name (independent review, 2026-12-04). A signature
 * is one value: `s` in the lower half of the order, as Sellat and the
 * draft's reference library write it, and nothing beside it (an ES256
 * record carries no `signature_classical`). A hidden record's signature
 * cannot be checked — only its hash is shown — but that hash covers it.
 *
 * What it cannot check by itself: that a record was anchored at its date.
 * That is the record's own proof (sellat-proof/2), checked against the chain
 * by sellat-verify.
 *
 * WITHHELD RECORDS. A shared link may hide a record: the entry is then its
 * position and its hash, not its content. What that hash is tied to depends
 * on the trace:
 *   - in a CLOSED trace the close record's `session_hash` commits to every
 *     hash in order, so a withheld record is as bound as a visible one;
 *   - in an OPEN trace a withheld record is bound only forwards: the next
 *     visible record names its hash, but what the withheld record follows
 *     cannot be checked, and a withheld entry at the very end is tied to
 *     nothing.
 * So the verdict says which entry a date may be read from (`anchorIndex`) and
 * from which entry on that date covers the chain (`linkedFrom`). Never speak
 * of «every record» beyond that range.
 *
 * This file is identical in sellat-cli and sellat-verify, and must give the
 * same answer as sellat-app's `src/lib/trace/verify.ts`: the three share one
 * fixture (`test/fixtures/closed-trace.jsonl`). Zero dependencies.
 */

import { createHash, createPublicKey, verify as verifyWithKey } from 'node:crypto';

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const HEX_64 = /^[0-9a-f]{64}$/;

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

const SIG_ALG = 'ES256';
/** The draft's signature algorithms (§3.2, §15.3). Only ES256 can be computed here; «none» is not one of them. */
const SIG_ALGS = new Set([SIG_ALG, 'ML-DSA-65', 'Ed25519']);
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/;
const SIGNER_KID = /^[A-Za-z0-9_-]{43}$/;
/** Half the order of the P-256 group: a signature's `s` is at most this. */
const P256_HALF_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n / 2n;

/** §6.2 steps 1–2: what a signature is made over — the record without its signature values and `batch`, in JCS. */
export function signedBytes(record) {
  const { signature: _signature, signature_classical: _classical, batch: _batch, ...rest } = record;
  return jcs(rest);
}

/** RFC 7638: the SHA-256 of a P-256 key's required members, in order, as Base64url. A record's `signer_kid`. */
export function jwkThumbprint(jwk) {
  return createHash('sha256').update(`{"crv":${text(jwk.crv)},"kty":${text(jwk.kty)},"x":${text(jwk.x)},"y":${text(jwk.y)}}`, 'utf8').digest('base64url');
}

/** ES256 over the record's signed bytes with the key in `jwk`. Never throws: anything odd is «does not verify». */
export function verifySignature(record, jwk) {
  try {
    if (typeof record.signature !== 'string' || !SIGNATURE.test(record.signature)) return false;
    const raw = Buffer.from(record.signature, 'base64url');
    if (raw.length !== 64 || raw.toString('base64url') !== record.signature) return false;
    // One value per signature: the twin with the other `s` verifies in ECDSA, and is refused here,
    // so nobody but the key's holder can hand out a second valid form of a record.
    if (BigInt(`0x${raw.subarray(32).toString('hex')}`) > P256_HALF_N) return false;
    const key = createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, format: 'jwk' });
    return verifyWithKey('sha256', Buffer.from(signedBytes(record), 'utf8'), { key, dsaEncoding: 'ieee-p1363' }, raw);
  } catch {
    return false;
  }
}

/** §8.3: SHA-256 over the raw digests of every record before the close record. */
export function sessionHash(hexHashes) {
  return sha256(Buffer.concat(hexHashes.map((hex) => Buffer.from(hex, 'hex'))));
}

const MANDATORY_STRINGS = ['record_id', 'timestamp', 'agent_id', 'agent_version', 'session_id', 'action_type', 'outcome', 'trust_level', 'record_phase'];
const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * An RFC 3339 date-time with its offset (§3.1): read the same way on every
 * machine. `Date.parse` alone takes zone-less text in the reader's own time
 * zone, so the verdict depended on where it ran (third review).
 */
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
const isRfc3339 = (value) => typeof value === 'string' && RFC3339.test(value) && !Number.isNaN(Date.parse(value));

/**
 * §3.1. `principal` is mandatory since revision -07 of the draft; records
 * written under an earlier one have none, and the draft asks a verifier to
 * read that as «principal not recorded», not as a failure. Present, it is
 * an object.
 */
function hasShape(record) {
  return (
    MANDATORY_STRINGS.every((key) => typeof record[key] === 'string' && record[key] !== '') &&
    (record.principal === undefined || isObject(record.principal)) &&
    isObject(record.action_detail) &&
    (record.parent_record_id === null || typeof record.parent_record_id === 'string') &&
    (record.prev_hash === null || typeof record.prev_hash === 'string') &&
    isRfc3339(record.timestamp)
  );
}

const event = (record) => (record.action_type === 'lifecycle' && typeof record.action_detail.event === 'string' ? record.action_detail.event : null);

function phaseProblem({ action_type: type, outcome, record_phase: phase }) {
  const mustBeBefore = (type === 'decision' && (outcome === 'denied' || outcome === 'escalated')) || (type === 'delegation' && outcome === 'denied');
  return mustBeBefore && phase !== 'pre_execution';
}

/** The verdict of a list of records, in order (none withheld). */
export function verifyRecords(records, options = {}) {
  return verifyEntries(records.map((record) => ({ record })), options);
}

/**
 * The verdict of a list of entries: `{ record }`, or
 * `{ withheld: { sequence_number, record_sha256 } }`. Returns
 * `{ integrity: 'intact'|'broken', firstBroken: {index, problem}|null,
 *    completeness: 'closed'|'open', records, withheld,
 *    anchorIndex, linkedFrom, headSha256,
 *    signatures: { state: 'none'|'verified'|'unchecked', signed, kids } }`.
 * It never throws on malformed entries: they are a `shape` verdict.
 *
 * `options.keyOf(kid, record)` returns the public JWK a record's `signer_kid`
 * names, or null when it is not a key the caller trusts for that record
 * (bind it to `record.recording_component`: a key speaks for one recorder).
 * Without it signatures are counted, not checked. `options.signingSince` —
 * an RFC 3339 instant, or a function of the first record giving one — is
 * since when that recorder signs: a trace born later without a signature is
 * `unsigned`, so a rewritten chain cannot pass for «one from before».
 */
const ENTRY_KEYS = new Set(['record', 'withheld', 'proof_id']);

export function verifyEntries(entries, options = {}) {
  let withheld = 0;
  /** Decided by the first record: signed at birth, signed all the way; unsigned, never signed. */
  let signedTrace = false;
  /** The recorder the first record names: every signed record of the trace names the same one. */
  let recorder;
  let signed = 0;
  let unchecked = 0;
  const kids = [];
  const signatures = () => ({ state: signed === 0 ? 'none' : unchecked > 0 ? 'unchecked' : 'verified', signed, kids });
  const broken = (index, problem) => ({
    integrity: 'broken',
    firstBroken: { index, problem },
    completeness: 'open',
    records: Array.isArray(entries) ? entries.length : 0,
    withheld,
    anchorIndex: -1,
    linkedFrom: -1,
    headSha256: null,
    signatures: signatures(),
  });
  if (!Array.isArray(entries) || !entries.length) return broken(0, 'empty');

  const hashes = [];
  const ids = new Set();
  const nonces = new Set();
  let previous = null;
  let sessionId = null;
  let usesSequence = null;
  let lastTime = -Infinity;
  let closedAt = -1;
  let lastVisible = -1;
  let lastWithheld = -1;
  let openLinkedFrom = 0;

  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index];
    if (closedAt !== -1) return broken(index, 'after_close');
    if (!isObject(entry)) return broken(index, 'shape');
    const isWithheld = 'withheld' in entry;
    // One or the other: a visible record shipped beside a «withheld» hash would never be checked.
    if (isWithheld === 'record' in entry) return broken(index, 'shape');
    // Nothing beside them but a proof id: anything else would be read as part of the trace
    // without being covered by any hash.
    if (Object.keys(entry).some((key) => !ENTRY_KEYS.has(key))) return broken(index, 'shape');
    // A proof id is an identifier, never a place to carry text.
    if ('proof_id' in entry && entry.proof_id !== null && typeof entry.proof_id !== 'string') return broken(index, 'shape');

    if (isWithheld) {
      const hidden = entry.withheld;
      if (index === 0) return broken(index, 'genesis');
      if (
        !isObject(hidden) ||
        typeof hidden.record_sha256 !== 'string' ||
        !HEX_64.test(hidden.record_sha256) ||
        Object.keys(hidden).some((key) => key !== 'sequence_number' && key !== 'record_sha256')
      ) {
        return broken(index, 'shape');
      }
      if (hidden.sequence_number !== index || usesSequence === false) return broken(index, 'sequence');
      withheld += 1;
      lastWithheld = index;
      hashes.push(hidden.record_sha256);
      previous = null;
      continue;
    }

    const record = entry.record;
    // The draft's detached `batch` is left out of the hash (§6.1); Sellat never writes one, so a
    // record that carries it carries text no hash covers.
    if (!isObject(record) || !hasShape(record) || 'batch' in record) return broken(index, 'shape');

    if (index === 0) {
      if (record.parent_record_id !== null || record.prev_hash !== null || event(record) !== 'session_start' || record.record_phase !== 'concurrent') {
        return broken(index, 'genesis');
      }
      sessionId = record.session_id;
      usesSequence = 'sequence_number' in record;
      signedTrace = 'signature' in record;
      recorder = record.recording_component;
      // The time is the record's own: one written back to before signing started is shown by its
      // anchor, which is checked apart and cannot be earlier than it is.
      const since = typeof options.signingSince === 'function' ? options.signingSince(record) : options.signingSince;
      if (!signedTrace && since && Date.parse(record.timestamp) >= Date.parse(since)) return broken(index, 'unsigned');
    } else {
      if (record.prev_hash !== hashes[index - 1]) return broken(index, 'link');
      if (record.parent_record_id === null || (previous !== null && record.parent_record_id !== previous.record_id)) return broken(index, 'parent');
      if (record.session_id !== sessionId) return broken(index, 'session');
      // §8.1: a session starts once.
      if (event(record) === 'session_start') return broken(index, 'genesis');
    }
    if (('sequence_number' in record) !== usesSequence || (usesSequence && record.sequence_number !== index)) return broken(index, 'sequence');

    const time = Date.parse(record.timestamp);
    if (time < lastTime) return broken(index, 'timestamp');
    lastTime = time;

    if (ids.has(record.record_id)) return broken(index, 'duplicate');
    ids.add(record.record_id);
    // §6.3 step 7.
    if (typeof record.nonce === 'string') {
      if (nonces.has(record.nonce)) return broken(index, 'duplicate');
      nonces.add(record.nonce);
    }
    if (phaseProblem(record)) return broken(index, 'phase');

    let hash;
    try {
      hash = recordHash(record);
    } catch {
      // Text that is not valid Unicode, or a value JSON cannot hold.
      return broken(index, 'shape');
    }
    // §6.3 step 3.
    if ('signature' in record) {
      const { signature, signer_kid: kid, sig_alg: alg } = record;
      // §3.2: a signature names its key; «ES256» is assumed when no algorithm is named.
      if (typeof signature !== 'string' || typeof kid !== 'string' || !SIGNER_KID.test(kid) || (alg !== undefined && typeof alg !== 'string')) {
        return broken(index, 'signature');
      }
      // A trace born unsigned takes no signed record: it would lend the others its recorder's name.
      if (!signedTrace) return broken(index, 'signature');
      // One trace, one recorder: a key is trusted for the recorder a record names.
      if (record.recording_component !== recorder) return broken(index, 'signature');
      const algorithm = alg ?? SIG_ALG;
      if (!SIG_ALGS.has(algorithm)) return broken(index, 'signature');
      // A second, classical signature belongs to the hybrid mode only (§6.2: `sig_alg` is then
      // ML-DSA-65). Beside an ES256 signature it is text the signature does not cover.
      if (algorithm === SIG_ALG && 'signature_classical' in record) return broken(index, 'signature');
      signed += 1;
      if (!kids.includes(kid)) kids.push(kid);
      const key = algorithm === SIG_ALG && typeof options.keyOf === 'function' ? options.keyOf(kid, record) : null;
      if (!key) unchecked += 1;
      else if (!verifySignature(record, key)) return broken(index, 'signature');
    } else if (signedTrace || 'signer_kid' in record || 'sig_alg' in record || 'signature_classical' in record) {
      // A signed trace with an unsigned record, or the fields of a signature without one.
      return broken(index, 'signature');
    }
    if (event(record) === 'session_end') {
      // §8.3: it commits to every hash before it, and counts every record of the session, itself included.
      if (
        record.record_phase !== 'post_execution' ||
        record.action_detail.session_hash !== sessionHash(hashes) ||
        record.action_detail.record_count !== index + 1
      ) {
        return broken(index, 'close');
      }
      closedAt = index;
    }
    hashes.push(hash);
    previous = record;
    lastVisible = index;
    openLinkedFrom = lastWithheld === -1 ? 0 : lastWithheld;
  }

  // Closed: the close record commits to every hash, so the whole list is bound to it.
  // Open: the date is read from the last visible record, and holds back to the last
  // withheld entry before it; a withheld entry after it is tied to nothing.
  const closed = closedAt === entries.length - 1;
  const anchorIndex = closed ? closedAt : lastVisible;
  return {
    integrity: 'intact',
    firstBroken: null,
    completeness: closed ? 'closed' : 'open',
    records: entries.length,
    withheld,
    anchorIndex,
    linkedFrom: closed ? 0 : openLinkedFrom,
    headSha256: hashes[anchorIndex] ?? null,
    signatures: signatures(),
  };
}

/**
 * The receipts an agent was handed — each one the signed record Sellat
 * answered a step with — against a trace as it is shown now. A receipt is a
 * recorder's signed word that this record is at this place of this trace: a
 * chain shown later that differs there contradicts it. A hidden entry is
 * checked too, by its hash; whoever holds the receipt can tell.
 *
 * Returns `{ receipts, matched, problems: [{ sequence, problem }] }`:
 *   `bad_receipt`  not a signed record, or its signature does not verify
 *                  with a key trusted for it — it proves nothing;
 *   `other_trace`  it belongs to another trace than the one shown;
 *   `missing`      the trace shown has no entry at its place (cut short);
 *   `differs`      the trace shown has another record at its place.
 * A receipt whose key is not known is `unknown_key`: neither matched nor
 * contradicted.
 */
export function checkReceipts(entries, receipts, options = {}) {
  const problems = [];
  let matched = 0;
  const shown = Array.isArray(entries) ? entries : [];
  const first = shown[0]?.record;
  for (const receipt of receipts) {
    const sequence = isObject(receipt) && Number.isSafeInteger(receipt.sequence_number) ? receipt.sequence_number : null;
    const say = (problem) => problems.push({ sequence, problem });
    if (sequence === null || sequence < 0 || !hasShape(receipt) || typeof receipt.signature !== 'string' || typeof receipt.signer_kid !== 'string') {
      say('bad_receipt');
      continue;
    }
    const key = typeof options.keyOf === 'function' ? options.keyOf(receipt.signer_kid, receipt) : null;
    if (!key) {
      say('unknown_key');
      continue;
    }
    let hash;
    try {
      hash = recordHash(receipt);
    } catch {
      hash = null;
    }
    if (hash === null || !verifySignature(receipt, key)) {
      say('bad_receipt');
      continue;
    }
    if (isObject(first) && receipt.session_id !== first.session_id) {
      say('other_trace');
      continue;
    }
    const entry = shown[sequence];
    if (!isObject(entry)) {
      say('missing');
      continue;
    }
    let there = null;
    try {
      there = 'withheld' in entry ? entry.withheld?.record_sha256 : isObject(entry.record) ? recordHash(entry.record) : null;
    } catch {
      there = null;
    }
    if (there !== hash) say('differs');
    else matched += 1;
  }
  return { receipts: receipts.length, matched, problems };
}

/**
 * Checks what an API answered: every record hashes to the hash it was stored
 * with, and the chain holds. `rows` are the `record_list` rows of
 * GET /api/v2/traces/:id, every page of them, in order.
 */
export function verifyRows(rows, options = {}) {
  for (let index = 0; index < rows.length; index += 1) {
    let hash = null;
    try {
      hash = isObject(rows[index]?.record) ? recordHash(rows[index].record) : null;
    } catch {
      hash = null;
    }
    if (hash === null || hash !== rows[index].record_sha256) {
      return {
        integrity: 'broken',
        firstBroken: { index, problem: 'stored_hash' },
        completeness: 'open',
        records: rows.length,
        withheld: 0,
        anchorIndex: -1,
        linkedFrom: -1,
        headSha256: null,
        signatures: { state: 'none', signed: 0, kids: [] },
      };
    }
  }
  return verifyRecords(rows.map((row) => row.record), options);
}

/**
 * A trace as a file a reader can keep and date: every record with its proof id
 * (`sellat-trace-export/1`). The positions in `withhold` are written as the
 * link writes a hidden step — its place and its hash, no content, no proof id.
 */
export function toExport(traceView, rows, withhold = new Set()) {
  const head = JSON.stringify({
    format: 'sellat-trace-export/1',
    record_format: 'draft-sharif-agent-audit-trail-09',
    trace_id: traceView?.id ?? null,
    name: traceView?.name ?? null,
    state: traceView?.state ?? null,
  });
  const entries = rows.map((row) =>
    withhold.has(row.sequence)
      ? JSON.stringify({ withheld: { sequence_number: row.sequence, record_sha256: row.record_sha256 } })
      : `{"record":${jcs(row.record)},"proof_id":${JSON.stringify(row.proof_id ?? null)}}`,
  );
  return `${head.slice(0, -1)},"entries":[\n${entries.join(',\n')}\n]}\n`;
}

/** The draft's primary export: one record per line (§10.1). It carries no proof ids, so it cannot be dated. */
export function toJsonl(rows) {
  return rows.map((row) => jcs(row.record)).join('\n') + '\n';
}

/**
 * Reads what a reader may hold: a `sellat-trace-export/1` file (the
 * trace.json of a shared link, or of `sellat trace show --out`), or a `.jsonl`
 * of records. Returns `{ entries, proofIds }`; throws on anything else.
 */
export function readTraceFile(raw) {
  const text = raw.replace(/^﻿/, '').trim();
  let whole;
  try {
    whole = JSON.parse(text);
  } catch {
    whole = undefined;
  }
  if (isObject(whole) && 'format' in whole) {
    if (whole.format !== 'sellat-trace-export/1' || !Array.isArray(whole.entries)) {
      throw new Error(`not a sellat-trace-export/1 file (format: ${JSON.stringify(whole.format)})`);
    }
    return {
      entries: whole.entries.map((entry) => {
        if (!isObject(entry)) return entry;
        const { proof_id: _proofId, ...rest } = entry;
        return rest;
      }),
      proofIds: whole.entries.map((entry) => (isObject(entry) && typeof entry.proof_id === 'string' ? entry.proof_id : null)),
    };
  }
  // The answer of `GET /api/v2/traces/{id}`, saved as it came: an agent that has no CLI can hand
  // that over too (third test with outside agents, 2026-12-03). Only a whole trace: one page of a
  // longer one would look like a trace cut at the end.
  if (isObject(whole) && Array.isArray(whole.record_list)) {
    if (whole.next_from !== null && whole.next_from !== undefined) {
      throw new Error('this is one page of the trace: read it whole (?limit=500, then next_from) or save it with "sellat trace show --out"');
    }
    if (typeof whole.records === 'number' && whole.records !== whole.record_list.length) {
      throw new Error(`this page holds ${whole.record_list.length} of ${whole.records} records: read the trace from from=0`);
    }
    return {
      entries: whole.record_list.map((row) => (isObject(row) ? { record: row.record } : row)),
      proofIds: whole.record_list.map((row) => (isObject(row) && typeof row.proof_id === 'string' ? row.proof_id : null)),
    };
  }
  const records = fromJsonl(text);
  return { entries: records.map((record) => ({ record })), proofIds: records.map(() => null) };
}

/** Reads a `.jsonl` export back into records. */
export function fromJsonl(text) {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}
