/**
 * Signed records and receipts (SELLAT-TRACE.md §11 in sellat-app).
 *
 * Two kinds of trace here: one recorded on Sellat's staging server and signed
 * by its key in Scaleway Key Manager (the fixture, kept so this verifier
 * keeps accepting what the key service really produces), and traces signed
 * in the test by a key made on the spot, for everything a recorder could do
 * wrong.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { checkReceipts, jcs, jwkThumbprint, recordHash, sessionHash, signedBytes, verifyEntries, verifySignature } from '../src/trace.mjs';
import { readKeysDocument, TRACE_RECORDERS, trustedKeys } from '../src/trace-keys.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const bin = path.join(here, '../bin/sellat-verify.mjs');
const STAGING = JSON.parse(readFileSync(path.join(here, 'fixtures/signed-staging-2026-12-04.json'), 'utf8'));
const stagingEntries = () => structuredClone(STAGING.records).map((record) => ({ record }));
const trust = trustedKeys();
const checked = { keyOf: trust.keyOf, signingSince: trust.signingSince };

function run(...args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [bin, 'trace', ...args]);
    let stdout = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stdout += chunk));
    child.on('close', (status) => resolve({ status, stdout }));
  });
}

// --- A recorder of our own -------------------------------------------------------

const RECORDER = 'https://recorder.example';
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

function recorder() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { x, y } = publicKey.export({ format: 'jwk' });
  const jwk = { kty: 'EC', crv: 'P-256', x, y };
  const kid = jwkThumbprint(jwk);
  /** As Sellat writes it: `s` in the lower half of the order. `high` gives the other, equally valid, form. */
  const signature = (record, high = false) => {
    const raw = sign('sha256', Buffer.from(signedBytes(record), 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' });
    const s = BigInt(`0x${raw.subarray(32).toString('hex')}`);
    const low = s > P256_N / 2n ? P256_N - s : s;
    const chosen = high ? P256_N - low : low;
    return Buffer.concat([raw.subarray(0, 32), Buffer.from(chosen.toString(16).padStart(64, '0'), 'hex')]).toString('base64url');
  };
  const signRecord = (record, high = false) => ({ ...record, signature: signature(record, high) });
  const document = { issuer: RECORDER, signing_since: null, keys: [{ ...jwk, kid, alg: 'ES256', use: 'sig', not_before: '2026-01-01T00:00:00.000Z' }] };
  return { kid, jwk, signRecord, document };
}

const id = (n, session = 1) => `0000000${session}-0000-4000-8000-${String(n).padStart(12, '0')}`;
const at = (n) => new Date(Date.UTC(2026, 11, 2, 8, 0, n)).toISOString();

/**
 * A signed trace: start, `steps` steps, close. `summary(n)` is what step n
 * says. `keep` are records already written that this one goes on from — what
 * a recorder rewriting the end of a trace would leave untouched.
 */
function signedTrace(who, steps, { session = 1, summary = (n) => `step ${n}`, close = true, keep = [] } = {}) {
  const base = (n) => ({
    record_id: id(n, session),
    nonce: n.toString(16).padStart(32, '0'),
    timestamp: at(n),
    agent_id: 'urn:agent:test',
    principal: { principal_type: 'organization', principal_id: 'urn:x:y', authority_ref: null },
    agent_version: '1.0.0',
    session_id: id(0, session),
    trust_level: 'L0',
    recording_component: RECORDER,
    sig_alg: 'ES256',
    signer_kid: who.kid,
    outcome: 'success',
    sequence_number: n,
  });
  const records = keep.length
    ? structuredClone(keep)
    : [
        who.signRecord({
          ...base(0),
          action_type: 'lifecycle',
          action_detail: { event: 'session_start', new_state: 'active', recording_mode: 'independent', recording_component_id: RECORDER },
          parent_record_id: null,
          prev_hash: null,
          record_phase: 'concurrent',
        }),
      ];
  const link = () => ({ parent_record_id: records.at(-1).record_id, prev_hash: recordHash(records.at(-1)) });
  for (let n = records.length; n <= steps; n += 1) {
    records.push(who.signRecord({ ...base(n), ...link(), action_type: 'decision', action_detail: { decision_type: 'test', summary: summary(n) }, record_phase: 'post_execution' }));
  }
  if (close) {
    const n = steps + 1;
    records.push(
      who.signRecord({
        ...base(n),
        ...link(),
        action_type: 'lifecycle',
        action_detail: { event: 'session_end', new_state: 'closed', session_hash: sessionHash(records.map(recordHash)), record_count: n + 1, duration_ms: n * 1000 },
        record_phase: 'post_execution',
      }),
    );
  }
  return records;
}

const entriesOf = (records) => records.map((record) => ({ record }));
const trustFor = (who) => trustedKeys([readKeysDocument(who.document)]);

// --- What the key service really signs ---------------------------------------------

test('a trace signed by Sellat’s staging key verifies with the keys this verifier carries', () => {
  const verdict = verifyEntries(stagingEntries(), checked);
  assert.equal(verdict.integrity, 'intact');
  assert.equal(verdict.completeness, 'closed');
  assert.deepEqual(verdict.signatures, { state: 'verified', signed: 7, kids: [STAGING.signer_kid] });
  // Each signature alone, and the key's name.
  const { jwk } = TRACE_RECORDERS['https://staging.sellat.app'].keys[0];
  assert.equal(jwkThumbprint(jwk), STAGING.signer_kid);
  for (const record of STAGING.records) assert.equal(verifySignature(record, jwk), true);
});

test('Sellat signs since its first signed record, and an unsigned trace that says it is Sellat’s and later is refused', () => {
  assert.equal(TRACE_RECORDERS['https://sellat.app'].signingSince, '2026-12-08T11:02:17.670Z');
  assert.equal(trust.signingLive, true);
  const unsigned = (timestamp) => [{
    record: {
      record_id: id(0), nonce: '0'.repeat(32), timestamp, agent_id: 'urn:agent:x', agent_version: '1.0.0', session_id: id(0),
      principal: { principal_type: 'organization', principal_id: 'urn:x:y', authority_ref: null },
      trust_level: 'L0', recording_component: 'https://sellat.app', outcome: 'success', sequence_number: 0,
      action_type: 'lifecycle', action_detail: { event: 'session_start', new_state: 'active' }, parent_record_id: null, prev_hash: null, record_phase: 'concurrent',
    },
  }];
  assert.deepEqual(verifyEntries(unsigned('2026-12-08T11:02:17.670Z'), checked).firstBroken, { index: 0, problem: 'unsigned' });
  assert.deepEqual(verifyEntries(unsigned('2026-12-09T09:00:00.000Z'), checked).firstBroken, { index: 0, problem: 'unsigned' });
  // The traces of before are what they were: unsigned, and intact.
  assert.equal(verifyEntries(unsigned('2026-12-03T09:00:00.000Z'), checked).integrity, 'intact');
});

test('every pinned key is named by its own thumbprint, and a key speaks only for its recorder', () => {
  for (const [address, entry] of Object.entries(TRACE_RECORDERS)) {
    assert.equal(address, address.replace(/\/+$/, ''));
    for (const key of entry.keys) assert.equal(jwkThumbprint(key.jwk), key.kid, address);
  }
  assert.equal(TRACE_RECORDERS['https://staging.sellat.app'].test, true);
  // The staging key is not a production key: a record that names another recorder gets no key.
  assert.equal(trust.keyOf(STAGING.signer_kid, { recording_component: 'https://sellat.app' }), null);
  assert.notEqual(trust.keyOf(STAGING.signer_kid, { recording_component: 'https://staging.sellat.app' }), null);
  assert.equal(trust.keyOf('x'.repeat(43), STAGING.records[0]), null);
});

test('without a key the signatures are counted, never called verified', () => {
  const verdict = verifyEntries(stagingEntries());
  assert.equal(verdict.integrity, 'intact');
  assert.deepEqual(verdict.signatures, { state: 'unchecked', signed: 7, kids: [STAGING.signer_kid] });
});

test('one changed character in the last record: nothing chains after it, its signature shows it', () => {
  const entries = stagingEntries();
  entries[6].record.action_detail.duration_ms += 1;
  assert.deepEqual(verifyEntries(entries, checked).firstBroken, { index: 6, problem: 'signature' });
  // The chain alone cannot see it.
  assert.equal(verifyEntries(entries).integrity, 'intact');
});

// --- What the draft's own reference library writes ---------------------------------

const REFERENCE = JSON.parse(readFileSync(path.join(here, 'fixtures/reference-aat-mcp-0.1.0.json'), 'utf8'));

test('a session written and signed by the draft’s reference library reads here: intact, closed, every signature good', () => {
  const entries = REFERENCE.records.map((record) => ({ record }));
  const keyOf = (kid) => (kid === REFERENCE.signer_kid ? REFERENCE.jwk : null);
  assert.equal(jwkThumbprint(REFERENCE.jwk), REFERENCE.signer_kid);
  const verdict = verifyEntries(entries, { keyOf });
  assert.equal(verdict.integrity, 'intact', JSON.stringify(verdict.firstBroken));
  assert.equal(verdict.completeness, 'closed');
  assert.deepEqual(verdict.signatures, { state: 'verified', signed: 5, kids: [REFERENCE.signer_kid] });
  // Its records carry no principal, no sequence_number and no nonce: an earlier revision of the draft.
  for (const record of REFERENCE.records) {
    assert.equal('principal' in record, false);
    assert.equal('sequence_number' in record, false);
  }
  // And a change in one of them is still seen.
  const changed = structuredClone(entries);
  changed[4].record.action_detail.duration_ms += 1;
  assert.deepEqual(verifyEntries(changed, { keyOf }).firstBroken, { index: 4, problem: 'signature' });
  // A principal that is there must be an object.
  const odd = structuredClone(entries);
  odd[0].record.principal = 'someone';
  assert.equal(verifyEntries(odd, { keyOf }).firstBroken.problem, 'shape');
});

// --- What a recorder, or a forger, could do ----------------------------------------

test('a chain rebuilt by someone without the key breaks at the first record they touched', () => {
  const who = recorder();
  const records = signedTrace(who, 3, { close: false });
  const forged = structuredClone(records);
  forged[1].action_detail.summary = 'something else';
  forged[2].prev_hash = recordHash(forged[1]);
  forged[3].prev_hash = recordHash(forged[2]);
  const t = trustFor(who);
  assert.deepEqual(verifyEntries(entriesOf(forged), { keyOf: t.keyOf }).firstBroken, { index: 1, problem: 'signature' });
  assert.equal(verifyEntries(entriesOf(records), { keyOf: t.keyOf }).signatures.state, 'verified');
});

test('a signed trace takes no unsigned record, and a signature’s fields never come alone', () => {
  const who = recorder();
  const t = trustFor(who);
  const records = signedTrace(who, 2, { close: false });
  const stripped = structuredClone(records);
  delete stripped[2].signature;
  assert.deepEqual(verifyEntries(entriesOf(stripped), { keyOf: t.keyOf }).firstBroken, { index: 2, problem: 'signature' });
  const bad = structuredClone(records);
  bad[0].signer_kid = 'short';
  assert.deepEqual(verifyEntries(entriesOf(bad), { keyOf: t.keyOf }).firstBroken, { index: 0, problem: 'signature' });
});

test('no way back: a trace born after its recorder began to sign must be signed', () => {
  const who = recorder();
  const signed = signedTrace(who, 1, { close: false });
  // The same trace as it would be without signatures: what a rewrite «from before» looks like.
  const plain = [];
  for (const record of signed) {
    const { signature: _s, sig_alg: _a, signer_kid: _k, ...rest } = record;
    plain.push({ ...rest, ...(plain.length ? { prev_hash: recordHash(plain.at(-1)) } : {}) });
  }
  assert.equal(verifyEntries(entriesOf(plain)).integrity, 'intact');
  assert.deepEqual(verifyEntries(entriesOf(plain), { signingSince: at(0) }).firstBroken, { index: 0, problem: 'unsigned' });
  assert.equal(verifyEntries(entriesOf(plain), { signingSince: at(5) }).integrity, 'intact');
  // As a recorder's own date, read from the first record.
  const since = trustedKeys([{ ...readKeysDocument(who.document), signingSince: at(0) }]);
  assert.equal(verifyEntries(entriesOf(plain), { keyOf: since.keyOf, signingSince: since.signingSince }).firstBroken.problem, 'unsigned');
});

// --- Receipts ----------------------------------------------------------------------

test('receipts: each is the record at its place — a hidden one included', () => {
  const who = recorder();
  const t = trustFor(who);
  const records = signedTrace(who, 3);
  assert.deepEqual(checkReceipts(entriesOf(records), records, { keyOf: t.keyOf }), { receipts: 5, matched: 5, problems: [] });
  // The owner hid step 2 on the link: whoever holds its receipt can still tell it is that record.
  const shown = entriesOf(records);
  shown[2] = { withheld: { sequence_number: 2, record_sha256: recordHash(records[2]) } };
  assert.equal(verifyEntries(shown, { keyOf: t.keyOf }).integrity, 'intact');
  assert.deepEqual(checkReceipts(shown, records, { keyOf: t.keyOf }), { receipts: 5, matched: 5, problems: [] });
});

test('receipts: a trace rewritten and re-signed by its own recorder is contradicted by what it signed before', () => {
  const who = recorder();
  const t = trustFor(who);
  const handed = signedTrace(who, 3);
  // The recorder holds the key: it can keep the start and step 1, and write the rest again saying something else.
  const rewritten = signedTrace(who, 3, { keep: handed.slice(0, 2), summary: (n) => (n === 2 ? 'rewritten' : `step ${n}`) });
  assert.equal(verifyEntries(entriesOf(rewritten), { keyOf: t.keyOf }).signatures.state, 'verified');
  const held = checkReceipts(entriesOf(rewritten), handed, { keyOf: t.keyOf });
  assert.equal(held.matched, 2);
  assert.deepEqual(held.problems, [
    { sequence: 2, problem: 'differs' },
    { sequence: 3, problem: 'differs' },
    { sequence: 4, problem: 'differs' },
  ]);

  // Even the very same words signed again are another record: an ECDSA signature is never made twice
  // alike, so a trace written again from its start matches no receipt at all.
  const again = signedTrace(who, 3);
  assert.deepEqual({ ...again[0], signature: null }, { ...handed[0], signature: null });
  assert.notEqual(again[0].signature, handed[0].signature);
  assert.equal(checkReceipts(entriesOf(again), handed, { keyOf: t.keyOf }).matched, 0);
});

test('receipts: a trace cut short, another trace, a tampered receipt, an unknown key', () => {
  const who = recorder();
  const t = trustFor(who);
  const records = signedTrace(who, 3);
  assert.deepEqual(checkReceipts(entriesOf(records.slice(0, 3)), records, { keyOf: t.keyOf }).problems, [
    { sequence: 3, problem: 'missing' },
    { sequence: 4, problem: 'missing' },
  ]);
  const other = signedTrace(who, 1, { session: 2 });
  assert.deepEqual(checkReceipts(entriesOf(records), [other[1]], { keyOf: t.keyOf }).problems, [{ sequence: 1, problem: 'other_trace' }]);
  // A receipt someone edited proves nothing, in either direction.
  const edited = { ...records[1], action_detail: { decision_type: 'test', summary: 'edited' } };
  assert.deepEqual(checkReceipts(entriesOf(records), [edited, 7, { record: records[1] }], { keyOf: t.keyOf }).problems, [
    { sequence: 1, problem: 'bad_receipt' },
    { sequence: null, problem: 'bad_receipt' },
    { sequence: null, problem: 'bad_receipt' },
  ]);
  assert.deepEqual(checkReceipts(entriesOf(records), [records[1]], { keyOf: trust.keyOf }).problems, [{ sequence: 1, problem: 'unknown_key' }]);
  assert.deepEqual(checkReceipts(entriesOf(records), [records[1]]).problems, [{ sequence: 1, problem: 'unknown_key' }]);
});

// --- The command -------------------------------------------------------------------

test('the command: signed by a pinned key it says so; receipts held match; exit 0 offline', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'sellat-verify-signed-'));
  const file = path.join(dir, 'trace.jsonl');
  writeFileSync(file, STAGING.records.map(jcs).join('\n') + '\n');
  const plain = await run(file, '--offline');
  assert.equal(plain.status, 0, plain.stdout);
  assert.match(plain.stdout, /✓ signatures\s+7 records signed by «https:\/\/staging\.sellat\.app» \(key y4KXCPqQ…\): each verifies/);
  assert.match(plain.stdout, /every record carries the signature of «https:\/\/staging\.sellat\.app»/);
  // Sellat's own trial deployment is named as one.
  assert.match(plain.stdout, /· recorder\s+«https:\/\/staging\.sellat\.app» is a deployment for trials, not the service/);

  const receipts = path.join(dir, 'receipts.jsonl');
  writeFileSync(receipts, STAGING.records.slice(0, 4).map(jcs).join('\n') + '\n');
  const held = await run(file, '--offline', `--receipts=${receipts}`);
  assert.equal(held.status, 0, held.stdout);
  assert.match(held.stdout, /✓ receipts\s+4 of 4: each is the record at its place in this trace/);
});

test('the command: a key it does not carry is said, exit 4; the recorder’s key document settles it', async () => {
  const who = recorder();
  const dir = mkdtempSync(path.join(tmpdir(), 'sellat-verify-signed-'));
  const file = path.join(dir, 'trace.jsonl');
  writeFileSync(file, signedTrace(who, 2).map(jcs).join('\n') + '\n');
  const unknown = await run(file, '--offline');
  assert.equal(unknown.status, 4, unknown.stdout);
  assert.match(unknown.stdout, /\? signatures\s+4 records are signed with a key this verifier does not carry for «https:\/\/recorder\.example»/);
  assert.match(unknown.stdout, /INTACT, NOT FULLY CHECKED/);

  const keys = path.join(dir, 'keys.json');
  writeFileSync(keys, JSON.stringify(who.document));
  const known = await run(file, '--offline', `--keys=${keys}`);
  assert.equal(known.status, 0, known.stdout);
  assert.match(known.stdout, /✓ signatures\s+4 records signed by «https:\/\/recorder\.example»/);
  // Trust that comes from a file is said to: on its own line and in the verdict.
  assert.match(known.stdout, /· keys\s+for «https:\/\/recorder\.example», taken from .*keys\.json: trust them only if that file came from the recorder itself/);

  // A key document whose key is not named by its own thumbprint is refused outright.
  writeFileSync(keys, JSON.stringify({ ...who.document, keys: [{ ...who.document.keys[0], kid: 'k'.repeat(43) }] }));
  assert.equal((await run(file, '--offline', `--keys=${keys}`)).status, 1);
  assert.equal((await run(file, '--offline', `--keys=${path.join(dir, 'nope.json')}`)).status, 2);
});

test('the command: a rewritten trace against the receipts of the first one fails, whatever its signatures say', async () => {
  const who = recorder();
  const dir = mkdtempSync(path.join(tmpdir(), 'sellat-verify-signed-'));
  const keys = path.join(dir, 'keys.json');
  writeFileSync(keys, JSON.stringify(who.document));
  const receipts = path.join(dir, 'receipts.jsonl');
  const handed = signedTrace(who, 3);
  writeFileSync(receipts, handed.map(jcs).join('\n') + '\n');
  const file = path.join(dir, 'trace.jsonl');
  writeFileSync(file, signedTrace(who, 3, { keep: handed.slice(0, 2), summary: (n) => (n === 2 ? 'rewritten' : `step ${n}`) }).map(jcs).join('\n') + '\n');

  assert.equal((await run(file, '--offline', `--keys=${keys}`)).status, 0);
  const contradicted = await run(file, '--offline', `--keys=${keys}`, `--receipts=${receipts}`);
  assert.equal(contradicted.status, 1, contradicted.stdout);
  assert.match(contradicted.stdout, /✓ receipts\s+2 of 5: each is the record at its place in this trace/);
  assert.match(contradicted.stdout, /✗ receipt 2\s+this trace has another record at that place/);
  assert.match(contradicted.stdout, /VERIFICATION FAILED — the trace shown is not the one these receipts were given for/);
});

test('the command: a changed signed record fails as a signature, and a trace from before signatures says it has none', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'sellat-verify-signed-'));
  const changed = structuredClone(STAGING.records);
  changed[6].action_detail.duration_ms += 1;
  const file = path.join(dir, 'changed.jsonl');
  writeFileSync(file, changed.map(jcs).join('\n') + '\n');
  const broken = await run(file, '--offline');
  assert.equal(broken.status, 1);
  assert.match(broken.stdout, /broken at entry 6: signature/);
  assert.match(broken.stdout, /does not carry a valid signature of its recorder/);

  // Sellat signs since 2026-12-08: an unsigned chain of a recorder nobody knows is no longer a full
  // answer — anyone can write one.
  const old = await run(path.join(here, 'fixtures/closed-trace.jsonl'), '--offline');
  assert.equal(old.status, 4, old.stdout);
  assert.match(old.stdout, /· signatures\s+none, and its recorder \(«https:\/\/sellat\.test»\) is not one this verifier knows/);
  assert.match(old.stdout, /INTACT, NOT FULLY CHECKED \(offline\) — the chain holds, but it is not signed, and its recorder is not one this verifier knows/);
  // Made known as a recorder that does not sign, it is the chain it always was.
  const dir2 = mkdtempSync(path.join(tmpdir(), 'sellat-verify-signed-'));
  const known = path.join(dir2, 'keys.json');
  writeFileSync(known, JSON.stringify({ issuer: 'https://sellat.test', signing_since: null, keys: [] }));
  const plain = await run(path.join(here, 'fixtures/closed-trace.jsonl'), '--offline', `--keys=${known}`);
  assert.equal(plain.status, 0, plain.stdout);
  assert.match(plain.stdout, /· signatures\s+none: «https:\/\/sellat\.test» does not sign its records/);
});

// --- Independent review, 2026-12-04 -------------------------------------------------

/** An unsigned record chained to `previous` (a record, or the hash of a hidden one). */
function forged(previous, n, detail, session = STAGING.records[0].session_id) {
  return {
    record_id: id(n, 9),
    nonce: (900 + n).toString(16).padStart(32, '0'),
    timestamp: '2026-12-04T12:12:40.000Z',
    agent_id: 'urn:agent:signing-test',
    principal: STAGING.records[0].principal,
    agent_version: '1.0.0',
    session_id: session,
    trust_level: 'L0',
    recording_component: 'https://staging.sellat.app',
    outcome: 'success',
    sequence_number: n,
    record_phase: 'post_execution',
    parent_record_id: typeof previous === 'string' ? id(n - 1, 9) : previous.record_id,
    prev_hash: typeof previous === 'string' ? previous : recordHash(previous),
    ...detail,
  };
}

test('one genuine signed record among forged ones lends them nothing: the first record decides, both ways', async () => {
  const R = STAGING.records;
  // The reviewer's trace: a forged unsigned start, a «hidden» entry that is really the genuine record
  // before R[2], the genuine R[2] untouched, then a forged step and a forged close.
  const genesis = {
    ...forged('0'.repeat(64), 0, { action_type: 'lifecycle', action_detail: { event: 'session_start', new_state: 'active' } }),
    // Before the genuine record's own time, so nothing but the signature rule can refuse this trace.
    timestamp: '2026-12-04T12:12:30.000Z',
    parent_record_id: null,
    prev_hash: null,
    record_phase: 'concurrent',
  };
  const hidden = { withheld: { sequence_number: 1, record_sha256: R[2].prev_hash } };
  const step = { ...forged(R[2], 3, { action_type: 'decision', action_detail: { decision_type: 'forged' } }) };
  const hashes = [recordHash(genesis), R[2].prev_hash, recordHash(R[2]), recordHash(step)];
  const close = forged(step, 4, { action_type: 'lifecycle', action_detail: { event: 'session_end', new_state: 'closed', session_hash: sessionHash(hashes), record_count: 5, duration_ms: 1 } });
  const entries = [{ record: genesis }, hidden, { record: R[2] }, { record: step }, { record: close }];

  assert.deepEqual(verifyEntries(entries, checked).firstBroken, { index: 2, problem: 'signature' });
  // It is the signature rule that refuses it: the same trace with that record's signature fields
  // taken off (and the chain repaired) is an ordinary unsigned chain.
  const { signature: _s, sig_alg: _a, signer_kid: _k, ...bare } = R[2];
  const step2 = { ...step, prev_hash: recordHash(bare), parent_record_id: bare.record_id };
  const close2 = { ...close, prev_hash: recordHash(step2), action_detail: { ...close.action_detail, session_hash: sessionHash([hashes[0], hashes[1], recordHash(bare), recordHash(step2)]) } };
  assert.equal(verifyEntries([{ record: genesis }, hidden, { record: bare }, { record: step2 }, { record: close2 }]).integrity, 'intact');
  // Even without keys: a trace born unsigned takes no signed record.
  assert.deepEqual(verifyEntries(entries).firstBroken, { index: 2, problem: 'signature' });
  const dir = mkdtempSync(path.join(tmpdir(), 'sellat-verify-signed-'));
  const file = path.join(dir, 'trace.json');
  writeFileSync(file, JSON.stringify({ format: 'sellat-trace-export/1', entries }));
  const out = await run(file, '--offline');
  assert.equal(out.status, 1, out.stdout);
  assert.doesNotMatch(out.stdout, /each verifies|carries the signature/);
});

test('a signed trace names one recorder: a start that names another does not borrow a key', () => {
  const who = recorder();
  const t = trustFor(who);
  const records = signedTrace(who, 2, { close: false });
  // The same key, a step that says it was recorded somewhere else: signed, and refused.
  const moved = structuredClone(records);
  moved[2] = who.signRecord({ ...(({ signature: _s, ...rest }) => rest)(records[2]), recording_component: 'https://elsewhere.example' });
  assert.deepEqual(verifyEntries(entriesOf(moved), { keyOf: () => who.jwk }).firstBroken, { index: 2, problem: 'signature' });
  assert.equal(verifyEntries(entriesOf(records), { keyOf: t.keyOf }).signatures.state, 'verified');
});

test('a signature is one value: the other form of s, a second signature beside it, or an algorithm of no kind are refused', () => {
  const who = recorder();
  const t = trustFor(who);
  const records = signedTrace(who, 1, { close: false });
  const last = (({ signature: _s, ...rest }) => rest)(records[1]);

  // The twin with the other s verifies in plain ECDSA, and is not accepted here.
  const twin = structuredClone(records);
  twin[1] = who.signRecord(last, true);
  assert.deepEqual(verifyEntries(entriesOf(twin), { keyOf: t.keyOf }).firstBroken, { index: 1, problem: 'signature' });
  assert.equal(verifySignature(twin[1], who.jwk), false);
  assert.equal(verifySignature(who.signRecord(last), who.jwk), true);

  // Text beside the signature that the signature does not cover.
  const beside = structuredClone(records);
  beside[1].signature_classical = 'anything at all';
  assert.deepEqual(verifyEntries(entriesOf(beside), { keyOf: t.keyOf }).firstBroken, { index: 1, problem: 'signature' });
  const alone = signedTrace(who, 0, { close: false }).map(({ signature: _s, sig_alg: _a, signer_kid: _k, ...rest }) => ({ ...rest, signature_classical: 'x' }));
  assert.deepEqual(verifyEntries(entriesOf(alone)).firstBroken, { index: 0, problem: 'signature' });

  // «none» is not an algorithm; one of the draft's that cannot be computed here is said, not passed.
  const none = structuredClone(records);
  none[1] = { ...last, sig_alg: 'none', signature: records[1].signature };
  assert.deepEqual(verifyEntries(entriesOf(none), { keyOf: t.keyOf }).firstBroken, { index: 1, problem: 'signature' });
  const other = structuredClone(records);
  other[1] = { ...last, sig_alg: 'ML-DSA-65', signature: records[1].signature };
  const verdict = verifyEntries(entriesOf(other), { keyOf: t.keyOf });
  assert.equal(verdict.integrity, 'intact');
  assert.equal(verdict.signatures.state, 'unchecked');
});

test('a key document: never for a recorder this verifier knows, never a private key, never a made-up address or date', () => {
  const who = recorder();
  const doc = (change) => JSON.stringify({ ...who.document, ...change });
  assert.equal(readKeysDocument(who.document).recorder, RECORDER);
  for (const issuer of ['https://sellat.app', 'https://sellat.app/', 'https://staging.sellat.app']) {
    assert.throws(() => readKeysDocument(doc({ issuer })), /carried by this verifier/, issuer);
  }
  for (const issuer of ['https://sellat.app\u0000', 'https://SELLAT.app', 'http://recorder.example', 'https://recorder.example/x', 'recorder.example', ' https://recorder.example', '']) {
    assert.throws(() => readKeysDocument(doc({ issuer })), /not an address/, JSON.stringify(issuer));
  }
  assert.throws(() => readKeysDocument(doc({ keys: [{ ...who.document.keys[0], d: 'private' }] })), /private part/);
  assert.throws(() => readKeysDocument(doc({ signing_since: 'soon' })), /not a date/);
  assert.throws(() => readKeysDocument(doc({ keys: [{ ...who.document.keys[0], compromised_after: 'never' }] })), /not a date/);
  // And whatever is handed to `trustedKeys`, a pinned recorder keeps its own keys.
  const trust2 = trustedKeys([{ recorder: 'https://staging.sellat.app', signingSince: null, keys: [{ kid: who.kid, jwk: who.jwk }] }]);
  assert.equal(trust2.keyOf(who.kid, { recording_component: 'https://staging.sellat.app' }), null);
});

test('no way back, at the command: unsigned after its recorder signs fails; an unknown or disguised recorder is not a full answer', async () => {
  const who = recorder();
  const dir = mkdtempSync(path.join(tmpdir(), 'sellat-verify-signed-'));
  const keys = path.join(dir, 'keys.json');
  // This recorder signs since before the trace below was written.
  writeFileSync(keys, JSON.stringify({ ...who.document, signing_since: '2026-12-01T00:00:00.000Z' }));
  const stripped = (component) => {
    const plain = [];
    for (const record of signedTrace(who, 2)) {
      const { signature: _s, sig_alg: _a, signer_kid: _k, recording_component: _c, ...rest } = record;
      const one = { ...rest, ...(component === undefined ? {} : { recording_component: component }), ...(plain.length ? { prev_hash: recordHash(plain.at(-1)) } : {}) };
      if (one.action_detail.event === 'session_end') one.action_detail = { ...one.action_detail, session_hash: sessionHash(plain.map(recordHash)) };
      plain.push(one);
    }
    const file = path.join(dir, `stripped-${plain.length}-${Math.random()}.jsonl`);
    writeFileSync(file, plain.map(jcs).join('\n') + '\n');
    return file;
  };

  // Its signatures stripped and the chain rebuilt, still naming its recorder: refused outright.
  const named = await run(stripped(RECORDER), '--offline', `--keys=${keys}`);
  assert.equal(named.status, 1, named.stdout);
  assert.match(named.stdout, /broken at entry 0: unsigned/);

  // Naming something that only looks like it, or nothing: never «verified», never exit 0.
  for (const component of ['https://RECORDER.example', 'https://recorder.example:443', 'https://recorder.example ', 'https://recorder.example​', undefined, { toString: 1 }]) {
    const out = await run(stripped(component), '--offline', `--keys=${keys}`);
    assert.equal(out.status, 4, `${JSON.stringify(component)}\n${out.stdout}`);
    assert.match(out.stdout, /is not one this verifier knows/);
    assert.match(out.stdout, /INTACT, NOT FULLY CHECKED/);
    assert.doesNotMatch(out.stdout, /TypeError|at file:/);
  }

  // A real old trace of that recorder states a time before it signed: offline that cannot be told from a backdated one.
  const before = path.join(dir, 'keys-later.json');
  writeFileSync(before, JSON.stringify({ ...who.document, signing_since: '2027-01-01T00:00:00.000Z' }));
  const old = await run(stripped(RECORDER), '--offline', `--keys=${before}`);
  assert.equal(old.status, 4, old.stdout);
  assert.match(old.stdout, /it states a time before «https:\/\/recorder\.example» began to sign/);
  assert.match(old.stdout, /only its dates can show it was recorded before/);
});

test('options that would quietly skip a check are refused: an empty value, the same option twice; an empty receipts file is not a match', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'sellat-verify-signed-'));
  const file = path.join(dir, 'trace.jsonl');
  writeFileSync(file, STAGING.records.map(jcs).join('\n') + '\n');
  for (const args of [['--receipts='], ['--keys='], ['--receipts=a', '--receipts=b'], ['--keys=a', '--keys=b']]) {
    const out = await run(file, '--offline', ...args);
    assert.equal(out.status, 2, `${args}\n${out.stdout}`);
  }
  const empty = path.join(dir, 'empty.jsonl');
  writeFileSync(empty, '\n');
  const none = await run(file, '--offline', `--receipts=${empty}`);
  assert.equal(none.status, 4, none.stdout);
  assert.match(none.stdout, /\? receipts\s+the file holds none/);
  assert.doesNotMatch(none.stdout, /receipts (given|held) match/);
});

test('a file cannot make the verifier grind: a recorder address of slashes is read in no time', async () => {
  const records = structuredClone(STAGING.records).map(({ signature: _s, sig_alg: _a, signer_kid: _k, ...rest }) => rest);
  records[0].recording_component = `${'/'.repeat(200_000)}x`;
  const dir = mkdtempSync(path.join(tmpdir(), 'sellat-verify-signed-'));
  const file = path.join(dir, 'slashes.jsonl');
  writeFileSync(file, jcs(records[0]) + '\n');
  const started = Date.now();
  const out = await run(file, '--offline');
  assert.ok(Date.now() - started < 5_000, `took ${Date.now() - started} ms`);
  assert.equal(out.status, 4, out.stdout);
});

test('a leaked key is questioned where no date can answer: offline, it is not a full answer', async () => {
  const who = recorder();
  const dir = mkdtempSync(path.join(tmpdir(), 'sellat-verify-signed-'));
  const keys = path.join(dir, 'keys.json');
  writeFileSync(keys, JSON.stringify({ ...who.document, keys: [{ ...who.document.keys[0], compromised_after: '2026-12-02T08:00:01.000Z' }] }));
  const file = path.join(dir, 'trace.jsonl');
  writeFileSync(file, signedTrace(who, 2).map(jcs).join('\n') + '\n');
  const out = await run(file, '--offline', `--keys=${keys}`);
  assert.equal(out.status, 4, out.stdout);
  assert.match(out.stdout, /signed with a key that is not trusted after 2026-12-02T08:00:01\.000Z/);
  assert.match(out.stdout, /a key it is signed with leaked/);
});

test('src/trace-keys.mjs is the same file in sellat-cli and sellat-verify', () => {
  // The keys a verifier trusts: change them in both, then update this hash in both.
  const source = readFileSync(new URL('../src/trace-keys.mjs', import.meta.url));
  assert.equal(createHash('sha256').update(source).digest('hex'), 'db19ca8374f28164924fe592d960009efe55128f7a17c5ef46092b1ec8806c32');
});
