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

function recorder() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { x, y } = publicKey.export({ format: 'jwk' });
  const jwk = { kty: 'EC', crv: 'P-256', x, y };
  const kid = jwkThumbprint(jwk);
  const signRecord = (record) => ({
    ...record,
    signature: sign('sha256', Buffer.from(signedBytes(record), 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url'),
  });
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

test('every pinned key is named by its own thumbprint, and a key speaks only for its recorder', () => {
  for (const [address, entry] of Object.entries(TRACE_RECORDERS)) {
    assert.equal(address, address.replace(/\/+$/, ''));
    for (const key of entry.keys) assert.equal(jwkThumbprint(key.jwk), key.kid, address);
  }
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
  assert.match(plain.stdout, /✓ signatures\s+7 records signed by https:\/\/staging\.sellat\.app \(key y4KXCPqQ…\): each verifies/);
  assert.match(plain.stdout, /every record carries its recorder's signature/);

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
  assert.match(unknown.stdout, /\? signatures\s+4 records are signed with a key this verifier does not carry for https:\/\/recorder\.example/);
  assert.match(unknown.stdout, /INTACT, NOT FULLY CHECKED/);

  const keys = path.join(dir, 'keys.json');
  writeFileSync(keys, JSON.stringify(who.document));
  const known = await run(file, '--offline', `--keys=${keys}`);
  assert.equal(known.status, 0, known.stdout);
  assert.match(known.stdout, /✓ signatures\s+4 records signed by https:\/\/recorder\.example/);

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

  const old = await run(path.join(here, 'fixtures/closed-trace.jsonl'), '--offline');
  assert.equal(old.status, 0);
  assert.match(old.stdout, /· signatures\s+none: recorded before .* signed its records/);
});

test('src/trace-keys.mjs is the same file in sellat-cli and sellat-verify', () => {
  // The keys a verifier trusts: change them in both, then update this hash in both.
  const source = readFileSync(new URL('../src/trace-keys.mjs', import.meta.url));
  assert.equal(createHash('sha256').update(source).digest('hex'), '57066a50d9b5c0d9ce4936aa1ba435539991a33dc8e07b47cdf8e7efec9b2580');
});
