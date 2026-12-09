import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { anchorPayload, computeLeaf } from '../src/merkle.mjs';
import { fromJsonl, jcs, recordHash, verifyEntries, verifyRecords } from '../src/trace.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const bin = path.join(here, '../bin/sellat-verify.mjs');
// Built by sellat-app's own code (tests/trace/fixture.test.ts there); the same
// file is in sellat-cli. Three verifiers, one verdict.
const FIXTURE = readFileSync(path.join(here, 'fixtures/closed-trace.jsonl'), 'utf8');
const records = () => fromJsonl(FIXTURE);
const HASH_OLD = 'c'.repeat(64);
const proofId = (index) => `00000000-0000-4000-8000-00000000000${index}`;

// --- A mock JSON-RPC node: one transaction per anchored hash ---------------------

/** tx hash → { payload, blockNumber, time (unix seconds) }. */
const chain = new Map();
let nextBlock = 1000;
/** What the mock node says it serves; null answers nothing, like a node without eth_chainId. */
let servedChainId = null;
let node;
let rpc;

before(async () => {
  node = createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => (body += chunk));
    request.on('end', () => {
      const { method, params } = JSON.parse(body);
      let result = null;
      if (method === 'eth_chainId') {
        result = servedChainId;
      } else if (method === 'eth_getTransactionByHash') {
        const tx = chain.get(params[0]);
        result = tx ? { hash: params[0], input: `0x${Buffer.from(tx.payload, 'utf8').toString('hex')}`, blockNumber: `0x${tx.blockNumber.toString(16)}` } : null;
      } else if (method === 'eth_getBlockByNumber') {
        const tx = [...chain.values()].find((candidate) => `0x${candidate.blockNumber.toString(16)}` === params[0]);
        result = tx ? { number: params[0], timestamp: `0x${tx.time.toString(16)}`, transactions: [] } : null;
      }
      response.setHeader('content-type', 'application/json');
      response.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result }));
    });
  });
  await new Promise((resolve) => node.listen(0, '127.0.0.1', resolve));
  rpc = `http://127.0.0.1:${node.address().port}`;
});

after(() => node.close());

/** A sellat-proof/2 for one hash, alone in its batch, anchored on the mock chain at `isoTime`. */
function anchoredProof(id, contentHash, isoTime, { chainId = 137, onChain = true } = {}) {
  const leaf = computeLeaf(id, contentHash);
  const txHash = `0x${computeLeaf(`${id}-tx`, contentHash)}`;
  const blockNumber = (nextBlock += 1);
  if (onChain) {
    chain.set(txHash, { payload: anchorPayload(leaf), blockNumber, time: Math.floor(Date.parse(isoTime) / 1000) });
  }
  return {
    schema: 'sellat-proof/2',
    proof_id: id,
    content: { algorithm: 'SHA-256', hash: contentHash },
    leaf: { formula: "SHA-256('sellat-leaf:v2:' + proof_id + ':' + content.hash)", value: leaf },
    merkle: { index: 0, path: [], root: leaf },
    anchors: [{ chain_id: chainId, network: 'x', tx_hash: txHash, block_number: blockNumber, block_hash: `0x${'2'.repeat(64)}`, block_timestamp: isoTime, payload: anchorPayload(leaf) }],
  };
}

function scratch() {
  const dir = mkdtempSync(path.join(tmpdir(), 'sellat-verify-trace-'));
  mkdirSync(path.join(dir, 'proofs'));
  return dir;
}

/** Writes a trace.json and the proofs given: `proofs` maps an entry index to a proof. */
function write(dir, entries, proofs = {}) {
  const file = path.join(dir, 'trace.json');
  writeFileSync(file, JSON.stringify({ format: 'sellat-trace-export/1', record_format: 'draft-sharif-agent-audit-trail-09', entries }));
  for (const proof of Object.values(proofs)) {
    writeFileSync(path.join(dir, 'proofs', `${proof.proof_id}.json`), JSON.stringify(proof));
  }
  return file;
}

const visible = (list) => list.map((record, index) => ({ record, proof_id: proofId(index) }));

// The fixture's recorder is not Sellat: it is made known here as one that does not sign, so that
// these tests go on being about the chain and its dates. (Since Sellat signs, an unsigned trace of
// a recorder nobody knows is not a full answer: `trace-signatures.test.mjs` has that.)
const FIXTURE_RECORDER = path.join(mkdtempSync(path.join(tmpdir(), 'sellat-verify-recorder-')), 'keys.json');
writeFileSync(FIXTURE_RECORDER, JSON.stringify({ issuer: 'https://sellat.test', signing_since: null, keys: [] }));

function run(...args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [bin, 'trace', ...args, ...(args.some((arg) => arg.startsWith('--keys')) ? [] : [`--keys=${FIXTURE_RECORDER}`])]);
    let stdout = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stdout += chunk));
    child.on('close', (status) => resolve({ status, stdout }));
  });
}

// --- The chain alone ----------------------------------------------------------

test('the fixture built by sellat-app verifies here, intact and closed', () => {
  assert.equal(records().map(jcs).join('\n') + '\n', FIXTURE);
  assert.deepEqual(verifyRecords(records()), {
    integrity: 'intact',
    firstBroken: null,
    completeness: 'closed',
    records: 5,
    withheld: 0,
    anchorIndex: 4,
    linkedFrom: 0,
    headSha256: recordHash(records()[4]),
    // Built before Sellat signed its records: `trace-signatures.test.mjs` has the signed ones.
    signatures: { state: 'none', signed: 0, kids: [] },
  });
});

test('--offline: a closed chain exits 0, a cut one 4, a tampered one 1', async () => {
  const dir = scratch();
  const whole = path.join(dir, 'whole.jsonl');
  writeFileSync(whole, FIXTURE);
  assert.equal((await run(whole, '--offline')).status, 0);

  const cut = path.join(dir, 'cut.jsonl');
  writeFileSync(cut, records().slice(0, 3).map(jcs).join('\n') + '\n');
  const open = await run(cut, '--offline');
  assert.equal(open.status, 4);
  assert.match(open.stdout, /INTACT BUT OPEN/);

  const tampered = path.join(dir, 'tampered.jsonl');
  writeFileSync(tampered, FIXTURE.replace('"outcome":"success"', '"outcome":"failure"'));
  const broken = await run(tampered, '--offline');
  assert.equal(broken.status, 1);
  assert.match(broken.stdout, /broken at entry \d+: link/);
});

test('an entry that carries both a record and a withheld hash is refused: the record would never be checked', async () => {
  const list = records();
  const entries = visible(list);
  entries[2] = { record: { ...list[2], outcome: 'failure' }, withheld: { sequence_number: 2, record_sha256: recordHash(list[2]) }, proof_id: proofId(2) };
  const out = await run(write(scratch(), entries), '--offline');
  assert.equal(out.status, 1);
  assert.match(out.stdout, /broken at entry 2: shape/);
});

// --- The date -----------------------------------------------------------------

test('a closed trace, its close record proven on the chain: VERIFIED, exit 0', async () => {
  const dir = scratch();
  const list = records();
  const file = write(dir, visible(list));
  allDated(dir, list, (index) => `2026-12-02T08:0${index + 1}:00.000Z`);
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`);
  assert.equal(out.status, 0, out.stdout);
  assert.match(out.stdout, /VERIFIED — the chain is intact and closed, every record in it existed no later than 2026-12-02T08:05:00.000Z/);
  assert.match(out.stdout, /every record was anchored within minutes of the time it states/);
  assert.equal((out.stdout.match(/ ✓ entry \d/g) ?? []).length, 5);
  assert.match(out.stdout, /Polygon Mainnet/);

  // --last dates the close record alone, and says so.
  const last = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, '--last');
  assert.equal(last.status, 0, last.stdout);
  assert.match(last.stdout, /VERIFIED \(last record only\)/);
  assert.equal((last.stdout.match(/ ✓ entry \d/g) ?? []).length, 1);
});

test('a hidden record in a closed trace is covered by the close record', async () => {
  const dir = scratch();
  const list = records();
  const entries = visible(list);
  entries[2] = { withheld: { sequence_number: 2, record_sha256: recordHash(list[2]) } };
  const file = write(dir, entries, { 4: anchoredProof(proofId(4), recordHash(list[4]), '2026-12-02T08:05:00.000Z') });
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, '--last');
  assert.equal(out.status, 0, out.stdout);
  assert.match(out.stdout, /1 hidden by the owner/);
});

test('forged records before a hidden entry with an old anchored hash get no old date', async () => {
  // The review's attack: three records made up today, then a «withheld» entry
  // carrying a hash that really was anchored in 2024.
  const dir = scratch();
  const forged = records().slice(0, 3);
  const entries = [...visible(forged), { withheld: { sequence_number: 3, record_sha256: HASH_OLD }, proof_id: proofId(3) }];
  const old = anchoredProof(proofId(3), HASH_OLD, '2024-01-15T10:00:00.000Z');
  const file = write(dir, entries, { 3: old });
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`);
  assert.notEqual(out.status, 0);
  assert.doesNotMatch(out.stdout, /2024-01-15/);
  // The date is asked of the last visible record, which has no proof here.
  assert.equal(out.status, 4, out.stdout);
  assert.match(out.stdout, /INTACT, NOT DATED/);
});

test('an open trace with a hidden record in the middle is dated only from that record on', async () => {
  const dir = scratch();
  const list = records().slice(0, 4);
  const entries = visible(list);
  entries[2] = { withheld: { sequence_number: 2, record_sha256: recordHash(list[2]) } };
  const file = write(dir, entries, { 3: anchoredProof(proofId(3), recordHash(list[3]), '2026-12-02T08:03:00.000Z') });
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, '--last');
  assert.equal(out.status, 4, out.stdout);
  assert.match(out.stdout, /INTACT BUT OPEN — its records 2–3 existed no later than 2026-12-02T08:03:00.000Z/);
  assert.match(out.stdout, /2 entries are not tied to that date/);
  assert.doesNotMatch(out.stdout, /every record/);
});

test('--all is VERIFIED only when every record with a proof is dated', async () => {
  const dir = scratch();
  const list = records();
  const proofs = { 4: anchoredProof(proofId(4), recordHash(list[4]), '2026-12-02T08:05:00.000Z') };
  const file = write(dir, visible(list), proofs);
  const partial = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, '--all');
  assert.equal(partial.status, 4, partial.stdout);
  assert.match(partial.stdout, /INTACT, NOT DATED/);

  for (let index = 0; index < 4; index += 1) {
    const proof = anchoredProof(proofId(index), recordHash(list[index]), `2026-12-02T08:0${index}:00.000Z`);
    writeFileSync(path.join(dir, 'proofs', `${proof.proof_id}.json`), JSON.stringify(proof));
  }
  const full = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, '--all');
  assert.equal(full.status, 0, full.stdout);
  assert.equal((full.stdout.match(/ ✓ entry \d/g) ?? []).length, 5);
});

test('a proof of another hash fails before any chain is asked; an anchor the chain denies fails too', async () => {
  const dir = scratch();
  const list = records();
  const file = write(dir, visible(list), { 4: anchoredProof(proofId(4), HASH_OLD, '2026-12-02T08:05:00.000Z') });
  const wrong = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`);
  assert.equal(wrong.status, 1);
  assert.match(wrong.stdout, /file matches proof/);

  const dir2 = scratch();
  const real = anchoredProof(proofId(4), recordHash(list[4]), '2026-12-02T08:05:00.000Z');
  // A second anchor whose transaction exists and carries another payload: the chain denies it.
  const deniedTx = `0x${'9'.repeat(64)}`;
  const deniedBlock = (nextBlock += 1);
  chain.set(deniedTx, { payload: `sellat:v2:${'0'.repeat(64)}`, blockNumber: deniedBlock, time: 1 });
  real.anchors.push({ ...real.anchors[0], tx_hash: deniedTx, block_number: deniedBlock });
  const denied = await run(write(dir2, visible(list), { 4: real }), `--proofs=${path.join(dir2, 'proofs')}`, `--rpc=${rpc}`);
  assert.equal(denied.status, 1, denied.stdout);
});

test('a date on a test network is said to be one, and is not a full answer', async () => {
  const dir = scratch();
  const list = records();
  const file = write(dir, visible(list), { 4: anchoredProof(proofId(4), recordHash(list[4]), '2026-12-02T08:05:00.000Z', { chainId: 80002 }) });
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, '--last');
  assert.equal(out.status, 4, out.stdout);
  assert.match(out.stdout, /TEST NETWORK/);
});

test('an unreachable node is exit 3, never a failure; a missing proof is exit 4', async () => {
  const dir = scratch();
  const list = records();
  const file = write(dir, visible(list), { 4: anchoredProof(proofId(4), recordHash(list[4]), '2026-12-02T08:05:00.000Z') });
  const down = await run(file, `--proofs=${path.join(dir, 'proofs')}`, '--rpc=http://127.0.0.1:9', '--last');
  assert.equal(down.status, 3, down.stdout);
  assert.match(down.stdout, /NOT VERIFIED/);
  const none = await run(write(scratch(), visible(list)));
  assert.equal(none.status, 4);
});

test('text from a proof cannot fake a line or steer the terminal', async () => {
  const dir = scratch();
  const list = records();
  const proof = anchoredProof(proofId(4), recordHash(list[4]), '2026-12-02T08:05:00.000Z');
  proof.schema = 'x\nVERIFIED — every record existed no later than 2020-01-01\u001b[8m';
  const out = await run(write(dir, visible(list), { 4: proof }), `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`);
  assert.equal(out.status, 1);
  assert.doesNotMatch(out.stdout, /\u001b/);
  assert.doesNotMatch(out.stdout, /^VERIFIED/m);
});

test('usage: --help is 0, no file or an unknown option is 2', async () => {
  assert.equal((await run('--help')).status, 0);
  assert.equal((await run()).status, 2);
  const typo = await run('whatever.json', '--ofline');
  assert.equal(typo.status, 2);
  assert.match(typo.stdout, /Unknown option: --ofline/);
});

test('verifyEntries never throws on malformed entries', () => {
  for (const bad of [null, 7, [], {}, { withheld: null }, { record: null }]) {
    assert.equal(verifyEntries([{ record: records()[0] }, bad]).firstBroken.problem, 'shape');
  }
});

test('src/trace.mjs is the same file in sellat-cli and sellat-verify', async () => {
  // One verifier, two homes: change it in both, then update this hash in both.
  const { createHash } = await import('node:crypto');
  const { readFileSync } = await import('node:fs');
  const source = readFileSync(new URL('../src/trace.mjs', import.meta.url));
  assert.equal(createHash('sha256').update(source).digest('hex'), 'b2db86ca0f214106ce85be6e61a0f1ed22f094086cd7ce862949092d3145bab6');
});

// --- Second independent review (2026-12-02) -------------------------------------

const allDated = (dir, list, time = (index) => `2026-12-02T08:0${index}:30.000Z`, chainId = () => 137) => {
  for (let index = 0; index < list.length; index += 1) {
    const proof = anchoredProof(proofId(index), recordHash(list[index]), time(index), { chainId: chainId(index) });
    writeFileSync(path.join(dir, 'proofs', `${proof.proof_id}.json`), JSON.stringify(proof));
  }
};

test('--all counts a visible record without a proof id as not dated, never skips it', async () => {
  const dir = scratch();
  const list = records();
  const entries = visible(list).map((entry, index) => (index < 4 ? { record: entry.record } : entry));
  const file = write(dir, entries);
  allDated(dir, list);
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, '--all');
  assert.equal(out.status, 4, out.stdout);
  assert.equal((out.stdout.match(/no proof id in this file/g) ?? []).length, 4);
});

test('--all with one record dated on a test network is not VERIFIED', async () => {
  const dir = scratch();
  const list = records();
  const file = write(dir, visible(list));
  allDated(dir, list, undefined, (index) => (index === 1 ? 80002 : 137));
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, '--all');
  assert.equal(out.status, 4, out.stdout);
  assert.match(out.stdout, /DATED ON A TEST NETWORK/);
});

test('a hidden entry is never dated on its own', async () => {
  const dir = scratch();
  const list = records();
  const entries = visible(list);
  entries[2] = { withheld: { sequence_number: 2, record_sha256: recordHash(list[2]) }, proof_id: proofId(2) };
  const file = write(dir, entries);
  allDated(dir, list);
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, '--all');
  assert.equal(out.status, 0, out.stdout);
  assert.doesNotMatch(out.stdout, /entry 2 /);
});

test('a record that states a time after its own anchor fails; one anchored long after its time is said', async () => {
  const list = records();
  const early = scratch();
  const earlyFile = write(early, visible(list));
  allDated(early, list, () => '2026-12-02T07:00:00.000Z');
  const impossible = await run(earlyFile, `--proofs=${path.join(early, 'proofs')}`, `--rpc=${rpc}`);
  assert.equal(impossible.status, 1, impossible.stdout);
  assert.match(impossible.stdout, /after its own anchor/);

  const late = scratch();
  const lateFile = write(late, visible(list));
  allDated(late, list, () => '2026-12-02T11:30:00.000Z');
  const slow = await run(lateFile, `--proofs=${path.join(late, 'proofs')}`, `--rpc=${rpc}`);
  // A rewritten trace looks like this: never VERIFIED (third review).
  assert.equal(slow.status, 4, slow.stdout);
  assert.match(slow.stdout, /anchored 3 h 30 min after the time it states/);
  assert.match(slow.stdout, /INTACT, ANCHORED LATE/);
});

test('a mainnet anchor is the date even when a test-network anchor is earlier', async () => {
  const dir = scratch();
  const list = records();
  const file = write(dir, visible(list));
  const main = anchoredProof(proofId(4), recordHash(list[4]), '2026-12-02T08:06:00.000Z');
  const test = anchoredProof(`${proofId(4)}-t`, recordHash(list[4]), '2026-12-02T08:05:00.000Z', { chainId: 80002 });
  main.anchors.push({ ...test.anchors[0], payload: main.anchors[0].payload });
  chain.set(test.anchors[0].tx_hash, { ...chain.get(test.anchors[0].tx_hash), payload: main.anchors[0].payload });
  writeFileSync(path.join(dir, 'proofs', `${proofId(4)}.json`), JSON.stringify(main));
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, '--last');
  assert.equal(out.status, 0, out.stdout);
  assert.match(out.stdout, /08:06:00.000Z · Polygon Mainnet/);
});

test('text outside every hash is refused: a record\'s batch member, an unknown key on an entry', () => {
  const list = records();
  const withBatch = visible(list);
  withBatch[2] = { record: { ...list[2], batch: { note: 'APPROVED BY THE CFO' } }, proof_id: proofId(2) };
  assert.deepEqual(verifyEntries(withBatch).firstBroken, { index: 2, problem: 'shape' });
  const withKey = visible(list);
  withKey[1] = { ...withKey[1], note: 'approved' };
  assert.deepEqual(verifyEntries(withKey).firstBroken, { index: 1, problem: 'shape' });
});

test('a node given with --rpc that serves another chain dates nothing; a malformed proof fails without a crash', async () => {
  const dir = scratch();
  const list = records();
  const file = write(dir, visible(list), { 4: anchoredProof(proofId(4), recordHash(list[4]), '2026-12-02T08:05:00.000Z') });
  servedChainId = '0x13882';
  try {
    const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, '--last');
    assert.equal(out.status, 3, out.stdout);
    assert.match(out.stdout, /serves chain 80002, this anchor is on chain 137/);
  } finally {
    servedChainId = null;
  }

  const broken = scratch();
  const proof = anchoredProof(proofId(4), recordHash(list[4]), '2026-12-02T08:05:00.000Z');
  proof.merkle.path = [null];
  const brokenFile = write(broken, visible(list), { 4: proof });
  const out = await run(brokenFile, `--proofs=${path.join(broken, 'proofs')}`, `--rpc=${rpc}`, '--last');
  assert.equal(out.status, 1, out.stdout);
  assert.doesNotMatch(out.stdout, /at .*\.mjs:\d+/);
});

test('a close record that counts the wrong number of records is refused', () => {
  const list = records();
  const close = { ...list[4], action_detail: { ...list[4].action_detail, record_count: 999 } };
  const entries = [...list.slice(0, 4), close].map((record) => ({ record }));
  assert.deepEqual(verifyEntries(entries).firstBroken, { index: 4, problem: 'close' });
});

// --- Third independent review (2026-12-03) --------------------------------------

test('a rewritten trace is not VERIFIED by default: its records were anchored long after the time they state', async () => {
  const dir = scratch();
  const list = records();
  const file = write(dir, visible(list));
  // Every record states 2026-12-02 08:00; every anchor is a month later, as a rewrite would be.
  allDated(dir, list, (index) => `2027-01-02T08:0${index}:00.000Z`);
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`);
  assert.equal(out.status, 4, out.stdout);
  assert.match(out.stdout, /INTACT, ANCHORED LATE/);
  assert.match(out.stdout, /5 records were anchored long after/);
});

test('a timestamp without an offset is refused, so the verdict is the same in every time zone', () => {
  const list = records();
  const zoneless = { ...list[1], timestamp: '2026-12-02T08:00:01' };
  assert.equal(verifyRecords([list[0], zoneless]).firstBroken.problem, 'shape');
  const offset = { ...list[1], timestamp: '2026-12-02T09:00:01+01:00' };
  assert.notEqual(verifyRecords([list[0], offset]).firstBroken?.problem, 'shape');
});

test('a node that does not say its chain is named as such; a chain id that is not a number names no mainnet', async () => {
  const dir = scratch();
  const list = records();
  const proof = anchoredProof(proofId(4), recordHash(list[4]), '2026-12-02T08:05:00.000Z');
  const file = write(dir, visible(list), { 4: proof });
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, '--last');
  assert.match(out.stdout, /did not say which chain it serves/);

  proof.anchors[0].chain_id = 'constructor';
  writeFileSync(path.join(dir, 'proofs', `${proofId(4)}.json`), JSON.stringify(proof));
  const odd = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, '--last');
  assert.notEqual(odd.status, 0, odd.stdout);
  assert.doesNotMatch(odd.stdout, /native code/);
});

test('a file that cannot be opened is 2; a file that is not a trace is 1; a proof that is not an object fails', async () => {
  assert.equal((await run('/nowhere/trace.json')).status, 2);
  const dir = scratch();
  const junk = path.join(dir, 'junk.json');
  writeFileSync(junk, 'not json');
  assert.equal((await run(junk, '--offline')).status, 1);
  const list = records();
  const file = write(dir, visible(list));
  writeFileSync(path.join(dir, 'proofs', `${proofId(4)}.json`), '[1, 2]');
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, '--last');
  assert.equal(out.status, 1, out.stdout);
});

// --- Outside agents on staging (2026-12-03) --------------------------------------

test('reads the saved answer of GET /traces/{id}, and refuses one page of a longer trace', async () => {
  const list = records();
  const rows = list.map((record, sequence) => ({ sequence, record, record_sha256: recordHash(record), proof_id: proofId(sequence) }));
  const dir = scratch();
  const whole = path.join(dir, 'api.json');
  writeFileSync(whole, JSON.stringify({ id: 't', state: 'closed', records: rows.length, record_list: rows, next_from: null }));
  const offline = await run(whole, '--offline');
  assert.equal(offline.status, 0, offline.stdout);
  const page = path.join(dir, 'page.json');
  writeFileSync(page, JSON.stringify({ id: 't', state: 'closed', records: rows.length, record_list: rows.slice(0, 2), next_from: 2 }));
  const cut = await run(page, '--offline');
  assert.equal(cut.status, 1, cut.stdout);
  assert.match(cut.stdout, /one page of the trace/);
});

test('records still waiting for their batch are «not anchored yet», not a missing proof', async () => {
  const server = createServer((request, response) => {
    response.statusCode = 202;
    response.setHeader('content-type', 'application/json');
    response.end(JSON.stringify({ state: 'queued' }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const file = write(scratch(), visible(records()));
    const out = await run(file, `--fetch=http://127.0.0.1:${server.address().port}`, `--rpc=${rpc}`);
    assert.equal(out.status, 4, out.stdout);
    assert.match(out.stdout, /INTACT, NOT ANCHORED YET/);
    assert.match(out.stdout, /Run this again in a few minutes/);
  } finally {
    server.close();
  }
});


// --- Signed traces on the dated path (independent review, 2026-12-04) -----------

const SIGNED = JSON.parse(readFileSync(path.join(here, 'fixtures/signed-staging-2026-12-04.json'), 'utf8')).records;

test('a signed trace, every record dated: VERIFIED says whose signatures, and that it is a trial deployment', async () => {
  const dir = scratch();
  const file = write(dir, visible(SIGNED));
  // Recorded 12:12:37–39; anchored a few minutes later, as it was.
  allDated(dir, SIGNED, () => '2026-12-04T12:19:07.000Z');
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`);
  assert.equal(out.status, 0, out.stdout);
  assert.match(out.stdout, /✓ signatures\s+7 records signed by «https:\/\/staging\.sellat\.app»/);
  assert.match(out.stdout, /VERIFIED — .* Every record carries the signature of «https:\/\/staging\.sellat\.app»\. A deployment for trials, not the service\./);

  // The receipts kept, and compared: said in the verdict only because they were.
  const receipts = path.join(dir, 'receipts.jsonl');
  writeFileSync(receipts, SIGNED.map(jcs).join('\n') + '\n');
  const held = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`, `--receipts=${receipts}`);
  assert.equal(held.status, 0, held.stdout);
  assert.match(held.stdout, /, and the receipts given match it\./);
  assert.doesNotMatch(out.stdout, /receipts (given|held) match|pack's own receipts match/);
});

test('a signed trace with one forged, unsigned record anchored in time is still refused', async () => {
  // The forger can anchor any hash within minutes through the ordinary proofs: the dates alone would pass.
  const dir = scratch();
  const forged = structuredClone(SIGNED.slice(0, 3));
  const { signature: _s, sig_alg: _a, signer_kid: _k, ...bare } = forged[2];
  forged[2] = { ...bare, action_detail: { decision_type: 'forged' } };
  const file = write(dir, visible(forged));
  allDated(dir, forged, () => '2026-12-04T12:14:00.000Z');
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`);
  assert.equal(out.status, 1, out.stdout);
  assert.match(out.stdout, /broken at entry 2: signature/);
  assert.doesNotMatch(out.stdout, /VERIFIED —/);
});

// --- The evidence: a pack of `sellat trace pack`, or a folder ---------------------

import { createHash } from 'node:crypto';
import { packEvidence, readZip, writeZip } from '../src/evidence.mjs';
import { sessionHash } from '../src/trace.mjs';

const sha = (data) => createHash('sha256').update(data).digest('hex');
const PAGE = 'The page the agent read.';
const REPORT = 'The report the agent wrote.';

/** The fixture with three content hashes — a page read, a file written, a reasoning nobody kept — chained again. */
function evidenceRecords() {
  const list = records();
  list[1] = { ...list[1], action_type: 'tool_response', action_detail: { tool_name: 'open_page', response_hash: sha(PAGE) } };
  delete list[1].output_hash;
  list[2] = { ...list[2], output_hash: sha(REPORT) };
  list[3] = { ...list[3], action_detail: { decision_type: 'verdict', reasoning_hash: sha('not kept') } };
  delete list[3].output_hash;
  const hashes = [];
  for (let i = 0; i < list.length; i += 1) {
    if (i > 0) list[i] = { ...list[i], prev_hash: recordHash(list[i - 1]) };
    if (i === list.length - 1) list[i] = { ...list[i], action_detail: { ...list[i].action_detail, session_hash: sessionHash(hashes), record_count: list.length } };
    hashes.push(recordHash(list[i]));
  }
  return list;
}

const EVIDENCE_INDEX = {
  format: 'sellat-trace-evidence/1',
  trace_id: 'a1b2c3d4-e5f6-4890-abcd-ef1234567890',
  items: [
    { sequence: 1, field: 'action_detail.response_hash', sha256: sha(PAGE), size: PAGE.length },
    { sequence: 2, field: 'output_hash', sha256: sha(REPORT), size: REPORT.length },
  ],
};
const evidenceFiles = new Map([
  [sha(PAGE), Buffer.from(PAGE)],
  [sha(REPORT), Buffer.from(REPORT)],
]);

function writePack(dir, list, files = evidenceFiles) {
  const traceJson = JSON.stringify({ format: 'sellat-trace-export/1', record_format: 'draft-sharif-agent-audit-trail-09', entries: visible(list) });
  const file = path.join(dir, 'pack.zip');
  writeFileSync(file, packEvidence({ traceJson, index: EVIDENCE_INDEX, read: (hash) => files.get(hash) ?? null }));
  return file;
}

test('a pack: the chain, then every kept file against its step; VERIFIED says how many hashes have their file', async () => {
  const dir = scratch();
  const list = evidenceRecords();
  const pack = writePack(dir, list);
  const offline = await run(pack, '--offline');
  assert.equal(offline.status, 0, offline.stdout);
  assert.match(offline.stdout, / ✓ evidence +2 of 3 content hash\(es\) have their exact file in the pack/);
  assert.match(offline.stdout, / · without evidence +3 reasoning_hash/);

  allDated(dir, list, (index) => `2026-12-02T08:0${index + 1}:00.000Z`);
  const dated = await run(pack, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`);
  assert.equal(dated.status, 0, dated.stdout);
  assert.match(dated.stdout, /VERIFIED — .* 2 of its 3 content hashes have their exact file \(which bytes, not that a tool answered them\)\./);
});

test('a pack whose file was swapped, or whose evidence names a hash its step does not carry, fails', async () => {
  const list = evidenceRecords();
  const forged = new Map(evidenceFiles);
  forged.set(sha(PAGE), Buffer.from('another page'));
  const swapped = await run(writePack(scratch(), list, forged), '--offline');
  assert.equal(swapped.status, 1, swapped.stdout);
  assert.match(swapped.stdout, /evidence 1 +response_hash .*: the file does not hash to its name/);
  assert.match(swapped.stdout, /VERIFICATION FAILED — a file of the evidence is not the one its step recorded/);

  // The page's file, claimed by the report's step.
  const dir = scratch();
  const zip = readZip(readFileSync(writePack(dir, list)));
  const index = { ...EVIDENCE_INDEX, items: [{ sequence: 2, field: 'output_hash', sha256: sha(PAGE), size: PAGE.length }] };
  zip.set('evidence/index.json', Buffer.from(JSON.stringify(index)));
  zip.delete(`evidence/files/${sha(REPORT)}`);
  const lying = path.join(dir, 'lying.zip');
  writeFileSync(lying, writeZip([...zip].map(([name, data]) => ({ name, data }))));
  const out = await run(lying, '--offline');
  assert.equal(out.status, 1, out.stdout);
  assert.match(out.stdout, /its step does not carry this hash in output_hash/);

  // A ZIP that is not a pack is not a trace.
  const other = path.join(dir, 'other.zip');
  writeFileSync(other, writeZip([{ name: 'x.txt', data: Buffer.from('x') }]));
  assert.equal((await run(other, '--offline')).status, 1);
});

test('a pack whose evidence was kept for another trace, or that holds a name twice, fails; a pack takes no --evidence', async () => {
  const list = evidenceRecords();
  const dir = scratch();
  const zip = readZip(readFileSync(writePack(dir, list)));
  zip.set('evidence/index.json', Buffer.from(JSON.stringify({ ...EVIDENCE_INDEX, trace_id: '22222222-2222-4222-8222-222222222222' })));
  const foreign = path.join(dir, 'foreign.zip');
  writeFileSync(foreign, writeZip([...zip].map(([name, data]) => ({ name, data }))));
  const out = await run(foreign, '--offline');
  assert.equal(out.status, 1, out.stdout);
  assert.match(out.stdout, /kept for another trace: not compared/);
  assert.match(out.stdout, /VERIFICATION FAILED — the evidence was kept for another trace/);
  assert.doesNotMatch(out.stdout, / ✓ evidence/);

  // Two trace.json: one shown by an unzip tool, the other checked. Refused.
  const twice = path.join(dir, 'twice.zip');
  const entries = [...readZip(readFileSync(writePack(scratch(), list)))].map(([name, data]) => ({ name, data }));
  writeFileSync(twice, writeZip([...entries, { name: 'trace.json', data: Buffer.from('{}') }]));
  const doubled = await run(twice, '--offline');
  assert.equal(doubled.status, 1, doubled.stdout);
  assert.match(doubled.stdout, /twice/);

  assert.equal((await run(writePack(scratch(), list), '--offline', `--evidence=${dir}`)).status, 2);
});

test('a pack with a name a pack does not have fails before it is unpacked; a computed hash is not evidence; one file named a thousand times is hashed once', async () => {
  const list = evidenceRecords();
  const entries = [...readZip(readFileSync(writePack(scratch(), list)))].map(([name, data]) => ({ name, data }));
  for (const name of ['Trace.json', `evidence\\files\\${sha(PAGE)}`, '../x']) {
    const file = path.join(scratch(), 'odd.zip');
    writeFileSync(file, writeZip([...entries, { name, data: Buffer.from('forged') }]));
    const out = await run(file, '--offline');
    assert.equal(out.status, 1, out.stdout);
    assert.match(out.stdout, /does not: refused/);
  }

  const close = list.at(-1);
  const dir = scratch();
  const zip = readZip(readFileSync(writePack(dir, list)));
  zip.set('evidence/index.json', Buffer.from(JSON.stringify({ ...EVIDENCE_INDEX, items: [{ sequence: list.length - 1, field: 'action_detail.session_hash', sha256: close.action_detail.session_hash }] })));
  zip.set(`evidence/files/${close.action_detail.session_hash}`, Buffer.from('anything'));
  const computed = path.join(dir, 'computed.zip');
  writeFileSync(computed, writeZip([...zip].map(([name, data]) => ({ name, data }))));
  const out = await run(computed, '--offline');
  assert.equal(out.status, 1, out.stdout);
  assert.doesNotMatch(out.stdout, / ✓ evidence/);

  const many = readZip(readFileSync(writePack(dir, list)));
  const items = [...EVIDENCE_INDEX.items, ...Array.from({ length: 1000 }, (_, n) => ({ sequence: 1000 + n, field: 'output_hash', sha256: sha(REPORT) }))];
  many.set('evidence/index.json', Buffer.from(JSON.stringify({ ...EVIDENCE_INDEX, items })));
  const manyFile = path.join(dir, 'many.zip');
  writeFileSync(manyFile, writeZip([...many].map(([name, data]) => ({ name, data }))));
  // A file the index does not name, under a step's hash: it would pass for that step's evidence once unzipped.
  const close3 = list[3].action_detail.reasoning_hash;
  const unlisted = readZip(readFileSync(writePack(scratch(), list)));
  unlisted.set(`evidence/files/${close3}`, Buffer.from('FORGED REASONING'));
  const unlistedFile = path.join(dir, 'unlisted.zip');
  writeFileSync(unlistedFile, writeZip([...unlisted].map(([name, data]) => ({ name, data }))));
  const refused = await run(unlistedFile, '--offline');
  assert.equal(refused.status, 1, refused.stdout);
  assert.match(refused.stdout, /which its index does not name/);

  // An extra field (an Info-ZIP Unicode path could rename an entry for unzip): not a pack.
  const plainPack = readFileSync(writePack(scratch(), list));
  const at = plainPack.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
  const withExtra = Buffer.from(plainPack);
  withExtra.writeUInt16LE(4, at + 30);
  const extraFile = path.join(dir, 'extra.zip');
  writeFileSync(extraFile, withExtra);
  assert.equal((await run(extraFile, '--offline')).status, 1);

  // A listed file whose entry is damaged (its CRC changed in both headers): a failed check, no crash.
  const damaged = Buffer.from(readFileSync(writePack(scratch(), list)));
  const target = Buffer.from(`evidence/files/${sha(PAGE)}`);
  for (const [signature, crcAt] of [[[0x50, 0x4b, 0x03, 0x04], 14], [[0x50, 0x4b, 0x01, 0x02], 16]]) {
    for (let at = damaged.indexOf(Buffer.from(signature)); at >= 0; at = damaged.indexOf(Buffer.from(signature), at + 4)) {
      const nameAt = signature[2] === 3 ? at + 30 : at + 46;
      if (damaged.subarray(nameAt, nameAt + target.length).equals(target)) damaged.writeUInt32LE((damaged.readUInt32LE(at + crcAt) ^ 1) >>> 0, at + crcAt);
    }
  }
  const damagedFile = path.join(dir, 'damaged.zip');
  writeFileSync(damagedFile, damaged);
  const crashed = await run(damagedFile, '--offline');
  assert.equal(crashed.status, 1, crashed.stdout + crashed.stderr);
  assert.match(crashed.stdout, /damaged in the pack/);
  assert.doesNotMatch(crashed.stdout + crashed.stderr, /at .*evidence\.mjs/);

  const started = Date.now();
  const slow = await run(manyFile, '--offline');
  assert.equal(slow.status, 1, slow.stdout);
  assert.ok(Date.now() - started < 5000);
});

test('--evidence=<dir> checks a trace.json against a folder of kept files', async () => {
  const dir = scratch();
  const list = evidenceRecords();
  const file = write(dir, visible(list));
  const folder = path.join(dir, 'evidence');
  mkdirSync(path.join(folder, 'files'), { recursive: true });
  writeFileSync(path.join(folder, 'index.json'), JSON.stringify(EVIDENCE_INDEX));
  for (const [hash, bytes] of evidenceFiles) writeFileSync(path.join(folder, 'files', hash), bytes);
  const out = await run(file, '--offline', `--evidence=${folder}`);
  assert.equal(out.status, 0, out.stdout);
  assert.match(out.stdout, /2 of 3 content hash\(es\) have their exact file/);
  assert.equal((await run(file, '--offline', `--evidence=${path.join(dir, 'nowhere')}`)).status, 2);
});
