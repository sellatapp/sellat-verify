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
let node;
let rpc;

before(async () => {
  node = createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => (body += chunk));
    request.on('end', () => {
      const { method, params } = JSON.parse(body);
      let result = null;
      if (method === 'eth_getTransactionByHash') {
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

function run(...args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [bin, 'trace', ...args]);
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
  const file = write(dir, visible(list), { 4: anchoredProof(proofId(4), recordHash(list[4]), '2026-12-02T08:05:00.000Z') });
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`);
  assert.equal(out.status, 0, out.stdout);
  assert.match(out.stdout, /VERIFIED — the chain is intact and closed, and every record in it existed no later than 2026-12-02T08:05:00.000Z/);
  assert.match(out.stdout, /Polygon Mainnet/);
});

test('a hidden record in a closed trace is covered by the close record', async () => {
  const dir = scratch();
  const list = records();
  const entries = visible(list);
  entries[2] = { withheld: { sequence_number: 2, record_sha256: recordHash(list[2]) } };
  const file = write(dir, entries, { 4: anchoredProof(proofId(4), recordHash(list[4]), '2026-12-02T08:05:00.000Z') });
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`);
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
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`);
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
  const out = await run(file, `--proofs=${path.join(dir, 'proofs')}`, `--rpc=${rpc}`);
  assert.equal(out.status, 4, out.stdout);
  assert.match(out.stdout, /TEST NETWORK/);
});

test('an unreachable node is exit 3, never a failure; a missing proof is exit 4', async () => {
  const dir = scratch();
  const list = records();
  const file = write(dir, visible(list), { 4: anchoredProof(proofId(4), recordHash(list[4]), '2026-12-02T08:05:00.000Z') });
  const down = await run(file, `--proofs=${path.join(dir, 'proofs')}`, '--rpc=http://127.0.0.1:9');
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
  assert.equal(createHash('sha256').update(source).digest('hex'), '246f841938142199bfbca585b2b4409afd194f7e92ebe08ccf3af819ed932b04');
});

