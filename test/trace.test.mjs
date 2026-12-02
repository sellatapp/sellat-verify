import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { anchorPayload, computeLeaf } from '../src/merkle.mjs';
import { fromJsonl, jcs, readTraceFile, recordHash, verifyEntries, verifyRecords } from '../src/trace.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const bin = path.join(here, '../bin/sellat-verify.mjs');
// Built by sellat-app's own code (tests/trace/fixture.test.ts there); the same
// file is in sellat-cli. Three verifiers, one verdict.
const FIXTURE = readFileSync(path.join(here, 'fixtures/closed-trace.jsonl'), 'utf8');
const records = () => fromJsonl(FIXTURE);

const run = (...args) => spawnSync(process.execPath, [bin, 'trace', ...args], { encoding: 'utf8' });

function scratch() {
  return mkdtempSync(path.join(tmpdir(), 'sellat-verify-trace-'));
}

/** A sellat-proof/2 for one hash, alone in its batch (root = leaf), not checked on any chain here. */
function proofFor(proofId, contentHash) {
  const leaf = computeLeaf(proofId, contentHash);
  return {
    schema: 'sellat-proof/2',
    proof_id: proofId,
    content: { algorithm: 'SHA-256', hash: contentHash },
    leaf: { formula: "SHA-256('sellat-leaf:v2:' + proof_id + ':' + content.hash)", value: leaf },
    merkle: { index: 0, path: [], root: leaf },
    anchors: [
      {
        chain_id: 137,
        network: 'Polygon Mainnet',
        tx_hash: `0x${'1'.repeat(64)}`,
        block_number: 1,
        block_hash: `0x${'2'.repeat(64)}`,
        block_timestamp: '2026-12-02T08:00:00.000Z',
        payload: anchorPayload(leaf),
      },
    ],
  };
}

/** A link's trace.json for the fixture, each record with a proof id. */
function exportFile(dir, { hide } = {}) {
  const entries = records().map((record, index) =>
    index === hide
      ? { withheld: { sequence_number: index, record_sha256: recordHash(record) }, proof_id: `00000000-0000-4000-8000-00000000000${index}` }
      : { record, proof_id: `00000000-0000-4000-8000-00000000000${index}` }
  );
  const file = path.join(dir, 'trace.json');
  writeFileSync(file, JSON.stringify({ format: 'sellat-trace-export/1', record_format: 'draft-sharif-agent-audit-trail-09', entries }, null, 2));
  return { file, entries };
}

test('the fixture built by sellat-app verifies here, intact and closed', () => {
  assert.equal(records().map(jcs).join('\n') + '\n', FIXTURE);
  assert.deepEqual(verifyRecords(records()), {
    integrity: 'intact',
    firstBroken: null,
    completeness: 'closed',
    records: 5,
    withheld: 0,
    headSha256: recordHash(records()[4]),
  });
});

test('trace --offline: a closed chain exits 0, a cut one 4, a tampered one 1', () => {
  const dir = scratch();
  const whole = path.join(dir, 'whole.jsonl');
  writeFileSync(whole, FIXTURE);
  assert.equal(run(whole, '--offline').status, 0);

  const cut = path.join(dir, 'cut.jsonl');
  writeFileSync(cut, records().slice(0, 3).map(jcs).join('\n') + '\n');
  const open = run(cut, '--offline');
  assert.equal(open.status, 4);
  assert.match(open.stdout, /INTACT BUT OPEN/);

  const tampered = path.join(dir, 'tampered.jsonl');
  writeFileSync(tampered, FIXTURE.replace('"outcome":"success"', '"outcome":"failure"'));
  const broken = run(tampered, '--offline');
  assert.equal(broken.status, 1);
  assert.match(broken.stdout, /broken at record \d+: link/);
});

test('a link\'s trace.json with a hidden record verifies through it', () => {
  const dir = scratch();
  const { file } = exportFile(dir, { hide: 2 });
  const read = readTraceFile(readFileSync(file, 'utf8'));
  assert.equal(verifyEntries(read).withheld, 1);
  const out = run(file, '--offline');
  assert.equal(out.status, 0);
  assert.match(out.stdout, /1 hidden by the owner/);
});

test('without a proof for the last record, the chain holds but nothing is dated: exit 4', () => {
  const dir = scratch();
  const { file } = exportFile(dir);
  const out = run(file);
  assert.equal(out.status, 4);
  assert.match(out.stdout, /INTACT, NOT DATED/);
});

test('a proof that is not the last record\'s fails, before any chain is asked', () => {
  const dir = scratch();
  const { file, entries } = exportFile(dir);
  const proofs = path.join(dir, 'proofs');
  mkdirSync(proofs);
  const head = entries[4];
  writeFileSync(path.join(proofs, `${head.proof_id}.json`), JSON.stringify(proofFor(head.proof_id, 'a'.repeat(64))));
  const out = run(file, `--proofs=${proofs}`);
  assert.equal(out.status, 1);
  assert.match(out.stdout, /file matches proof/);
});

test('the last record\'s own proof passes offline, then waits on the chain: an unreachable node is exit 3, never a failure', () => {
  const dir = scratch();
  const { file, entries } = exportFile(dir);
  const proofs = path.join(dir, 'proofs');
  mkdirSync(proofs);
  const head = entries[4];
  writeFileSync(path.join(proofs, `${head.proof_id}.json`), JSON.stringify(proofFor(head.proof_id, recordHash(head.record))));
  const out = run(file, `--proofs=${proofs}`, '--rpc=http://127.0.0.1:9');
  assert.equal(out.status, 3, out.stdout);
  assert.match(out.stdout, /NOT VERIFIED/);
});

test('trace with no file prints its usage and exits 2', () => {
  const out = run();
  assert.equal(out.status, 2);
  assert.match(out.stdout, /Usage: sellat-verify trace/);
});
