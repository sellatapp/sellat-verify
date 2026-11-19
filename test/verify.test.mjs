import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import {
  checkAnchorOnChain,
  DEFAULT_RPC,
  DEFAULT_RPCS,
  sha256HexFromBytes,
  verifyProofOffline,
} from '../src/verify.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const exampleFile = readFileSync(path.join(here, '../example/example.txt'));
const exampleProof = JSON.parse(
  readFileSync(path.join(here, '../example/example.proof.json'), 'utf8')
);

test('the shipped example verifies offline against its file', () => {
  const fileHash = sha256HexFromBytes(exampleFile);
  const result = verifyProofOffline(exampleProof, fileHash);
  for (const check of result.checks) {
    assert.equal(check.ok, true, `${check.name}: ${check.detail}`);
  }
  assert.equal(result.ok, true);
});

test('a different file fails the file-match check only', () => {
  const result = verifyProofOffline(exampleProof, sha256HexFromBytes(Buffer.from('other bytes')));
  assert.equal(result.ok, false);
  const fileCheck = result.checks.find((c) => c.name === 'file matches proof');
  assert.equal(fileCheck.ok, false);
});

test('tampering with the stored leaf value is detected', () => {
  const tampered = structuredClone(exampleProof);
  tampered.leaf.value = tampered.leaf.value.replace(/^./, tampered.leaf.value[0] === 'a' ? 'b' : 'a');
  const result = verifyProofOffline(tampered, sha256HexFromBytes(exampleFile));
  assert.equal(result.ok, false);
});

test('a payload not committing to the root is detected', () => {
  const tampered = structuredClone(exampleProof);
  tampered.anchors[0].payload = 'sellat:v2:' + '0'.repeat(64);
  const result = verifyProofOffline(tampered, sha256HexFromBytes(exampleFile));
  assert.equal(result.ok, false);
});

const rpcRouter = (answers, calls = []) => async (_url, init) => {
  const { method } = JSON.parse(init.body);
  calls.push(method);
  return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: answers[method] ?? null }));
};

// The example's block, as the chain states it (Polygon 91797318).
const chainTime = '0x' + (Date.parse(exampleProof.anchors[0].block_timestamp) / 1000).toString(16);
const exampleTx = {
  input: '0x' + Buffer.from(exampleProof.anchors[0].payload, 'utf8').toString('hex'),
  blockNumber: '0x' + exampleProof.anchors[0].block_number.toString(16),
  from: '0x33167f8eeb4299d0b357a7687b0fdda1f0d46972',
};
const exampleChain = (calls) =>
  rpcRouter(
    {
      eth_getTransactionByHash: exampleTx,
      eth_getBlockByNumber: { number: exampleTx.blockNumber, timestamp: chainTime, transactions: [] },
    },
    calls,
  );

test('on-chain check accepts a transaction carrying the payload, and returns the block time from the chain', async () => {
  const anchor = exampleProof.anchors[0];
  const calls = [];
  const result = await checkAnchorOnChain(anchor, { rpcUrl: 'https://fake.rpc', fetchImpl: exampleChain(calls) });
  assert.equal(result.ok, true);
  assert.equal(result.blockNumber, anchor.block_number);
  assert.equal(result.blockTimestamp, '2026-08-10T22:30:04.000Z');
  assert.deepEqual(calls, ['eth_getTransactionByHash', 'eth_getBlockByNumber']);
});

// Security audit 2026-10-06, F01: the content and the anchor were real, only
// the date had been edited, and the verifier repeated the edited date.
test('on-chain check rejects a proof whose block_timestamp is not the block\'s time', async () => {
  const anchor = { ...exampleProof.anchors[0], block_timestamp: '1970-01-01T00:00:00Z' };
  const result = await checkAnchorOnChain(anchor, { rpcUrl: 'https://fake.rpc', fetchImpl: exampleChain() });
  assert.equal(result.ok, false);
  assert.match(result.detail, /2026-08-10T22:30:04\.000Z.*1970-01-01/);
});

test('on-chain check takes the time from the chain when the proof states none', async () => {
  const { block_timestamp: _omitted, ...anchor } = exampleProof.anchors[0];
  const result = await checkAnchorOnChain(anchor, { rpcUrl: 'https://fake.rpc', fetchImpl: exampleChain() });
  assert.equal(result.ok, true);
  assert.equal(result.blockTimestamp, '2026-08-10T22:30:04.000Z');
});

test('on-chain check proves nothing when the block\'s time cannot be read', async () => {
  const fetchImpl = rpcRouter({ eth_getTransactionByHash: exampleTx, eth_getBlockByNumber: null });
  const result = await checkAnchorOnChain(exampleProof.anchors[0], { rpcUrl: 'https://fake.rpc', fetchImpl });
  assert.equal(result.ok, false);
  assert.equal(result.unreachable, true);
  assert.equal(result.blockTimestamp, undefined);
});

test('on-chain check rejects a transaction with a different payload', async () => {
  const anchor = exampleProof.anchors[0];
  const fakeTx = {
    input: '0x' + Buffer.from('sellat:v2:' + '0'.repeat(64), 'utf8').toString('hex'),
    blockNumber: '0x' + anchor.block_number.toString(16),
  };
  const fetchImpl = async () =>
    new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: fakeTx }));
  const result = await checkAnchorOnChain(anchor, { rpcUrl: 'https://fake.rpc', fetchImpl });
  assert.equal(result.ok, false);
});

test('on-chain check rejects a missing transaction', async () => {
  const { block_number: _omitted, ...anchor } = exampleProof.anchors[0];
  const fetchImpl = async () =>
    new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: null }));
  const result = await checkAnchorOnChain(anchor, { rpcUrl: 'https://fake.rpc', fetchImpl });
  assert.equal(result.ok, false);
  assert.equal(result.unreachable, undefined);
  assert.match(result.detail, /not found/);
});

test('a node that serves neither the transaction nor its block cannot answer: nothing is proven either way', async () => {
  const fetchImpl = async () =>
    new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: null }));
  const result = await checkAnchorOnChain(exampleProof.anchors[0], { rpcUrl: 'https://fake.rpc', fetchImpl });
  assert.equal(result.ok, false);
  assert.equal(result.unreachable, true);
});

// Public nodes often answer null to eth_getTransactionByHash for anything but
// recent transactions, while still serving the block. The proof's block
// number is enough to find the anchor anyway.

test('on-chain check finds an old anchor through its block when the node lost the hash index', async () => {
  const anchor = exampleProof.anchors[0];
  const inBlock = {
    hash: anchor.tx_hash.toUpperCase().replace('0X', '0x'),
    input: '0x' + Buffer.from(anchor.payload, 'utf8').toString('hex'),
    from: '0x33167f8eeb4299d0b357a7687b0fdda1f0d46972',
  };
  const fetchImpl = rpcRouter({
    eth_getTransactionByHash: null,
    eth_getBlockByNumber: { number: '0x' + anchor.block_number.toString(16), timestamp: chainTime, transactions: [{ hash: '0x' + 'a'.repeat(64) }, inBlock] },
  });
  const result = await checkAnchorOnChain(anchor, { rpcUrl: 'https://fake.rpc', fetchImpl });
  assert.equal(result.ok, true);
  assert.equal(result.blockNumber, anchor.block_number);
  assert.equal(result.blockTimestamp, anchor.block_timestamp);
});

test('on-chain check still rejects an anchor that is not in the named block', async () => {
  const anchor = exampleProof.anchors[0];
  const fetchImpl = rpcRouter({
    eth_getTransactionByHash: null,
    eth_getBlockByNumber: { number: '0x' + anchor.block_number.toString(16), transactions: [{ hash: '0x' + 'b'.repeat(64) }] },
  });
  const result = await checkAnchorOnChain(anchor, { rpcUrl: 'https://fake.rpc', fetchImpl });
  assert.equal(result.ok, false);
});

test('on-chain check still rejects a payload found through the block that does not match', async () => {
  const anchor = exampleProof.anchors[0];
  const fetchImpl = rpcRouter({
    eth_getTransactionByHash: null,
    eth_getBlockByNumber: {
      number: '0x' + anchor.block_number.toString(16),
      transactions: [{ hash: anchor.tx_hash, input: '0x' + Buffer.from('sellat:v2:' + '0'.repeat(64), 'utf8').toString('hex') }],
    },
  });
  const result = await checkAnchorOnChain(anchor, { rpcUrl: 'https://fake.rpc', fetchImpl });
  assert.equal(result.ok, false);
});

// 2026-11-19: the single default Polygon node answered HTTP 403 to some
// requests and the CLI printed VERIFICATION FAILED for a file that matches
// its proof. A node that cannot answer must never fail a verification.

/** One fetchImpl per URL; a URL with no entry is a node that refuses. */
const nodes = (byUrl, asked = []) => async (url, init) => {
  asked.push(url);
  const node = byUrl[url];
  if (!node) return new Response('forbidden', { status: 403 });
  return node(url, init);
};

test('the default nodes are a list per chain, and DEFAULT_RPC keeps the first of each', () => {
  for (const chainId of [1, 137, 80002]) {
    assert.ok(DEFAULT_RPCS[chainId].length >= 2, `chain ${chainId} has a fallback node`);
    assert.equal(DEFAULT_RPC[chainId], DEFAULT_RPCS[chainId][0]);
  }
});

test('a node that refuses is skipped and the next one confirms the anchor', async () => {
  const asked = [];
  const result = await checkAnchorOnChain(exampleProof.anchors[0], {
    rpcUrls: ['https://refuses.rpc', 'https://works.rpc'],
    fetchImpl: nodes({ 'https://works.rpc': exampleChain() }, asked),
  });
  assert.equal(result.ok, true);
  assert.equal(result.rpcUrl, 'https://works.rpc');
  assert.equal(result.blockTimestamp, '2026-08-10T22:30:04.000Z');
  assert.equal(asked[0], 'https://refuses.rpc');
});

test('without rpcUrl the default nodes of the anchor\'s chain are tried in order', async () => {
  const [first, second] = DEFAULT_RPCS[137];
  const asked = [];
  const result = await checkAnchorOnChain(exampleProof.anchors[0], {
    fetchImpl: nodes({ [second]: exampleChain() }, asked),
  });
  assert.equal(result.ok, true);
  assert.equal(result.rpcUrl, second);
  assert.equal(asked[0], first);
});

test('a JSON-RPC error is the node\'s problem, not a missing transaction', async () => {
  const rateLimited = async () =>
    new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, error: { code: -32005, message: 'rate limited' } }));
  const result = await checkAnchorOnChain(exampleProof.anchors[0], {
    rpcUrls: ['https://limited.rpc', 'https://works.rpc'],
    fetchImpl: nodes({ 'https://limited.rpc': rateLimited, 'https://works.rpc': exampleChain() }),
  });
  assert.equal(result.ok, true);
  assert.equal(result.rpcUrl, 'https://works.rpc');
});

test('when no node answers, the check is unreachable and says which nodes failed and why', async () => {
  const notJson = async () => new Response('<html>busy</html>');
  const result = await checkAnchorOnChain(exampleProof.anchors[0], {
    rpcUrls: ['https://a.rpc', 'https://b.rpc', 'https://c.rpc'],
    fetchImpl: nodes({
      'https://b.rpc': notJson,
      'https://c.rpc': async () => {
        throw new TypeError('fetch failed');
      },
    }),
  });
  assert.equal(result.ok, false);
  assert.equal(result.unreachable, true);
  assert.match(result.detail, /a\.rpc: HTTP 403/);
  assert.match(result.detail, /b\.rpc: the answer is not JSON/);
  assert.match(result.detail, /c\.rpc: fetch failed/);
});

test('a node that does not answer in time counts as unreachable', async () => {
  // A real request holds a socket open, which keeps the process alive; this
  // fake one holds a timer instead (AbortSignal.timeout's own is unref'd).
  const silent = (_url, init) =>
    new Promise((_resolve, reject) => {
      const keepAlive = setTimeout(() => {}, 5_000);
      init.signal.addEventListener('abort', () => {
        clearTimeout(keepAlive);
        reject(init.signal.reason);
      });
    });
  const result = await checkAnchorOnChain(exampleProof.anchors[0], {
    rpcUrls: ['https://slow.rpc'],
    fetchImpl: nodes({ 'https://slow.rpc': silent }),
    timeoutMs: 50,
  });
  assert.equal(result.unreachable, true);
  assert.match(result.detail, /no answer in 0\.05 s/);
});

test('one node not knowing the transaction is not the last word: the next one is asked', async () => {
  const { block_number: _omitted, block_timestamp: _t, ...anchor } = exampleProof.anchors[0];
  const behind = async () => new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: null }));
  const result = await checkAnchorOnChain(anchor, {
    rpcUrls: ['https://behind.rpc', 'https://works.rpc'],
    fetchImpl: nodes({ 'https://behind.rpc': behind, 'https://works.rpc': exampleChain() }),
  });
  assert.equal(result.ok, true);
});

test('a transaction no reachable node knows is a failed check, even if another node refused', async () => {
  const { block_number: _omitted, ...anchor } = exampleProof.anchors[0];
  const empty = async () => new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: null }));
  const result = await checkAnchorOnChain(anchor, {
    rpcUrls: ['https://refuses.rpc', 'https://empty.rpc'],
    fetchImpl: nodes({ 'https://empty.rpc': empty }),
  });
  assert.equal(result.ok, false);
  assert.equal(result.unreachable, undefined);
  assert.match(result.detail, /not found/);
});

test('a payload that disagrees is final: no other node is asked', async () => {
  const anchor = exampleProof.anchors[0];
  const otherPayload = rpcRouter({
    eth_getTransactionByHash: { ...exampleTx, input: '0x' + Buffer.from('sellat:v2:' + '0'.repeat(64)).toString('hex') },
  });
  const asked = [];
  const result = await checkAnchorOnChain(anchor, {
    rpcUrls: ['https://first.rpc', 'https://second.rpc'],
    fetchImpl: nodes({ 'https://first.rpc': otherPayload, 'https://second.rpc': exampleChain() }, asked),
  });
  assert.equal(result.ok, false);
  assert.equal(result.unreachable, undefined);
  assert.deepEqual([...new Set(asked)], ['https://first.rpc']);
});

// The CLI: an unreachable chain is exit code 3 and never says FAILED; a
// file that does not match still fails, chain or no chain. Port 9 on
// localhost refuses at once, so these tests need no network.

const cli = (...args) =>
  spawnSync(process.execPath, [path.join(here, '../bin/sellat-verify.mjs'), ...args], { encoding: 'utf8' });

test('CLI: an unreachable chain is NOT VERIFIED with exit code 3, never VERIFICATION FAILED', () => {
  const run = cli('example/example.txt', 'example/example.proof.json', '--rpc=http://127.0.0.1:9');
  assert.equal(run.status, 3, run.stdout + run.stderr);
  assert.match(run.stdout, /\? anchor\[0\] on-chain/);
  assert.match(run.stdout, /NOT VERIFIED/);
  assert.doesNotMatch(run.stdout, /VERIFICATION FAILED/);
});

test('CLI: a file that does not match fails with exit code 1 even when the chain is unreachable', () => {
  const run = cli('package.json', 'example/example.proof.json', '--rpc=http://127.0.0.1:9');
  assert.equal(run.status, 1);
  assert.match(run.stdout, /VERIFICATION FAILED/);
});

test('CLI: --offline still states no date and exits 0', () => {
  const run = cli('example/example.txt', 'example/example.proof.json', '--offline');
  assert.equal(run.status, 0);
  assert.match(run.stdout, /CONSISTENT \(offline\)/);
});
