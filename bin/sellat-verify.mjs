#!/usr/bin/env node
import { createReadStream } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { verifyProofOffline, checkAnchorOnChain } from '../src/verify.mjs';

const args = process.argv.slice(2);

// `sellat-verify trace <file>`: a chain of records instead of one file (bin/trace.mjs).
if (args[0] === 'trace') {
  const { runTrace } = await import('./trace.mjs');
  process.exit(await runTrace(args.slice(1)));
}
const flags = new Set(args.filter((a) => a.startsWith('--') && !a.includes('=')));
const rpcArg = args.find((a) => a.startsWith('--rpc='))?.slice(6);
const positional = args.filter((a) => !a.startsWith('--'));

if (positional.length !== 2 || flags.has('--help')) {
  console.log(`Usage: sellat-verify <file> <proof.json> [--offline] [--rpc=<url>]
       sellat-verify trace <trace.json> [--fetch | --proofs=<dir>] [--all] [--offline]   (see: sellat-verify trace --help)

Verifies a sellat-proof/2 artifact against a file, then (unless --offline)
asks public JSON-RPC nodes, one after another until one answers, whether the
anchoring transaction really carries the proof's Merkle root, and reads the
block's time from the chain. --rpc=<url> asks only that node.
--offline checks the file and the proof's math only: it proves no date.

Exit codes:
  0  verified
  1  verification failed: the file, the proof or the chain disagree
  2  wrong usage
  3  not verified: no node could be reached to read the chain (retry, or --rpc)`);
  process.exit(positional.length === 2 ? 0 : 2);
}

const [filePath, proofPath] = positional;

const fileHash = await new Promise((resolve, reject) => {
  const hash = createHash('sha256');
  createReadStream(filePath)
    .on('data', (chunk) => hash.update(chunk))
    .on('end', () => resolve(hash.digest('hex')))
    .on('error', reject);
});

const proof = JSON.parse(await readFile(proofPath, 'utf8'));

const mark = (ok) => (ok ? '✓' : '✗');
let allOk = true;
// Anchors whose chain could not be read: neither verified nor failed.
let unreachable = 0;
// Times read from the chain, never the proof's own block_timestamp.
const provenTimes = [];

console.log(`file   ${filePath}`);
console.log(`sha256 ${fileHash}\n`);

const offline = verifyProofOffline(proof, fileHash);
for (const check of offline.checks) {
  console.log(` ${mark(check.ok)} ${check.name.padEnd(22)} ${check.detail}`);
  allOk &&= check.ok;
}

if (!flags.has('--offline')) {
  console.log('');
  for (const [i, anchor] of (proof.anchors ?? []).entries()) {
    try {
      const result = await checkAnchorOnChain(anchor, rpcArg ? { rpcUrl: rpcArg } : {});
      if (result.unreachable) {
        console.log(` ? anchor[${i}] on-chain     ${result.detail}`);
        unreachable += 1;
        continue;
      }
      const node = result.rpcUrl ? ` · node ${new URL(result.rpcUrl).host}` : '';
      console.log(` ${mark(result.ok)} anchor[${i}] on-chain     ${result.detail}${result.ok ? node : ''}`);
      allOk &&= result.ok;
      if (result.ok) provenTimes.push(result.blockTimestamp);
    } catch (error) {
      console.log(` ${mark(false)} anchor[${i}] on-chain     ${String(error?.message ?? error)}`);
      allOk = false;
    }
  }
}

// A proof is verified when at least one anchor is confirmed on its chain and
// nothing disagrees. An anchor whose chain could not be read proves nothing,
// but it does not make a confirmed one fail either.
const earliest = provenTimes.sort()[0];
const inconclusive = allOk && !flags.has('--offline') && provenTimes.length === 0 && unreachable > 0;

let verdict;
let code;
if (!allOk) {
  verdict = 'VERIFICATION FAILED — at least one check did not pass.';
  code = 1;
} else if (inconclusive) {
  verdict =
    'NOT VERIFIED — the file matches the proof and its math holds, but no node could be reached to read the chain, ' +
    'so no date is proven. This is not a failed verification: retry later, or pass --rpc=<url> with a node you trust.';
  code = 3;
} else if (flags.has('--offline')) {
  verdict =
    'CONSISTENT (offline) — the file matches the proof and its math holds. No date is proven: run without --offline to read the anchoring block\'s time from the chain.';
  code = 0;
} else if (provenTimes.length === 0) {
  verdict = 'VERIFICATION FAILED — the proof has no anchor that could be checked on a chain.';
  code = 1;
} else {
  verdict = `VERIFIED — this exact file existed no later than ${earliest} (the anchoring block's time, read from the chain).`;
  code = 0;
}
console.log(`\n${verdict}`);
process.exit(code);
