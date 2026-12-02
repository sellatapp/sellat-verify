/**
 * `sellat-verify trace <file>` — a Sellat Trace, checked without Sellat.
 *
 *   1. The chain, from the entries alone: every hash recomputed over RFC 8785
 *      bytes, and the verification procedure of the IETF draft «Agent Audit
 *      Trail» (-09) §6.3 (`src/trace.mjs`).
 *   2. The date, unless --offline: the proof (sellat-proof/2) of the entry the
 *      chain is anchored at — the close record of a closed trace, the last
 *      visible record of an open one — checked against that record's hash,
 *      then every one of its anchors read from the chain. With --all, every
 *      record that has a proof is dated, and all of them must be.
 *
 * What a date covers is never more than the chain binds (`linkedFrom` …
 * `anchorIndex`): a closed trace whole; an open one back to its last hidden
 * record, and no further.
 *
 * Where the proofs come from: --proofs=<dir> holds them as <proof_id>.json;
 * --fetch downloads them from the public proof URL (by default
 * https://sellat.app/api/v2/proof/<id>.json; --fetch=<base> for another).
 * Downloading is only transport: a proof is believed because the chain and
 * the record agree with it, never because of where it came from.
 */

import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { checkAnchorOnChain, verifyProofOffline } from '../src/verify.mjs';
import { readTraceFile, recordHash, verifyEntries } from '../src/trace.mjs';

export const TRACE_HELP = `Usage: sellat-verify trace <trace.json|trace.jsonl> [--proofs=<dir> | --fetch[=<base>]] [--all] [--offline] [--rpc=<url>]

Checks a Sellat Trace: the chain of records (each one carries the SHA-256 of
the one before it, in the format of the IETF draft «Agent Audit Trail»), then
the anchoring date of the record the chain ends at, read from the chain.

  <file>          the trace.json of a shared link or of "sellat trace show --out",
                  or a .jsonl of records (which has no proof ids: chain only)
  --proofs=<dir>  the records' proofs, as <proof_id>.json
  --fetch         download them from https://sellat.app/api/v2/proof/<id>.json
  --all           date every visible record, each by its own proof: all must be
                  dated, on a network whose date is evidence
  --offline       the chain only: no date is proven
  --rpc=<url>     ask only this JSON-RPC node

Exit codes:
  0  verified: chain intact and closed, and its date proven (or --offline)
  1  verification failed
  2  wrong usage
  3  not verified: no node could be reached to read the chain
  4  intact, but not a full answer: the trace is not closed, a proof is
     missing, or the date is on a test network`;

const DEFAULT_FETCH_BASE = 'https://sellat.app/api/v2/proof';
const KNOWN_FLAGS = new Set(['--help', '--offline', '--all', '--fetch']);
const KNOWN_VALUES = new Set(['fetch', 'proofs', 'rpc']);
const NETWORKS = { 1: 'Ethereum Mainnet', 137: 'Polygon Mainnet', 80002: 'Polygon Amoy TESTNET' };
/** Networks whose date is evidence. Any other chain id, a test network included, is not. */
const MAINNETS = new Set([1, 137]);
const isMainnet = (chainId) => MAINNETS.has(Number(chainId));

/** A record may state a time a little after its block's: clocks differ. Beyond this, it is impossible. */
const CLOCK_SKEW_MS = 5 * 60 * 1000;
/** A record anchored this long after the time it states is said, not failed: it depends on the anchoring speed. */
const LATE_ANCHOR_MS = 15 * 60 * 1000;

function duration(ms) {
  const minutes = Math.round(ms / 60000);
  return minutes < 120 ? `${minutes} min` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

/** Proofs and nodes are other people's text: nothing they send may steer the terminal or fake a line. */
const plain = (value) => String(value).replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').slice(0, 300);

function parse(args) {
  const flags = args.filter((a) => a.startsWith('--') && !a.includes('='));
  const valued = args.filter((a) => a.startsWith('--') && a.includes('='));
  const unknown = [
    ...flags.filter((flag) => !KNOWN_FLAGS.has(flag)),
    ...valued.filter((flag) => !KNOWN_VALUES.has(flag.slice(2, flag.indexOf('=')))),
  ];
  const value = (name) => valued.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3);
  const positional = args.filter((a) => !a.startsWith('--'));
  return {
    file: positional[0],
    positionals: positional.length,
    unknown,
    help: flags.includes('--help'),
    offline: flags.includes('--offline'),
    all: flags.includes('--all'),
    fetchBase: flags.includes('--fetch') ? DEFAULT_FETCH_BASE : value('fetch')?.replace(/\/+$/, ''),
    proofsDir: value('proofs'),
    rpc: value('rpc'),
  };
}

async function loadProof(proofId, options) {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(proofId ?? '')) {
    return { error: 'the file gives no proof id for it' };
  }
  let proof;
  if (options.proofsDir) {
    try {
      proof = JSON.parse(await readFile(join(options.proofsDir, `${proofId}.json`), 'utf8'));
    } catch (error) {
      return { error: `could not read ${proofId}.json: ${plain(error.message)}` };
    }
  } else if (options.fetchBase) {
    try {
      // A server that never answers must not hang the check.
      const response = await fetch(`${options.fetchBase}/${proofId}.json`, { signal: AbortSignal.timeout(20_000) });
      if (!response.ok) return { error: `HTTP ${response.status} for ${proofId}.json${response.status === 425 || response.status === 202 ? ' (not anchored yet)' : ''}` };
      proof = await response.json();
    } catch (error) {
      return { error: `could not download ${proofId}.json: ${plain(error.message)}` };
    }
  } else {
    return { error: 'no proof given: pass --proofs=<dir> or --fetch' };
  }
  return proof && typeof proof === 'object' && !Array.isArray(proof) ? { proof } : { error: `${proofId}.json is not a proof` };
}

/**
 * One record against its proof and the chain. Every anchor is read: one that
 * disagrees fails the record, one that cannot be read proves nothing, and
 * the date is the earliest confirmed one.
 */
async function dateRecord(hash, proof, options) {
  try {
    return await dateRecordUnsafe(hash, proof, options);
  } catch (error) {
    // A malformed proof is a failed check, never a crash (second review, R14).
    return { state: 'failed', detail: `the proof is malformed: ${plain(error instanceof Error ? error.message : error)}` };
  }
}

/** The chain id a node given with --rpc says it serves, asked once. */
let rpcChainId;
async function chainIdOf(url) {
  if (rpcChainId === undefined) {
    rpcChainId = null;
    try {
      const response = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
        signal: AbortSignal.timeout(15_000),
      });
      const { result } = await response.json();
      rpcChainId = typeof result === 'string' && /^0x[0-9a-f]+$/i.test(result) ? Number.parseInt(result, 16) : null;
    } catch {
      rpcChainId = null;
    }
  }
  return rpcChainId;
}

async function dateRecordUnsafe(hash, proof, options) {
  const offline = verifyProofOffline(proof, hash);
  const bad = offline.checks.find((check) => !check.ok);
  if (bad) return { state: 'failed', detail: `${plain(bad.name)}: ${plain(bad.detail)}` };
  const confirmed = [];
  let unreachable = 0;
  let otherChain = null;
  for (const anchor of proof.anchors ?? []) {
    // A node given with --rpc is asked which chain it serves: its answer about another chain's
    // transaction proves nothing, and the network a date is printed under is the node's, not
    // what the proof claims (second review, R14).
    if (options.rpc) {
      const served = await chainIdOf(options.rpc);
      // A node that does not say (no eth_chainId) is taken at its word, as before.
      if (served !== null && served !== Number(anchor.chain_id)) {
        unreachable += 1;
        otherChain = `the node given with --rpc serves chain ${served}, this anchor is on chain ${plain(anchor.chain_id)}`;
        continue;
      }
    }
    let result;
    try {
      result = await checkAnchorOnChain(anchor, options.rpc ? { rpcUrl: options.rpc } : {});
    } catch {
      // A node that answers nonsense has proven nothing either way.
      unreachable += 1;
      continue;
    }
    if (result.unreachable) {
      unreachable += 1;
    } else if (!result.ok) {
      return { state: 'failed', detail: `anchor: ${plain(result.detail)}` };
    } else {
      confirmed.push({ time: result.blockTimestamp, chainId: anchor.chain_id, tx: anchor.tx_hash });
    }
  }
  if (!confirmed.length) {
    return unreachable ? { state: 'unreachable', detail: otherChain } : { state: 'failed', detail: 'the proof has no anchor that could be checked on a chain' };
  }
  // The earliest date on a network whose date is evidence; a test network's only when there is no other.
  confirmed.sort((a, b) => (isMainnet(b.chainId) - isMainnet(a.chainId)) || (a.time < b.time ? -1 : 1));
  return { state: 'dated', ...confirmed[0] };
}

const network = (chainId) => NETWORKS[chainId] ?? `chain ${plain(chainId)}`;

export async function runTrace(args) {
  const options = parse(args);
  if (options.help) {
    console.log(TRACE_HELP);
    return 0;
  }
  if (options.unknown.length || options.positionals !== 1) {
    if (options.unknown.length) console.log(`Unknown option: ${plain(options.unknown.join(' '))}\n`);
    console.log(TRACE_HELP);
    return 2;
  }

  let entries;
  let proofIds;
  try {
    ({ entries, proofIds } = readTraceFile(await readFile(options.file, 'utf8')));
  } catch (error) {
    console.log(` ✗ could not read ${plain(options.file)}: ${plain(error.message)}`);
    return 1;
  }

  const chain = verifyEntries(entries);
  console.log(`trace  ${plain(options.file)}`);
  console.log(`format draft-sharif-agent-audit-trail-09 (records), ${entries.length} entries${chain.withheld ? `, ${chain.withheld} hidden by the owner` : ''}\n`);
  if (chain.integrity !== 'intact') {
    console.log(` ✗ chain                  broken at entry ${chain.firstBroken.index}: ${chain.firstBroken.problem}`);
    console.log('\nVERIFICATION FAILED — the chain of records does not hold.');
    return 1;
  }
  const closed = chain.completeness === 'closed';
  const range = closed ? `all ${entries.length} entries` : `entries ${chain.linkedFrom}–${chain.anchorIndex}`;
  // What is not tied to the anchor: in an open trace, everything before its last hidden entry and any hidden tail.
  const untied = closed ? 0 : chain.linkedFrom + (entries.length - 1 - chain.anchorIndex);
  console.log(` ✓ chain                  ${range}: each names the hash of the one before it`);
  if (closed) {
    console.log(' ✓ close record           present: it commits to every entry, hidden ones included');
  } else {
    console.log(' ? close record           missing: records may be missing at the end');
    if (untied) console.log(` ? hidden entries         ${untied} entries are not tied to the rest while the trace is open`);
  }

  if (options.offline) {
    console.log(`\n${closed ? 'CONSISTENT (offline)' : 'INTACT BUT OPEN (offline)'} — the chain holds. No date is proven: run without --offline.`);
    return closed ? 0 : 4;
  }

  const hashOf = (index) => ('withheld' in entries[index] ? entries[index].withheld.record_sha256 : recordHash(entries[index].record));
  // --all: every visible record, each with its own proof, and the anchor. A hidden entry is not
  // dated on its own — a closed trace covers it, an open one may not — and a record whose proof id is
  // missing from the file is counted as not dated, never skipped (second review, R7).
  const targets = options.all
    ? entries.map((_, index) => index).filter((index) => index === chain.anchorIndex || 'record' in entries[index])
    : [chain.anchorIndex];
  const dated = new Map();
  let failed = false;
  let unreachable = 0;
  let missing = 0;
  console.log('');
  for (const index of targets) {
    const label = `entry ${index}`.padEnd(22);
    if (!proofIds[index]) {
      missing += 1;
      console.log(` ? ${label} no proof id in this file`);
      continue;
    }
    const loaded = await loadProof(proofIds[index], options);
    if (!loaded.proof) {
      missing += 1;
      console.log(` ? ${label} ${loaded.error}`);
      continue;
    }
    const result = await dateRecord(hashOf(index), loaded.proof, options);
    if (result.state === 'failed') {
      failed = true;
      console.log(` ✗ ${label} ${result.detail}`);
    } else if (result.state === 'unreachable') {
      unreachable += 1;
      console.log(` ? ${label} ${result.detail ?? 'no node could be reached to read the chain'}`);
    } else {
      dated.set(index, result);
      console.log(` ✓ ${label} existed no later than ${plain(result.time)} · ${network(result.chainId)} · tx ${plain(result.tx)}`);
      // The time a record states is the recorder's clock; its block's time is evidence. A record
      // cannot have been written after it was anchored; long before is said (second review, R9).
      const stated = 'record' in entries[index] ? Date.parse(entries[index].record.timestamp) : NaN;
      const block = Date.parse(result.time);
      if (Number.isFinite(stated) && Number.isFinite(block)) {
        if (stated - block > CLOCK_SKEW_MS) {
          failed = true;
          console.log(` ✗ ${''.padEnd(22)} it states ${plain(entries[index].record.timestamp)}, ${duration(stated - block)} after its own anchor`);
        } else if (block - stated > LATE_ANCHOR_MS) {
          console.log(` · ${''.padEnd(22)} anchored ${duration(block - stated)} after the time it states (${plain(entries[index].record.timestamp)})`);
        }
      }
    }
  }

  const anchor = dated.get(chain.anchorIndex);
  if (failed) {
    console.log('\nVERIFICATION FAILED — a record and its proof, or its proof and the chain, disagree.');
    return 1;
  }
  if (!anchor || dated.size < targets.length) {
    if (unreachable > 0 && missing === 0) {
      console.log('\nNOT VERIFIED — the chain holds, but no node could be reached to read every date. Retry, or pass --rpc=<url>.');
      return 3;
    }
    console.log(`\nINTACT, NOT DATED — the chain holds, but ${missing} proof(s) could not be checked. Pass --proofs=<dir> or --fetch, with a trace.json that carries proof ids.`);
    return 4;
  }
  const covered = closed ? 'every record in it' : `its records ${chain.linkedFrom}–${chain.anchorIndex}`;
  const when = `${covered} existed no later than ${plain(anchor.time)} (the anchoring block's time of entry ${chain.anchorIndex}, read from ${network(anchor.chainId)})`;
  const offNetwork = [...dated.values()].filter((result) => !isMainnet(result.chainId)).length;
  if (!isMainnet(anchor.chainId) || offNetwork) {
    console.log(`\nINTACT, DATED ON A TEST NETWORK — ${when}. ${offNetwork > 1 ? `${offNetwork} dates come from a network` : 'A date from a network'} whose date is not evidence.`);
    return 4;
  }
  if (!closed) {
    console.log(`\nINTACT BUT OPEN — ${when}. Without a close record nobody can tell whether records are missing at the end${untied ? `, and ${untied} entries are not tied to that date` : ''}.`);
    return 4;
  }
  console.log(`\nVERIFIED — the chain is intact and closed, and ${when}.`);
  return 0;
}
