/**
 * `sellat-verify trace <file>` — a Sellat Trace, checked without Sellat.
 *
 *   1. The chain, from the entries alone: every hash recomputed over RFC 8785
 *      bytes, and the verification procedure of the IETF draft «Agent Audit
 *      Trail» (-09) §6.3 (`src/trace.mjs`).
 *   2. The dates, unless --offline: every visible record's own proof
 *      (sellat-proof/2), checked against that record's hash, then every one
 *      of its anchors read from the chain; each record's stated time is
 *      compared with its block's. Records are unsigned, so a whole trace can
 *      be rewritten and re-closed: only those dates show it, which is why
 *      every record is dated by default (third review). --last dates only
 *      the entry the chain is anchored at — the close record of a closed
 *      trace, the last visible record of an open one — and says so.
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

export const TRACE_HELP = `Usage: sellat-verify trace <trace.json|trace.jsonl> [--proofs=<dir> | --fetch[=<base>]] [--last] [--offline] [--rpc=<url>]

Checks a Sellat Trace: the chain of records (each one carries the SHA-256 of
the one before it, in the format of the IETF draft «Agent Audit Trail»), then
the anchoring date of every visible record, read from the chain, against the
time each record states. Records are not signed: a rewritten trace verifies
as a chain, and only its dates show it — a record anchored long after the
time it states is not VERIFIED.

  <file>          the trace.json of a shared link or of "sellat trace show --out",
                  the saved answer of GET /api/v2/traces/{id} (the whole trace),
                  or a .jsonl of records (which has no proof ids: chain only)
  --proofs=<dir>  the records' proofs, as <proof_id>.json
  --fetch         download them from https://sellat.app/api/v2/proof/<id>.json
  --last          date only the record the chain ends at (faster; a rewrite
                  of earlier records then goes unseen)
  --all           the default; kept for scripts that pass it
  --offline       the chain only: no date is proven
  --rpc=<url>     ask only this JSON-RPC node (it is asked which chain it serves)

Exit codes:
  0  verified: chain intact and closed, every record dated on a mainnet,
     none anchored long after the time it states (or --offline: consistent)
  1  verification failed, or the file is not a trace
  2  wrong usage, or the file cannot be opened
  3  not verified: no node could be reached to read the chain
  4  intact, but not a full answer: the trace is not closed, a proof is
     missing, a date is on a test network, or a record was anchored long
     after the time it states`;

const DEFAULT_FETCH_BASE = 'https://sellat.app/api/v2/proof';
const KNOWN_FLAGS = new Set(['--help', '--offline', '--all', '--last', '--fetch']);
const KNOWN_VALUES = new Set(['fetch', 'proofs', 'rpc']);
const NETWORKS = { 1: 'Ethereum Mainnet', 137: 'Polygon Mainnet', 80002: 'Polygon Amoy TESTNET' };
/** Networks whose date is evidence. Any other chain id, a test network included, is not. */
const MAINNETS = new Set([1, 137]);
/** A chain id is an integer, or its decimal digits: nothing else names a network (third review). */
const chainNumber = (chainId) =>
  Number.isSafeInteger(chainId) ? chainId : typeof chainId === 'string' && /^[1-9]\d{0,9}$/.test(chainId) ? Number(chainId) : null;
const isMainnet = (chainId) => MAINNETS.has(chainNumber(chainId));

/** A record may state a time a little after its block's: clocks differ. Beyond this, it is impossible. */
const CLOCK_SKEW_MS = 5 * 60 * 1000;
/** A record anchored this long after the time it states is said, not failed: it depends on the anchoring speed. */
const LATE_ANCHOR_MS = 15 * 60 * 1000;

function duration(ms) {
  const minutes = Math.round(ms / 60000);
  return minutes < 120 ? `${minutes} min` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

/**
 * Proofs and nodes are other people's text: nothing they send may steer the
 * terminal or fake a line — control characters, and the marks that reorder
 * or break a line (bidirectional overrides, line and paragraph separators).
 */
const plain = (value) => String(value).replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069\u2028\u2029]/g, ' ').slice(0, 300);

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
    last: flags.includes('--last'),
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
      if (response.status === 425 || response.status === 202) return { error: `${proofId}.json: not anchored yet`, notYet: true };
      if (!response.ok) return { error: `HTTP ${response.status} for ${proofId}.json` };
      proof = await response.json();
    } catch (error) {
      return { error: `could not download ${proofId}.json: ${plain(error.message)}` };
    }
  } else {
    return { error: 'no proof given: pass --proofs=<dir> or --fetch' };
  }
  // JSON that is not an object is not a proof at all: a failed check, not a missing one.
  return proof && typeof proof === 'object' && !Array.isArray(proof) ? { proof } : { error: `${proofId}.json is not a proof`, invalid: true };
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
      rpcChainId = typeof result === 'string' && /^0x[0-9a-f]{1,12}$/i.test(result) ? Number.parseInt(result, 16) : null;
    } catch {
      rpcChainId = null;
    }
  }
  return rpcChainId;
}

/** Said once, when the node given with --rpc did not say which chain it serves. */
let saidUnconfirmed = false;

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
      if (served === null) {
        // Taken at its word, and said: the network name is then the proof's claim.
        if (!saidUnconfirmed) {
          saidUnconfirmed = true;
          console.log(' · the node given with --rpc did not say which chain it serves: the network named below is the proof\'s claim');
        }
      } else if (served !== chainNumber(anchor.chain_id)) {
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

const network = (chainId) => {
  const number = chainNumber(chainId);
  return number !== null && Object.hasOwn(NETWORKS, number) ? NETWORKS[number] : `chain ${plain(chainId)}`;
};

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
  let raw;
  try {
    raw = await readFile(options.file, 'utf8');
  } catch (error) {
    // A file that cannot be opened is a usage error, as in `sellat trace verify` (third review).
    console.log(` ✗ could not open ${plain(options.file)}: ${plain(error.code ?? error.message)}`);
    return 2;
  }
  try {
    ({ entries, proofIds } = readTraceFile(raw));
  } catch (error) {
    console.log(` ✗ ${plain(options.file)} is not a trace: ${plain(error.message)}`);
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
  // Every visible record, each with its own proof, and the anchor — unless --last. A hidden entry is
  // not dated on its own (a closed trace covers it, an open one may not), and a record whose proof id
  // is missing from the file is counted as not dated, never skipped (second review, R7).
  const targets = options.last
    ? [chain.anchorIndex]
    : entries.map((_, index) => index).filter((index) => index === chain.anchorIndex || 'record' in entries[index]);
  let late = 0;
  let notYet = 0;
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
      if (loaded.invalid) {
        failed = true;
        console.log(` ✗ ${label} ${loaded.error}`);
      } else {
        missing += 1;
        if (loaded.notYet) notYet += 1;
        console.log(` ? ${label} ${loaded.error}`);
      }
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
          late += 1;
          console.log(` ? ${''.padEnd(22)} anchored ${duration(block - stated)} after the time it states (${plain(entries[index].record.timestamp)})`);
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
    if (notYet > 0 && notYet === missing && unreachable === 0) {
      // Not a failure and not a missing file: the records are waiting for their batch.
      console.log(`\nINTACT, NOT ANCHORED YET — the chain holds; ${notYet === 1 ? '1 record is' : `${notYet} records are`} still waiting for its anchor. Run this again in a few minutes.`);
      return 4;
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
  if (late) {
    // A trace rewritten after the fact verifies as a chain; its dates are what give it away.
    console.log(`\nINTACT, ANCHORED LATE — ${when}. ${late === 1 ? '1 record was' : `${late} records were`} anchored long after the time ${late === 1 ? 'it states' : 'they state'}: records written then, or a trace rewritten after the fact, look like this.`);
    return 4;
  }
  if (!closed) {
    console.log(`\nINTACT BUT OPEN — ${when}. Without a close record nobody can tell whether records are missing at the end${untied ? `, and ${untied} entries are not tied to that date` : ''}.`);
    return 4;
  }
  if (options.last) {
    console.log(`\nVERIFIED (last record only) — the chain is intact and closed, and ${when}. Only that record was dated: run without --last to compare every record's stated time with its anchor.`);
    return 0;
  }
  console.log(`\nVERIFIED — the chain is intact and closed, ${when}, and every record was anchored within minutes of the time it states.`);
  return 0;
}
