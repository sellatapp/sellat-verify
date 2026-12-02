/**
 * `sellat-verify trace <file>` — a Sellat Trace, checked without Sellat.
 *
 *   1. The chain, from the records alone: every hash recomputed over RFC 8785
 *      bytes, and the verification procedure of the IETF draft «Agent Audit
 *      Trail» (-09) §6.3 (`src/trace.mjs`). Records the owner hid from a
 *      shared link count by their position and hash.
 *   2. The date, unless --offline: the head record's own proof
 *      (sellat-proof/2), checked against the record's hash, then its anchor
 *      read from the chain. Every record names the hash of the one before it,
 *      so the head's proven date is a date no record can be later than. With
 *      --all, every record's proof is checked and dated.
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
the anchoring date of its last record, read from the chain. A record its
owner hid from a shared link is checked by its position and hash.

  <file>          the trace.json a shared link downloads, or a .jsonl export
  --proofs=<dir>  the records' proofs, as <proof_id>.json
  --fetch         download them from https://sellat.app/api/v2/proof/<id>.json
  --all           check and date every record, not only the last one
  --offline       the chain only: no date is proven

Exit codes:
  0  verified: chain intact and closed, and its date proven (or --offline)
  1  verification failed
  2  wrong usage
  3  not verified: no node could be reached to read the chain
  4  intact, but not a full answer: the trace is not closed, or no proof was
     given to date it`;

const DEFAULT_FETCH_BASE = 'https://sellat.app/api/v2/proof';

function parse(args) {
  const flags = new Set(args.filter((a) => a.startsWith('--') && !a.includes('=')));
  const value = (name) => args.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3);
  const positional = args.filter((a) => !a.startsWith('--'));
  return {
    file: positional[0],
    extra: positional.length !== 1,
    help: flags.has('--help'),
    offline: flags.has('--offline'),
    all: flags.has('--all'),
    fetchBase: flags.has('--fetch') ? DEFAULT_FETCH_BASE : value('fetch')?.replace(/\/+$/, ''),
    proofsDir: value('proofs'),
    rpc: value('rpc'),
  };
}

async function loadProof(proofId, options) {
  if (!/^[0-9a-f-]{36}$/i.test(proofId ?? '')) return { error: 'no proof id in the file' };
  if (options.proofsDir) {
    try {
      return { proof: JSON.parse(await readFile(join(options.proofsDir, `${proofId}.json`), 'utf8')) };
    } catch (error) {
      return { error: `could not read ${proofId}.json: ${error.message}` };
    }
  }
  if (options.fetchBase) {
    try {
      const response = await fetch(`${options.fetchBase}/${proofId}.json`);
      if (!response.ok) return { error: `HTTP ${response.status} for ${proofId}.json${response.status === 425 || response.status === 202 ? ' (not anchored yet)' : ''}` };
      return { proof: await response.json() };
    } catch (error) {
      return { error: `could not download ${proofId}.json: ${error.message}` };
    }
  }
  return { error: null };
}

const mark = (ok) => (ok ? '✓' : '✗');

export async function runTrace(args) {
  const options = parse(args);
  if (options.help || options.extra || !options.file) {
    console.log(TRACE_HELP);
    return options.help && !options.extra ? 0 : 2;
  }

  let entries;
  let raw;
  try {
    raw = await readFile(options.file, 'utf8');
    entries = readTraceFile(raw);
  } catch (error) {
    console.log(`✗ could not read ${options.file}: ${error.message}`);
    return 1;
  }
  // The proof ids travel in a link's trace.json, beside each entry.
  let proofIds = [];
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed?.entries)) proofIds = parsed.entries.map((entry) => entry.proof_id ?? null);
  } catch {
    /* a .jsonl export has no proof ids */
  }

  const chain = verifyEntries(entries);
  console.log(`trace  ${options.file}`);
  console.log(`format draft-sharif-agent-audit-trail-09 (records), ${entries.length} entries${chain.withheld ? `, ${chain.withheld} hidden by the owner` : ''}\n`);
  if (chain.integrity !== 'intact') {
    console.log(` ✗ chain                  broken at record ${chain.firstBroken.index}: ${chain.firstBroken.problem}`);
    console.log('\nVERIFICATION FAILED — the chain of records does not hold.');
    return 1;
  }
  console.log(` ✓ chain                  every record names the hash of the one before it`);
  console.log(` ${chain.completeness === 'closed' ? '✓' : '?'} close record           ${chain.completeness === 'closed' ? 'present: it commits to every record' : 'missing: records may be missing at the end'}`);

  if (options.offline) {
    console.log(`\n${chain.completeness === 'closed' ? 'CONSISTENT (offline)' : 'INTACT BUT OPEN (offline)'} — the chain holds. No date is proven: run without --offline.`);
    return chain.completeness === 'closed' ? 0 : 4;
  }

  const hashOf = (index) => ('withheld' in entries[index] ? entries[index].withheld.record_sha256 : recordHash(entries[index].record));
  const targets = options.all ? entries.map((_, index) => index) : [entries.length - 1];
  const proven = [];
  let failed = false;
  let unreachable = 0;
  let missing = 0;
  console.log('');
  for (const index of targets) {
    const label = `record ${index}`.padEnd(22);
    const loaded = await loadProof(proofIds[index], options);
    if (!loaded.proof) {
      missing += 1;
      console.log(` ? ${label} ${loaded.error ?? 'no proof given: pass --proofs=<dir> or --fetch'}`);
      continue;
    }
    const offline = verifyProofOffline(loaded.proof, hashOf(index));
    const bad = offline.checks.find((check) => !check.ok);
    if (bad) {
      failed = true;
      console.log(` ✗ ${label} ${bad.name}: ${bad.detail}`);
      continue;
    }
    let dated = null;
    for (const anchor of loaded.proof.anchors ?? []) {
      const result = await checkAnchorOnChain(anchor, options.rpc ? { rpcUrl: options.rpc } : {});
      if (result.unreachable) {
        unreachable += 1;
        continue;
      }
      if (!result.ok) {
        failed = true;
        console.log(` ✗ ${label} anchor: ${result.detail}`);
        break;
      }
      dated = result.blockTimestamp;
      break;
    }
    if (dated) {
      proven[index] = dated;
      console.log(` ✓ ${label} existed no later than ${dated}`);
    } else if (!failed) {
      console.log(` ? ${label} no node could be reached to read the chain`);
    }
  }

  const head = entries.length - 1;
  if (failed) {
    console.log('\nVERIFICATION FAILED — a record and its proof, or its proof and the chain, disagree.');
    return 1;
  }
  if (!proven[head]) {
    if (unreachable > 0 && missing === 0) {
      console.log('\nNOT VERIFIED — the chain holds, but no node could be reached to read the date. Retry, or pass --rpc=<url>.');
      return 3;
    }
    console.log('\nINTACT, NOT DATED — the chain holds, but the last record\'s proof was not checked. Pass --proofs=<dir> or --fetch.');
    return 4;
  }
  if (chain.completeness !== 'closed') {
    console.log(`\nINTACT BUT OPEN — every record existed no later than ${proven[head]}, but without a close record nobody can tell whether records are missing at the end.`);
    return 4;
  }
  console.log(`\nVERIFIED — the chain is intact and closed, and every record in it existed no later than ${proven[head]} (the anchoring block's time of its last record, read from the chain).`);
  return 0;
}
