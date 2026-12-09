/**
 * `sellat-verify trace <file>` — a Sellat Trace, checked without Sellat.
 *
 *   1. The chain, from the entries alone: every hash recomputed over RFC 8785
 *      bytes, and the verification procedure of the IETF draft «Agent Audit
 *      Trail» (-09) §6.3 (`src/trace.mjs`).
 *   2. The signatures: a trace recorded since Sellat signs its records
 *      carries, on each one, the recorder's ES256 signature. Each is checked
 *      against the public keys pinned in `src/trace-keys.mjs` (or a key
 *      document given with --keys), bound to the recorder the record names.
 *      A signature that fails breaks the trace; one whose key is not known
 *      is said, and is never «verified». With --receipts, the signed records
 *      an agent was handed are compared with the trace shown: a chain
 *      rewritten after the fact contradicts them.
 *   2b. The evidence, when there is some: a pack (`sellat trace pack`, a ZIP
 *      of trace.json, the exact files behind its hashes and its receipts) or
 *      --evidence=<dir>. Every file must hash to its name and be the one its
 *      step recorded, in that field (`src/evidence.mjs`).
 *   3. The dates, unless --offline: every visible record's own proof
 *      (sellat-proof/2), checked against that record's hash, then every one
 *      of its anchors read from the chain; each record's stated time is
 *      compared with its block's. A trace from before signatures can be
 *      rewritten and re-closed by whoever holds it, and only those dates
 *      show it; a signed one cannot be rewritten without the recorder's key,
 *      and the dates then bound what the recorder itself could have done.
 *      Every record is dated by default (third review). --last dates only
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

import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { checkAnchorOnChain, verifyProofOffline } from '../src/verify.mjs';
import { checkReceipts, fromJsonl, readTraceFile, recordHash, verifyEntries } from '../src/trace.mjs';
import { readKeysDocument, trustedKeys } from '../src/trace-keys.mjs';
import { checkEvidence, looksLikeZip, openPack, readIndex, readKept } from '../src/evidence.mjs';

export const TRACE_HELP = `Usage: sellat-verify trace <trace.json|trace.jsonl|pack.zip> [--proofs=<dir> | --fetch[=<base>]] [--receipts=<file>] [--evidence=<dir>] [--keys=<file>] [--last] [--offline] [--rpc=<url>]

Checks a Sellat Trace: the chain of records (each one carries the SHA-256 of
the one before it, in the format of the IETF draft «Agent Audit Trail»), the
recorder's signature on each record, then the anchoring date of every visible
record, read from the chain, against the time each record states.

A signed trace cannot be changed without its recorder's key: each signature
is checked against the public keys this verifier carries, for the recorder
the records name. The first record decides: signed, every record is; unsigned,
none is. An unsigned trace verifies as a chain, and only its dates show a
rewrite — a record anchored long after the time it states is not VERIFIED.
Once its recorder signs, an unsigned trace must state a time from before
(and its dates must bear that out); once any recorder known here signs, an
unsigned trace of an unknown recorder is not a full answer: anyone can write
one.

  <file>          the trace.json of a shared link or of "sellat trace show --out",
                  the saved answer of GET /api/v2/traces/{id} (the whole trace),
                  or a .jsonl of records (which has no proof ids: chain only),
                  or a pack .zip of "sellat trace pack": its trace, the exact
                  files behind the trace's hashes, and its receipts
  --evidence=<dir>  a folder of kept files ("sellat trace evidence": index.json
                  and files/<sha256>), checked like a pack's: each file must
                  be the one whose hash its step recorded. A file that is not
                  fails the check. It shows which exact bytes a hash is of;
                  not that a tool answered them, nor that the agent was right
  --receipts=<file>  the signed records the agent was handed as it worked, one
                  per line ("sellat trace receipts"): each must be the record
                  at its place in this trace — a hidden one included
  --keys=<file>   a recorder's key document (its
                  /.well-known/sellat-trace-keys.json), for a server whose
                  keys this verifier does not carry. Never for sellat.app or
                  another recorder it does carry: update the verifier instead.
                  The verdict says the keys came from that file — trust it
                  only if the file came from the recorder itself
  --proofs=<dir>  the records' proofs, as <proof_id>.json
  --fetch         download them from https://sellat.app/api/v2/proof/<id>.json
  --last          date only the record the chain ends at (faster; a rewrite
                  of earlier records then goes unseen)
  --all           the default; kept for scripts that pass it
  --offline       the chain only: no date is proven
  --rpc=<url>     ask only this JSON-RPC node (it is asked which chain it serves)

Exit codes:
  0  verified: chain intact and closed, every signature and receipt good,
     every record dated on a mainnet, none anchored long after the time it
     states (or --offline: consistent)
  1  verification failed — the chain, a signature, a receipt or a date —
     or the file is not a trace
  2  wrong usage, or the file cannot be opened
  3  not verified: no node could be reached to read the chain
  4  intact, but not a full answer: the trace is not closed; a signature or
     a receipt could not be checked (unknown key, a receipts file with
     none); it is unsigned and its recorder is unknown, or it claims to
     predate its recorder's signatures and no date was read; a proof is
     missing; a date is on a test network; or a record was anchored long
     after the time it states`;

const DEFAULT_FETCH_BASE = 'https://sellat.app/api/v2/proof';
const KNOWN_FLAGS = new Set(['--help', '--offline', '--all', '--last', '--fetch']);
const KNOWN_VALUES = new Set(['fetch', 'proofs', 'rpc', 'keys', 'receipts', 'evidence']);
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
const plain = (value) => {
  let text;
  try {
    text = String(value);
  } catch {
    // An object made so that it cannot be turned into text is not printed at all.
    text = '?';
  }
  // Also the characters that take no room (zero-width, byte-order mark): they make two different texts look alike.
  return text.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\u2028\u2029\ufeff]/g, ' ').slice(0, 300);
};

function parse(args) {
  const flags = args.filter((a) => a.startsWith('--') && !a.includes('='));
  const valued = args.filter((a) => a.startsWith('--') && a.includes('='));
  const unknown = [
    ...flags.filter((flag) => !KNOWN_FLAGS.has(flag)),
    ...valued.filter((flag) => !KNOWN_VALUES.has(flag.slice(2, flag.indexOf('=')))),
  ];
  const value = (name) => valued.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3);
  const positional = args.filter((a) => !a.startsWith('--'));
  // An option given twice, or with nothing after its «=» (a shell variable that was not set), is a
  // mistake to be told: taken silently, a check that was asked for would simply not be made.
  const names = valued.map((a) => a.slice(2, a.indexOf('=')));
  const misused = [
    ...names.filter((name, at) => names.indexOf(name) !== at).map((name) => `--${name} is given more than once`),
    ...valued.filter((a) => a.endsWith('=')).map((a) => `${a} has no value`),
  ];
  return {
    file: positional[0],
    positionals: positional.length,
    unknown,
    misused,
    help: flags.includes('--help'),
    offline: flags.includes('--offline'),
    last: flags.includes('--last'),
    fetchBase: flags.includes('--fetch') ? DEFAULT_FETCH_BASE : value('fetch')?.replace(/\/+$/, ''),
    proofsDir: value('proofs'),
    rpc: value('rpc'),
    keysFile: value('keys'),
    receiptsFile: value('receipts'),
    evidenceDir: value('evidence'),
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
  if (options.unknown.length || options.misused.length || options.positionals !== 1) {
    if (options.unknown.length) console.log(`Unknown option: ${plain(options.unknown.join(' '))}\n`);
    if (options.misused.length) console.log(`${plain(options.misused.join('; '))}\n`);
    console.log(TRACE_HELP);
    return 2;
  }

  let entries;
  let proofIds;
  let bytes;
  try {
    bytes = await readFile(options.file);
  } catch (error) {
    // A file that cannot be opened is a usage error, as in `sellat trace verify` (third review).
    console.log(` ✗ could not open ${plain(options.file)}: ${plain(error.code ?? error.message)}`);
    return 2;
  }
  // A pack: the trace, the files behind its hashes, and the receipts its agent was handed.
  let pack = null;
  if (looksLikeZip(bytes)) {
    try {
      pack = openPack(bytes);
    } catch (error) {
      console.log(` ✗ ${plain(options.file)} is not a Sellat Trace pack: ${plain(error.message)}`);
      return 1;
    }
  }
  const raw = pack ? pack.traceText : bytes.toString('utf8');
  let evidence = pack ? { index: pack.index, read: pack.read, where: 'the pack' } : null;
  if (options.evidenceDir && pack) {
    console.log(' ✗ a pack carries its own evidence: check it alone, or check its trace.json with --evidence');
    return 2;
  }
  if (options.evidenceDir) {
    // A folder with no index is a mistake to be told, not «no evidence».
    const index = existsSync(join(options.evidenceDir, 'index.json')) ? readIndex(options.evidenceDir) : null;
    if (!index) {
      console.log(` ✗ could not read ${plain(options.evidenceDir)}/index.json as sellat-trace-evidence/1`);
      return 2;
    }
    evidence = { index, read: (hash) => readKept(options.evidenceDir, hash), where: plain(options.evidenceDir) };
  }
  try {
    ({ entries, proofIds } = readTraceFile(raw));
  } catch (error) {
    console.log(` ✗ ${plain(options.file)} is not a trace: ${plain(error.message)}`);
    return 1;
  }

  // Whose signatures count: the keys this verifier carries, and a key document when one is given.
  let extraKeys = [];
  if (options.keysFile) {
    let keysRaw;
    try {
      keysRaw = await readFile(options.keysFile, 'utf8');
    } catch (error) {
      console.log(` ✗ could not open ${plain(options.keysFile)}: ${plain(error.code ?? error.message)}`);
      return 2;
    }
    try {
      extraKeys = [readKeysDocument(keysRaw)];
    } catch (error) {
      console.log(` ✗ ${plain(options.keysFile)} is not a key document: ${plain(error.message)}`);
      return 1;
    }
  }
  const trust = trustedKeys(extraKeys);
  let receipts = null;
  if (options.receiptsFile) {
    try {
      receipts = fromJsonl(await readFile(options.receiptsFile, 'utf8'));
    } catch (error) {
      console.log(` ✗ could not read ${plain(options.receiptsFile)}: ${plain(error.code ?? error.message)}`);
      return 2;
    }
  } else if (pack?.receipts) {
    // The pack's own receipts, unless others are given.
    try {
      receipts = fromJsonl(pack.receipts);
    } catch {
      console.log(' ✗ the pack\'s receipts.jsonl cannot be read');
      return 1;
    }
  }

  const chain = verifyEntries(entries, { keyOf: trust.keyOf, signingSince: trust.signingSince });
  console.log(`trace  ${plain(options.file)}`);
  console.log(`format draft-sharif-agent-audit-trail-09 (records), ${entries.length} entries${chain.withheld ? `, ${chain.withheld} hidden by the owner` : ''}\n`);
  if (chain.integrity !== 'intact') {
    console.log(` ✗ chain                  broken at entry ${chain.firstBroken.index}: ${chain.firstBroken.problem}`);
    if (chain.firstBroken.problem === 'signature') {
      console.log('\nVERIFICATION FAILED — a record does not carry a valid signature of its recorder: it was changed, or was not written by it.');
    } else if (chain.firstBroken.problem === 'unsigned') {
      console.log('\nVERIFICATION FAILED — this trace says it was recorded after its recorder began to sign every record, and carries no signature.');
    } else {
      console.log('\nVERIFICATION FAILED — the chain of records does not hold.');
    }
    return 1;
  }
  const closed = chain.completeness === 'closed';
  const range = closed ? `all ${entries.length} entries` : `entries ${chain.linkedFrom}–${chain.anchorIndex}`;
  // What is not tied to the anchor: in an open trace, everything before its last hidden entry and any hidden tail.
  const untied = closed ? 0 : chain.linkedFrom + (entries.length - 1 - chain.anchorIndex);
  console.log(` ✓ chain                  ${range}: each names the hash of the one before it`);
  // §3.1: a record from before revision -07 of the draft names no principal. Said, not failed.
  const unnamed = entries.filter((entry) => 'record' in entry && entry.record.principal === undefined).length;
  if (unnamed) console.log(` · principal              not recorded in ${unnamed} record(s): written under an earlier revision of the draft`);
  if (closed) {
    console.log(' ✓ close record           present: it commits to every entry, hidden ones included');
  } else {
    console.log(' ? close record           missing: records may be missing at the end');
    if (untied) console.log(` ? hidden entries         ${untied} entries are not tied to the rest while the trace is open`);
  }

  // The signatures. Their keys were already checked record by record; this says what that amounts to,
  // and for whom: a signature is somebody's, and an unsigned chain is nobody's in particular.
  const first = entries[0].record;
  const who = trust.recorder(first);
  // Quoted, so an address that only looks like a known one (a space, another case) shows what it is.
  const recorder = who.name === null ? 'a recorder it does not name' : `«${plain(who.name)}»`;
  const signs = chain.signatures;
  const shortKid = (kid) => `${plain(kid).slice(0, 8)}…`;
  const visible = entries.filter((entry) => 'record' in entry).map((entry) => entry.record);
  /** Why this is not a full answer, when it is not: said in the verdict, and exit 4 whatever the dates say. */
  let unchecked = null;
  if (who.fromFile) console.log(` · keys                   for ${recorder}, taken from ${plain(options.keysFile)}: trust them only if that file came from the recorder itself`);
  if (signs.state === 'verified') {
    console.log(` ✓ signatures             ${signs.signed} records signed by ${recorder} (key ${signs.kids.map(shortKid).join(', ')}): each verifies`);
    if (chain.withheld) console.log(` · hidden entries         their signatures cannot be checked here (only their hash is shown); the chain binds them`);
  } else if (signs.state === 'unchecked') {
    const others = [...new Set(visible.filter((record) => 'signature' in record && (record.sig_alg ?? 'ES256') !== 'ES256').map((record) => plain(record.sig_alg)))];
    if (others.length) {
      console.log(` ? signatures             signed with ${others.join(', ')}, which this verifier cannot compute (it checks ES256)`);
      unchecked = `its signatures use ${others.join(', ')}, which this verifier cannot compute`;
    } else {
      console.log(` ? signatures             ${signs.signed} records are signed with a key this verifier does not carry for ${recorder} (${signs.kids.map(shortKid).join(', ')})`);
      unchecked = who.known
        ? 'its signatures could not be checked: update sellat-verify, which may not carry the newest key yet'
        : "its signatures could not be checked (pass --keys=<file> with the recorder's key document, from the recorder itself)";
    }
  } else if (!who.known) {
    console.log(` · signatures             none, and its recorder (${recorder}) is not one this verifier knows`);
    // Anyone can write an unsigned chain and anchor it. While no recorder signed, that was all there
    // was to check; once one does, an unsigned chain of an unknown recorder is no longer a full answer.
    if (trust.signingLive) unchecked = 'it is not signed, and its recorder is not one this verifier knows: anyone can write such a chain';
  } else if (who.signingSince) {
    console.log(` · signatures             none: it states a time before ${recorder} began to sign its records (${plain(who.signingSince)})`);
  } else {
    console.log(` · signatures             none: ${recorder} does not sign its records`);
  }
  if (who.test) console.log(` · recorder               ${recorder} is a deployment for trials, not the service`);
  // A key that leaked speaks only for what was anchored before it leaked: without a date, for nothing.
  const leaked = [...new Set(visible.map((record) => trust.describe(record.signer_kid, record)).filter((key) => key?.compromisedAfter))];
  if (leaked.length) console.log(` ? keys                   signed with a key that is not trusted after ${plain(leaked[0].compromisedAfter)}: only a record's date can show it was written before`);

  // The receipts: the trace shown now against what the recorder signed then.
  let receiptsFailed = false;
  if (receipts) {
    const held = checkReceipts(entries, receipts, { keyOf: trust.keyOf });
    const contradicted = held.problems.filter((one) => ['differs', 'missing', 'other_trace'].includes(one.problem));
    const receiptsUnchecked = held.problems.length - contradicted.length;
    if (held.matched) console.log(` ✓ receipts               ${held.matched} of ${held.receipts}: each is the record at its place in this trace`);
    const why = {
      differs: 'this trace has another record at that place',
      missing: 'this trace has no entry at that place: it was cut short',
      other_trace: 'it was given for another trace',
      unknown_key: 'signed with a key this verifier does not carry',
      bad_receipt: 'not a signed record, or its signature does not verify',
    };
    for (const one of held.problems) {
      const mark = contradicted.includes(one) ? '✗' : '?';
      console.log(` ${mark} ${`receipt ${one.sequence ?? '?'}`.padEnd(22)} ${why[one.problem]}`);
    }
    if (!held.receipts) console.log(' ? receipts               the file holds none');
    receiptsFailed = contradicted.length > 0;
    // Asked to compare receipts and none could be compared: said, never passed over.
    if (!held.receipts) unchecked ??= 'the receipts file holds none';
    else if (receiptsUnchecked) unchecked ??= `${receiptsUnchecked} receipt(s) could not be checked`;
  }
  if (receiptsFailed) {
    console.log('\nVERIFICATION FAILED — the trace shown is not the one these receipts were given for: records were changed or removed after the recorder signed them.');
    return 1;
  }

  // The evidence: the exact files behind the trace's hashes, each against its step.
  let evidenceNote = '';
  if (evidence) {
    const report = checkEvidence(evidence.index, entries, evidence.read);
    const field = (name) => plain(String(name).replace(/^action_detail\./, ''));
    // A lying index can name a million items: the first few are told, then the count.
    const bad = report.items.filter((item) => !(item.file === 'ok' && item.step === 'matches'));
    for (const item of bad.slice(0, 20)) {
      const mark = item.file === 'ok' && item.step === 'hidden' ? '·' : '✗';
      const why =
        item.step === 'other-trace' ? 'it was kept for another trace: not compared'
        : item.step === 'repeated' ? 'a second file for one step and field: not compared'
        : item.file === 'missing' ? 'the file is not there'
        : item.file === 'damaged' ? 'the file is damaged in the pack: it cannot be unpacked'
        : item.file === 'changed' ? 'the file does not hash to its name: it was changed'
        : item.step === 'hidden' ? 'its step is hidden on this copy: not compared'
        : item.step === 'absent' ? 'the trace has no such step'
        : `its step does not carry this hash in ${field(item.field)}`;
      console.log(` ${mark} ${`evidence ${plain(item.sequence)}`.padEnd(22)} ${field(item.field)} ${plain(String(item.sha256).slice(0, 10))}…: ${why}`);
    }
    if (bad.length > 20) console.log(` · and ${bad.length - 20} more evidence item(s) like these`);
    const total = report.matched + report.uncovered.length;
    if (report.matched) console.log(` ✓ evidence               ${report.matched} of ${total} content hash(es) have their exact file in ${evidence.where}: each is the one its step recorded`);
    else console.log(` ? evidence               none of the ${total} content hash(es) has its file in ${evidence.where}`);
    if (report.uncovered.length) {
      const list = report.uncovered.slice(0, 6).map((one) => `${plain(one.sequence)} ${field(one.field)}`).join(', ');
      console.log(` · without evidence       ${list}${report.uncovered.length > 6 ? `, and ${report.uncovered.length - 6} more` : ''}: the step states the hash, no file shows its bytes`);
    }
    if (!report.ok) {
      console.log(report.foreign ? '\nVERIFICATION FAILED — the evidence was kept for another trace.' : '\nVERIFICATION FAILED — a file of the evidence is not the one its step recorded.');
      return 1;
    }
    evidenceNote = report.matched ? ` ${report.matched} of its ${total} content hashes have their exact file (which bytes, not that a tool answered them).` : '';
  }
  /** An unsigned trace of a recorder that signs: it is «from before» only if its dates say so. */
  const predates = signs.state === 'none' && who.known && Boolean(who.signingSince);
  const receiptsMatch = Boolean(receipts?.length) && !unchecked;

  // --last dates one record: the others, signed with a leaked key, would go unquestioned.
  if (leaked.length && options.last) unchecked ??= 'a key it is signed with leaked, and --last dates only one record: run without --last';
  if (options.offline) {
    if (leaked.length) unchecked ??= 'a key it is signed with leaked, and without dates nothing shows its records were written before that';
    if (predates) unchecked ??= `it is not signed and only its dates can show it was recorded before ${recorder} began to sign`;
    if (unchecked) {
      console.log(`\nINTACT, NOT FULLY CHECKED (offline) — the chain holds, but ${unchecked}. No date is proven: run without --offline.`);
      return 4;
    }
    console.log(`\n${closed ? 'CONSISTENT (offline)' : 'INTACT BUT OPEN (offline)'} — the chain holds${signs.state === 'verified' ? ` and every record carries the signature of ${recorder}` : ''}. No date is proven: run without --offline.`);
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
      // A key that leaked speaks only for what was anchored before it leaked.
      const signedWith = 'record' in entries[index] ? trust.describe(entries[index].record.signer_kid, entries[index].record) : null;
      if (signedWith?.compromisedAfter && Number.isFinite(block) && block > Date.parse(signedWith.compromisedAfter)) {
        failed = true;
        console.log(` ✗ ${''.padEnd(22)} signed with a key that is not trusted after ${plain(signedWith.compromisedAfter)}, and anchored later`);
      }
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
    console.log('\nVERIFICATION FAILED — a record and its proof, its proof and the chain, or its signature and its date, disagree.');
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
  if (unchecked) {
    console.log(`\nINTACT, NOT FULLY CHECKED — ${when}, but ${unchecked}.`);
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
  const signedNote =
    signs.state === 'verified'
      ? ` Every record carries the signature of ${recorder}${who.fromFile ? ', by the keys in the file given' : ''}${receiptsMatch ? (options.receiptsFile ? ', and the receipts given match it' : ", and the pack's own receipts match it") : ''}.${who.test ? ' A deployment for trials, not the service.' : ''}`
      : ` Its records are not signed${predates ? `: its dates are what show it was recorded before ${recorder} began to sign, and not rewritten since` : ': its dates are what show it was not rewritten'}.`;
  console.log(`\nVERIFIED — the chain is intact and closed, ${when}, and every record was anchored within minutes of the time it states.${signedNote}${evidenceNote}`);
  return 0;
}
