/**
 * The evidence of a trace, kept on this machine (`sellat-trace-evidence/1`).
 *
 * A trace holds hashes: of a page the agent read, of an answer it wrote, of
 * a file it produced. A hash proves something only next to the exact bytes
 * it was computed from; without them, a step says what the agent claimed and
 * nobody can check it. So the CLI keeps those bytes here, as it hashes them:
 *
 *   <root>/<trace-id>/index.json        which step, which field, which hash
 *   <root>/<trace-id>/files/<sha256>    the bytes, named by their own hash
 *
 * `<root>` is `~/.sellat/evidence`, or `SELLAT_EVIDENCE_DIR`;
 * `SELLAT_EVIDENCE=off` keeps nothing. Nothing leaves the machine: the bytes
 * go to Sellat only if custody is asked for, as before. Files are named by
 * their hash, so the same page read three times is kept once.
 *
 * `checkEvidence` reads the folder against the trace: every file still hashes
 * to its name, and every step it belongs to carries that hash in that field.
 * `packEvidence` makes one ZIP of the trace and its evidence, checked the same
 * way by `sellat trace verify` and by `sellat-verify trace`, without Sellat.
 *
 * What this adds, and what it does not: the record shows a hash was written
 * at that place and no later than its anchor; the evidence shows which exact
 * bytes that hash is of. It does not show that a tool really answered those
 * bytes, nor that the agent's conclusions are right.
 *
 * Writing never throws: a step that was recorded is never undone because its
 * evidence could not be kept. The caller is told, and says so.
 */

import { createHash, randomUUID } from 'node:crypto';
import { closeSync, existsSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { deflateRawSync, inflateRawSync } from 'node:zlib';

export const EVIDENCE_FORMAT = 'sellat-trace-evidence/1';
export const PACK_FORMAT = 'sellat-trace-pack/1';

const TRACE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SHA256 = /^[0-9a-f]{64}$/;
const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);
/** An index longer than this is not one the CLI wrote. */
export const INDEX_ITEMS_MAX = 100000;
const INDEX_BYTES_MAX = 64 * 1024 * 1024;
/** The largest kept file read back: what a pack may unpack to. */
const KEPT_BYTES_MAX = 1024 * 1024 * 1024;

/** A regular file of at most `max` bytes, read; null otherwise (missing, a link, a device, too big). */
function readRegular(path, max) {
  try {
    const stat = lstatSync(path);
    if (!stat.isFile() || stat.size > max) return null;
    return readFileSync(path);
  } catch {
    return null;
  }
}

/** Whether an index is one: the format, an item list of a sane length. */
const isIndex = (index) => isObject(index) && index.format === EVIDENCE_FORMAT && Array.isArray(index.items) && index.items.length <= INDEX_ITEMS_MAX;
export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

/**
 * Hashes the record carries that are of content, field by field: the record's
 * own `input_hash` and `output_hash`, and every `action_detail` value that is
 * a SHA-256. `session_hash` is left out: Sellat computes it over the chain
 * itself, there are no bytes behind it to keep.
 */
const NOT_CONTENT = new Set(['session_hash']);

export function hashFields(record) {
  const fields = [];
  if (!isObject(record)) return fields;
  for (const key of ['input_hash', 'output_hash']) {
    if (typeof record[key] === 'string' && SHA256.test(record[key])) fields.push({ field: key, sha256: record[key] });
  }
  if (isObject(record.action_detail)) {
    for (const [key, value] of Object.entries(record.action_detail)) {
      if (!NOT_CONTENT.has(key) && typeof value === 'string' && SHA256.test(value)) fields.push({ field: `action_detail.${key}`, sha256: value });
    }
  }
  return fields;
}

/** The value of a field as `hashFields` names it, or undefined. */
export function fieldValue(record, field) {
  if (!isObject(record) || typeof field !== 'string') return undefined;
  if (field === 'input_hash' || field === 'output_hash') return record[field];
  if (field.startsWith('action_detail.') && isObject(record.action_detail)) return record.action_detail[field.slice('action_detail.'.length)];
  return undefined;
}

// --- Where ------------------------------------------------------------------

/** Where evidence is kept; null when switched off, or when there is nowhere to keep it. */
export function evidenceRoot(env = process.env) {
  if (/^(off|0|false|no)$/i.test(env.SELLAT_EVIDENCE ?? '')) return null;
  if (env.SELLAT_EVIDENCE_DIR?.trim()) return env.SELLAT_EVIDENCE_DIR.trim();
  try {
    return join(homedir(), '.sellat', 'evidence');
  } catch {
    return null;
  }
}

/** The evidence folder of one trace, or null (off, nowhere, or not a trace id). */
export function evidenceDir(traceId, env = process.env) {
  const root = evidenceRoot(env);
  return root && TRACE_ID.test(String(traceId ?? '')) ? join(root, String(traceId).toLowerCase()) : null;
}

// --- Reading and writing the folder ------------------------------------------

/** The index of a folder: `{ format, trace_id, items }`, an empty one if there is none, null if unreadable. */
export function readIndex(dir, traceId = null) {
  const path = join(dir, 'index.json');
  if (!existsSync(path)) return { format: EVIDENCE_FORMAT, trace_id: traceId, items: [] };
  const bytes = readRegular(path, INDEX_BYTES_MAX);
  if (!bytes) return null;
  try {
    const index = JSON.parse(bytes.toString('utf8'));
    return isIndex(index) ? index : null;
  } catch {
    return null;
  }
}

/** The bytes kept under a hash in a folder, or null. */
export function readKept(dir, hash) {
  if (typeof hash !== 'string' || !SHA256.test(hash)) return null;
  return readRegular(join(dir, 'files', hash), KEPT_BYTES_MAX);
}

/**
 * Keeps the bytes of one step: `items` are `{ field, bytes, name? }`, already
 * recorded at `sequence` of the trace. Returns `{ dir, kept, problem }`; never
 * throws. Kept again (a retried step), nothing is duplicated.
 */
/** Holds `<dir>/index.lock` while `work` runs: steps of one trace kept in parallel do not lose each other's lines. */
const LOCK_WAIT_MS = 10000;
const LOCK_STALE_MS = 30000;
const pause = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

function withLock(dir, work) {
  const lock = join(dir, 'index.lock');
  const until = Date.now() + LOCK_WAIT_MS;
  for (;;) {
    try {
      closeSync(openSync(lock, 'wx', 0o600));
      break;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      try {
        // A lock left by a process that died is taken over.
        if (Date.now() - statSync(lock).mtimeMs > LOCK_STALE_MS) rmSync(lock, { force: true });
      } catch {
        // Gone in between: try again.
      }
      if (Date.now() > until) throw new Error(`${lock} is held by another step: nothing was added to the index`);
      pause(20 + Math.floor(Math.random() * 30));
    }
  }
  try {
    return work();
  } finally {
    rmSync(lock, { force: true });
  }
}

export function keepEvidence(traceId, sequence, items, env = process.env) {
  const dir = evidenceDir(traceId, env);
  if (!dir) return { dir: null, kept: 0, problem: null };
  try {
    mkdirSync(join(dir, 'files'), { recursive: true, mode: 0o700 });
    return withLock(dir, () => keepLocked(dir, traceId, sequence, items));
  } catch (error) {
    return { dir, kept: 0, problem: `the evidence was not kept in ${dir}: ${error.message}` };
  }
}

function keepLocked(dir, traceId, sequence, items) {
  const index = readIndex(dir, String(traceId).toLowerCase());
  if (!index) return { dir, kept: 0, problem: `${join(dir, 'index.json')} cannot be read: nothing was added to it.` };
  let kept = 0;
  for (const item of items) {
    const hash = sha256(item.bytes);
    const target = join(dir, 'files', hash);
    if (!existsSync(target)) {
      const temp = `${target}.${randomUUID()}.tmp`;
      writeFileSync(temp, item.bytes, { mode: 0o600 });
      renameSync(temp, target);
    }
    const same = index.items.some((one) => one.sequence === sequence && one.field === item.field && one.sha256 === hash);
    if (!same) {
      index.items.push({
        sequence,
        field: item.field,
        sha256: hash,
        size: item.bytes.length,
        ...(item.name ? { name: String(item.name).slice(0, 200) } : {}),
        kept_at: new Date().toISOString(),
      });
    }
    kept += 1;
  }
  index.items.sort((a, b) => a.sequence - b.sequence || String(a.field).localeCompare(String(b.field)));
  const temp = join(dir, `index.json.${randomUUID()}.tmp`);
  writeFileSync(temp, JSON.stringify(index, null, 2) + '\n', { mode: 0o600 });
  renameSync(temp, join(dir, 'index.json'));
  return { dir, kept, problem: null };
}

/** Files kept in a folder that its index does not name: kept, but no step is tied to them. */
export function unlistedFiles(dir, index) {
  const listed = new Set((index?.items ?? []).map((item) => item?.sha256));
  try {
    return readdirSync(join(dir, 'files')).filter((name) => SHA256.test(name) && !listed.has(name));
  } catch {
    return [];
  }
}

/** Every trace that has evidence on this machine: `[{ traceId, dir, items }]`. */
export function listEvidence(env = process.env) {
  const root = evidenceRoot(env);
  if (!root || !existsSync(root)) return [];
  return readdirSync(root)
    .filter((name) => TRACE_ID.test(name) && statSync(join(root, name)).isDirectory())
    .map((name) => ({ traceId: name, dir: join(root, name), items: readIndex(join(root, name), name)?.items.length ?? 0 }));
}

// --- Checking -----------------------------------------------------------------

/**
 * The evidence against a trace. `entries` are the trace's entries in order
 * (`{ record }` or `{ withheld: { sequence_number } }`, as `readTraceFile`
 * gives them); `read(hash)` returns the kept bytes or null.
 *
 * Each item is `file`: 'ok' | 'missing' | 'changed', and `step`: 'matches'
 * (the step carries that hash in that field) | 'differs' | 'hidden' (the
 * step is withheld on this copy of the trace: it cannot be compared) |
 * 'absent' (no such step). `ok` is true when every file is intact and no
 * step contradicts it. `uncovered` lists the content hashes of the trace
 * that no kept file backs.
 *
 * Evidence kept for another trace is never compared: when the index names a
 * trace other than the one the records belong to (or names none), every item
 * is 'other-trace' and `ok` is false.
 */
export function checkEvidence(index, entries, read) {
  const bySequence = new Map();
  entries.forEach((entry, position) => {
    if (!isObject(entry)) return;
    if (isObject(entry.record)) bySequence.set(Number.isInteger(entry.record.sequence_number) ? entry.record.sequence_number : position, { record: entry.record });
    else if (isObject(entry.withheld)) bySequence.set(Number.isInteger(entry.withheld.sequence_number) ? entry.withheld.sequence_number : position, { withheld: true });
  });
  const traceIds = new Set();
  for (const entry of entries) {
    if (isObject(entry) && isObject(entry.record) && typeof entry.record.session_id === 'string') traceIds.add(entry.record.session_id.toLowerCase());
  }
  const listed = Array.isArray(index?.items) ? index.items : [];
  const indexId = typeof index?.trace_id === 'string' ? index.trace_id.toLowerCase() : null;
  const foreign = listed.length > 0 && traceIds.size > 0 && (indexId === null || !traceIds.has(indexId));
  // Each file is read and hashed once, however many items name it.
  const files = new Map();
  const fileState = (hash) => {
    if (!hash) return 'missing';
    if (!files.has(hash)) {
      const bytes = read(hash);
      files.set(hash, bytes === null || bytes === undefined ? 'missing' : sha256(bytes) === hash ? 'ok' : 'changed');
    }
    return files.get(hash);
  };
  const places = new Set();
  const text = (value, max) => (typeof value === 'string' ? value.slice(0, max) : null);
  const items = listed.map((raw) => {
    const item = isObject(raw) ? raw : {};
    const hash = typeof item.sha256 === 'string' && SHA256.test(item.sha256) ? item.sha256 : null;
    const sequence = Number.isSafeInteger(item.sequence) ? item.sequence : null;
    const field = text(item.field, 200);
    const file = fileState(hash);
    const at = sequence === null ? undefined : bySequence.get(sequence);
    // A step's field holds one hash: a second item for the same place and field is never a match.
    const place = `${sequence}|${field}`;
    const again = places.has(place);
    places.add(place);
    // Only a content hash is evidence: session_hash and the like are computed, not kept.
    const carries = at?.record ? hashFields(at.record).some((one) => one.field === field && one.sha256 === hash) : false;
    const step = foreign ? 'other-trace' : !at ? 'absent' : at.withheld ? 'hidden' : again ? 'repeated' : carries ? 'matches' : 'differs';
    return {
      sequence,
      field,
      sha256: hash ?? text(item.sha256, 64),
      size: Number.isSafeInteger(item.size) ? item.size : null,
      ...(typeof item.name === 'string' ? { name: item.name.slice(0, 200) } : {}),
      ...(typeof item.kept_at === 'string' ? { kept_at: item.kept_at.slice(0, 40) } : {}),
      file,
      step,
    };
  });
  const backed = new Set(items.filter((item) => item.file === 'ok' && item.step === 'matches').map((item) => `${item.sequence}|${item.field}`));
  const uncovered = [];
  for (const [sequence, at] of bySequence) {
    if (!at.record) continue;
    for (const { field, sha256: hash } of hashFields(at.record)) {
      if (!backed.has(`${sequence}|${field}`)) uncovered.push({ sequence, field, sha256: hash });
    }
  }
  const ok = items.every((item) => item.file === 'ok' && (item.step === 'matches' || item.step === 'hidden'));
  return { ok: ok && !foreign, items, uncovered, matched: backed.size, foreign };
}

// --- ZIP (stored or deflated; no dependency) -----------------------------------

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/** A ZIP of `files` (`{ name, data: Buffer }`), deflated where that helps. */
export function writeZip(files, when = new Date()) {
  const dosTime = ((when.getHours() & 31) << 11) | ((when.getMinutes() & 63) << 5) | ((when.getSeconds() / 2) & 31);
  const dosDate = (((when.getFullYear() - 1980) & 127) << 9) | (((when.getMonth() + 1) & 15) << 5) | (when.getDate() & 31);
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data } of files) {
    const nameBytes = Buffer.from(name, 'utf8');
    const deflated = deflateRawSync(data);
    const useDeflate = deflated.length < data.length;
    const body = useDeflate ? deflated : data;
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(useDeflate ? 8 : 0, 8);
    local.writeUInt16LE(dosTime, 10);
    local.writeUInt16LE(dosDate, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, nameBytes, body);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(useDeflate ? 8 : 0, 10);
    central.writeUInt16LE(dosTime, 12);
    central.writeUInt16LE(dosDate, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(body.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, nameBytes);
    offset += local.length + nameBytes.length + body.length;
  }
  const centralSize = centrals.reduce((sum, part) => sum + part.length, 0);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, ...centrals, end]);
}

/** Size of what a ZIP may unpack to here: an evidence pack, not an archive bomb. */
const UNZIP_MAX = 1024 * 1024 * 1024;

/**
 * The files of a ZIP as a Map name → Buffer (stored or deflated entries, read
 * from the central directory). Throws on anything it cannot read whole.
 */
export function readZip(buffer, { allow = null } = {}) {
  let end = -1;
  for (let i = buffer.length - 22; i >= Math.max(0, buffer.length - 22 - 65535); i -= 1) {
    if (buffer.readUInt32LE(i) === 0x06054b50) {
      end = i;
      break;
    }
  }
  if (end < 0) throw new Error('not a ZIP file');
  const count = buffer.readUInt16LE(end + 10);
  let at = buffer.readUInt32LE(end + 16);
  const files = new Map();
  const seen = new Set();
  let total = 0;
  // Every read stays inside the buffer: a field that points outside it is a damaged ZIP.
  const inside = (from, length) => {
    if (from < 0 || length < 0 || from + length > buffer.length) throw new Error('the ZIP is damaged: a field points outside the file');
  };
  for (let n = 0; n < count; n += 1) {
    inside(at, 46);
    if (buffer.readUInt32LE(at) !== 0x02014b50) throw new Error('the ZIP directory is damaged');
    const flags = buffer.readUInt16LE(at + 8);
    const method = buffer.readUInt16LE(at + 10);
    const crc = buffer.readUInt32LE(at + 16);
    const compressed = buffer.readUInt32LE(at + 20);
    const size = buffer.readUInt32LE(at + 24);
    const nameLength = buffer.readUInt16LE(at + 28);
    const extraLength = buffer.readUInt16LE(at + 30);
    const commentLength = buffer.readUInt16LE(at + 32);
    const localAt = buffer.readUInt32LE(at + 42);
    inside(at + 46, nameLength + extraLength + commentLength);
    const name = buffer.subarray(at + 46, at + 46 + nameLength).toString('utf8');
    at += 46 + nameLength + extraLength + commentLength;
    if (flags & 1) throw new Error(`the ZIP entry ${name} is encrypted: not an evidence pack`);
    if (allow && !allow(name)) throw new Error(`the ZIP holds ${name}, which an evidence pack does not: refused`);
    if (name.endsWith('/')) continue;
    // Two entries with one name, even told apart only by case: a reader would show one and check the other.
    if (seen.has(name.toLowerCase())) throw new Error(`the ZIP holds ${name} twice: not an evidence pack`);
    seen.add(name.toLowerCase());
    total += size;
    if (total > UNZIP_MAX) throw new Error('the ZIP unpacks to more than 1 GB: not an evidence pack');
    inside(localAt, 30);
    if (buffer.readUInt32LE(localAt) !== 0x04034b50) throw new Error(`the ZIP entry ${name} is damaged`);
    // The local header must say what the directory says: one entry, read one way by every tool.
    const localFlags = buffer.readUInt16LE(localAt + 6);
    const localNameLength = buffer.readUInt16LE(localAt + 26);
    inside(localAt + 30, localNameLength);
    const sameName = buffer.subarray(localAt + 30, localAt + 30 + localNameLength).toString('utf8') === name;
    const sameSize = localFlags & 8 ? true : buffer.readUInt32LE(localAt + 18) === compressed;
    if (!sameName || buffer.readUInt16LE(localAt + 8) !== method || !sameSize || (localFlags & 1)) throw new Error(`the ZIP entry ${name} says one thing in its header and another in the directory`);
    const dataAt = localAt + 30 + localNameLength + buffer.readUInt16LE(localAt + 28);
    inside(dataAt, compressed);
    const raw = buffer.subarray(dataAt, dataAt + compressed);
    let data;
    if (method === 0) data = Buffer.from(raw);
    else if (method === 8) data = inflateRawSync(raw, { maxOutputLength: size + 1 });
    else throw new Error(`the ZIP entry ${name} uses a compression this reader does not know (${method})`);
    if (data.length !== size || crc32(data) !== crc) throw new Error(`the ZIP entry ${name} is damaged`);
    files.set(name, data);
  }
  return files;
}

// --- The pack -------------------------------------------------------------------

const README = `SELLAT TRACE — PAQUETE DE PRUEBAS / EVIDENCE PACK

ES
Este paquete contiene un registro de Sellat Trace (trace.json) y los archivos
exactos de los que su agente calculó cada huella (evidence/files/, cada uno
nombrado por su propia huella SHA-256; evidence/index.json dice de qué paso es
cada uno). Compruébalo sin Sellat:

  npx -y sellat-verify trace este-archivo.zip --fetch

Comprueba que la cadena está íntegra y firmada, su fecha de anclaje, y que cada
archivo corresponde a la huella que el paso registró. No comprueba que lo que
el agente concluyó sea cierto.

EN
This pack holds a Sellat Trace record (trace.json) and the exact files its
agent computed each hash from (evidence/files/, each named by its own SHA-256;
evidence/index.json says which step each belongs to). Check it without Sellat:

  npx -y sellat-verify trace this-file.zip --fetch

It checks that the chain is intact and signed, its anchoring date, and that
every file is the one whose hash the step recorded. It does not check that what
the agent concluded is true.
`;

/**
 * One ZIP: `trace.json` (a `sellat-trace-export/1` text), `evidence/index.json`,
 * `evidence/files/<sha256>` for every kept file, `receipts.jsonl` when given,
 * and a LEEME. Files the index names but the folder lost are left out (the
 * check says so).
 */
export function packEvidence({ traceJson, index, read, receipts = null }) {
  const files = [
    { name: 'LEEME.txt', data: Buffer.from(README, 'utf8') },
    { name: 'trace.json', data: Buffer.from(traceJson, 'utf8') },
    { name: 'evidence/index.json', data: Buffer.from(JSON.stringify(index, null, 2) + '\n', 'utf8') },
  ];
  const seen = new Set();
  for (const item of index.items) {
    if (seen.has(item.sha256)) continue;
    seen.add(item.sha256);
    const bytes = read(item.sha256);
    if (bytes !== null) files.push({ name: `evidence/files/${item.sha256}`, data: bytes });
  }
  if (receipts) files.push({ name: 'receipts.jsonl', data: Buffer.from(receipts, 'utf8') });
  return writeZip(files);
}

/**
 * A pack read back: `{ traceText, index, read, receipts }`. Throws when the ZIP
 * is not a pack (no trace.json, no readable index).
 */
const PACK_NAMES = new Set(['LEEME.txt', 'trace.json', 'evidence/index.json', 'receipts.jsonl', 'evidence/', 'evidence/files/']);
const isPackName = (name) => PACK_NAMES.has(name) || /^evidence\/files\/[0-9a-f]{64}$/.test(name);

export function openPack(buffer) {
  const files = readZip(buffer, { allow: isPackName });
  const trace = files.get('trace.json');
  if (!trace) throw new Error('this ZIP has no trace.json: it is not a Sellat Trace evidence pack');
  const indexBytes = files.get('evidence/index.json');
  let index = { format: EVIDENCE_FORMAT, trace_id: null, items: [] };
  if (indexBytes) {
    try {
      index = JSON.parse(indexBytes.toString('utf8'));
    } catch {
      throw new Error('the pack\'s evidence/index.json cannot be read');
    }
    if (!isIndex(index)) throw new Error('the pack\'s evidence/index.json is not sellat-trace-evidence/1');
  }
  return {
    traceText: trace.toString('utf8'),
    index,
    read: (hash) => (SHA256.test(String(hash)) ? files.get(`evidence/files/${hash}`) ?? null : null),
    receipts: files.get('receipts.jsonl')?.toString('utf8') ?? null,
  };
}

/** Whether a file starts like a ZIP. */
export function looksLikeZip(bytes) {
  return bytes.length >= 4 && bytes.readUInt32LE(0) === 0x04034b50;
}
