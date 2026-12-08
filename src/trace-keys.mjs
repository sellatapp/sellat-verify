/**
 * The public keys Sellat signs trace records with, pinned here so a signature
 * can be checked without asking Sellat for anything.
 *
 * A key speaks for one recorder: it is listed under the address that
 * recorder writes in every record (`recording_component`), and is never
 * accepted for a record that names another. The same list is published by
 * each deployment at `/.well-known/sellat-trace-keys.json`; this copy is the
 * one this verifier trusts, because it does not come from the server whose
 * trace is being checked.
 *
 * `signingSince`: from that instant on, every new trace of that recorder is
 * signed, and one that is not does not verify. Null: signing has not started
 * there, and an unsigned trace is what it has always been.
 *
 * A key is never removed (its records must stay verifiable). `retiredAt`: a
 * newer key took over. `compromisedAfter`: the key leaked; a record anchored
 * later must not be trusted on its word (`sellat-verify trace` says so).
 *
 * This file is identical in sellat-cli and sellat-verify, and holds the keys
 * of sellat-app's `src/data/traceKeys.ts`. Zero dependencies.
 */

import { jwkThumbprint } from './trace.mjs';

export const TRACE_RECORDERS = {
  'https://sellat.app': {
    // The first record it signed (trace 75c9c72c-f3c0-4d57-a341-83da2e532c8b): from then on, every new trace is signed.
    signingSince: '2026-12-08T11:02:17.670Z',
    keys: [
      {
        // Scaleway Key Manager, HSM, EC_P256_SHA256 — created 2026-12-08.
        kid: 'crzqJ8Vv2-jLxzBjLATKScxndb9p2i5koeWECIaP2MI',
        jwk: { kty: 'EC', crv: 'P-256', x: '_Xm7BR9d9kUi-uDlUfXZZxgoFkPIsztGbPy278K8Q-4', y: 'QGOp4sU6t_XY71EB1yw11GE3ltlzwoLT2wRsFDCNgAY' },
        notBefore: '2026-12-08T09:21:30.000Z',
      },
    ],
  },
  'https://staging.sellat.app': {
    // Sellat's own trial deployment: its traces are trials, and a verdict says so.
    test: true,
    signingSince: '2026-12-04T12:12:37.593Z',
    keys: [
      {
        // Scaleway Key Manager, HSM, EC_P256_SHA256 — created 2026-12-04.
        kid: 'y4KXCPqQFR4is1UHWvdkPq0-0c7aiTqMiI1h8bQpK2o',
        jwk: { kty: 'EC', crv: 'P-256', x: 'KtLdjGhdXEh6N6umJn953gr-hmLA47wQ9eF6QfUt33c', y: '6qBVqM4Ykh1O2_O-XH_d3Xwc4hmjvWKnCeHOn8BQI0g' },
        notBefore: '2026-12-04T12:03:39.000Z',
      },
    ],
  },
};

const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

/** An address as a recorder is listed here: at most one trailing slash taken off, and nothing else touched. */
const withoutSlash = (address) => (address.endsWith('/') ? address.slice(0, -1) : address);

/**
 * The recorder a record names, exactly as written. No folding of case, ports
 * or spaces: an address that is not character for character a listed one is
 * another recorder, and an unknown one.
 */
export const recorderOf = (record) =>
  isObject(record) && typeof record.recording_component === 'string' && record.recording_component.length <= 300
    ? withoutSlash(record.recording_component)
    : null;

/** What a recorder's address may look like in a key document: `https://host` or `https://host:port`. */
const ADDRESS = /^https:\/\/[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:\d{1,5})?$/;
const isDate = (value) => typeof value === 'string' && !Number.isNaN(Date.parse(value));

/**
 * Reads a key document — what `/.well-known/sellat-trace-keys.json` serves —
 * as one recorder's entry: `{ recorder, signingSince, keys }`. For a
 * deployment this verifier does not pin (a staging server, a test). Every key
 * must be a P-256 key named by its own thumbprint; anything else throws.
 */
export function readKeysDocument(raw) {
  const document = typeof raw === 'string' ? JSON.parse(raw) : raw;
  if (!isObject(document) || typeof document.issuer !== 'string' || !Array.isArray(document.keys)) {
    throw new Error('not a key document: it needs "issuer" and "keys"');
  }
  const recorder = document.issuer.length <= 300 ? withoutSlash(document.issuer) : '';
  if (!ADDRESS.test(recorder)) throw new Error('its "issuer" is not an address such as https://host');
  // The keys of a recorder this file already lists come from this file, never from one handed in:
  // a document saying «I am sellat.app» would otherwise sign as Sellat.
  if (Object.hasOwn(TRACE_RECORDERS, recorder)) {
    throw new Error(`the keys of ${recorder} are carried by this verifier and are not taken from a file: update it instead`);
  }
  for (const name of ['signing_since']) {
    if (document[name] !== undefined && document[name] !== null && !isDate(document[name])) throw new Error(`its "${name}" is not a date`);
  }
  const keys = document.keys.map((key) => {
    if (!isObject(key) || key.kty !== 'EC' || key.crv !== 'P-256' || typeof key.x !== 'string' || typeof key.y !== 'string') {
      throw new Error('a key in the document is not an EC P-256 public key');
    }
    // A public key has no `d`. A document that carries one has published a private key.
    if ('d' in key) throw new Error('a key in the document carries a private part ("d"): it must never be published, and is not trusted');
    for (const name of ['not_before', 'retired_at', 'compromised_after']) {
      if (key[name] !== undefined && key[name] !== null && !isDate(key[name])) throw new Error(`a key's "${name}" is not a date`);
    }
    const jwk = { kty: 'EC', crv: 'P-256', x: key.x, y: key.y };
    if (jwkThumbprint(jwk) !== key.kid) throw new Error(`key ${String(key.kid).slice(0, 60)} is not named by its own thumbprint`);
    return {
      kid: key.kid,
      jwk,
      notBefore: typeof key.not_before === 'string' ? key.not_before : null,
      ...(typeof key.retired_at === 'string' ? { retiredAt: key.retired_at } : {}),
      ...(typeof key.compromised_after === 'string' ? { compromisedAfter: key.compromised_after } : {}),
    };
  });
  return { recorder, signingSince: typeof document.signing_since === 'string' ? document.signing_since : null, keys, fromFile: true };
}

/**
 * What `verifyEntries` and `checkReceipts` ask for, over the pinned recorders
 * and any `extra` ones (`readKeysDocument`, which refuses a pinned address:
 * a file never speaks for a recorder this verifier already knows).
 */
export function trustedKeys(extra = []) {
  const recorders = { ...TRACE_RECORDERS };
  for (const one of extra) {
    if (!Object.hasOwn(TRACE_RECORDERS, one.recorder)) recorders[one.recorder] = { signingSince: one.signingSince, keys: one.keys, fromFile: true };
  }
  const entryOf = (record) => {
    const recorder = recorderOf(record);
    return recorder !== null && Object.hasOwn(recorders, recorder) ? recorders[recorder] : null;
  };
  const find = (kid, record) => entryOf(record)?.keys.find((key) => key.kid === kid) ?? null;
  return {
    keyOf: (kid, record) => find(kid, record)?.jwk ?? null,
    /** The whole entry of a key: its dates, for what a date must be compared with. */
    describe: find,
    signingSince: (record) => entryOf(record)?.signingSince ?? null,
    /** Whether any recorder known here signs its records: from then on an unsigned chain of an unknown recorder is not a full answer. */
    signingLive: Object.values(recorders).some((entry) => Boolean(entry.signingSince)),
    /**
     * What is known of the recorder a record names: `known` (listed here or
     * given in a key document), `fromFile` (only on the word of a file),
     * `test` (a deployment for trials, not the service), since when it signs.
     */
    recorder: (record) => {
      const entry = entryOf(record);
      return {
        name: recorderOf(record),
        known: entry !== null,
        fromFile: entry?.fromFile === true,
        test: entry?.test === true,
        signingSince: entry?.signingSince ?? null,
      };
    },
  };
}
