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
    signingSince: null,
    keys: [],
  },
  'https://staging.sellat.app': {
    signingSince: null,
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
const recorderOf = (record) => (isObject(record) && typeof record.recording_component === 'string' ? record.recording_component.replace(/\/+$/, '') : null);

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
  const keys = document.keys.map((key) => {
    if (!isObject(key) || key.kty !== 'EC' || key.crv !== 'P-256' || typeof key.x !== 'string' || typeof key.y !== 'string') {
      throw new Error('a key in the document is not an EC P-256 public key');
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
  return { recorder: document.issuer.replace(/\/+$/, ''), signingSince: typeof document.signing_since === 'string' ? document.signing_since : null, keys };
}

/**
 * What `verifyEntries` and `checkReceipts` ask for, over the pinned recorders
 * and any `extra` ones (`readKeysDocument`). An extra recorder replaces the
 * pinned entry of the same address: whoever passes a key document says whom
 * they trust for it.
 */
export function trustedKeys(extra = []) {
  const recorders = { ...TRACE_RECORDERS };
  for (const one of extra) recorders[one.recorder] = { signingSince: one.signingSince, keys: one.keys };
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
  };
}
