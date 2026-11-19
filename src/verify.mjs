import { createHash } from 'node:crypto';
import { anchorPayload, computeLeaf, verifyPath } from './merkle.mjs';

/**
 * sellat-proof/2 verification, in two independent halves:
 *
 *   1. verifyProofOffline() — pure math, no network, no SELLAT:
 *      file hash → leaf → Merkle path → root → expected on-chain payload.
 *   2. checkAnchorOnChain() — asks any JSON-RPC node whether the anchoring
 *      transaction really carries that payload.
 *
 * If both halves pass, the file provably existed no later than the anchor's
 * block timestamp — and nothing in that conclusion depends on trusting
 * SELLAT, this package's author, or any database. That time is the one
 * checkAnchorOnChain() returns, read from the block itself: the proof's own
 * `block_timestamp` is only a claim, and a proof whose claim differs fails.
 * The offline half proves no date at all.
 */

const HEX_64 = /^[0-9a-f]{64}$/;

/**
 * Default public JSON-RPC endpoints per EVM chain id, tried in order. Any
 * node works: public nodes refuse or time out now and then, so the on-chain
 * check moves to the next one instead of reporting a failed verification.
 * Pass your own `rpcUrl` (CLI `--rpc=`) to trust no default at all.
 */
export const DEFAULT_RPCS = {
  1: ['https://ethereum-rpc.publicnode.com', 'https://eth.drpc.org', 'https://1rpc.io/eth'],
  137: [
    'https://polygon-bor-rpc.publicnode.com',
    'https://polygon.drpc.org',
    'https://1rpc.io/matic',
    'https://polygon.gateway.tenderly.co',
  ],
  80002: ['https://polygon-amoy-bor-rpc.publicnode.com', 'https://polygon-amoy.drpc.org'],
};

/** The first default endpoint per chain id. Kept for callers of 0.2. */
export const DEFAULT_RPC = Object.fromEntries(
  Object.entries(DEFAULT_RPCS).map(([chainId, urls]) => [chainId, urls[0]]),
);

/** How long one JSON-RPC request may take before the node counts as unreachable. */
export const DEFAULT_RPC_TIMEOUT_MS = 15_000;

export function sha256HexFromBytes(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

/**
 * Verify everything that can be verified without a network.
 *
 * @param {object} proof - parsed proof.json
 * @param {string} [fileHashHex] - SHA-256 of the file being verified; omit to
 *   validate only the artifact's internal consistency.
 * @returns {{ ok: boolean, checks: Array<{ name: string, ok: boolean, detail: string }> }}
 */
export function verifyProofOffline(proof, fileHashHex) {
  const checks = [];
  const add = (name, ok, detail) => checks.push({ name, ok, detail });

  add('schema', proof?.schema === 'sellat-proof/2', `schema is "${proof?.schema}"`);

  const contentHash = proof?.content?.hash ?? '';
  add(
    'content hash format',
    proof?.content?.algorithm === 'SHA-256' && HEX_64.test(contentHash),
    `${proof?.content?.algorithm} ${contentHash.slice(0, 16)}…`
  );

  if (fileHashHex !== undefined) {
    add(
      'file matches proof',
      fileHashHex === contentHash,
      fileHashHex === contentHash
        ? 'SHA-256 of the file equals content.hash'
        : `file is ${fileHashHex.slice(0, 16)}…, proof says ${contentHash.slice(0, 16)}…`
    );
  }

  let leaf = '';
  try {
    leaf = computeLeaf(proof?.proof_id ?? '', contentHash);
  } catch {
    /* leaf stays empty and the check below fails */
  }
  add(
    'leaf recomputation',
    leaf !== '' && leaf === proof?.leaf?.value,
    leaf === proof?.leaf?.value ? 'leaf formula reproduces leaf.value' : 'leaf.value does not match the formula'
  );

  const root = proof?.merkle?.root ?? '';
  const pathOk =
    leaf !== '' && Array.isArray(proof?.merkle?.path) && verifyPath(leaf, proof.merkle.path, root);
  add(
    'merkle path',
    pathOk,
    pathOk ? `path folds to root ${root.slice(0, 16)}…` : 'path does not fold to merkle.root'
  );

  const anchors = Array.isArray(proof?.anchors) ? proof.anchors : [];
  add('has anchors', anchors.length > 0, `${anchors.length} anchor(s)`);

  let expectedPayload = '';
  try {
    expectedPayload = anchorPayload(root);
  } catch {
    /* covered by the merkle path check */
  }
  for (const [i, anchor] of anchors.entries()) {
    add(
      `anchor[${i}] payload`,
      expectedPayload !== '' && anchor?.payload === expectedPayload,
      anchor?.payload === expectedPayload
        ? `payload commits to the root (${anchor?.network ?? anchor?.chain_id})`
        : `payload "${anchor?.payload}" ≠ expected "${expectedPayload}"`
    );
  }

  return { ok: checks.every((c) => c.ok), checks };
}

function hexToUtf8(hex) {
  return Buffer.from(hex.startsWith('0x') ? hex.slice(2) : hex, 'hex').toString('utf8');
}

/** A node that could not give an answer: refused, timed out, sent no JSON, or lacks the data. */
class NodeUnavailable extends Error {}

/**
 * Ask JSON-RPC nodes for the anchoring transaction and compare what the
 * chain says with what the proof claims. Works with any node for the right
 * chain — pass your own rpcUrl to avoid trusting the defaults.
 *
 * Without `rpcUrl` the default nodes of the anchor's chain are tried in
 * order. A node that cannot answer (HTTP error, timeout, JSON-RPC error,
 * missing block) never fails the check: the next node is asked. Only an
 * answer about the chain itself decides it.
 *
 * On success `blockTimestamp` is the anchoring block's time as the chain
 * states it (ISO-8601 UTC): the only time a verifier may present as proven,
 * and `rpcUrl` is the node that said so.
 *
 * When no node could answer, the result is `{ ok: false, unreachable: true }`:
 * nothing was proven either way. That is not a failed verification, and a
 * caller must not present it as one.
 *
 * @param {object} anchor - one entry of proof.anchors
 * @param {{ rpcUrl?: string, rpcUrls?: string[], fetchImpl?: typeof fetch, timeoutMs?: number }} [options]
 */
export async function checkAnchorOnChain(anchor, options = {}) {
  const urls = options.rpcUrls ?? (options.rpcUrl ? [options.rpcUrl] : DEFAULT_RPCS[anchor?.chain_id]);
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_RPC_TIMEOUT_MS;

  if (!urls?.length) {
    return { ok: false, unreachable: true, detail: `no RPC endpoint known for chain_id ${anchor?.chain_id}; pass --rpc` };
  }

  const unavailable = [];
  let notFound = null;
  for (const rpcUrl of urls) {
    try {
      const result = await checkWithNode(anchor, rpcUrl, fetchImpl, timeoutMs);
      // One node that does not know the transaction may be behind or
      // pruned: ask the others before concluding that it does not exist.
      if (result.notFound) {
        notFound = result;
        continue;
      }
      return { ...result, rpcUrl };
    } catch (error) {
      if (!(error instanceof NodeUnavailable)) throw error;
      unavailable.push(`${hostOf(rpcUrl)}: ${error.message}`);
    }
  }

  if (notFound) {
    const { notFound: _flag, ...result } = notFound;
    return result;
  }
  return {
    ok: false,
    unreachable: true,
    detail: `could not read the chain: ${unavailable.join('; ')}`,
  };
}

function hostOf(url) {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

/** The on-chain check against one node. Throws NodeUnavailable when the node cannot answer. */
async function checkWithNode(anchor, rpcUrl, fetchImpl, timeoutMs) {
  const call = async (method, params) => {
    let response;
    try {
      response = await fetchImpl(rpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (error) {
      const timedOut = error?.name === 'TimeoutError' || error?.name === 'AbortError';
      throw new NodeUnavailable(timedOut ? `no answer in ${timeoutMs / 1000} s` : String(error?.message ?? error));
    }
    if (!response.ok) {
      throw new NodeUnavailable(`HTTP ${response.status}`);
    }
    let body;
    try {
      body = await response.json();
    } catch {
      throw new NodeUnavailable('the answer is not JSON');
    }
    // A JSON-RPC error is the node's problem (rate limit, method disabled,
    // pruned history), never an answer about the chain.
    if (body?.error) {
      throw new NodeUnavailable(`JSON-RPC error ${body.error.code ?? ''} ${body.error.message ?? ''}`.trim());
    }
    return body?.result ?? null;
  };

  let tx = await call('eth_getTransactionByHash', [anchor.tx_hash]);
  let block = null;

  // Many public nodes keep every block but index transactions by hash only
  // for recent ones, so an anchor a few weeks old comes back as null. The
  // proof names its block: read that block and look for the transaction in it.
  if (!tx && anchor.block_number != null) {
    const named = await call('eth_getBlockByNumber', ['0x' + Number(anchor.block_number).toString(16), true]);
    if (!named) {
      throw new NodeUnavailable(`does not serve block ${anchor.block_number}`);
    }
    const wanted = String(anchor.tx_hash).toLowerCase();
    const found = (named.transactions ?? []).find(
      (candidate) => typeof candidate === 'object' && String(candidate.hash).toLowerCase() === wanted,
    );
    if (found) {
      tx = { ...found, blockNumber: found.blockNumber ?? named.number };
      block = named;
    }
  }

  if (!tx) {
    return {
      ok: false,
      notFound: true,
      detail: `transaction ${anchor.tx_hash} not found on chain ${anchor.chain_id}`,
    };
  }

  const onChainPayload = hexToUtf8(tx.input ?? tx.data ?? '0x');
  if (onChainPayload !== anchor.payload) {
    return { ok: false, detail: `on-chain payload "${onChainPayload}" ≠ proof payload "${anchor.payload}"` };
  }

  const blockNumber = tx.blockNumber ? parseInt(tx.blockNumber, 16) : null;
  if (blockNumber === null) {
    return { ok: false, detail: 'transaction exists but is not yet included in a block' };
  }
  if (anchor.block_number != null && blockNumber !== anchor.block_number) {
    return { ok: false, detail: `chain says block ${blockNumber}, proof says ${anchor.block_number}` };
  }

  // The time comes from the block, never from the proof: a proof.json is
  // plain text, and its block_timestamp can say anything.
  if (!block) {
    block = await call('eth_getBlockByNumber', ['0x' + blockNumber.toString(16), false]);
  }
  const seconds = block?.timestamp != null ? parseInt(block.timestamp, 16) : NaN;
  if (!Number.isFinite(seconds)) {
    throw new NodeUnavailable(`could not read the time of block ${blockNumber}`);
  }
  const blockTimestamp = new Date(seconds * 1000).toISOString();
  if (anchor.block_timestamp != null && Date.parse(anchor.block_timestamp) !== seconds * 1000) {
    return { ok: false, detail: `block ${blockNumber} is from ${blockTimestamp}, proof says ${anchor.block_timestamp}` };
  }

  return {
    ok: true,
    detail: `chain ${anchor.chain_id} confirms payload in block ${blockNumber} of ${blockTimestamp} (from ${tx.from})`,
    blockNumber,
    blockTimestamp,
    from: tx.from,
  };
}
