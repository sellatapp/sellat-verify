# sellat-verify

[![tests](https://github.com/skanthemore/sellat-verify/actions/workflows/tests.yml/badge.svg)](https://github.com/skanthemore/sellat-verify/actions/workflows/tests.yml)

**Don't trust SELLAT. Verify.**

`sellat-verify` is a standalone, **zero-dependency** verifier for
[SELLAT](https://sellat.app) proof-of-existence artifacts
(`sellat-proof/2`). Given a file and its `proof.json`, it proves — using only
math and the public blockchain — that the exact bytes of that file existed no
later than a specific moment in time.

No SELLAT server, database or goodwill is involved in verification. If
sellat.app disappeared tomorrow, every proof it ever issued would still
verify. That is the point.

## Try it now — on a real proof

This repository ships a real example: a file whose proof was anchored on
**Polygon mainnet** in transaction
[`0xdeb68fad…`](https://polygonscan.com/tx/0xdeb68fad7312db74275cbcc72533f3a60899aea2f35da660c15e5867b9f41903).

```console
$ git clone https://github.com/skanthemore/sellat-verify && cd sellat-verify
$ node bin/sellat-verify.mjs example/example.txt example/example.proof.json

 ✓ schema                 schema is "sellat-proof/2"
 ✓ content hash format    SHA-256 2ad295bdf52f661a…
 ✓ file matches proof     SHA-256 of the file equals content.hash
 ✓ leaf recomputation     leaf formula reproduces leaf.value
 ✓ merkle path            path folds to root 3c6e1005a0cb2699…
 ✓ has anchors            1 anchor(s)
 ✓ anchor[0] payload      payload commits to the root (Polygon Mainnet)

 ✓ anchor[0] on-chain     chain 137 confirms payload in block 91797318 (from 0x33167f8e…)

VERIFIED — this exact file existed no later than 2026-08-10T22:30:04.000Z.
```

Change a single byte of `example.txt` and verification fails.

### Too much code? Verify it by hand

This example's batch has a single leaf, so you can check it with nothing but
`sha256sum` and a block explorer:

```console
# 1. Hash the file
$ sha256sum example/example.txt
2ad295bdf52f661acda66158a7b20fc7c982e190b2645117ea6a77583703e291

# 2. Compute the leaf (single-leaf batch ⇒ the leaf IS the Merkle root)
$ printf '%s' 'sellat-leaf:v2:d268831c-4c70-4226-97d9-bf1cd703d365:2ad295bdf52f661acda66158a7b20fc7c982e190b2645117ea6a77583703e291' | sha256sum
3c6e1005a0cb26993e3b445e5c755d75bc89ab60012cf8670cdd9c279b78b05c
```

3. Open the [transaction on Polygonscan](https://polygonscan.com/tx/0xdeb68fad7312db74275cbcc72533f3a60899aea2f35da660c15e5867b9f41903),
view its input data as UTF-8, and read:

```
sellat:v2:3c6e1005a0cb26993e3b445e5c755d75bc89ab60012cf8670cdd9c279b78b05c
```

That root sits in Polygon block **91797318**, timestamped
**2026-08-10 22:30:04 UTC**. Nobody — including SELLAT — can rewrite that.

## Usage

```console
$ sellat-verify <file> <proof.json>              # offline checks + on-chain check
$ sellat-verify <file> <proof.json> --offline    # math only, no network, no date
$ sellat-verify <file> <proof.json> --rpc=<url>  # use your own JSON-RPC node
```

| Exit code | Meaning |
| --- | --- |
| `0` | Verified (or, with `--offline`, consistent: no date proven) |
| `1` | Verification failed: the file, the proof or the chain disagree |
| `2` | Wrong usage |
| `3` | Not verified: no node could be reached to read the chain. The file and the proof's math were checked; no date is proven. Retry, or pass `--rpc=` |

Only the on-chain check proves a date, the block's time as the chain states
it; `--offline` says so and states none.

By default the on-chain check asks a short list of public RPC nodes per chain
(`DEFAULT_RPCS`), one after another until one answers. Public nodes refuse,
rate-limit or time out now and then; since 0.3.0 that moves the check to the
next node, and when none answers the result is exit code `3`, never
`VERIFICATION FAILED`. The line of a confirmed anchor names the node that
confirmed it. Pass `--rpc=` to ask only a node you control, so the
verification trusts nothing chosen by anyone else.

As a library:

```js
import { verifyProofOffline, checkAnchorOnChain } from 'sellat-verify';
```

The proven time is `checkAnchorOnChain(...).blockTimestamp`, read from the
anchoring block. Never present the proof's own `block_timestamp` as proven:
a `proof.json` is plain text, and since 0.2.0 a proof whose
`block_timestamp` differs from the block's time fails the on-chain check.
`verifyProofOffline` proves no date at all.

`checkAnchorOnChain(anchor, { rpcUrl })` asks only that node; `{ rpcUrls }`
gives your own list; with neither it uses `DEFAULT_RPCS[anchor.chain_id]`.
A result with `unreachable: true` means no node could answer: nothing was
proven either way, and it must not be shown as a failed verification.

### A Sellat Trace: a chain of records

A trace is a job recorded step by step, where each record carries the SHA-256
of the one before it, in the format of the IETF Internet-Draft
[Agent Audit Trail](https://datatracker.ietf.org/doc/draft-sharif-agent-audit-trail/)
(-09), and a close record commits to all of them. Each record has its own
proof.

Three things are checked: the **chain**, the recorder's **signature** on
each record, and the **date** each record was anchored at.

```console
$ sellat-verify trace trace.json --fetch          # the chain, the signatures, then every visible record's date
$ sellat-verify trace trace.json --fetch --receipts=receipts.jsonl   # and the records the agent was handed
$ sellat-verify trace trace.json --fetch --last   # only the record the chain ends at (faster)
$ sellat-verify trace trace.json --proofs=./proofs
$ sellat-verify trace trace.jsonl --offline       # the chain and the signatures, no date
$ sellat-verify trace report-q3.zip --fetch       # a pack: the trace, the files behind its hashes, its receipts
$ sellat-verify trace trace.json --evidence=./evidence-folder --fetch
```

**Evidence.** A step's hashes (`response_hash`, `output_hash`, …) are only
worth something next to the bytes they were computed from. A pack made by
`sellat trace pack` is a ZIP of `trace.json`, those files
(`evidence/files/<sha256>`, with `evidence/index.json` saying which step and
field each one backs) and the receipts the agent was handed; `--evidence=<dir>`
reads the same folder without the ZIP. Every file must hash to its name and
be the one its step recorded in that field, or the verification fails; the
verdict says how many of the trace's content hashes have their file and
which do not. It shows which exact bytes a hash is of — not that a tool
really answered them, nor that the agent was right.

**Signatures.** Sellat signs every record of a trace when it arrives: each
carries `sig_alg` (`ES256`), `signer_kid` (the RFC 7638 thumbprint of the
key) and `signature` — ECDSA P-256 over the record's canonical bytes without
the signature itself, as the draft's §6.2 writes it — and the next record
chains to it, signature included. Each signature is checked against the
public keys this package carries ([`src/trace-keys.mjs`](src/trace-keys.mjs)),
so nothing is asked of Sellat; a key speaks only for the recorder a record
names (`recording_component`, compared character for character). A
signature that fails is a failed verification.

The first record decides, both ways: signed, every record is signed, by the
same recorder; unsigned, none is. A trace is never part signed — one genuine
signed record among forged ones would otherwise lend them its recorder's
name. A signature is one value (`s` in the lower half of the order), with
nothing beside it.

A signature made with a key this package does not carry is said, and is not
«verified». For a recorder this package does not know, pass its key document
with `--keys=<file>` (what it serves at
`/.well-known/sellat-trace-keys.json`); the verdict then says that the keys
came from that file, and they are worth what the file's source is worth. A
file is never taken for sellat.app or another recorder this package already
carries: update the package instead. A record its owner hid shows only its
hash, so its signature cannot be checked here; that hash covers it.

**An unsigned trace** verifies as a chain, and only its dates show a
rewrite, which is why every visible record is dated and compared with the
time it states. Once its recorder signs (`signing_since`), an unsigned trace
that states a later time is refused, and one that states an earlier time is
«from before» only as far as its dates bear it out — offline, that is not a
full answer. And once any recorder known to this package signs, an unsigned
trace of an unknown recorder is not a full answer either: anyone can write
such a chain.

**Receipts.** The answer to every step is the signed record itself. Whoever
kept them (`sellat trace receipts` prints where the CLI keeps them) can pass
them with `--receipts=<file>`, one record per line: each must be the record
at its place in the trace shown — a hidden one included, by its hash. A
trace rewritten after the fact, even by the recorder with its own key,
contradicts them and fails. A signature shows who wrote a record; a receipt
is what shows it was not written again later.

`trace.json` is what a shared link downloads, or what `sellat trace show
--out trace.json` saves. Every hash is recomputed here over RFC 8785 bytes.
`--fetch` only downloads the proofs
(`https://sellat.app/api/v2/proof/<id>.json`); each is believed because it
matches its record and the chain, not because of where it came from, and
every anchor of a proof is read: one the chain denies fails the record.
With `--rpc=<url>` the node is asked which chain it serves: anchors on
another chain are skipped and said, and a node that does not say is taken
at its word, which the output says too.

**What the date covers.** The date is the anchoring block's time of one
record's own proof, read from the chain, and it reaches exactly as far as the
chain binds:

- a **closed** trace: the close record commits to every record's hash, so
  every record existed no later than its date — hidden ones included;
- an **open** trace: the last visible record, back to the last hidden record
  before it and no further. A record its owner hid is its position and its
  hash; what it follows cannot be checked until the trace is closed, and a
  hidden record at the very end is tied to nothing.

Each dated record's stated time (RFC 3339, with its offset) is compared
with its block's: a record that claims a time more than five minutes after
its own anchor fails; one anchored more than fifteen minutes after the time
it states makes the verdict `INTACT, ANCHORED LATE`. Only a mainnet date
(Polygon, Ethereum) counts.

| Exit code | Meaning |
| --- | --- |
| `0` | Verified: chain intact and closed, every signature and receipt good, every record dated on a mainnet and anchored within minutes of the time it states (or, with `--offline`, consistent) |
| `1` | Verification failed: the chain, a signature, a receipt, a record and its proof, or a proof and the chain disagree; or the file is not a trace |
| `2` | Wrong usage, an unknown option included, or the file cannot be opened |
| `3` | Not verified: no node could be reached to read the date |
| `4` | Intact, but not a full answer: the trace is not closed; a signature or a receipt could not be checked (a key this package does not carry, a receipts file with none in it); it is unsigned and its recorder is unknown, or it claims to predate its recorder's signatures and no date was read; a record's proof is missing; a date is on a test network; or a record was anchored long after the time it states |

What it does not show: that what the records say is true, or that the agent
recorded everything it did. It shows what was recorded, in that order, and
when each record existed at the latest: a version rewritten later carries
later dates.

### Verify in CI

This repository is also a composite GitHub Action, so a pipeline can prove
its own artifacts verify before shipping them:

```yaml
- uses: skanthemore/sellat-verify@main
  with:
    file: release/build.tar.gz
    proof: release/build.proof.json
    # offline: 'true'        # math only, skip the on-chain check
    # rpc: https://…         # or pin the check to a node you control
```

The job fails if the proof does not verify, and also (exit code `3`) when no
node could be reached to read the chain: a pipeline should not ship on an
unproven date. Pin `rpc:` to a node you control to make that rarer. Pair it with
[`sellat-cli`](https://github.com/skanthemore/sellat-cli) to stamp the
artifact in the same pipeline.

## How verification works

1. `SHA-256(file)` must equal `content.hash`;
2. the leaf is recomputed as `SHA-256('sellat-leaf:v2:' + proof_id + ':' + content.hash)`;
3. the Merkle path folds the leaf back to `merkle.root`;
4. every anchor's payload must be exactly `sellat:v2:<merkle.root>`;
5. the anchoring transaction is fetched from the chain and must carry that
   payload in its input data.

Steps 1–4 are pure computation. Step 5 works against any node or explorer.
The full format is specified in [SPEC.md](SPEC.md) and is frozen: issued
proofs verify forever; format changes require a new schema version.

## Trust layers

Artifacts can carry more than one independent layer over the same Merkle
root: EVM anchors (`anchors[]`, e.g. Polygon in minutes) and optional
`attestations[]` — currently **Bitcoin via OpenTimestamps**, a standard
`.ots` file you can verify with OTS tooling, at no cost. Layers verify
separately; none depends on SELLAT or on each other. See SPEC.md §7.

## What a proof does and does not claim

A sellat-proof/2 artifact proves **existence and integrity at a point in
time**: these exact bytes existed no later than the anchor's block timestamp.
It deliberately does **not** claim authorship, ownership, or that the
content is true or authentic. In a world where anything can be fabricated
*now*, the only unforgeable thing is the past — that is exactly what this
verifies, and nothing more.

## Getting a proof

Proofs come from the [SELLAT API v2](https://sellat.app/en/developers/docs)
(or the web app). From your own systems — only the SHA-256 leaves your machine:

```console
$ curl https://sellat.app/api/v2/proofs \
    -H "Authorization: Bearer $SELLAT_API_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"hash\":\"$(sha256sum build.tar.gz | cut -d' ' -f1)\",\"name\":\"build.tar.gz\"}"

# once anchored (a few minutes), the portable proof is public — no key needed
$ curl -o build.proof.json https://sellat.app/api/v2/proof/<id>.json
$ sellat-verify build.tar.gz build.proof.json
```

- API reference: <https://sellat.app/en/developers/docs>
- OpenAPI 3.1: <https://sellat.app/developers/openapi.json> — import it into
  Postman, Insomnia or an SDK generator.

## About

Built by [SELLAT](https://sellat.app) — proof of existence for one file or a
million, on the same engine. Every proof, created on the web or through the
API, has its `proof.json`; this verifier and the format specification are the
stable, public reference.

MIT licensed. Issues and PRs welcome.
