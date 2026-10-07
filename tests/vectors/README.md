# gaia test vectors

Shared test vectors for the gaia card / attestation / bundle formats. **Data, not code**: any implementation (the anchor, the
public `gaia-deck` client, a third one) can consume them. They pin the spec in `docs/GAIA.md` section 13 and this file.

- `manifest.json`: the list of vectors, the fixed clock (`now`), and the expected result of each.
- `docs/*.json`: every signed document, each a `{ "doc": "<canonical JSON text>", "sig": "<armored SSHSIG>" }` object.
- `bundles/*.bundle`: real `git bundle` files (v2), exactly as an anchor would store and serve them.
- `keys/`: the keys that signed everything. **TEST KEYS ONLY**: the private keys are published on purpose so an implementation
  can reproduce every signature byte for byte. Never use them for anything real. `keys/keys.json` lists DIDs and fingerprints.

## The exact formats

**did:key.** `did:key:z` followed by the base58btc (Bitcoin alphabet) encoding of `0xed 0x01` followed by the 32-byte ed25519
public key. Only ed25519 is accepted; anything else is `bad-did`.

**Canonical JSON.** The text that is signed and hashed. Object keys sorted by UTF-16 code unit at every depth, no whitespace
anywhere, arrays in order, numbers as plain integers (no fractions, no exponents), strings escaped exactly as
`JSON.stringify` does (`"`, `\`, control characters; non-ASCII left as is). A document whose `doc` text is not byte-identical to
the canonical form of its own parsed content is refused (`not-canonical`). For the ASCII documents here this equals RFC 8785
(JCS).

**Signature.** An OpenSSH signature (`SSHSIG`, version 1, armored `-----BEGIN SSH SIGNATURE-----`), ed25519, hash `sha512`,
over the UTF-8 bytes of the canonical text. The SSHSIG **namespace** says what the signature is for, and a signature made for one
namespace never verifies for another:

| namespace | signs | signed by |
|---|---|---|
| `deck12-edge/gaia-card@v1` | a card (`type: gaia-card`) | the card's **node** key |
| `deck12-edge/gaia-attestation@v1` | a ref-state attestation (`type: gaia-attestation`) | the **node** key |
| `deck12-edge/gaia-cert@v1` | a certificate (`type: gaia-cert`): `{iss, aud, cap, expMs}` | the issuer: the entity **root** (cap `entity.node`) or an agent's **owner** (cap `entity.agent`) |
| `deck12-edge/gaia-rotation@v1` | the rotation statement `{v:1, type:"gaia-rotation", entity, from, to, seq}` (canonical JSON) | the NEW root (pre-rotation) or each approving maintainer (threshold) |
| `deck12-edge/gaia-vouch@v1` | a vouch `{voucher, subject, expMs}` | the voucher's own key |
| `deck12-edge/gaia-pin@v1` | an owner's pin of a repo | the repo's home entity key |

(`ssh-keygen -Y sign -n deck12-edge/gaia-card@v1 -f keys/alice-node < canonical-text` reproduces `docs/card-user.json`'s `sig`
exactly; ed25519 SSHSIG is deterministic. The test suite checks this.)

**Chain of a signed document.** A card or attestation carries `node: { did, cert }` where `cert` is itself `{doc, sig}`: a
`gaia-cert` whose `iss` is the entity root DID, `aud` the node DID, `cap` `entity.node`, `expMs` in the future, signed by the root
(namespace `...gaia-cert@v1`). The document is signed by the node key. The document's `root` must equal `cert.iss`.

**CID.** `sha256:` plus 64 lowercase hex of the exact bytes: a document's canonical `doc` text (this is what a next version's
`prev` points at) or a bundle file's bytes.

**Documents.** Field-by-field schemas are in `docs/GAIA.md` section 13; the vectors are complete examples of each kind
(`card-user`, `card-org`, `card-project`, `card-agent`, `card-repo`, `attestation-1`, `attestation-2`).

## How to verify (the order is part of the contract, so everyone returns the same code)

**A card** (kind `card`): 1. canonical form (`not-canonical`), 2. `type` is `gaia-card` v1 (`bad-type`), 3. the cert chain
(`bad-cert`, `cert-expired`), 4. the node signature (`bad-signature`), 5. `kind` is one of user, org, project, agent, repo, deck
(`bad-kind`), 5a. the top level holds only the known fields (`unknown-field`; open data belongs in `body`), `name` is `""` for every kind
except repo (`bad-name`), the `doc` text is at most 65536 UTF-8 bytes (`too-large`), 6. `expMs` is in the future (`expired`), at most 90 days after `issuedMs`, and `issuedMs` is not more than 5 minutes
ahead (`bad-times`), 7. `next_root_hash` is a CID (`bad-next-root`), 8. kind rules: org `admins` / project `maintainers` need
`1 <= threshold <= n` did:keys (`bad-threshold`); an agent's `body.owner.cert` must be a `gaia-cert` with cap `entity.agent`
from `body.owner.entity` to `body.did`, unexpired and signed by the owner (`bad-cert`); a repo card body needs `default_branch` and
`lineage` (40 hex), and `repo_id == sha256:` + hex(sha256(`<lineage>\n<entity did>`)) (`malformed`, `bad-lineage`). Signatures are
SSHSIG over **sha512 only** (`card-sshsig-sha256` is a valid OpenSSH signature that is refused: `bad-signature`). When a vector has
`replayAtIssued`, an anchor replaying it publishes each card with its clock at that card's `issuedMs`.

**A card chain** (kind `chain`, oldest first; each card must pass the card rules at `now`): the first card is `seq` 1, `prev`
null, `entity == root` (`bad-seq`, `bad-entity`). Each next card: `seq` greater than the previous is required (`rollback`),
exactly `+1` with `prev` = CID of the previous card's `doc` (`bad-chain`), the same `entity` (`bad-entity`). If `root` changed
there must be a `rotation` object with `from`/`to` equal to the old/new root (`root-changed`), then either
`kind: "prerotation"`: `sha256:` of the new root DID must equal the previous card's `next_root_hash` (`rotation-not-committed`)
and `sig` must be the NEW root's signature over the rotation statement (`bad-rotation`); or, for a **project** only,
`kind: "threshold"`: at least `maintainers.threshold` distinct members of the PREVIOUS card's `maintainers.members` signed the
statement (`threshold-not-met`). A chain's `kind` is fixed by its first card (`bad-kind`). EARLIER links are verified as of their own
`issuedMs` (a link whose card or node certificate has since expired is still valid); only the head must be live at `now`
(`chain-historic-links-expired`). A chain of kind `repo` has an `entityChain` input (the entity's own cards, oldest first; `[]` = none):
each repo card must be signed under the entity's root AT ITS TIME (`unknown-entity`, `stale-root`) and needs no rotation statement of
its own. Any other rotation kind is `bad-rotation`. (An anchor files cards under `(entity, kind, name)`;
for the one vector where that changes the label, `expect.anchorCode` says what an anchor answers.)

**A publication** (kind `publication`: a repo card, an attestation, the home's `entityChain`, optionally the previous attestation
(`prevAttestation`) or the whole earlier history (`history`, oldest first), the bundles by CID, an optional `seen` seq, and the
clock): 0. the entity chain is required and verified (`unknown-entity`; another entity's chain is `bad-entity`), and the repo card
and attestation must be signed under the entity's CURRENT root (`stale-root`), 1. the repo card passes the card rules, 2. the attestation passes steps 1-4 of the card
rules with type `gaia-attestation`, 3. the card is `kind: repo`, same entity/root as the attestation, `body.repo_id` and the card
`name` equal the attestation's `repo_id` (`bad-entity`), 4. `body.visibility == "public"` and `body.publish == true`
(`not-public`), 5. every `refs` key starts `refs/heads/` or `refs/tags/` (`non-public-ref`), 6. `graveyard {digest, count}` is
present (`no-graveyard-digest`), 7. `expMs` is at most 24 h after `issuedMs` (`bad-times`) and in the future (`stale`), 8. `seen`,
if given, is not greater than the attestation's `seq` (`rollback`), and a non-null `prev` is the CID of the supplied previous
attestation, which is an older attestation of the same repo (`bad-chain`); a null `prev` means `seq` 1; with `history`, every link is `seq` 1..n-1 chained by `prev`, each verified as of its own
`issuedMs` under the entity's root of that time (`bad-chain`, `stale-root`), 8a. if any ref of the previous attestation is missing from
`refs` (a deletion) the attestation must carry a NEW base (`base.seq == seq`) and no increments (`deletion-needs-new-base`), 9. for each bundle in
order (base, then increments): the bytes hash to the attested CID (`cid-mismatch`), the length equals the attested `bytes`
(`bad-bundle`), the file is a v2 git bundle whose header refs are heads/tags only (`non-public-ref`) and whose pack's SHA-1 trailer
checks (`bad-bundle`), and it unbundles (`bad-bundle`), 10. the refs after unbundling all bundles (heads and tags) are exactly the
attested `refs` (`refs-mismatch`), 11. lineage: the first-parent root commit of `refs/heads/<default_branch>` is the card's `lineage`
(`bad-lineage`). Times: an attestation `issuedMs` more than 5 minutes ahead of the verifier is `bad-times`.
The graveyard digest is `sha256:` of the lines `"<oid> <refname>\n"` of the home's `refs/deck/graveyard/*` refs, sorted BYTEWISE by line,
EVERY line (the last too) LF-terminated; the empty graveyard is the digest of the empty string, count 0. Graveyard objects are never in a
bundle.

**Sources** (kind `sources`: `attestations`, the head attestation each source served): same repo and entity (`bad-entity`); the highest
seq wins and lagging sources are listed by index (not refused); two different attestations at one seq, or a higher one at seq+1 that does
not chain to a lower one, is `equivocation`; a single source yields the warning `single-source`.

**Digest** (kind `digest`: `refs`, lines `"<oid> <refname>"` in any order): `expect` is the `{digest, count}` to compute.

An **increment** bundle's header lists only the refs that changed since the base (git's `^<oid>` exclusions); the attested `refs`
are the full state after applying it.

## Manifest

```
{ version, now, nowISO, namespaces, repo: {repoId, rootCommit, graveyard, graveyardRefs}, vectors: [ {
    id, group: "valid" | "invalid", kind: "card" | "chain" | "publication" | "sources" | "digest", description,
    replayAtIssued?,
    now?,                       // verify at this clock instead of the manifest's `now`
    inputs: { card } | { cards: [...], entityChain? } | { repoCard, attestation, entityChain, prevAttestation?, history?, bundles: {cid: file}, seen? }
            | { attestations: [...] } | { refs: [...] },
    expect: { ok: true, ...facts } | { ok: false, code, anchorCode?, note? } } ] }
```

Every file path in `inputs` is relative to this directory. A vector with `ok: false` must be refused, with exactly `code` (the
refusal names above are the contract; messages are not).

## How the vectors were generated

`scripts/gaia-vectors.ts` in deck12-edge (`npx tsx scripts/gaia-vectors.ts`) builds them with a fixed clock and writes this
directory. The files are the vectors; regenerating produces fresh keys and signatures with the same expected results. They are
verified by `test/gaia-vectors.test.ts` (the TypeScript reference reader, `cli/gaia.ts`) and, for cards and chains, replayed
through the Rust anchor by `crates/deck-api-core/tests/vectors_tests.rs`.
