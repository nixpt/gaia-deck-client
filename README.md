# gaia-deck

A small, independent client for **gaia**, deck12's global layer of signed cards and public git repos. It publishes
cards and public repos to a gaia anchor and fetches them back, and it verifies everything an anchor returns. If any
check fails, it refuses (D44).

gaia-deck was written from the public spec only: `docs/GAIA.md` (section 13, normative since EDGE-23), `docs/SECURITY.md`,
the ADRs, and the shared test vectors' README in deck12-edge. It does not share code with the anchor. It agrees with
all 88 shared vectors (`tests/vectors/`, copied as data) with their exact refusal codes.

License: MIT OR Apache-2.0.

## Build

```
cargo build --release        # one binary: target/release/gaia-deck; needs the `git` binary at run time
cargo test                   # unit + 88 shared vectors + adversarial end-to-end tests (no network)
```

## Use

There is no default anchor. Pass `--anchor URL` or set `GAIA_ANCHOR`, so that nothing gets published by accident.

```
gaia-deck keygen                         # root key + pre-committed next root (D24) + node key certified by the root
gaia-deck whoami
gaia-deck card publish --handle alice    # next version of your entity card (--kind is fixed by the first card; --body JSON, --days)
gaia-deck card show <entity-did>         # the whole card chain, verified from the inception root
gaia-deck card search [query]            # only listed (pinned/vouched) cards; each hit re-verified
git -C myrepo config gaia.visibility public && git -C myrepo config gaia.publish true
gaia-deck repo publish myrepo            # HEAD is default_branch; heads + tags only (D47); a deletion cuts a new base
gaia-deck repo fetch <repo_id> ./clone   # fetch, verify, then a working clone
gaia-deck verify <repo_id>               # the same checks into a throwaway dir; prints what was checked
```

Key custody: `keygen` puts the root and next-root keys in `secure-env` when it can do so non-interactively.
Otherwise it writes 0600 files and warns loudly. The node key is an online key, kept in a 0600 file. State lives in
`~/.config/gaia-deck` (or `GAIA_DECK_HOME`): `identity.json`, `node-cert.json`, and `state.json`, which holds the
reader's highest seq seen, pins and the last verified attestation per repo.

Publishing is irreversible (G12), so a repo is published only when it says so itself (the two `git config` keys
above). Bundles are cut from explicit `refs/heads/*` and `refs/tags/*` only, so `refs/deck/*` and the graveyard
never leave. The attestation carries only the graveyard digest and count.


Publish your entity card (`card publish`) before your first `repo publish`: every repo card and attestation is
bound to the entity's current root (GAIA.md 13.3).

## What a reader checks

In the order of GAIA.md 13.4 (where 13.4 and the vectors README differ, the vectors decide), so every
implementation refuses with the same code:

1. Card rules: size (`too-large`), canonical JSON, `type`/`v`, the node certificate under the root (`bad-cert`,
   `cert-expired`), the node signature (SSHSIG sha512, `verify_strict`), `kind`, closed top level
   (`unknown-field`), `name`, lifetimes (`expired`, `bad-times`), `next_root_hash`, per-kind body rules
   (`bad-threshold`, agent owner cert, repo `default_branch` + `lineage` + the `repo_id` formula: `malformed`,
   `bad-lineage`).
2. Chains from seq 1, earlier links as of their own `issuedMs`, the head live now: `prev` links, rollback, a
   fixed kind, and D24/D46 rotation for entity chains.
3. Entity binding: the home's one entity chain must exist (`unknown-entity`), and the repo card and attestation
   must be under its CURRENT root (`stale-root`). Each repo card must be under the root of its own time.
4. The publication: card and attestation agree (`bad-entity`), public + publish, heads/tags only, graveyard
   digest, freshness (`stale`), rollback vs local state, the whole attestation history (`bad-chain`), and
   deletions only with a new base (`deletion-needs-new-base`).
5. Sources (13.5): every configured source (`--mirror`, `GAIA_MIRRORS`, the repo card's `body.mirrors`; up to
   3) is asked for its head. Different attestations at one seq, or a fork, is `equivocation`. A lagging source
   is flagged, and a single source gets a `single-source` warning.
6. Bundles: CID (`cid-mismatch`), size, v2, heads/tags only, pack trailer, `git bundle verify` + unbundle
   (`bad-bundle`). Then the exact ref state (`refs-mismatch`) and the lineage of `default_branch`
   (`bad-lineage`).

Exit codes: 0 ok, 1 error, 2 usage, 3 the anchor refused, 4 `INTEGRITY ERROR <code>`. `--insecure` turns
integrity refusals into printed warnings; it is for recovery only.

## Known limits

- A source without the history route (pre-EDGE-23) leaves a fresh reader's `prev` link `unchecked`, and the
  reader prints a warning.
- There is no `rotate` command yet. Rotation is verified (and tested) but is not offered as a publisher action.
