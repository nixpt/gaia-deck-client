# gaia-deck

A small, independent client for **gaia**, deck12's global layer of signed cards and public git repos. It publishes
cards and public repos to a gaia anchor and fetches them back, and it verifies everything an anchor returns. If any
check fails, it refuses (D44).

gaia-deck was written from the public spec only: `docs/GAIA.md` (section 13, "as built"), `docs/SECURITY.md`,
the ADRs, and the shared test vectors' README in deck12-edge. It does not share code with the anchor. It agrees with
all 55 shared vectors (`tests/vectors/`, copied as data).

License: MIT OR Apache-2.0.

## Build

```
cargo build --release        # one binary: target/release/gaia-deck; needs the `git` binary at run time
cargo test                   # unit + 55 shared vectors + adversarial end-to-end tests (no network)
```

## Use

There is no default anchor. Pass `--anchor URL` or set `GAIA_ANCHOR`, so that nothing gets published by accident.

```
gaia-deck keygen                         # root key + pre-committed next root (D24) + node key certified by the root
gaia-deck whoami
gaia-deck card publish --handle alice    # next version of your user card (--kind, --name, --body JSON, --days)
gaia-deck card show <entity-did>         # the whole card chain, verified from the inception root
gaia-deck card search [query]            # only listed (pinned/vouched) cards; each hit re-verified
git -C myrepo config gaia.visibility public && git -C myrepo config gaia.publish true
gaia-deck repo publish myrepo            # heads + tags only (D47), sha256 CIDs, signed attestation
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

## What a reader checks

These run in the order the shared vectors' README fixes, so every implementation refuses with the same code:

1. Canonical JSON, then the document type.
2. The node certificate under the entity root (`bad-cert`, `cert-expired`), then the node signature
   (SSHSIG, `verify_strict`).
3. Card rules: kind, lifetimes, `next_root_hash`, org/project thresholds, the agent owner cert.
4. The card chain from seq 1: `prev` hash links (no gaps, no rollback). A root change needs a D24 pre-rotation
   signed by the pre-committed key, or a D46 maintainer threshold for projects (`root-changed`,
   `rotation-not-committed`, `bad-rotation`, `threshold-not-met`).
5. The repo card matches the attestation (`bad-entity`), and the repo card says public + publish
   (`not-public`).
6. Attestation refs are heads and tags only (`non-public-ref`), the graveyard digest is present, the attestation
   lives at most 24 h, and it is not stale (`stale`).
7. Rollback against the local highest-seen seq (`rollback`), the `prev` link when the previous attestation is
   known, and equivocation (same seq, different bytes: `bad-chain`).
8. For each bundle: sha256 equals the attested CID (`cid-mismatch`), the size matches, it is a v2 bundle, its
   header refs are heads/tags only, and the pack SHA-1 trailer checks. Then `git bundle verify` and the unbundle
   (`bad-bundle`).
9. The unbundled refs are exactly the attested refs (`refs-mismatch`), and the home's current root agrees with
   the repo card.
10. The lineage: `repo_id == sha256(root commit + "\n" + home entity)` (`bad-lineage`).

Exit codes: 0 ok, 1 error, 2 usage, 3 the anchor refused, 4 `INTEGRITY ERROR <code>`. `--insecure` turns
integrity refusals into printed warnings; it is for recovery only.

## Known limits

- The anchor serves no attestation history. A reader checks `prev` only against an attestation it verified
  earlier. A fresh reader of seq > 1 reports `prev_link: UNCHECKED`.
- Rollback and freeze protection uses one anchor plus local state. The D26 rule "max seq across ≥ 2 sources" is
  not implemented yet.
- Deleting a ref cannot be expressed in an increment bundle. `repo publish` asks for `--rebase`, which cuts a
  fresh base bundle.
