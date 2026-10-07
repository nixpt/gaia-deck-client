# gaia publishes gaia: the live publish test (EDGE-20)

The first real publication on the live gaia anchor. gaia-deck, a client written from the public spec only,
published itself to `<anchor-url>`. A fresh reader then found it, verified it,
fetched it and built it, and the anchor and the reader refused a set of attacks. The captain approved
publishing gaia-deck only.

Run on [zorro] 2026-10-07 (UTC times below) by satya. Publishing binary: gaia-deck `412543a`, release build,
sha256 `758c34ec422965973033d184793f6866d0b5be74cde1df7babb694bc7717192d`. Published source:
**`main` = `646e5a1`**. The live anchor's `/healthz` reported `sourceCommit ba30d5b`.

## Identity (a project entity, D32/D46)

```
SECURE_ENV_DB_PATH=$HOME/.secrets.db GAIA_DECK_HOME=~/.config/gaia-deck-project \
  gaia-deck keygen --vault secure-env --key-prefix GAIA_DECK_PROJECT_
```

| | |
|---|---|
| entity (inception root) | `did:key:z6Mkmqu6nv9tP3NL6xg4DM4LYevexqaPvjYB4NyBuwVuUX26` |
| node key | `did:key:z6MkfFGt5JeY435VWguFrwx1AE2afH5pyNrQXHG9apEUMthn` (online key, 0600 file in the gaia-deck home) |
| `next_root_hash` (D24) | `sha256:8ccd3679cc10c27f003eb2520cd49148731b3f96b47f68f7f8d777ef600b1aaa` |
| root key | secure-env `GAIA_DECK_PROJECT_ROOT_uwVuUX26` (the real vault; never on disk, never on a command line) |
| next root key | secure-env `GAIA_DECK_PROJECT_NEXT_ROOT_uwVuUX26` |

The vault write uses `secure-env import -y /dev/stdin`, so the secret is never in argv. The key is then read back
and its public key compared. This was the first real use of the secure-env path. It was tested beforehand on a
throwaway database.

## Publication

| step | time (UTC) | result |
|---|---|---|
| `card publish --kind project --handle gaia-deck --days 90 --body '{maintainers 1-of-1 (the project root), description, source: GitHub URL}'` | 10:01:51.0 → 51.5 | `gaia:project:<entity>` seq 1, cid `sha256:f4ad44cac077659117fe4cb117e9158023b7e55a49c698c45eb67792a53d1ca6`, unlisted |
| `repo publish <clone at 646e5a1> --name gaia-deck` | 10:01:58.4 → 59.2 | see below |

The repo publication:

| | |
|---|---|
| repo_id | `sha256:ff9514bbfbdb3318765c935fdd46a6ae09372dc60ac93fefff0e9722ace3610a` (= sha256 of `"<lineage>\n<entity>"`) |
| lineage | `3e5709cb23b7d9e65b5060b7562c85512b070971` (the first-parent root of `main`) |
| default_branch | `main` |
| refs | `refs/heads/main` → `646e5a18772e7290f9075399f27c485ff1b84b22` (heads/tags only; there are no tags) |
| repo card | seq 1, cid `sha256:22b93e0b461d60371c789119bef956243f029e707491e7dd720ab985bc3b425f` |
| attestation | seq 1, cid `sha256:eb3b4d56ff4f5c04a7dd062a1d580f2345d0a90a810b10be169922eb14bab9ff`, expMs `1791453718440` (2026-10-08T10:01:58Z, 24 h) |
| base bundle | `sha256:65d7390e791620cb225409ddaac49b3b92ddbb6728d23ce9c03296b8d7f9dfa0`, 180 750 bytes |
| graveyard | empty: digest `sha256:e3b0…b855`, count 0 |

`body.mirrors` is omitted on purpose. 13.2 defines it as sources that serve the gaia API, which GitHub does not.
The GitHub URL is in the project card's open `body.source` instead.

## A fresh reader on [zorro] (empty state dir)

```
export GAIA_ANCHOR=<anchor-url> GAIA_DECK_HOME=<empty dir>
gaia-deck card show did:key:z6Mkmqu6nv9tP3NL6xg4DM4LYevexqaPvjYB4NyBuwVuUX26 --kind project   # 0.11 s
gaia-deck verify sha256:ff9514bbfbdb3318765c935fdd46a6ae09372dc60ac93fefff0e9722ace3610a         # 0.95 s
gaia-deck repo fetch sha256:ff9514bb… ./clone                                                     # 0.75 s
cargo build --release   (in ./clone)                                                             # 12 s, exit 0
```

`verify`: ok. The entity chain was checked from the inception root, the repo card is bound to the entity's current
root, and the bundle CID, size, pack trailer, unbundle and refs all match. The lineage matches. `prev_link: none`
(seq 1). Sources: 1, with a `single-source` warning. The clone's HEAD is `646e5a1`.

## Attacks (live anchor written to: never, except the refused forgery)

| attack | how | result |
|---|---|---|
| forged card | the live project card's text altered (`handle` → `gaia-deck-official`), original signature kept, `POST /v1/gaia/cards` | **anchor: HTTP 422 `bad-signature`**; the live card is unchanged (seq 1, same cid) |
| stale state | reader clock at issue + 25.7 h (`GAIA_DECK_NOW_MS`) | **`INTEGRITY ERROR stale`**, exit 4 |
| rogue mirror swaps bundle bytes | local mirror filled from live, base bundle bytes replaced by another valid bundle; reader `--anchor <mirror> --mirror <live>` | **`INTEGRITY ERROR cid-mismatch`**, exit 4 |
| equivocating source | local mirror serves a different, validly signed seq-1 attestation (signed with the node key, served only locally); reader `--anchor <live> --mirror <mirror>` | **`INTEGRITY ERROR equivocation`**, exit 4 |
| (control) honest mirror beside live | the same mirror, untampered | ok, `sources: 2`, no warnings |

The mirror cases are `tests/live.rs` (`cargo test --test live -- --ignored`, with `GAIA_LIVE_ANCHOR`,
`GAIA_LIVE_REPO`, and optionally `GAIA_LIVE_HOME`). They only read from the live anchor.

## Found by this run

- **gaia-deck had no TLS backend** (`ureq` built without `tls`). Every https anchor failed with "Unknown Scheme",
  while all local tests (http) passed. It was found on the first live call, a GET, before anything was sent, and
  fixed in `412543a` with a regression test. **The published `646e5a1` still has this bug**: a client rebuilt from
  it cannot reach an https anchor. Publishing a seq 2 with the fix is the natural next version.

## Not yet done

- Search listing: the entity is unlisted until an operator pins it (D48).
- The second node (kai on xps): fetch, verify, build, and publish a change back under kai's own user entity.
