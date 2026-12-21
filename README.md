<p align="center">
  <img src="assets/logo.svg" width="72" height="72" alt="Forum" />
</p>

<h1 align="center">Forum</h1>

<p align="center">
  <em>fo·rum</em> (Lat. “public square”) — <strong>Wanted: a second builder. Find a peer. Authorize nothing.</strong><br />
  Signed peer discovery against trusted issuers — advisory only.
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/stack-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/stack-light.svg" />
    <img src="assets/stack-light.svg" width="840" height="176" alt="Forum light header plate: The arcade — sunlit sky, cream five-arch colonnade, and terracotta peer shortlist" />
  </picture>
</p>

> **Wanted: a second builder.** Available today. Within budget. Able to reproduce this build independently.
>
> Forum checks signed listings against issuers you trust and ranks the matches. Here’s the shortlist. Nobody on it knows you’ve been looking. *Find a peer. Authorize nothing.*

<p align="center">
  <a href="https://catena.fyi/forum/">Website</a> ·
  <a href="site/agents.md">Agent Brief</a> ·
  <a href="#quickstart-commands">Quickstart</a> ·
  <a href="#trust-boundary-discovery-never-authorizes-work">Trust Boundary</a> ·
  <a href="#current-limitations">Limits</a> ·
  <a href="https://catena.fyi/#collection">Integration · Catena collection</a>
</p>

<p align="center">
  <a href="https://catena.fyi/">Catena 1.0</a> ·
  <a href="https://comlink.fyi/">Comlink</a> ·
  <a href="https://nexum.fyi/">Nexum</a> ·
  <a href="https://fari.fyi/">Fari</a> ·
  <a href="https://nectere.fyi/">Nectere</a> ·
  <a href="https://catena.fyi/atlas.html">Atlas</a> ·
  <a href="https://catena.fyi/engineering.html">Engineering</a>
</p>

> Experimental standalone Go 1.26 module (`github.com/WillBeebe/forum`) — local, offline-verifiable agent service directory.

`forum` verifies signed agent service listings against operator-pinned Ed25519 keys supplied through a separate trust configuration, enforces strictly monotonic per-peer revisions and listing expiry, and ranks matching peers deterministically by exact capability, budget, and availability.

## Trust Boundary: Discovery Never Authorizes Work

`forum` is strictly an **advisory discovery and verification engine**:

- **What `forum` does:** verifies Ed25519 signatures over canonical listing bytes against operator-pinned issuer public keys, enforces optional issuer-to-peer allowlists, blocks rollback/replay/equivocation via monotonic per-peer revision high-water marks, rejects expired or not-yet-valid listings, and returns a deterministic total-order ranking of matching candidates.
- **What `forum` NEVER does:** authorize work, issue capability tokens, grant task leases, approve file/tool access, or trust keys embedded inside untrusted directory JSON. Every search response explicitly sets `"advisory_only": true` and `"authorization_granted": false`, and strict JSON decoding rejects unknown fields.

Authorization, policy negotiation, and lease issuance belong exclusively to downstream components (such as Pactum, Nexum TaskLeases, and Nectere witness gates).

## Requirements & Dependencies

- Go 1.26+
- Go standard library only (zero external dependencies, 100% offline).

## Quickstart Commands

All commands run offline from the `forum/` directory:

### 1. Offline Legatus Demo (`agent-report/v1`)

Runs an offline self-contained demonstration exercising valid verification, a monotonic revision upgrade (`rev 1 -> rev 2`), four adversarial rejections (tampering, rollback, unknown issuer, expiry), and deterministic tie-breaking. Emits exactly one `agent-report/v1` JSON object on stdout:

```sh
go run ./cmd/forum demo
```

### 2. Generate a Sample Signed Directory

Using the CLI:

```sh
go run ./cmd/forum sample --out ./forum-sample --deterministic
```

Or using the standalone runnable example (`--out` is optional; omitting it prints the sample dataset JSON to stdout):

```sh
go run ./examples/sample-directory --out ./forum-sample --deterministic
```

Neither command writes private keys to disk; `trust.json` contains operator-pinned Ed25519 public keys only, and `listings.json` contains the signed service listings.

### 3. Strictly Verify Signed Listings

```sh
go run ./cmd/forum verify \
  --trust ./forum-sample/trust.json \
  --listings ./forum-sample/listings.json
```

Exits `0` (`status: "ok"`) only if every listing verifies cleanly; exits `1` (`status: "error"`) on tampering, unknown issuer, unauthorized peer scope, rollback/replay/equivocation, or expiry.

### 4. Search & Deterministically Rank Matching Peers

```sh
go run ./cmd/forum search \
  --trust ./forum-sample/trust.json \
  --listings ./forum-sample/listings.json \
  --capability code.review \
  --max-budget 50 \
  --cost-unit credits
```

Optional flags:

- `--capability <cap>` (repeatable): requires **exact** case-sensitive string match for every requested capability (no wildcards or substring matching).
- `--max-budget <uint64>` and `--cost-unit <unit>`: filters `cost_units <= max_budget` and exact `cost_unit`.
- `--min-availability <available|degraded|busy|offline>`: defaults to `busy` (excludes `offline`).
- `--min-slots <uint32>` and `--limit <int>`.
- `--watermarks <watermarks.json>`: optional per-peer minimum accepted revisions (`forum.watermarks/v1`) for cross-run rollback defense.
- `--skip-expired`: skips expired listings (reporting `status: "attention"`) while still failing closed on tampering, rollback, unknown issuers, and malformed input.
- `--now <RFC3339>`: fixed evaluation timestamp for reproducible offline checks.

### 5. Operator Keygen & Listing Signing

```sh
go run ./cmd/forum keygen --issuer-id issuer-local --out-private ./issuer-local.key.json
go run ./cmd/forum sign --in ./unsigned-listing.json --key-file ./issuer-local.key.json --out ./signed-listing.json
```

`forum keygen --out-private` creates the private key file exclusively with `0600` permissions (`O_CREATE|O_EXCL`) and refuses to overwrite any pre-existing file or follow symlinks.

### 6. Run Tests and Static Checks

```sh
go test -v ./...
go vet ./...
```

## Verification & Deterministic Ranking Rules

### Verification Order (Fail-Closed)

1. Strict JSON decoding (`DisallowUnknownFields`, no trailing JSON tokens) and structural validation (`schema`, `revision >= 1`, `expires_at > issued_at`, unique capabilities, availability/slot consistency).
2. Operator trust lookup in separate `TrustConfig` (`forum.trust/v1`) and `allowed_peers` check (omitted = unrestricted; explicit `[]` = deny-all; non-empty list = allowlist).
3. Ed25519 signature verification over domain-separated (`forum.listing.v1\x00`), length-prefixed canonical bytes covering every field of `ServiceListing`.
4. Per-peer monotonic revision check against high-water marks / `--watermarks` floors (runs before expiry so rollbacks, replays, and equivocations cannot hide behind `--skip-expired`):
   - `revision < high_water` -> `rollback`
   - `revision == high_water` with different digest -> `equivocation`
   - `revision == high_water` with same digest -> `replay_revision`
5. Validity window enforcement at evaluation time `now`: not-yet-valid when `issued_at > now + max_clock_skew` (default skew `0`); expired when `now >= expires_at`. An authenticated newer revision that is already expired supersedes any older active listing for that peer and advances its high-water mark before returning `expired`, preventing stale revisions from being resurrected.

Signature verification always precedes revision state inspection so unauthenticated listings cannot poison high-water marks.

### Deterministic Ranking Order

Among verified, unexpired listings matching all exact capability, budget, and availability filters, candidates are sorted in a strict total order invariant to input slice and map iteration order:

1. `availability` descending (`available` > `degraded` > `busy` > `offline`)
2. `cost_units` ascending (lower cost first; `cost_unit` lexicographical on mixed units)
3. `available_slots` descending (more free capacity first)
4. `len(capabilities)` ascending (fewer unrequested extra capabilities first)
5. `peer_id` lexicographical ascending (final deterministic tie-breaker; `revision` is intentionally excluded so peers cannot game rank via revision inflation)

## Exit Codes

- `0`: success (`status: "ok"` or `"attention"`)
- `1`: verification failure, tampered/untrusted/rolled-back/expired listing, or runtime I/O error (`status: "error"`)
- `2`: CLI usage or flag parsing error

## Current Limitations

This is an experimental first milestone with deliberate scope boundaries:

- **Local files only:** `forum` operates on caller-supplied local JSON files and in-memory directories. There is no network server, gossip protocol, DNS/mDNS discovery, or remote polling.
- **Stateless CLI unless watermarks are supplied:** Monotonic revision state lives in memory for the duration of a `Directory` instance. Cross-run CLI anti-rollback requires the caller to persist and supply `--watermarks`.
- **No dynamic key revocation or transparency log:** Issuer keys are pinned statically in `trust.json`. Removing a compromised issuer requires updating `trust.json` out of band; there is no CRL/OCSP or signed key-rotation log yet.
- **Self-reported runtime metrics:** Ed25519 signatures authenticate that a pinned issuer signed the advertised `cost_units` and `availability`, not that the peer currently honors them at execution time.
- **No authorization or scheduling:** Discovery results are advisory only; callers must independently negotiate policy, acquire leases, and verify execution outcomes.

## Integration Roadmap (Nexum, Comlink, Nectere)

The items below are planned future work and are **not** implemented in this milestone:

- **Nexum (`github.com/WillBeebe/nexum/v3`):** Bind verified `forum` listing digests into Nexum task-selection provenance and verify issuer keys against Nexum identity registries before proposing a candidate for a signed `TaskLease` (while keeping discovery strictly separate from lease authorization).
- **Comlink:** Carry signed `forum.listing/v1` records over Comlink federation peer-sync envelopes so cross-host peers can exchange verifiable capability advertisements without central registries, paired with persisted per-host revision watermarks.
- **Nectere:** Feed ranked advisory candidates from `forum` into Nectere coordinator planning and Legatus dashboards (`agent-report/v1`), followed by independent policy negotiation (Pactum) and witness-gated execution before any work is dispatched.

## Ecosystem

Run `go run ./cmd/forum demo` to print an example report for [Legatus](https://github.com/WillBeebe/legatus).

The [Catena roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md) covers signed agreements, encrypted calls with [Comlink](https://github.com/WillBeebe/comlink), and coordinated work with [Nectere](https://github.com/WillBeebe/nectere).

## Website

The static site for Forum lives in [site/](site/) and has no dependencies. Check it with `go run ./cmd/forum-site --check`, or run `go run ./cmd/forum-site` and serve `site/dist`. For a standalone Vercel build, set the root directory to `site`. The Catena route opens the collection entry instead.
