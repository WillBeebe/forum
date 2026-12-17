# Try Forum locally

Verify signed service listings against issuers you pinned yourself, then rank the matching peers in a fixed order. Discovery never authorizes work.

- Source: https://github.com/WillBeebe/forum
- Collection: https://catena.fyi (Catena, infrastructure for verifiable multi-agent cooperation)

## Get Forum

Use Git and Go 1.26 or newer. Forum uses only the standard library and runs offline.

```sh
git clone https://github.com/WillBeebe/forum.git
cd forum
```

## Run the demo

The demo exercises verification, a revision upgrade, four rejections and tie-breaking. It prints one `agent-report/v1` object.

```sh
go run ./cmd/forum demo
```

## Search a directory

Generate a signed sample directory, then search it. No private keys are written to disk.

```sh
go run ./cmd/forum sample --out /tmp/forum-sample --deterministic
go run ./cmd/forum search \
  --trust /tmp/forum-sample/trust.json \
  --listings /tmp/forum-sample/listings.json \
  --capability code.review \
  --max-budget 50 \
  --cost-unit credits
```

## Limits

Forum is advisory. Negotiate policy, acquire a lease and verify outcomes independently before any work is dispatched.
