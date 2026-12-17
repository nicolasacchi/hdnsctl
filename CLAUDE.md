# CLAUDE.md — hdnsctl

## Project

`hdnsctl` is a Go CLI for Hetzner DNS via the Hetzner Cloud API (zones and
RRSets). Module: `github.com/nicolasacchi/hdnsctl`. Binary: `hdnsctl`.
Sibling of `namectl` (name.com CLI) and follows the same conventions.

## Build & Test

```bash
make build      # go build with ldflags -> ./hdnsctl
make test       # go test ./... -count=1
make test-race
make vet        # go vet ./...
```

## Architecture

- `cmd/` — cobra commands, one file per group; `root.go` holds `App`
- `internal/hcloud/` — API client: types, pagination, errors, action polling, 429 handling
- `internal/mockapi/` — in-memory fake of the API (tests only)
- `internal/zonefile/` — BIND parsing (miekg/dns), sanitising, value normalisation, semantic comparison
- `internal/plan/` — diff (create/update/delete/skip-delete) and apply executor
- `internal/dnsq/` — direct DNS queries: verify, delegation (NS + DS at the parent), capture
- `internal/dnstest/` — in-process DNS servers (tests only)
- `internal/config/` — config file and token sources (file, command, inline, env)
- `internal/output/` — table/json/yaml and the agent envelope
- `internal/agent/` — agent mode detection
- `internal/confirm/` — y/N confirmation; agent mode never implies --yes
- `internal/redact/` — token redaction for every output stream

## Key Patterns

- No globals except the cobra root; `App` holds dependencies and flags
- `context.Context` on all API and DNS calls
- Errors wrap with `fmt.Errorf("...: %w", err)`; `slog` for logs
- Every command works in table/json/yaml and agent mode
- `plan` and `--dry-run` use a read-only client (refuses non-GET); tests enforce it
- Destructive ops need `--yes` or an interactive y/N; agent mode refuses without --yes
- The token must never reach stdout/stderr/logs/errors: all output goes
  through `redact.Redactor`; `--debug` redacts `Authorization`

## API facts (from the OpenAPI spec)

- Base `https://api.hetzner.cloud/v1`, `Authorization: Bearer <token>`
- RRSet names lower-case, relative, `@` for apex, no trailing dot
- Values in zone-file presentation format; targets absolute with trailing dot;
  TXT as quoted strings of at most 255 bytes
- `per_page` max 50; `meta.pagination.next_page` drives paging
- Every `ttl` is 60..2147483647; record actions take at most 50 records
- RRSet names must not end with the zone name; `import_zonefile` fails while
  any RRSet is change-protected and its `$TTL` becomes the zone default TTL
- Mutations return an action; poll `GET /zones/actions/{id}` until success/error
- `change_ttl` body requires the `ttl` key (number or null)
- `import_zonefile` replaces all RRSets; file needs SOA and the assigned NS
- 429 + `RateLimit-Reset` (UNIX time); retry idempotent GETs only
- No DNSSEC: the API has no signing or DS/DNSKEY management. A DS left at the
  parent with Hetzner nameservers is an outage on validating resolvers, so
  `delegation` reads the parent's DS and `--expect-hetzner` fails on it

## Rules for this public repo

No client or owner specific data anywhere (code, tests, testdata, docs,
commit messages): use example.com/.org/.net and 192.0.2.0/24, 203.0.113.0/24.
Tests must be hermetic: never call api.hetzner.cloud or real DNS servers.
