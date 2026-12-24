# hdnsctl — AI Agent Reference

hdnsctl manages Hetzner DNS zones and RRSets through the Hetzner Cloud API and
checks DNS servers directly. In agent mode every command prints exactly one
JSON envelope on stdout:

```json
{"success": true|false, "data": ..., "error": "...", "hint": "...", "command": "hdnsctl <cmd>"}
```

Warnings and progress go to stderr; stdout stays parseable.

## Agent mode

Enabled by `--agent` or any of these set to `1`/`true`: `CLAUDECODE` (what
Claude Code exports), `CLAUDE_CODE`, `CURSOR_AGENT`, `CURSOR`, `CODEX`,
`OPENAI_CODEX`, `AIDER`, `GITHUB_COPILOT`, `COPILOT_AGENT`, `CONTINUE_AGENT`,
`AMAZON_Q`, `FORCE_AGENT_MODE`, `HDNSCTL_AGENT_MODE`.

**Agent mode does NOT imply `--yes`.** Destructive operations without `--yes`
fail with `success: false` and a hint. Do not add `--yes` on your own: show the
plan (`hdnsctl plan`, or the command with `--dry-run`) to the user and get
their approval first.

Destructive: `zones delete`, `zones import`, `records remove`,
`records delete`, `records set` when it removes live values, `apply` with
`--prune`, deletions or removed record values. Non-destructive `apply` and
`records set` (only creates, added values, TTL changes) run without `--yes`.
Usage errors and internal errors are enveloped too.

## Authentication

Token sources, highest first: env `HCLOUD_TOKEN`; env `HDNSCTL_TOKEN_FILE`;
config `~/.config/hdnsctl/config.yaml` with exactly one of `token_file`,
`token_command`, `token`. There is no `--token` flag.

```bash
hdnsctl auth status          # shows the source only; never prints the token
hdnsctl auth test            # validates with GET /zones?per_page=1
hdnsctl auth login --token-file ~/.config/hdnsctl/token     # file must be chmod 600
hdnsctl auth login --token-command '<command printing the token>'
```

Never print, echo or log the token yourself. Prefer the token file the user
set up; do not configure a password manager on your own. `token_command`
accepts any command that prints the token (e.g. `pass show ...`,
`op read ...`, `secret-tool lookup ...`). `auth status` exits 1 when the
configured token file cannot be used.

`plan --empty`, `verify --server`, `verify --authoritative`, `delegation` and
`capture` need no token.

## Commands

```bash
# Zones
hdnsctl zones list [--name <zone>]
hdnsctl zones get <zone>
hdnsctl zones nameservers <zone>
hdnsctl zones create <domain> [--ttl N] [--from-file f.zone] [--keep-soa] [--keep-apex-ns] [--dry-run]
hdnsctl zones delete <zone> --yes
hdnsctl zones export <zone> [-f out.zone]
hdnsctl zones import <zone> <file> [--dry-run] --yes
hdnsctl zones protect <zone> | unprotect <zone>

# Records (names relative, @ = apex; FQDNs accepted)
hdnsctl records list <zone> [--type T] [--name N]
hdnsctl records get <zone> <name> <type>
hdnsctl records set <zone> <name> <type> --value V [--value V2] [--ttl N]
hdnsctl records add <zone> <name> <type> --value V [--ttl N]
hdnsctl records remove <zone> <name> <type> --value V --yes
hdnsctl records delete <zone> <name> <type> --yes

# Declarative
hdnsctl plan <zone> -f desired.zone [--prune] [--manage-apex-ns] [--empty] [--detailed-exitcode]
hdnsctl apply <zone> -f desired.zone [--prune] [--dry-run] [--yes]

# DNS checks (no API)
hdnsctl verify <zone> -f desired.zone [--server host[:port]...] [--hetzner] [--authoritative] [--ignore-ttl]
hdnsctl delegation <domain> [--expect-hetzner]
hdnsctl capture <domain> --server <ns> [--names a,b] [--names-file f] [--only-names] [--types A,MX] [-f out.zone]
```

## Semantics to rely on

- `plan` and any `--dry-run` never send a non-GET request.
- SOA is always ignored; apex NS ignored unless `--manage-apex-ns`.
- Deletions of live RRSets absent from the file happen only with `--prune`
  (otherwise `action: "skip-delete"` in the plan).
- Comparison is semantic (case, order, TXT quoting/splitting, trailing dots do
  not matter). Live `ttl: null` = zone default TTL. TXT strings are sent as
  written in the file.
- TTLs outside 60..2147483647 and names ending with the zone name fail
  `plan`/`apply`/`zones create`/`zones import` before any request.
- `data.blockers` in a plan (e.g. a CNAME created next to a kept RRSet) make
  `plan` exit 1 and `apply` refuse; nothing is sent.
- RRSets with more than 50 values are changed in batches of 50.
- `zones create --from-file` / `zones import` drop the file's SOA and apex NS
  and report it in `data.dropped`; import injects Hetzner's SOA and assigned NS,
  fails early while any RRSet is change-protected, and reports a `$TTL` zone
  TTL change in `data.zone_default_ttl_change`.
- `verify` reports records below an in-zone delegation as `below-zone-cut`
  (not a failure); `delegation --expect-hetzner` also fails on lame Hetzner NS
  and on a DS at the parent.
- Hetzner DNS does not sign zones. **Before telling the user to switch the
  nameservers, run `hdnsctl delegation <domain>`**: `data.ds_status` must be
  `absent`. With `present` the switch makes validating resolvers SERVFAIL the
  whole domain: the user must disable DNSSEC at the registrar first and wait
  `data.ds_ttl` seconds after `ds_status` turns `absent`. `unknown` means the
  DS could not be read: check it by hand before the switch.
- `capture` cannot enumerate a zone; tell the user to compare its output with
  the provider's control panel.
- Hetzner deletes zones not delegated to Hetzner for more than 28 days.

## Exit codes

`0` ok; `1` error, unknown command, mismatch (verify), not delegated, lame or DS at the parent (`--expect-hetzner`),
plan blockers, or refused (missing `--yes`); `2` `plan --detailed-exitcode` with changes; `3`
internal error.

## Typical migration

```bash
hdnsctl plan example.com -f example.com.zone --empty
hdnsctl zones create example.com --from-file example.com.zone
hdnsctl verify example.com -f example.com.zone --hetzner
hdnsctl delegation example.com                   # ds_status must be "absent" before the switch
hdnsctl zones nameservers example.com            # user switches NS at the registrar
hdnsctl delegation example.com --expect-hetzner
hdnsctl verify example.com -f example.com.zone --authoritative
```
