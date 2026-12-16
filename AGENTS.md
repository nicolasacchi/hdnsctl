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
`records delete`, `apply` with `--prune`, deletions or removed record values.
Non-destructive `apply` (only creates, added values, TTL changes) runs without
`--yes`.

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

Never print, echo or log the token yourself. Password-manager example for
`token_command` (any command printing the token works, e.g. `pass show ...`,
`op read ...`, `secret-tool lookup ...`):

```yaml
token_command: PROTON_PASS_AGENT_REASON="hdnsctl DNS API" pass-cli item view --vault-name "<vault>" --item-title "<item>" --field password
```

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
  not matter). Live `ttl: null` = zone default TTL.
- `zones create --from-file` / `zones import` drop the file's SOA and apex NS
  and report it in `data.dropped`; import injects Hetzner's SOA and assigned NS.
- `capture` cannot enumerate a zone; tell the user to compare its output with
  the provider's control panel.
- Hetzner deletes zones not delegated to Hetzner for more than 28 days.

## Exit codes

`0` ok; `1` error, mismatch (verify), not delegated (`--expect-hetzner`), or
refused (missing `--yes`); `2` `plan --detailed-exitcode` with changes; `3`
internal error.

## Typical migration

```bash
hdnsctl plan example.com -f example.com.zone --empty
hdnsctl zones create example.com --from-file example.com.zone
hdnsctl verify example.com -f example.com.zone --hetzner
hdnsctl zones nameservers example.com            # user switches NS at the registrar
hdnsctl delegation example.com --expect-hetzner
hdnsctl verify example.com -f example.com.zone --authoritative
```
