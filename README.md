# hdnsctl

A CLI for **Hetzner DNS** through the [Hetzner Cloud API](https://docs.hetzner.cloud/reference/cloud#zones)
(`https://api.hetzner.cloud/v1`, `/zones` and `/zones/{zone}/rrsets`), built for
moving zones to Hetzner safely:

- **plan / apply** a BIND zone file declaratively, with a semantic diff
  (quoting, TXT splitting, case and trailing dots never cause false changes);
- **verify** that a DNS server (Hetzner's, the delegated ones, or any other)
  serves exactly the intended records, before and after the nameserver switch;
- **delegation**: ask the parent zone where a domain is delegated and whether
  every nameserver answers authoritatively;
- **capture**: best-effort snapshot of zones at providers with no API and no AXFR;
- full **zones** and **records** management.

Designed for humans and AI agents: table/JSON/YAML output, agent-mode
auto-detection with a JSON envelope, and safe defaults. `--dry-run` and `plan`
never send a mutating request, and agent mode never implies `--yes`.

## Installation

```bash
go install github.com/nicolasacchi/hdnsctl@latest
# or
brew install nicolasacchi/tap/hdnsctl
# or build from source
git clone https://github.com/nicolasacchi/hdnsctl && cd hdnsctl && make build
```

## Authentication

Create an API token in the Hetzner Console (project → Security → API Tokens,
Read & Write for changes). hdnsctl looks for it in this order:

| Priority | Source | Notes |
| --- | --- | --- |
| 1 | env `HCLOUD_TOKEN` | same variable as the official `hcloud` CLI |
| 2 | env `HDNSCTL_TOKEN_FILE` | path of a file containing the token |
| 3 | config `token_file` | path (`~` expanded); recommended |
| 3 | config `token_command` | `sh -c <command>`, stdout is the token |
| 3 | config `token` | inline; config written with mode 0600 |

The config file is `~/.config/hdnsctl/config.yaml` (`$XDG_CONFIG_HOME` and
`HDNSCTL_CONFIG_DIR` are honoured, `--config` overrides). Exactly one of
`token_file`, `token_command`, `token` may be set. There is deliberately **no
`--token` flag**: arguments leak into `ps` and shell history.

The token never appears in output, errors, logs, `--debug` traces (the
`Authorization` header is redacted) or panic messages. `auth status` shows
only the *source*, never the token, not even a few characters.

### Token file (recommended)

```bash
mkdir -p ~/.config/hdnsctl
install -m 600 /dev/null ~/.config/hdnsctl/token
$EDITOR ~/.config/hdnsctl/token          # paste the token
hdnsctl auth login --token-file ~/.config/hdnsctl/token
```

Like ssh with private keys, hdnsctl refuses a token file that group or others
can access (`chmod 600` or `400` it).

### Password managers (`token_command`)

Any command that prints the token on stdout works; only the command is stored.
stderr is passed through (prompts stay visible); a non-zero exit is reported
without showing the command output.

```bash
hdnsctl auth login --token-command 'pass show hetzner/dns-token'
hdnsctl auth login --token-command 'op read op://<vault>/<item>/password'
hdnsctl auth login --token-command 'secret-tool lookup service hetzner-dns'
```

Proton Pass CLI example (`config.yaml`):

```yaml
token_command: PROTON_PASS_AGENT_REASON="hdnsctl DNS API" pass-cli item view --vault-name "<vault>" --item-title "<item>" --field password
```

### Auth commands

```bash
hdnsctl auth login [--token-file <path> | --token-command <cmd>]  # hidden prompt if neither
hdnsctl auth status     # which source applies (never the token)
hdnsctl auth test       # GET /zones?per_page=1
hdnsctl auth logout     # remove the source from the config (a token file is kept)
```

## Migrating a zone to Hetzner

```bash
# 0. Get the current zone as a BIND file:
#    - export from the old provider (e.g. Google Cloud DNS), or
#    - capture it when there is no API/AXFR (check the result in the provider panel!)
dig +short NS example.com
hdnsctl capture example.com --server ns1.example.net --names shop,app -f example.com.zone

# 1. Review what Hetzner would get (no API call, no token needed).
#    SOA and apex NS of the file are dropped: Hetzner manages them.
hdnsctl plan example.com -f example.com.zone --empty

# 2. Create the zone with the records (or create empty + apply)
hdnsctl zones create example.com --from-file example.com.zone
hdnsctl plan example.com -f example.com.zone          # should say "No changes"

# 3. Pre-switch check: Hetzner must already serve exactly the file
hdnsctl verify example.com -f example.com.zone --hetzner

# 4. Set the nameservers at the registrar
hdnsctl zones nameservers example.com

# 5. Post-switch checks (the parent zone can take hours to update)
hdnsctl delegation example.com --expect-hetzner
hdnsctl verify example.com -f example.com.zone --authoritative
```

Hetzner deletes zones that stay **not delegated to Hetzner for more than 28
days**: create the zone close to the nameserver switch.

## Commands

### Zones

```bash
hdnsctl zones list [--name example.com]
hdnsctl zones get <zone>
hdnsctl zones nameservers <zone>                 # assigned Hetzner NS (for the registrar)
hdnsctl zones create <domain> [--ttl N] [--from-file f.zone] [--keep-soa] [--keep-apex-ns]
hdnsctl zones delete <zone>                      # confirmation required
hdnsctl zones export <zone> [-f out.zone]        # GET /zones/{zone}/zonefile
hdnsctl zones import <zone> <file>               # replaces ALL RRSets; confirmation required
hdnsctl zones protect|unprotect <zone>           # delete protection
```

`zones create --from-file` parses the file locally and sends its RRSets with
the create request; `zones import` uses `import_zonefile`, which replaces every
RRSet and requires a SOA and the assigned Hetzner NS in the file. Both drop the
file's SOA and apex NS (which would point the zone at the previous provider)
unless `--keep-soa` / `--keep-apex-ns` are given, and print what was dropped;
`import` injects the zone's current Hetzner SOA and assigned NS and shows the
resulting diff before asking.

### Records

Names are relative with `@` for the apex (FQDNs are accepted and normalised).

```bash
hdnsctl records list <zone> [--type MX] [--name www]
hdnsctl records get <zone> <name> <type>
hdnsctl records set <zone> <name> <type> --value V [--value V2] [--ttl N]
hdnsctl records add <zone> <name> <type> --value V [--ttl N]
hdnsctl records remove <zone> <name> <type> --value V      # confirmation required
hdnsctl records delete <zone> <name> <type>                # confirmation required
```

`records set` creates the RRSet if missing, otherwise calls `set_records` when
the values differ and `change_ttl` when `--ttl` differs; nothing is sent when it
already matches. Value conveniences: TXT without quotes is quoted and split into
255-byte strings; for CNAME/NS/PTR/MX/SRV targets, `@` is the apex, a name with a
dot but no trailing dot is fully qualified (`mail.example.net`), a single label
is relative to the zone (`mail` → `mail.example.com.`).

```bash
hdnsctl records set example.com www A --value 192.0.2.10 --value 192.0.2.11 --ttl 300
hdnsctl records set example.com @ MX --value "10 mx1.example.net" --value "20 mx2.example.net"
hdnsctl records set example.com @ TXT --value "v=spf1 include:_spf.example.net -all"
```

### plan / apply

```bash
hdnsctl plan  <zone> -f desired.zone [--prune] [--manage-apex-ns] [--empty] [--detailed-exitcode]
hdnsctl apply <zone> -f desired.zone [--prune] [--dry-run] [--yes]
```

- Desired state is a BIND file parsed with `miekg/dns`; `$ORIGIN` defaults to the zone.
- The SOA is always ignored; the apex NS too unless `--manage-apex-ns`.
- Live RRSets missing from the file are deleted **only with `--prune`**;
  otherwise they are reported as skipped (`! keep`).
- Comparison is semantic: names case-insensitive, record sets order-insensitive,
  TXT by concatenated strings, CNAME/MX/NS/SRV targets as lower-case FQDNs,
  MX by (preference, target). A live RRSet with `ttl: null` is compared with the
  zone default TTL.
- TTL of a record without one: `$TTL`, else the previous record's TTL (RFC 1035),
  else `--default-ttl` (3600). Every created RRSet gets an explicit TTL. If the
  records of one RRSet have different TTLs, the lowest wins (with a warning).
- Record types Hetzner does not support (e.g. SPF, NAPTR) make plan/apply fail
  unless `--skip-unsupported`.
- `apply` runs deletes, then updates (`set_records`, `change_ttl`), then creates,
  waits for every action (polling with backoff, `--wait-timeout`) and stops at the
  first failure.
- `plan` uses a read-only client; `apply --dry-run` too. Neither can send a
  mutating request (enforced by tests).
- `--detailed-exitcode`: exit 2 when there are changes.

### verify

```bash
hdnsctl verify <zone> -f desired.zone --hetzner              # assigned Hetzner NS (token needed)
hdnsctl verify <zone> -f desired.zone --authoritative        # NS delegated by the parent
hdnsctl verify <zone> -f desired.zone --server ns1.example.net --server 192.0.2.53:5353
```

Queries every RRSet of the file at every server with RD=0 (UDP, TCP on
truncation), compares with the plan rules plus the TTL (`--ignore-ttl`), and
reports per server and per RRSet. Exit code 1 on any mismatch, missing RRSet,
answer without the AA bit, or error.

### delegation

```bash
hdnsctl delegation example.com [--expect-hetzner] [--resolver 192.0.2.1]
```

Finds the parent zone's servers with a recursive resolver, asks one of them
non-recursively for the delegation, and checks each delegated nameserver for an
authoritative SOA. `--expect-hetzner` exits 1 unless every delegated
nameserver is a Hetzner one (`*.ns.hetzner.com`, `*.ns.hetzner.de`).

### capture

```bash
hdnsctl capture example.com --server ns1.example.net [--names shop,app] [--names-file names.txt] [--only-names] [--types A,MX] [-f out.zone]
```

Queries names × types at one server (RD=0) and writes a BIND file. It follows
nothing and records CNAMEs as CNAMEs. **It cannot enumerate a zone**: records
under names that are not queried are missed; the output header says so. The
built-in list covers the apex, www, mail, smtp, imap, pop, ftp, webmail,
autodiscover, autoconfig, `_dmarc`, `_domainkey`, common DKIM selectors
(default, google, k1, s1, s2, selector1, selector2, mail, dkim) and common SRV
names; types A AAAA CNAME MX TXT NS CAA SRV. A random-name probe warns about
wildcards.

## Safety

- Destructive operations need `--yes` or an interactive `y/N`: `zones delete`,
  `zones import`, `records remove`, `records delete`, and `apply` with deletions,
  removed record values or `--prune`.
- **Agent mode never implies `--yes`**: without it, destructive operations are
  refused with a hint. Non-interactive runs (no terminal) behave the same.
- `apply` without `--yes` in a terminal shows the plan and asks.
- `--dry-run` uses a client that refuses every non-GET request.

## Output and agent mode

`-o table|json|yaml` on every command (table by default). Agent mode is enabled
by `--agent` or when one of these is set to `1`/`true`: `CLAUDECODE`,
`CLAUDE_CODE`, `CURSOR_AGENT`, `CURSOR`, `CODEX`, `OPENAI_CODEX`, `AIDER`,
`GITHUB_COPILOT`, `COPILOT_AGENT`, `CONTINUE_AGENT`, `AMAZON_Q`,
`FORCE_AGENT_MODE`, `HDNSCTL_AGENT_MODE`. Output is then one JSON envelope:

```json
{"success": true, "data": {}, "hint": "next step", "command": "hdnsctl zones list"}
{"success": false, "data": {}, "error": "verify example.com: 2 of 21 checks failed", "hint": "...", "command": "hdnsctl verify"}
```

Exit codes: `0` success, `1` error / mismatch / refused, `2` `plan
--detailed-exitcode` with changes, `3` internal error.

## Global flags

| Flag | Meaning |
| --- | --- |
| `-o, --output` | table, json, yaml |
| `-y, --yes` | confirm destructive operations |
| `--dry-run` | no mutating API request |
| `--agent` | force agent mode |
| `--config` | config file path |
| `--debug` | dump API requests/responses (Authorization redacted) |
| `-v, --verbose` | verbose logs |
| `--wait-timeout` | max wait per API action (default 5m) |
| `--no-color` | no colors |

Environment: `HCLOUD_TOKEN`, `HDNSCTL_TOKEN_FILE`, `HCLOUD_ENDPOINT` (API base
URL), `HDNSCTL_CONFIG_DIR`, `HDNSCTL_OUTPUT`, `HDNSCTL_AGENT_MODE`.

## API behaviour

- Lists fetch every page with `per_page=50` (the API maximum).
- Mutations return an action; hdnsctl polls `GET /zones/actions/{id}` with
  backoff until `success` or `error` (error details are reported) or the timeout.
- HTTP 429: idempotent GETs are retried after the `RateLimit-Reset` time,
  bounded to 60 s per wait; mutating requests are never retried automatically.
- Errors show the API's `code`, `message` and field details.

## Development

```bash
make build   # binary ./hdnsctl
make test    # go test ./...
make vet
```

Tests are hermetic: the API is an in-process mock built from the OpenAPI
spec (`internal/mockapi`) and DNS checks run against in-process `miekg/dns`
servers. No test talks to the network.

## License

MIT
