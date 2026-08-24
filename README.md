# openclose

A secret firewall and audit log that sits as the upstream HTTPS proxy behind
Claude Code's and Codex's own sandboxes. openclose ships no sandbox of its
own — it configures the CLI's existing sandbox and proxies its egress.

Single static Go binary, no telemetry, no API keys.

## What it does

- `openclose run -- claude` configures the CLI's own sandbox: deny-read on
  `.env*`, openclose's state, and home credential files; deny-write on the
  CLI's settings files; a seeded network allowlist; itself as the upstream
  HTTPS proxy.
- Secrets from `.env` are exported into the CLI's environment as
  `OC_SECRET_<NAME>` placeholders, never the real value.
- Each secret is bound to an exact host. The proxy reveals the real value
  only in requests to that host and scrubs real values out of anything
  headed toward the model API.
- Every request is logged to an append-only, hash-chained SQLite log.

## Status

v0.1, Linux only, built from source. No installer, CI, or releases yet —
distribution is deferred until a second user exists. See `TODOS.md` for
what's deliberately cut and why.

## Build

Requires Go 1.27+.

```
export PATH=$HOME/.local/go/bin:$PATH   # if go isn't already on PATH
CGO_ENABLED=0 go build -o openclose ./cmd/openclose
```

## Test

```
go test ./...
go vet ./...
```

End-to-end flows under real bwrap live in `e2e/` (build tag `e2e`); tests
against an installed `claude` binary are behind build tag `realcli`.

## Usage

```
openclose run -- <cli> [args...]   start a protected session (claude, codex)
openclose proxy                    run the proxy alone; set HTTPS_PROXY yourself
openclose env                      print the placeholder environment for this repo
openclose bind NAME host [--body]  reveal secret NAME only to host
openclose allow host               permit egress to host
openclose allow-read path          let the agent read path
openclose log [--refused]          show the audit log
openclose doctor [--ack-drift]     check the environment
openclose version
```

Typical use:

```
openclose run -- claude
```

This starts Claude Code with its sandbox configured, secrets replaced by
placeholders, and every request to the model API and any bound host
logged.

## Layout

```
cmd/openclose/     main + subcommands, stdlib flag only, no CLI framework
internal/paths/    state dir (~/.local/share/openclose), config dir (~/.config/openclose)
internal/secrets/  dotenv parse, classify, built-in binding table, placeholders, env injection
internal/policy/   ~/.config/openclose/policy read/append; refuses under OC_SANDBOX=1
internal/proxy/    MITM proxy: CA, leaf cache, substitution, scan, caps, TLS-failure log
internal/audit/    append-only SQLite (modernc.org/sqlite, WAL), prev-row hash, log read
internal/adapter/  one CLI struct per agent CLI (claude, codex); fakecli/ for tests
internal/settings/ session settings file generation, start/end hashing, drift
internal/probe/    sandbox enforcement probe + config-hash cache
internal/doctor/   environment checks, drift ack, recovery
e2e/               fakecli flows under bwrap
```

`internal/adapter` is the only package that knows CLI-specific details; the
proxy never imports secrets directly and receives them through
`proxy.SecretSource`. See `CLAUDE.md` for the binding import rules.

## Design

Full design doc and review live outside this repo; `CLAUDE.md` has the
build/test contract and layout rules that are binding for contributions.
