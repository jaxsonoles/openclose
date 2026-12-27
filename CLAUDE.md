# openclose — repo rules

Secret firewall + audit log that sits as the upstream HTTPS proxy behind Claude
Code's / Codex's own sandboxes. Single static Go binary. The architecture
below is settled; do not re-litigate it without a concrete reason.

## Build / test

- Build: `CGO_ENABLED=0 go build -o openclose ./cmd/openclose`
- Test: `go test ./...`. `e2e/` is reserved for end-to-end flows under real
  bwrap (not written yet); tests against the installed `claude` binary go
  behind `//go:build realcli`.
- `go vet ./...` must be clean.

## Layout and import rules (binding)

```
cmd/openclose/     main + subcommands, stdlib flag only, no CLI framework
internal/paths/    state dir (~/.local/share/openclose), config dir (~/.config/openclose)
internal/secrets/  dotenv parse, Classify, built-in binding table, placeholders, env injection
internal/policy/   ~/.config/openclose/policy read/append; refuses under OC_SANDBOX=1
internal/proxy/    MITM proxy: CA, leaf cache, substitution, scan, caps, TLS-failure log
internal/audit/    append-only SQLite (modernc.org/sqlite, WAL), prev-row hash, log read
internal/adapter/  one CLI struct per agent CLI (claude, codex); fakecli/ for tests
internal/settings/ session settings file generation, start/end hashing, drift
internal/probe/    sandbox enforcement probe + config-hash cache
internal/doctor/   environment checks, drift ack, recovery
e2e/               reserved for fakecli flows under bwrap; no tests yet
```

- `internal/adapter` is the **only** package that knows CLI specifics.
- Nothing imports two adapters' internals; `adapter` exposes a registry.
- `proxy` never imports `secrets`. It receives secrets through `proxy.SecretSource`;
  `cmd/openclose` does the conversion from `secrets.Table`.
- `proxy` may import `audit` (same lane).
- Do not build a sandbox. openclose never execs bwrap. It configures the CLI's own sandbox.
- No API keys anywhere. No telemetry.

## Git

Conventional commits, scoped (`feat(proxy): …`, `test(secrets): …`). Never commit
to `main`. Distribution (installer, CI, releases) is deferred until a second user
exists — do not add it.
