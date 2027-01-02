# openclose

A secrets firewall and audit log for AI coding agents.

Coding agents like Claude Code run shell commands, read your repo, and make
HTTP requests on your behalf. If your `.env` holds a Stripe key, the agent
can read it, paste it into a prompt that goes to the model provider, or
`curl` it to any host a prompt injection asks for. openclose keeps the real
secrets out of the agent's reach:

- Detected secrets are replaced with **placeholders**
  (`OC_SECRET_STRIPE_SECRET_KEY`) in the agent's environment.
- A local HTTPS proxy swaps the real value in **only** on requests to the
  host that secret is bound to (for example `api.stripe.com`).
- Every HTTP(S) request is **scanned** for real secret values and known credential
  shapes, and anything headed to the wrong host is refused with a 403.
- Every request is written to an **append-only, hash-chained SQLite log**,
  so editing a past row is detectable.

It ships as a single static Go binary. No telemetry, no API keys, no
sandbox of its own: it configures the agent CLI's existing sandbox and
becomes that sandbox's upstream proxy.

## Demo

All values below are fake. The `.env` holds a demo key; `openclose env`
shows what the agent's environment receives instead, and `bind` decides
which host may ever see the real value.

![placeholders and host binding](docs/screenshots/placeholders-and-binding.png)

Through the proxy, the placeholder becomes the real value for `httpbin.org`
(the bound host). The same placeholder toward `example.com`, the raw value
pasted into a request body, and an AWS key that was never in `.env` are all
refused.

![proxy substitution and blocked leaks](docs/screenshots/proxy-substitution-and-blocked-leaks.png)

Every request lands in the audit log. Each row stores the hash of the row
before it, so `log --verify` catches a row that was edited after the fact.

![hash-chained audit log tamper check](docs/screenshots/audit-log-tamper-check.png)

## How it works

**Placeholders.** openclose reads the `.env*` files at the repo root and
classifies each variable. A variable is treated as a secret when its name
looks secret (`*_KEY`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `*_PRIVATE*`,
or a built-in name such as `STRIPE_SECRET_KEY`), its value is at least 16
characters, it has no client-bundle prefix (`NEXT_PUBLIC_`, `VITE_`, ...),
and it is not a URL. Secrets are exported to the agent as
`OC_SECRET_<NAME>`; everything else passes through unchanged, except
non-secret names that would make a shell or the CLI load code or settings
(`PATH`, `LD_*`, `NODE_OPTIONS`, `GIT_*`, ...), which are skipped with a
warning; so are `CLAUDE_*` names when launching Claude Code.

**Host binding.** Each secret is bound to exact hosts. Common names have
built-in bindings (`STRIPE_SECRET_KEY` to `api.stripe.com`,
`GITHUB_TOKEN` to `github.com` / `api.github.com`, Supabase keys to the host
in `SUPABASE_URL`, and so on). `openclose bind NAME host` adds your own.
`SUPABASE_URL` and `STREAM_API_URL` only count when they are in the same
`.env*` file as the key, and never in an example or template file. If yours
are in different files, bind the key yourself.
AWS SigV4 credentials can never be bound, because a raw AWS key has no
legitimate destination.

**The proxy.** openclose generates a local CA and runs a TLS-intercepting
proxy (Go `net/http` + `crypto/tls`). Each proxy makes a random login when it
starts and answers 407 to clients that do not send it, so other users of the
machine cannot use it. Clients read the login from the proxy URL in their
environment. These 407s are not in the audit log. For each request it:

- substitutes a placeholder with the real value only when the destination
  matches that secret's binding (headers, path and query by default; bodies
  only with `bind --body`);
- scrubs real values back to placeholders on requests to the agent CLI's own
  API (for example `api.anthropic.com`), so secrets don't end up in the
  model's context;
- refuses any request that carries a secret, or its placeholder, toward a
  host it is not bound to (values are matched raw, JSON-escaped,
  percent-encoded, and inside base64 runs);
- scans for credential shapes that are not in `.env` at all (GitHub, Stripe,
  Anthropic, Slack tokens and AWS access keys are blocked off their home
  hosts; JWTs and private-key blocks are logged only);
- refuses to send a secret over plain `http://`, unless you allow it for that
  host with `openclose allow-http host`;
- refuses requests to private, link-local, shared (`100.64.0.0/10`, which
  Tailscale uses) and cloud metadata addresses, and request bodies in
  encodings it cannot inspect.

**Audit log.** Each request (allowed, substituted, scrubbed, refused, or a
failed TLS handshake) becomes one row in a SQLite database (WAL mode, via
the pure-Go `modernc.org/sqlite`). Each row stores the previous row's hash
and its own hash over all fields. `openclose log --verify` walks the chain
and names the first row that was modified.

**Protected sessions.** `openclose run -- claude` puts it all together: it
starts the proxy, writes a session settings file that configures Claude
Code's own sandbox (deny-read on `.env*`, openclose's state, and common
credential files such as `~/.ssh` and `~/.aws`; deny-write on the CLI's
settings files; a seeded network allowlist; openclose as the upstream
proxy), checks that the settings were not changed since the last session,
runs a canary probe to confirm the sandbox actually routes traffic through
the proxy, then launches the CLI with placeholders in its environment.

## Install and build

Requires Go 1.27+. Linux is the supported platform: protected sessions rely
on Claude Code's Linux sandbox (bubblewrap).

```sh
git clone https://github.com/jaxsonoles/openclose
cd openclose
CGO_ENABLED=0 go build -o openclose ./cmd/openclose
```

There are no prebuilt releases yet.

## Quickstart

```sh
openclose doctor                         # check bwrap, socat, CA, .env hygiene, CLI settings
openclose env                            # see which variables become placeholders
openclose bind MY_API_KEY api.example.com   # allow MY_API_KEY to reach that host
openclose run -- claude                  # start Claude Code in a protected session
openclose log                            # what went out, what was refused
openclose log --refused                  # only refusals
openclose log --verify                   # check the hash chain
```

To use the firewall without the session launcher, run the proxy on its own
and point a shell at it:

```sh
openclose proxy --listen 127.0.0.1:8723
# in another shell, using the exports it prints:
export HTTPS_PROXY=http://openclose:<login>@127.0.0.1:8723   # new login on every start
eval "$(openclose env)"
curl --cacert ~/.cache/openclose/ca.pem -H "Authorization: Bearer $MY_API_KEY" https://api.example.com/
```

All commands:

```
openclose run -- <cli> [args...]   start a protected session
openclose proxy                    run the proxy alone; set HTTPS_PROXY yourself
openclose env                      print the placeholder environment for this repo
openclose bind NAME host [--body]  reveal secret NAME only to host
openclose allow host               permit egress to host
openclose allow-http host          let bound secrets go to host over plain http
openclose allow-read path          let the agent read path
openclose log [--refused|--verify] show or verify the audit log
openclose doctor [--ack-drift]     check the environment
openclose version
```

State (CA key, audit log) lives in `~/.local/share/openclose`, policy in
`~/.config/openclose/policy`, and the public CA certificate in
`~/.cache/openclose`. The XDG variables are honored.

## Tests

```sh
go test ./...
go vet ./...
```

There are 126 unit and integration tests across 16 test files, including an
in-process end-to-end test of the MITM proxy against a local TLS server.
The `e2e/` package is a placeholder: the planned end-to-end flows under real
bubblewrap are not in the repo yet. The test suite assumes Linux paths and
file modes and does not pass on Windows.

## Limitations and threat model

openclose is v0.1 and has one user. Read this before trusting it.

- **It relies on the agent's sandbox.** openclose does not sandbox anything
  itself. If the CLI's sandbox is off, misconfigured, or escaped, the agent
  can read `.env` directly or skip the proxy. `run` probes the sandbox when
  the configuration changes or the last pass is over 7 days old (`--no-probe`
  skips it), and `doctor` checks the pieces, but a sandbox bug is out of scope.
- **Some secrets are not detected.** URLs with an embedded password (such as
  `DATABASE_URL`) and values under 16 characters are passed to the agent
  unchanged. openclose prints a warning for the URLs.
- **Responses are not scrubbed.** If a bound host echoes the real value back,
  as httpbin does in the demo, the agent sees it.
- **Only Claude Code is supported.** A Codex adapter exists but its sandbox
  contract is unverified, so `run` refuses it.
- **Linux only.** macOS (Seatbelt) is not supported yet.
- **The audit log is tamper-evident, not tamper-proof.** The hash chain
  catches edits to individual rows, but not deletion of the newest ones, and the log is unsigned and lives on the
  same disk as the rest of your files. Someone who can rewrite the whole
  database can rebuild a valid chain. Signing rows and anchoring the chain
  head off the machine is future work.
- **The proxy login does not stop your own processes.** Anything that runs as
  you outside the sandbox can read it from the agent's environment. Keep the
  proxy URL out of command lines (`curl -x ...`), which every user can see.
- **Private and tailnet hosts are out of reach.** There is no setting that lets
  the agent reach them through the proxy.
- **Only HTTP(S) egress is covered.** MCP servers that speak stdio, and any
  other channel that does not go through the proxy, are not scanned. WebSocket
  frames are tunnelled unscanned after the handshake.
- **Scanning is best-effort.** A secret that is split across requests,
  hashed, encrypted, or encoded some way other than JSON, percent-encoding,
  or base64 will not be recognized. Bodies over the 8 MiB buffering cap are
  scanned through a sliding window but cannot be rewritten.
- **The proxy terminates TLS.** It holds a local CA private key. Protect
  `~/.local/share/openclose` (doctor warns if its permissions are loose).

## Layout

```
cmd/openclose/     main and subcommands (stdlib flag, no CLI framework)
internal/secrets/  .env discovery, classification, built-in bindings, placeholders
internal/policy/   the policy file (bind / allow / allow-http / allow-read)
internal/proxy/    MITM proxy: CA, substitution, scanning, refusal
internal/audit/    append-only, hash-chained SQLite log
internal/adapter/  per-CLI knowledge (claude, codex) behind a registry
internal/settings/ session settings file, start/end hashing, drift detection
internal/probe/    sandbox enforcement probe and its cache
internal/doctor/   environment checks
internal/shim/     minimal socat stand-in for Claude's sandbox bridge
internal/paths/    state, config and cache directories
```

`CLAUDE.md` has the import rules that keep this layout honest (for example,
`proxy` never imports `secrets`; it gets secrets through an interface).

## How it was built

openclose was built with Claude Code as the main pair programmer. The repo's
`CLAUDE.md` is the contract the agents worked under: build and test
commands, package boundaries, and what not to build. Several packages were
developed in parallel agent worktrees and merged (visible in the history),
and commits carry a `Co-Authored-By` trailer for the model.
