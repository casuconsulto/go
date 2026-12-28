# go

go is oz's url minifier: short links under `go.casuconsulto.click`.
paste a long url, get back a short one you can actually send
somewhere. the canonical host is reserved; the service currently
runs at the preview host, `go.preview.casuconsulto.click`, and the
flip to canonical is oz's call.

every link gets two names. the first is a generated 8-character
base62 id, the same short-id pattern la.playa uses for tracks
(`go.casuconsulto.click/96XzckqN`). the second is an optional custom
slug you pick yourself (`go.casuconsulto.click/demo-link`). both
names resolve to the same destination and share the same state:
disable or expire a link and both forms stop working; clicks count
against the link, not the name you used. send whichever form fits
the moment. ids are case-sensitive; slugs are lowercase. the two
namespaces are shared, so a slug can never collide with an existing
id or slug, and a generated id never collides with a slug.

only oz can create or manage links. resolving a link is public, but
there is no public creation and this is not an open redirector.
management sign-in is a passkey bound to the host itself, with a
passcode as bootstrap and fallback. tacitus can also create links
through a scoped agent token that works on the create endpoint and
nothing else, so oz can paste a url in chat and get the short forms
back.

targets are stored exactly as given. if the destination carries a
query string or a fragment payload, both survive byte-exact into
the redirect. redirects are 302, so a destination can be edited
later and every already-sent short link follows. links can be
disabled, given an expiry, edited, or deleted. the service counts
clicks and remembers the last click time; it does not log ip
addresses or user agents.

## running it

the service is a single go binary with the web page embedded, backed
by one sqlite database file in wal mode.

```sh
go build -o go .
GO_DB=data/go.db \
GO_AUTH_STORE=data/passkeys.json \
GO_SECRET=... \
CASU_UI_PASSCODE_HASH=... \
GO_AGENT_TOKEN=... \
./go
```

it listens on `127.0.0.1:8153` by default (`HOST`/`PORT` to change),
accepts systemd socket activation, and exits after ten idle minutes
when `GO_IDLE_EXIT_SECONDS=600` is set, so the box loads nothing it
does not need. management fails closed when the secret or passcode
hash is missing; resolving keeps working.

configuration, all by environment:

- `GO_DB` — sqlite path (default `data/go.db`)
- `GO_AUTH_STORE` — enrolled passkeys json (default `data/passkeys.json`)
- `GO_SECRET` — session and challenge signing secret
- `CASU_UI_PASSCODE_HASH` — sha256 hex of the management passcode
- `GO_AGENT_TOKEN` — create-only bearer token for tacitus
- `GO_ORIGINS` — comma-separated origins allowed for passkey ceremonies
- `GO_TOKEN_FILE` — deploy token file served at `/.deploy-token`
- `GO_IDLE_EXIT_SECONDS` — idle exit for socket activation

## api

management endpoints need a session cookie, except create, which
also accepts the agent token:

- `POST /api/links` `{url, slug?, expires_at?}` — create; returns
  the link with both `id_url` and `slug_url`
- `GET /api/links?q=` — list and search
- `PATCH /api/links/{code}` — edit url, slug, disabled, expiry
- `DELETE /api/links/{code}` — delete
- `GET /{code}` or `GET /{slug}` — public 302 redirect
- `GET /healthz` — liveness and whether auth is configured
- `GET /api/auth` — auth summary for doctor probes

only http and https destinations are accepted. urls with embedded
credentials, local or private hosts, and this service's own hosts
are refused, as are reserved slugs like `api` and `login`.

## tests

```sh
go test ./...
```

the suite covers code minting and shared-namespace collisions,
slug and url validation, byte-exact query-plus-fragment
round-tripping through create and resolve, auth gating and agent
token scope, disable/expiry/click counting, and a synthetic
passkey register-and-login ceremony. `tests/contract.sh` runs the
same create-resolve-disable round trip against a live instance.

## layout

- `main.go` — routes, resolve, management api, rate limits, idle exit
- `store.go` — sqlite schema and link storage
- `validate.go` — slug and target validation, reserved names
- `auth.go` — sessions, passcode, agent token, challenges
- `webauthn.go` — minimal passkey verification (attestation none)
- `public/` — the management page, embedded in the binary
- `tools/make-og.py` — regenerates the 1200×630 og card
- `scripts/build-static.py` — stamped static fallback snapshot
- `casu.json` / `casu-plugin.js` — casu manifest and plug-in signature

deploys go through the deploy-budget driver using the `go` registry
entry; the preview build is socket-activated on the cloud box.
rollback is removing the registry entry, caddy snippet, units, and
`/srv/projects/go-preview`; the link database lives in its `data/`
directory, outside the synced binary.
