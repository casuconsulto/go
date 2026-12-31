# go

go is oz's url minifier: short links under `go.casuconsulto.click`.
paste a long url, get back a short one you can actually send
somewhere. canonical is live at `go.casuconsulto.click`; a separate
preview instance runs at `go.preview.casuconsulto.click` with its
own database, unified-auth client, and agent token — links created there are
disposable and never migrate to canonical.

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

only a scoped principal can create or manage links. resolving a
link is public, but there is no public creation and this is not an
open redirector. management sign-in is unified auth
(auth.casuconsulto.click, oidc-lite code + PKCE; clients `go` /
`go-preview`, scopes `go:links:create/read/manage` — create needs
create, list/inspect need read, edit/disable/delete need manage).
no local passcode or per-host passkey; the old `go_session` cookie
is never accepted. tacitus can also create links through a scoped
agent token — create plus a redacted list (codes, both short urls,
state, clicks; never a target, not even its host) and nothing
else — so oz can paste a url in chat and get the short forms back.
inspect, edit, disable, and delete stay session + manage-scope only.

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
AUTH_CLIENT_GO_SECRET=... \
GO_AGENT_TOKEN=... \
./go
```

it listens on `127.0.0.1:8153` by default (`HOST`/`PORT` to change),
accepts systemd socket activation, and exits after ten idle minutes
when `GO_IDLE_EXIT_SECONDS=600` is set, so the box loads nothing it
does not need. management fails closed when the client secret is missing; resolving keeps working.

configuration, all by environment:

- `GO_DB` — sqlite path (default `data/go.db`)
- `AUTH_CLIENT_GO_SECRET` / `AUTH_CLIENT_GO_PREVIEW_SECRET` —
  unified-auth client secret for this instance (chosen by
  `GO_API_PREFIX`; `AUTH_CLIENT_SECRET` overrides either)
- `AUTH_ISSUER` — IdP base (default `https://auth.casuconsulto.click`)
- `AUTH_CLIENT_ID` / `AUTH_REDIRECT_URI` — client overrides
  (defaults derive from `GO_API_PREFIX`)
- `GO_SECRET` — pending-login cookie signing secret (falls back
  to the client secret)
- `GO_AGENT_TOKEN` — agent bearer token for tacitus, scoped
  create + list-redacted by route
- `GO_PUBLIC_BASE` — resolve base used in returned link urls
  (`https://go.casuconsulto.click` canonical, preview host on preview)
- `GO_API_PREFIX` — api-host prefix this instance serves
  (`/go` canonical, `/go-preview` preview)
- `GO_TOKEN_FILE` — deploy token file served at `/.deploy-token`
- `GO_IDLE_EXIT_SECONDS` — idle exit for socket activation

## api

two surfaces, same handlers and auth. on the go host under
`/api/`, and on the api host under the estate prefix
`https://api.casuconsulto.click/go/...` (preview instance:
`/go-preview/...`). management endpoints need a unified-auth session
cookie (mutations also need the `x-csrf-token` from `GET /api/auth`), except create and list, which also accept the agent
token (`Authorization: Bearer …`). with the token, create
returns the redacted view and list returns redacted rows —
targets are never serialized to it, and list search matches
code/slug only, never targets. inspect/edit/disable/delete
are session + scope only on either surface.

| route (api host) | go-host twin | auth | does |
|---|---|---|---|
| `POST /go/links` | `POST /api/links` | agent token or session | create `{url, slug?, expires_at?}` → `201` with both `id_url` and `slug_url` (go-host urls) |
| `GET /go/links?q=` | `GET /api/links?q=` | session (full) or agent token (redacted) | list and search; agent rows carry no target, q matches code/slug only |
| `GET /go/links/{code}` | `GET /api/links/{code}` | session | inspect one link by code or slug |
| `PATCH /go/links/{code}` | `PATCH /api/links/{code}` | session | edit url, slug, disabled, expiry |
| `DELETE /go/links/{code}` | `DELETE /api/links/{code}` | session | delete (tombstone; name never reused) |
| `GET /go/healthz` | `GET /healthz` | public | liveness + auth configured |
| `GET /go/api/auth` | `GET /api/auth` | public | auth summary for doctor probes |

resolving is not an api route: `GET go.casuconsulto.click/{code}`
(or slug) is the public 302, and the api host never redirects.
surfaces over the same api core: `casu go create|list|doctor`
in casu, and the casu-mcp `go` module (`go_create`, `go_list`,
`go_doctor` at `mcp.casuconsulto.click/go`, full grant only) so
a conversation can trigger it programmatically. neither is a
second implementation; both ride the agent token scope above.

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
token scope on both surfaces (create + list-redacted, target
never serialized to the token, search is not an oracle), disable/expiry/click counting, and a synthetic
unified-auth flow against a synthetic IdP stub (redirect + PKCE,
callback, scope matrix, csrf, old cookie refused). `tests/contract.sh` runs the
same create-resolve-disable round trip against a live instance.

## layout

- `main.go` — routes, resolve, management api, rate limits, idle exit
- `store.go` — sqlite schema and link storage
- `validate.go` — slug and target validation, reserved names
- `auth.go` — unified-auth oidc-lite client, opaque sessions,
  scope guards, csrf, agent token
- `public/` — the management page, embedded in the binary
- `tools/make-og.py` — regenerates the 1200×630 og card
- `scripts/build-static.py` — stamped static fallback snapshot
- `casu.json` / `casu-plugin.js` — casu manifest and plug-in signature

deploys go through the deploy-budget driver using the `go` registry
entry; the preview build is socket-activated on the cloud box.
rollback is removing the registry entry, caddy snippet, units, and
`/srv/projects/go-preview`; the link database lives in its `data/`
directory, outside the synced binary.

## glossary

| term | meaning |
|---|---|
| casu | the org's infrastructure/registry tool |
| preview | the pre-production deployment used to check changes |
| estate | the whole set of projects and servers |
| oz | the maintainer |
| tacitus | the maintainer's AI agent |
| la.* | modules of the local agent (the program on the maintainer's own machine) |
