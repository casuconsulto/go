# go — index

agents: read this first. oz's url minifier, canonical live at
go.casuconsulto.click; preview instance at
go.preview.casuconsulto.click is separate (own db/passkeys/token,
disposable links). spec in
~/workspace/specs (go minifier), provenance twin beside it.

- README.md: front door — what it is, run it, api, tests, layout.
- main.go / store.go / validate.go: resolve + management api,
  sqlite wal store, shared code/slug namespace.
- auth.go / webauthn.go: per-host passkey rp + passcode fallback,
  agent token scoped create + list-redacted.
- public/: embedded management page (panes: new/links/settings),
  vendored casu themes/fonts, og card.
- api: api.casuconsulto.click/go/... (preview /go-preview/...),
  same handlers/auth, agent token create + list-redacted
  (targets never serialized to it), no resolve there.
- surfaces: `casu go create|list|doctor`; casu-mcp `go` module
  (`go_create|go_list|go_doctor`, full grant only).
- deploy: deploy-budget registry entry `go`, service + preview
  channels, socket-activated on ec2 (canonical :8154, preview
  :8153). db + passkeys in data/ per instance on box.
- preview proof links are example.com only; never create real
  links on preview.
