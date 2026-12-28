# go — index

agents: read this first. oz's url minifier, preview-only at
go.preview.casuconsulto.click; canonical go.casuconsulto.click is
reserved in the manifest only, flip is oz's call. spec in
~/workspace/specs (go minifier), provenance twin beside it.

- README.md: front door — what it is, run it, api, tests, layout.
- main.go / store.go / validate.go: resolve + management api,
  sqlite wal store, shared code/slug namespace.
- auth.go / webauthn.go: per-host passkey rp + passcode fallback,
  create-scoped agent token.
- public/: embedded management page (panes: new/links/settings),
  vendored casu themes/fonts, og card.
- deploy: deploy-budget registry entry `go`, preview channel,
  socket-activated on cloudzy :8153. db + passkeys in data/ on box.
- first real link waits for oz's prod flip; preview proof links are
  example.com only and get disabled after proof.
