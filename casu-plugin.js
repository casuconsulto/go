/** vendored casu plug-in signature for go: declares local facts only; casu declares policy/gates. */
export default {
  project: "go",
  type: "service",
  traits: ["minifier", "go", "sqlite", "socket-activated", "passkey-auth"],
  workpaths: ["new-project"],
  kb: ["taxonomy", "laziness", "embed", "auth", "go"],
  doctorChecks: ["index", "tests", "plugin", "embed"],
  locations: { index: "index.md", tests: "tests/" },
  rollback: "remove registry entry, caddy snippet, units, /srv/projects/go-preview; link db is data/go.db there",
};
