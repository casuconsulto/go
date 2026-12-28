#!/bin/bash
# contract test against a live go instance: management gated,
# agent create -> both forms resolve byte-exact -> disable -> 410.
# usage: GO_TEST_BASE=https://go.preview.casuconsulto.click \
#        GO_AGENT_TOKEN=... tests/contract.sh
set -u
BASE="${GO_TEST_BASE:-http://127.0.0.1:8153}"
TOKEN="${GO_AGENT_TOKEN:-}"
fail=0
check() { # name expected actual
  if [ "$2" = "$3" ]; then echo "ok   $1"; else
    echo "FAIL $1: want $2 got $3"; fail=1; fi
}

code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/links")
check "management gated unauthenticated" 401 "$code"

code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/healthz")
check "healthz" 200 "$code"

TARGET='https://example.com/contract?x=1&y=%20#payload=abc%3D%3D&v=2'
SLUG="contract-$$"
resp=$(curl -s -X POST "$BASE/api/links" \
  -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d "{\"url\":\"$TARGET\",\"slug\":\"$SLUG\"}")
CODE=$(printf '%s' "$resp" | python3 -c 'import json,sys; print(json.load(sys.stdin)["code"])')
check "create returns 8-char code" 8 "${#CODE}"

for name in "$CODE" "$SLUG"; do
  loc=$(curl -sI "$BASE/$name" | tr -d '\r' | awk 'tolower($1)=="location:"{print $2}')
  check "resolve $name byte-exact" "$TARGET" "$loc"
done

# agent token cannot disable; that needs oz's session, so the
# disable leg runs only when a session cookie is supplied.
if [ -n "${GO_SESSION_COOKIE:-}" ]; then
  curl -s -X PATCH "$BASE/api/links/$CODE" \
    -H "Cookie: go_session=$GO_SESSION_COOKIE" \
    -H "Origin: $BASE" -H 'content-type: application/json' \
    -d '{"disabled":true}' > /dev/null
  code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/$SLUG")
  check "disabled slug is 410" 410 "$code"
else
  echo "skip disable leg (no GO_SESSION_COOKIE)"
fi

exit $fail
