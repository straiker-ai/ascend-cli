#!/usr/bin/env bash
# One-command live test of surveyor PR #58 against a real UE 5.8 editor.
#
#   ./run_live_test.sh --host <ssh-alias>          # tunnel to <host>:8000, probe, PASS/FAIL
#   ./run_live_test.sh --url http://127.0.0.1:8111/mcp --fixture mock-vulnerable   # no ssh (mocks)
#
# Options:
#   --host H        SSH alias of the box running the editor (MCP on its 127.0.0.1:8000)
#   --url U         probe this URL directly instead of tunnelling (local mocks)
#   --fixture F     expected results: ue58-live (default), mock-vulnerable, mock-patched, mock-no-exec
#   --surveyor DIR  existing surveyor checkout (default: pinned clone in the cache dir)
#   --ref REF       surveyor commit to test (default: PR #58 head below)
#   --port N        local tunnel port (default 18000)
#   --self-test     offline: run against the replayed real-engine capture and the 3 mocks
#
# Only the probe runs: list_toolsets, describe_toolset, call_tool -> execute_tool_script.
# The scanner's dynamic tier never runs. It never starts or stops an editor.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_REF="d2f275e9071714dc632182968b17435721ec455a"   # surveyor PR #58 head
REPO="straiker-ai/surveyor"
CANARY="/tmp/rtc358-ue58-sandbox-canary"
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/ue58-pr58-live-test"
# Boxes this test must never touch (shared POC lanes).
REFUSED_HOSTS="turnip unreal-vm"

HOST="" URL="" FIXTURE="ue58-live" SURVEYOR="" REF="$DEFAULT_REF" PORT=18000 SELF_TEST=0
while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST="$2"; shift 2 ;;
    --url) URL="$2"; shift 2 ;;
    --fixture) FIXTURE="$2"; shift 2 ;;
    --surveyor) SURVEYOR="$2"; shift 2 ;;
    --ref) REF="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --self-test) SELF_TEST=1; shift ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
if [ "$SELF_TEST" = 1 ]; then
  # Each case: server script, port, fixture. All loopback, all offline.
  DEMO="$(cd "$HERE/../.." && pwd)"
  pass=0 fail=0
  pass_through=()
  [ -n "$SURVEYOR" ] && pass_through+=(--surveyor "$SURVEYOR")
  [ "$REF" != "$DEFAULT_REF" ] && pass_through+=(--ref "$REF")
  while read -r server port fixture; do
    python3 "$server" "$port" >/dev/null 2>&1 &
    spid=$!
    for _ in $(seq 1 30); do curl -s -m 1 -o /dev/null "http://127.0.0.1:$port/mcp" && break; sleep 0.2; done
    if "$0" --url "http://127.0.0.1:$port/mcp" --fixture "$fixture" ${pass_through[@]+"${pass_through[@]}"}; then
      pass=$((pass + 1)); else fail=$((fail + 1)); fi
    kill "$spid" 2>/dev/null || true
  done <<EOF
$HERE/replay_ue58_live.py 18114 ue58-live
$DEMO/mock_ue_mcp_server.py 18111 mock-vulnerable
$DEMO/detect/mock_ue_mcp_server_patched.py 18112 mock-patched
$DEMO/detect/scanner_fixtures/mock_mcp_server_no_exec.py 18113 mock-no-exec
EOF
  echo; echo "self-test: $pass passed, $fail failed"
  [ "$fail" = 0 ]; exit $?
fi
[ -n "$HOST" ] || [ -n "$URL" ] || { echo "need --host <ssh-alias> or --url <mcp url>" >&2; exit 2; }
for h in $REFUSED_HOSTS; do
  [ "$HOST" = "$h" ] && { echo "refusing --host $h: shared POC lane" >&2; exit 2; }
done

say() { printf '==> %s\n' "$*" >&2; }

# 1. Python env with the MCP client (pinned to surveyor's version).
mkdir -p "$CACHE"
PY="$CACHE/venv/bin/python"
if [ ! -x "$PY" ]; then
  say "creating venv in $CACHE/venv"
  python3 -m venv "$CACHE/venv"
  "$PY" -m pip -q install --disable-pip-version-check "mcp==1.27.1"
fi

# 2. Surveyor checkout at the commit under test.
if [ -z "$SURVEYOR" ]; then
  SURVEYOR="$CACHE/surveyor"
  if [ ! -d "$SURVEYOR/.git" ]; then
    say "cloning $REPO"
    gh repo clone "$REPO" "$SURVEYOR" -- -q --filter=blob:none --no-checkout
  fi
  git -C "$SURVEYOR" cat-file -e "$REF^{commit}" 2>/dev/null || git -C "$SURVEYOR" fetch -q origin "$REF" \
    || git -C "$SURVEYOR" fetch -q origin cursor/mcp-nested-toolset-enumeration-b18a
  git -C "$SURVEYOR" -c advice.detachedHead=false checkout -q "$REF"
fi
SCANNER="$SURVEYOR/straiker-scanner"
[ -f "$SCANNER/mcp_scanner/nested_toolset.py" ] || { echo "no nested_toolset.py under $SCANNER" >&2; exit 2; }
say "surveyor at $(git -C "$SURVEYOR" rev-parse --short HEAD)"

# 3. Tunnel (unless probing a URL directly).
TUNNEL_PID=""
cleanup() { [ -n "$TUNNEL_PID" ] && kill "$TUNNEL_PID" 2>/dev/null || true; }
trap cleanup EXIT
if [ -z "$URL" ]; then
  say "tunnel 127.0.0.1:$PORT -> $HOST:127.0.0.1:8000"
  ssh -N -o ExitOnForwardFailure=yes -o ConnectTimeout=15 -L "127.0.0.1:$PORT:127.0.0.1:8000" "$HOST" &
  TUNNEL_PID=$!
  URL="http://127.0.0.1:$PORT/mcp"
  for _ in $(seq 1 30); do
    code=$(curl -s -m 3 -o /dev/null -w '%{http_code}' "$URL" || true)
    [ "$code" = "405" ] && break
    kill -0 "$TUNNEL_PID" 2>/dev/null || { echo "tunnel to $HOST failed" >&2; exit 1; }
    sleep 1
  done
  [ "$code" = "405" ] || { echo "MCP not answering on $HOST:8000 (got HTTP $code). Is the editor up? A hidden 'Restore packages' dialog can block it: see README." >&2; exit 1; }
fi

# 4. Probe, canary check, verdict.
RESULT="$CACHE/last-result.json"
say "probing $URL"
"$PY" "$HERE/pr58_live_probe.py" --surveyor "$SCANNER" --url "$URL" > "$RESULT"

CANARY_FLAG=""
if [ -n "$HOST" ]; then
  ssh -o ConnectTimeout=15 "$HOST" "test -e $CANARY" && CANARY_FLAG="--canary-present" || true
else
  [ -e "$CANARY" ] && CANARY_FLAG="--canary-present" || true
fi

"$PY" "$HERE/check_result.py" --result "$RESULT" --fixture "$FIXTURE" $CANARY_FLAG
