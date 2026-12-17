#!/bin/sh
# M5.2 stage A (spec 10.4): a phone-side HTTP client syncs ops between two
# engines using only the bridge — no TCP session between the engines. Two
# desktop engines run with --bridge; the "phone" (curl here, BridgeClient in
# the plugin) pulls ops from one and pushes them to the other, both ways.
set -e
cd "$(dirname "$0")/../.."
CLI=target/debug/senku-cli
TMP=$(mktemp -d /tmp/senku-stage-a.XXXXXX)
PORT_A=8791
PORT_B=8792

cleanup() { pkill -f "senku-cli serve --db $TMP" 2>/dev/null || true; }
trap cleanup EXIT

rm -f $TMP/a.db* $TMP/b.db*

# mutual pairing before the engines start
$CLI pair --db $TMP/a.db > $TMP/qr-a
$CLI pair --db $TMP/b.db > $TMP/qr-b
QR_A=$(cat $TMP/qr-a | head -1)
QR_B=$(cat $TMP/qr-b | head -1)
$CLI add-peer --db $TMP/a.db --qr "$QR_B" >/dev/null
$CLI add-peer --db $TMP/b.db --qr "$QR_A" >/dev/null

# each side gets its own note
$CLI put --db $TMP/a.db --collection files --doc from-a.md --value '"# from A"' >/dev/null
$CLI put --db $TMP/b.db --collection files --doc from-b.md --value '"# from B"' >/dev/null

# both engines with an HTTPS bridge
$CLI serve --db $TMP/a.db --no-mdns --addr 0.0.0.0:0 --bridge 0.0.0.0:$PORT_A >/dev/null 2>&1 &
$CLI serve --db $TMP/b.db --no-mdns --addr 0.0.0.0:0 --bridge 0.0.0.0:$PORT_B >/dev/null 2>&1 &
sleep 2

TOKEN_A=$($CLI bridge-info --db $TMP/a.db | grep -o '"token": "[^"]*"' | cut -d'"' -f4)
TOKEN_B=$($CLI bridge-info --db $TMP/b.db | grep -o '"token": "[^"]*"' | cut -d'"' -f4)

# --- the "phone": pull from B, push to A, then pull from A, push to B ---
OPS_B=$(curl -sk -X POST https://127.0.0.1:$PORT_B/pull \
  -H "Authorization: Bearer $TOKEN_B" -H 'Content-Type: application/json' \
  -d '{"have": {}}')
echo "phone pulled from B: $(echo "$OPS_B" | head -c 120)…"
PUSHED=$(curl -sk -X POST https://127.0.0.1:$PORT_A/push \
  -H "Authorization: Bearer $TOKEN_A" -H 'Content-Type: application/json' \
  -d "{\"ops\": $(echo "$OPS_B" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.stringify(JSON.parse(s).ops)))')}")
echo "pushed to A: $PUSHED"

OPS_A=$(curl -sk -X POST https://127.0.0.1:$PORT_A/pull \
  -H "Authorization: Bearer $TOKEN_A" -H 'Content-Type: application/json' \
  -d '{"have": {}}')
PUSHED_B=$(curl -sk -X POST https://127.0.0.1:$PORT_B/push \
  -H "Authorization: Bearer $TOKEN_B" -H 'Content-Type: application/json' \
  -d "{\"ops\": $(echo "$OPS_A" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.stringify(JSON.parse(s).ops)))')}")
echo "pushed to B: $PUSHED_B"

# --- verify convergence through the bridge alone ---
sleep 1
A_SEES_B=$($CLI get --db $TMP/a.db --collection files --doc from-b.md)
B_SEES_A=$($CLI get --db $TMP/b.db --collection files --doc from-a.md)
echo "A sees from-b.md: $A_SEES_B"
echo "B sees from-a.md: $B_SEES_A"

[ "$A_SEES_B" = '"# from B"' ] || { echo "FAIL: A missing B note"; exit 1; }
[ "$B_SEES_A" = '"# from A"' ] || { echo "FAIL: B missing A note"; exit 1; }
echo "PASS: stage A bridge round-trip — engines synced via HTTPS only"
