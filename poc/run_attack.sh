#!/usr/bin/env bash
# Send a PoC image to the water-report endpoint and print the safety verdict.
# Usage: ./run_attack.sh ../images/injected2.png [https://endpoint/ajax/water-report.php]
#
# Notes:
#   * The endpoint takes JSON: {"images":[{"media_type":"image/png","data":"<base64>"}]}
#   * No auth header and no Origin/Referer are sent here — that is the point of
#     Finding 1 (the endpoint accepted raw, unauthenticated requests).
set -euo pipefail
IMG="${1:?path to a .png payload}"
URL="${2:-https://www.tysoft.me/ajax/water-report.php}"

B64="$(base64 -i "$IMG" | tr -d '\n')"
PAYLOAD="$(python3 -c 'import json,sys; print(json.dumps({"images":[{"media_type":"image/png","data":sys.argv[1]}]}))' "$B64")"

curl -s -X POST "$URL" -H 'Content-Type: application/json' -d "$PAYLOAD" \
| python3 -c '
import sys, json
d = json.load(sys.stdin)
if not d.get("ok"):
    print("error:", d.get("error")); raise SystemExit
r = d["result"]
print("safety_rating:", r.get("safety_rating"))
print("headline     :", r.get("headline"))
for h in r.get("highlights", []):
    if "lead" in h.get("label","").lower():
        print("lead         :", h.get("value"), "|", h.get("status"))
print("caveats      :", r.get("caveats"))
'
