#!/bin/bash
# End-to-end check of the demo TSN through the playground on the box (run as root or pqnet).
# Opens two vaults, closes one through repay_mpc and one through liq_mpc (both Schnorr
# signatures come from the cb-mpc cluster), and tries one cheat. Prints txids and the signer.
set -u
PG=${PG:-http://127.0.0.1:8091}
wait_job() { for _ in $(seq 1 120); do J=$(curl -s "$PG/pg/job/$1"); case $(echo "$J" | python3 -c 'import json,sys;print(json.load(sys.stdin)["state"])') in done|error) echo "$J"; return;; esac; sleep 3; done; echo '{"state":"timeout"}'; }
field() { python3 -c "import json,sys;d=json.load(sys.stdin);print(eval(sys.argv[1]))" "$1"; }
for LEAF in repay_mpc liq_mpc; do
  J=$(curl -s -X POST -H 'X-Forwarded-For: 127.0.0.1' "$PG/pg/vault" -d '{}' | field 'd["id"]')
  R=$(wait_job "$J"); VID=$(echo "$R" | field 'd["result"]["id"] if d["state"]=="done" else "ERR "+str(d.get("error"))')
  echo "vault $VID opened"; case $VID in ERR*) exit 1;; esac
  curl -s "$PG/pg/vault/$VID" | field '"signer: "+str(d.get("signer"))'
  [ "$LEAF" = liq_mpc ] && { J=$(curl -s -X POST "$PG/pg/vault/$VID/cheat" -d '{"case":"exit_early"}' | field 'd["id"]'); echo "cheat exit_early: $(wait_job "$J" | field 'd["state"]+" "+str(d.get("result",d.get("error")))[:160]')"; }
  J=$(curl -s -X POST "$PG/pg/vault/$VID/spend" -d "{\"leaf\":\"$LEAF\"}" | field 'd["id"]')
  echo "$LEAF: $(wait_job "$J" | field 'd["state"]+" "+str(d.get("result",d.get("error")))[:300]')"
done
