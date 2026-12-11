#!/usr/bin/env python3
"""Has the demo TSN sign and send VaultManager.setAuctionHouse(AuctionHouse) on Base Sepolia.

Run as root on the pqnet box after the cluster runs a signer with pqnet_set_auction_house.
Addresses come from deploy/base-sepolia/addresses.json; the signer checks them against its own
chain-config.json and refuses anything else. cast (Foundry image) does keccak, RLP and the send.
"""
import json, subprocess, sys, time, urllib.request

A = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "/opt/pqnet-deploy/deploy/base-sepolia/addresses.json"))
RPC, LEADER, KEYID = "https://sepolia.base.org", "http://127.0.0.1:18080", "pqnet-tsn-1"
def cast(*a):
    r = subprocess.run(["docker", "run", "--rm", "--network", "host", "--entrypoint", "cast", "ghcr.io/foundry-rs/foundry:stable", *a],
                       capture_output=True, text=True, timeout=120)
    if r.returncode: raise SystemExit("cast " + a[0] + ": " + r.stderr.strip()[:300])
    return r.stdout.strip()
def q(n):                                    # RLP integer: minimal big-endian, whole bytes, zero is empty
    h = format(n, "x") if n else ""
    return "0x" + ("0" if len(h) % 2 else "") + h

vm, ah, tsn, chain = A["vault_manager"], A["auction_house"], A["tsn_admin"], A["chain_id"]
current = cast("call", vm, "auctionHouse()(address)", "--rpc-url", RPC)
if current.lower() == ah.lower(): raise SystemExit("already set: " + current)
data = cast("calldata", "setAuctionHouse(address)", ah)
nonce = int(cast("nonce", tsn, "--rpc-url", RPC))
base = int(cast("base-fee", "--rpc-url", RPC))
prio = 1_000_000                              # 0.001 gwei
maxfee = 2 * base + prio
gas = int(int(cast("estimate", "--from", tsn, vm, data, "--rpc-url", RPC)) * 13 // 10)
fields = [q(chain), q(nonce), q(prio), q(maxfee), q(gas), vm, "0x", data, []]
digest = cast("keccak", "0x02" + cast("to-rlp", json.dumps(fields))[2:])

env = {"chain_id": chain, "nonce": nonce, "max_fee_per_gas": str(maxfee), "max_priority_fee_per_gas": str(prio),
       "gas": gas, "to": vm, "value": "0", "data": data}
sid = "pqnet-ah-%d" % int(time.time())
body = {"keyid": KEYID, "sessionid": sid, "message": digest[2:], "validation_type": "pqnet_set_auction_house",
        "tx_envelope": env, "tx_object": {"auction_house": ah}}
req = urllib.request.Request(LEADER + "/api/v1/signgen", json.dumps(body).encode(), {"Content-Type": "application/json"})
print("signgen:", urllib.request.urlopen(req, timeout=30).read().decode().strip()[:200])
for _ in range(90):
    time.sleep(1)
    st = json.load(urllib.request.urlopen(f"{LEADER}/api/v1/signgen/status?sessionid={sid}", timeout=15))
    if st.get("status") == "signing_failed": raise SystemExit("signer refused: " + str(st.get("error")))
    if st.get("status") == "signing_completed": break
else: raise SystemExit("no answer from the signer in 90 s")
e = st["ethereum"]; v = int(str(e["v"]), 0)
y = v - 27 if v >= 27 else v
raw = "0x02" + cast("to-rlp", json.dumps(fields + [q(y), q(int(e["r"], 16)), q(int(e["s"], 16))]))[2:]
# A wrong v recovers some other, unfunded address, and the node refuses the send.
print("tx:", cast("publish", raw, "--rpc-url", RPC))
time.sleep(6)
print("auctionHouse() now:", cast("call", vm, "auctionHouse()(address)", "--rpc-url", RPC))
