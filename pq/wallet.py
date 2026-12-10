"""surge-pqnet wallet: a P2MR wallet with SHRINCS and Schnorr leaves, plus timelocked 2-of-3 vaults.

  python3 -I pq/wallet.py init                       # new wallet in ~/.pqnet-wallet.json
  python3 -I pq/wallet.py address                    # your receive address (tb1z...)
  python3 -I pq/wallet.py faucet                     # ask the faucet for coins
  python3 -I pq/wallet.py balance
  python3 -I pq/wallet.py send ADDRESS AMOUNT [--schnorr] [--stateless]
  python3 -I pq/wallet.py lock AMOUNT [--blocks N]   # lock coins in a 2-of-3 SHRINCS vault
  python3 -I pq/wallet.py locks                      # list your vaults
  python3 -I pq/wallet.py unlock TXID:VOUT [--recovery]

Amounts are in tBTC. Env: PQNET_API (default http://3.7.91.89/api), PQNET_WALLET.

Address leaves: <SHRINCS key> OP_CHECKSHRINCS, and <Schnorr key> OP_CHECKSIG.
Vault leaves:   2-of-3 SHRINCS (any time), and after N blocks one SHRINCS key alone.
Stateful SHRINCS signatures are small (548 B and up); each key has 32 of them, then
signing falls back to 5,777 B stateless signatures by itself. The counter is saved
before every signature: never copy the wallet file and use both copies.
"""
import argparse, importlib.util, json, os, secrets, sys, time, urllib.request
sys.path.insert(0, os.path.dirname(__file__))
from btc import *

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("shrincs", os.path.join(HERE, "..", "vendor", "shrincs", "shrincs.py"))
shr = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(shr)

API = os.environ.get("PQNET_API", "http://3.7.91.89/api")
PATH = os.path.expanduser(os.environ.get("PQNET_WALLET", "~/.pqnet-wallet.json"))
CTX = b"bitcoin/tapscript"
DEPTH = 32
FEERATE = 2
DUST = 330
OP_NUMEQUALVERIFY = 0x9d
es = Esplora(API)

# ---------- wallet file ----------
def save(w):
    tmp = PATH + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f: json.dump(w, f, indent=1); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, PATH)
def load():
    if not os.path.exists(PATH): sys.exit(f"no wallet at {PATH}; run: wallet.py init")
    return json.load(open(PATH))

def new_shrincs():
    sk, pk = shr.shrincs_keygen(secrets.token_bytes(48), bytes([shr.FXMSS_SHAPE_UNBALANCED, DEPTH]))
    return {"sk": sk.hex(), "pk": pk.hex(), "ctr": 0}

# ---------- scripts ----------
def pk(w, n): return bytes.fromhex(w["keys"][n]["pk"])
def main_leaves(w):
    return [push(shrincs_key(pk(w, "main"))) + bytes([OP_CHECKSHRINCS]),
            push(xonly(w["schnorr"])) + bytes([OP_CHECKSIG])]
def vault_leaves(w, csv):
    v = ["v0", "v1", "v2"]
    multi = push(shrincs_key(pk(w, v[0]))) + bytes([OP_CHECKSHRINCS])
    for n in v[1:]: multi += push(shrincs_key(pk(w, n))) + bytes([OP_CHECKSHRINCSADD])
    multi += push_int(2) + bytes([OP_NUMEQUAL])
    recovery = push_int(csv) + bytes([OP_CSV, OP_DROP]) + push(shrincs_key(pk(w, "v0"))) + bytes([OP_CHECKSHRINCS])
    return [multi, recovery]
def tree(leaves):
    root, paths = build_tree(leaves); return root, paths, p2mr_spk(root)
def my_address(w): return p2mr_address(tree(main_leaves(w))[0])

# ---------- signing ----------
def sig_len(w, n, stateless):
    c = w["keys"][n]["ctr"]
    return shr.SHRINCS_SL_SIGNATURE_SIZE if stateless or c >= DEPTH else 548 + 16 * c + 4
def shrincs_sign(w, n, msg, stateless):
    k = w["keys"][n]
    if stateless:
        return shr.shrincs_sign(msg, CTX, bytes.fromhex(k["sk"]), None, None)
    c = k["ctr"]; k["ctr"] = c + 1; save(w)          # record the counter before signing
    return shr.shrincs_sign(msg, CTX, bytes.fromhex(k["sk"]), c, None)

def build_and_sign(w, inputs, outputs, change_spk, stateless):
    """inputs: dicts with txid, vout, value, spk, script, path, wit(h0, h3, sign) -> items, seq.
    Pays FEERATE; change above dust goes to change_spk."""
    tx = Tx(vin=[TxIn(bytes.fromhex(i["txid"])[::-1], i["vout"], i.get("seq", 0xfffffffd)) for i in inputs],
            vout=[TxOut(v, s) for s, v in outputs])
    spent = [(i["value"], i["spk"]) for i in inputs]
    total_in, total_out = sum(i["value"] for i in inputs), sum(v for _, v in outputs)
    def sign(fake):
        for idx, i in enumerate(inputs):
            lh = leaf_hash(i["script"])
            h0, h3 = sighash_tapscript(tx, idx, spent, lh, 0x00), sighash_tapscript(tx, idx, spent, lh, 0x03)
            if fake:
                s_sh = lambda n, m: b"\x00" * sig_len(w, n, stateless)
                s_ec = lambda m: b"\x00" * 64
            else:
                s_sh = lambda n, m: shrincs_sign(w, n, m, stateless)
                s_ec = lambda m: schnorr_sign(m, w["schnorr"])
            tx.vin[idx].witness = i["wit"](h0, h3, s_sh, s_ec) + [i["script"], control_block(i["path"])]
    tx.vout.append(TxOut(0, change_spk)); sign(True)
    fee = tx.vsize() * FEERATE + 2
    change = total_in - total_out - fee
    if change < 0: sys.exit(f"not enough funds: need {(total_out + fee) / 1e8:.8f} tBTC")
    if change < DUST: tx.vout.pop(); fee += change
    else: tx.vout[-1].value = change
    t = time.time(); sign(False)
    return tx, fee, time.time() - t

# ---------- coins ----------
def utxos(addr):
    return [u for u in es.get(f"/address/{addr}/utxo")]
def to_sat(a):
    s = round(float(a) * 1e8)
    if s <= 0: sys.exit("amount must be positive")
    return s

def main_inputs(w, use_schnorr):
    leaves = main_leaves(w); root, paths, spk = tree(leaves)
    li = 1 if use_schnorr else 0
    if use_schnorr: wit = lambda h0, h3, s_sh, s_ec: [s_ec(h0)]
    else: wit = lambda h0, h3, s_sh, s_ec: [s_sh("main", h3)]
    return [{"txid": u["txid"], "vout": u["vout"], "value": u["value"], "spk": spk, "script": leaves[li],
             "path": paths[li], "wit": wit} for u in utxos(p2mr_address(root))], spk

def report(tx, fee, took):
    txid = es.broadcast(tx.ser().hex())
    wit = sum(len(x) for i in tx.vin for x in i.witness)
    print(json.dumps({"txid": txid, "vsize": tx.vsize(), "witness_bytes": wit, "fee_sat": fee, "sign_seconds": round(took, 1),
                      "explorer": API.rsplit("/api", 1)[0] + "/#/tx/" + txid}, indent=1))
    return txid

# ---------- commands ----------
def cmd_init(a):
    if os.path.exists(PATH): sys.exit(f"{PATH} exists; refusing to overwrite")
    w = {"schnorr": secrets.randbelow(N - 1) + 1, "keys": {}, "locks": []}
    for n in ["main", "v0", "v1", "v2"]: w["keys"][n] = new_shrincs()
    save(w); print("wallet written to", PATH); print("address", my_address(w))
def cmd_address(a): print(my_address(load()))
def cmd_balance(a):
    w = load(); addr = my_address(w); us = utxos(addr)
    conf = sum(u["value"] for u in us if u["status"]["confirmed"]); unconf = sum(u["value"] for u in us) - conf
    print(json.dumps({"address": addr, "confirmed_tbtc": conf / 1e8, "unconfirmed_tbtc": unconf / 1e8, "utxos": len(us),
                      "stateful_signatures_left": {n: max(0, DEPTH - k["ctr"]) for n, k in w["keys"].items()}}, indent=1))
def cmd_faucet(a):
    w = load(); base = API.rsplit("/api", 1)[0]
    req = urllib.request.Request(base + "/faucet", json.dumps({"address": my_address(w)}).encode(), {"Content-Type": "application/json"})
    try:
        print(urllib.request.urlopen(req, timeout=60).read().decode())
    except urllib.error.HTTPError as e:
        sys.exit("faucet: " + e.read().decode())
def cmd_send(a):
    w = load(); ins, spk = main_inputs(w, a.schnorr); amt = to_sat(a.amount)
    ins.sort(key=lambda i: -i["value"]); pick, tot = [], 0
    for i in ins:
        pick.append(i); tot += i["value"]
        if tot >= amt + 20000 * len(pick): break
    if not pick: sys.exit("no coins; run: wallet.py faucet")
    tx, fee, took = build_and_sign(w, pick, [(addr_to_spk(a.address), amt)], spk, a.stateless)
    report(tx, fee, took)
def cmd_lock(a):
    w = load(); ins, spk = main_inputs(w, False); amt = to_sat(a.amount)
    ins.sort(key=lambda i: -i["value"]); pick, tot = [], 0
    for i in ins:
        pick.append(i); tot += i["value"]
        if tot >= amt + 20000 * len(pick): break
    if not pick: sys.exit("no coins; run: wallet.py faucet")
    vroot, _, vspk = tree(vault_leaves(w, a.blocks))
    tx, fee, took = build_and_sign(w, pick, [(vspk, amt)], spk, a.stateless)
    txid = report(tx, fee, took)
    w = load(); w["locks"].append({"txid": txid, "vout": 0, "value": amt, "blocks": a.blocks, "address": p2mr_address(vroot)}); save(w)
    print("vault", p2mr_address(vroot), f"(2-of-3 any time, or key v0 alone after {a.blocks} blocks)")
def cmd_locks(a):
    w = load(); tip = int(es.get("/blocks/tip/height", raw=True))
    for l in w["locks"]:
        st = es.get(f"/tx/{l['txid']}/outspend/{l['vout']}")
        tx = es.get(f"/tx/{l['txid']}")
        h = tx["status"].get("block_height")
        state = "spent" if st.get("spent") else ("unconfirmed" if h is None else
                ("recovery open" if tip - h + 1 >= l["blocks"] else f"recovery in {l['blocks'] - (tip - h + 1)} blocks"))
        print(f"{l['txid']}:{l['vout']}  {l['value'] / 1e8:.8f} tBTC  {l['address']}  {state}")
def cmd_unlock(a):
    w = load(); txid, vout = a.outpoint.split(":"); vout = int(vout)
    l = next((x for x in w["locks"] if x["txid"] == txid and x["vout"] == vout), None)
    if not l: sys.exit("not one of this wallet's vaults; see: wallet.py locks")
    if es.get(f"/tx/{txid}/outspend/{vout}").get("spent"): sys.exit("this vault is already spent; see: wallet.py locks")
    leaves = vault_leaves(w, l["blocks"]); root, paths, vspk = tree(leaves)
    _, _, my_spk = tree(main_leaves(w))
    if a.recovery:
        wit = lambda h0, h3, s_sh, s_ec: [s_sh("v0", h3)]
        inp = {"txid": txid, "vout": vout, "value": l["value"], "spk": vspk, "script": leaves[1], "path": paths[1], "wit": wit, "seq": l["blocks"]}
    else:   # keys v0 and v2 sign, v1 leaves an empty slot; stack order is reversed key order
        wit = lambda h0, h3, s_sh, s_ec: [s_sh("v2", h3), b"", s_sh("v0", h3)]
        inp = {"txid": txid, "vout": vout, "value": l["value"], "spk": vspk, "script": leaves[0], "path": paths[0], "wit": wit}
    tx, fee, took = build_and_sign(w, [inp], [], my_spk, a.stateless)
    report(tx, fee, took)

def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0]); sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init"); sub.add_parser("address"); sub.add_parser("balance"); sub.add_parser("faucet"); sub.add_parser("locks")
    s = sub.add_parser("send"); s.add_argument("address"); s.add_argument("amount"); s.add_argument("--schnorr", action="store_true"); s.add_argument("--stateless", action="store_true")
    s = sub.add_parser("lock"); s.add_argument("amount"); s.add_argument("--blocks", type=int, default=10); s.add_argument("--stateless", action="store_true")
    s = sub.add_parser("unlock"); s.add_argument("outpoint"); s.add_argument("--recovery", action="store_true"); s.add_argument("--stateless", action="store_true")
    a = p.parse_args()
    {"init": cmd_init, "address": cmd_address, "balance": cmd_balance, "faucet": cmd_faucet, "send": cmd_send,
     "lock": cmd_lock, "locks": cmd_locks, "unlock": cmd_unlock}[a.cmd](a)

if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, urllib.error.URLError) as e:
        sys.exit(f"error: {e}")
