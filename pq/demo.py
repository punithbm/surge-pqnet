"""surge-pqnet demo: a Surge-shaped vault as a P2MR output, spent through every leaf.

Usage (on the node box):  python3 -I pq/demo.py WORKDIR
Env: RB_CLI (rbitcoin-cli path), RB_DATADIR, STATEFUL=1 to sign SHRINCS on the stateful path.

The TSN Schnorr key here is a plain BIP340 key standing in for the cb-mpc Lin24
quorum key. Both sign the same 32-byte BIP342 message, so swapping in a cb-mpc
signature changes nothing on chain.
"""
import importlib.util, json, os, secrets, sys, time
sys.path.insert(0, os.path.dirname(__file__))
from btc import *

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("shrincs", os.path.join(HERE, "..", "vendor", "shrincs", "shrincs.py"))
shr = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(shr)

WORK = sys.argv[1]; os.makedirs(WORK, exist_ok=True)
cli = Cli(os.environ.get("RB_CLI", "rbitcoin-cli"), os.environ["RB_DATADIR"])
CSV_BLOCKS = 10                      # production exit is 52,416 blocks; 10 keeps the demo short
FEERATE = 2                          # sat/vB
STATEFUL = os.environ.get("STATEFUL") == "1"
CTX = b"bitcoin/tapscript"
KEYS = os.path.join(WORK, "keys.json")
# V2 vault (docs/28): 2-of-3 user side, separate TSN keys for repay and liquidation,
# no vaultId push, and no internal key at all because P2MR has no key path.
USERS = ["u0", "u1", "u2"]
REPAY_PARTIES = ["r0", "r1", "r2", "r3"]
LIQ_PARTIES = ["l0", "l1", "l2", "l3"]

# ---------- keys (throwaway demo keys, kept in WORK) ----------
def load_keys():
    if os.path.exists(KEYS): return json.load(open(KEYS))
    k = {"faucet": secrets.randbelow(N - 1) + 1, "tsn_repay": secrets.randbelow(N - 1) + 1,
         "tsn_liq": secrets.randbelow(N - 1) + 1, "shrincs": {}}
    for name in USERS + REPAY_PARTIES + LIQ_PARTIES:
        sk, pk = shr.shrincs_keygen(secrets.token_bytes(48), bytes([shr.FXMSS_SHAPE_UNBALANCED, 16]))
        k["shrincs"][name] = {"sk": sk.hex(), "pk": pk.hex(), "ctr": 0}
    json.dump(k, open(KEYS, "w"), indent=1); os.chmod(KEYS, 0o600)
    return k
K = load_keys()
def spk_of(name): return bytes.fromhex(K["shrincs"][name]["pk"])  # 48-byte SHRINCS key

def shrincs_sig(name, msg):
    e = K["shrincs"][name]; sk = bytes.fromhex(e["sk"])
    if STATEFUL:
        ctr = e["ctr"]; e["ctr"] = ctr + 1
        json.dump(K, open(KEYS, "w"), indent=1)             # record the counter before signing
        sig = shr.shrincs_sign(msg, CTX, sk, ctr, None)
    else:
        sig = shr.shrincs_sign(msg, CTX, sk, None, None)
    assert shr.shrincs_verify(msg, sig, CTX, spk_of(name)), "local SHRINCS verify failed"
    return sig

# ---------- scripts ----------
OP_NUMEQUALVERIFY = 0x9d
def k_of_n(names, k, verify):
    s = push(shrincs_key(spk_of(names[0]))) + bytes([OP_CHECKSHRINCS])
    for n in names[1:]: s += push(shrincs_key(spk_of(n))) + bytes([OP_CHECKSHRINCSADD])
    return s + push_int(k) + bytes([OP_NUMEQUALVERIFY if verify else OP_NUMEQUAL])
USER_2OF3 = k_of_n(USERS, 2, True)
LEAVES = [
    ("repay_mpc", USER_2OF3 + push(xonly(K["tsn_repay"])) + bytes([OP_CHECKSIG])),
    ("repay_pq",  USER_2OF3 + k_of_n(REPAY_PARTIES, 3, False)),
    ("liq_mpc",   push(xonly(K["tsn_liq"])) + bytes([OP_CHECKSIG])),
    ("liq_pq",    k_of_n(LIQ_PARTIES, 3, False)),
    ("exit",      push_int(CSV_BLOCKS) + bytes([OP_CSV, OP_DROP]) + k_of_n(USERS, 2, False)),
]
VAULT_ROOT, VAULT_PATHS = build_tree([s for _, s in LEAVES])
VAULT_SPK = p2mr_spk(VAULT_ROOT)
FAUCET_LEAF = push(xonly(K["faucet"])) + bytes([OP_CHECKSIG])
FAUCET_ROOT, FAUCET_PATHS = build_tree([FAUCET_LEAF])
FAUCET_SPK = p2mr_spk(FAUCET_ROOT)

# ---------- witness builders: given the two sighashes, return the stack items ----------
# A k-of-n block consumes its signatures top-down in key order, so they go on the stack
# reversed. A key that does not sign gets an empty push, never a bad signature.
def w_multi(h3, names, signers):
    return [shrincs_sig(p, h3) if p in signers else b"" for p in reversed(names)]
def w_user(h3, signers={"u0", "u2"}): return w_multi(h3, USERS, signers)
def w_repay_mpc(h0, h3): return [schnorr_sign(h0, K["tsn_repay"])] + w_user(h3)
def w_repay_pq(h0, h3): return w_multi(h3, REPAY_PARTIES, {"r0", "r1", "r2"}) + w_user(h3)
def w_liq_mpc(h0, h3): return [schnorr_sign(h0, K["tsn_liq"])]
def w_liq_pq(h0, h3): return w_multi(h3, LIQ_PARTIES, {"l0", "l1", "l3"})
def w_exit(h0, h3): return w_user(h3, {"u1", "u2"})
def w_faucet(h0, h3): return [schnorr_sign(h0, K["faucet"])]
WITNESS = {"repay_mpc": w_repay_mpc, "repay_pq": w_repay_pq, "liq_mpc": w_liq_mpc, "liq_pq": w_liq_pq, "exit": w_exit}

_SF_LEN = {}
def sig_len(name):
    """Exact signature length the next signature from `name` will have."""
    if not STATEFUL: return shr.SHRINCS_SL_SIGNATURE_SIZE
    ctr = K["shrincs"][name]["ctr"]
    if ctr not in _SF_LEN:   # a throwaway key of the same shape signs at that counter
        if "probe" not in _SF_LEN:
            _SF_LEN["probe"] = shr.shrincs_keygen(b"\x00" * 48, bytes([shr.FXMSS_SHAPE_UNBALANCED, 16]))[0]
        _SF_LEN[ctr] = len(shr.shrincs_sign(b"\x00" * 32, CTX, _SF_LEN["probe"], ctr, None))
    return _SF_LEN[ctr]

def spend_p2mr(prev_txid, prev_vout, prev_value, prev_spk, script, path, witness_fn, out_spk, sequence=0xfffffffd, label=""):
    """One-input one-output spend through a P2MR leaf. Signs twice only for the fee: first with
    placeholder sizes computed from the known signature lengths, then for real."""
    tx = Tx(vin=[TxIn(bytes.fromhex(prev_txid)[::-1], prev_vout, sequence)], vout=[TxOut(prev_value - 1000, out_spk)])
    lh = leaf_hash(script); cb = control_block(path)
    def sign():
        spent = [(prev_value, prev_spk)]
        h0 = sighash_tapscript(tx, 0, spent, lh, 0x00)
        h3 = sighash_tapscript(tx, 0, spent, lh, 0x03)
        tx.vin[0].witness = witness_fn(h0, h3) + [script, cb]
    # size pass with placeholder signatures of exact length
    real_shrincs, real_schnorr = globals()["shrincs_sig"], globals()["schnorr_sign"]
    globals()["shrincs_sig"] = lambda name, msg: b"\x00" * sig_len(name)
    globals()["schnorr_sign"] = lambda msg, sk, aux=b"": b"\x00" * 64
    try: sign()
    finally: globals()["shrincs_sig"], globals()["schnorr_sign"] = real_shrincs, real_schnorr
    fee = tx.vsize() * FEERATE + 10
    tx.vout[0].value = prev_value - fee
    t = time.time(); sign(); took = time.time() - t
    raw = tx.ser().hex()
    wit = sum(len(x) for x in tx.vin[0].witness)
    return tx, raw, {"label": label, "vsize": tx.vsize(), "weight": len(tx.ser(False)) * 3 + len(tx.ser()), "witness_bytes": wit,
                     "fee_sat": fee, "sign_seconds": round(took, 1)}

def mine(n=1):
    """The chain is mined by pq/miner.py; wait for n more blocks."""
    want = cli("getblockcount") + n
    while cli("getblockcount") < want: time.sleep(2)
def coinbase_utxos():
    tip = cli("getblockcount"); out = []
    for h in range(1, tip - 99):
        b = cli("getblock", cli("getblockhash", str(h)), "2")
        cb = b["tx"][0]
        for o in cb["vout"]:
            if o["scriptPubKey"]["hex"] == FAUCET_SPK.hex():
                out.append((cb["txid"], o["n"], round(o["value"] * 1e8)))
    return out

def accept(raw):
    r = cli("testmempoolaccept", [raw])[0]
    return r.get("allowed", False), r.get("reject-reason", "")

def main():
    if sys.argv[2:] == ["faucet-spk"]:
        print(FAUCET_SPK.hex()); return
    results = {"stateful": STATEFUL, "vault_address": p2mr_address(VAULT_ROOT), "vault_spk": VAULT_SPK.hex(),
               "leaves": {n: s.hex() for n, s in LEAVES}, "spends": [], "negative": []}
    if cli("getblockcount") < 110: mine(110 - cli("getblockcount"))  # coinbases mature after 100
    used = set(json.load(open(os.path.join(WORK, "used.json")))) if os.path.exists(os.path.join(WORK, "used.json")) else set()
    pool = [u for u in coinbase_utxos() if f"{u[0]}:{u[1]}" not in used]

    def fund(label):
        txid, vout, value = pool.pop(0); used.add(f"{txid}:{vout}")
        json.dump(sorted(used), open(os.path.join(WORK, "used.json"), "w"))
        tx, raw, info = spend_p2mr(txid, vout, value, FAUCET_SPK, FAUCET_LEAF, FAUCET_PATHS[0], w_faucet, VAULT_SPK, label=f"fund {label}")
        txid2 = cli("sendrawtransaction", raw); mine(1)
        info["txid"] = txid2; results["spends"].append(info)
        return txid2, 0, tx.vout[0].value

    for i, (name, script) in enumerate(LEAVES):
        vtxid, vout, value = fund(name)
        seq = CSV_BLOCKS if name == "exit" else 0xfffffffd
        if name == "exit":
            # negative: before the timelock has passed
            _, raw_early, _ = spend_p2mr(vtxid, vout, value, VAULT_SPK, script, VAULT_PATHS[i], WITNESS[name], FAUCET_SPK, seq, "exit early")
            ok, why = accept(raw_early)
            results["negative"].append({"case": "exit before the timelock", "allowed": ok, "reason": why})
            mine(CSV_BLOCKS)
        if name == "repay_mpc":
            _, raw_one, _ = spend_p2mr(vtxid, vout, value, VAULT_SPK, script, VAULT_PATHS[i],
                                       lambda h0, h3: [schnorr_sign(h0, K["tsn_repay"])] + w_user(h3, {"u0"}), FAUCET_SPK, seq, "repay 1-of-3 user")
            ok, why = accept(raw_one)
            results["negative"].append({"case": "repay with 1 of 3 user signatures", "allowed": ok, "reason": why})
        if name == "liq_pq":
            # negative: two of four parties only
            _, raw_two, _ = spend_p2mr(vtxid, vout, value, VAULT_SPK, script, VAULT_PATHS[i],
                                       lambda h0, h3: w_multi(h3, LIQ_PARTIES, {"l0", "l1"}), FAUCET_SPK, seq, "liq_pq 2-of-4")
            ok, why = accept(raw_two)
            results["negative"].append({"case": "liquidation with 2 of 4 party signatures", "allowed": ok, "reason": why})
        tx, raw, info = spend_p2mr(vtxid, vout, value, VAULT_SPK, script, VAULT_PATHS[i], WITNESS[name], FAUCET_SPK, seq, name)
        info["txid"] = cli("sendrawtransaction", raw); mine(1)
        info["confirmed_height"] = cli("getblockcount")
        results["spends"].append(info)
        print(json.dumps(info), flush=True)

    json.dump(results, open(os.path.join(WORK, f"results-{'stateful' if STATEFUL else 'stateless'}.json"), "w"), indent=1)
    print(json.dumps(results["negative"], indent=1))

if __name__ == "__main__":
    main()
