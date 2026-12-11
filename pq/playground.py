"""surge-pqnet vault playground: open a V2-shaped P2MR vault and end it like a loan.

  POST /pg/vault                      open a vault (fresh keys, 0.01 tBTC from the faucet)  -> job
  GET  /pg/vault/<id>                 vault state
  POST /pg/vault/<id>/spend {leaf, stateless}   leaf: repay_mpc repay_pq liq_mpc liq_pq exit -> job
  POST /pg/vault/<id>/cheat {case}    case: repay_one_user liq_two_parties exit_early -> job (never broadcast)
  GET  /pg/job/<id>

Listens on 127.0.0.1; Caddy forwards /pg/*. With TSN_URL, TSN_KEYID and TSN_PUBKEY set,
new vaults use the demo cb-mpc cluster's Schnorr key in both Schnorr leaves and those
leaves are signed by the cluster (validation type pqnet_p2mr_spend). Without them, or for
vaults made before, local Schnorr keys stand in; the chain sees the same kind of signature.
Env: PG_DIR, ESPLORA, FAUCET (http://127.0.0.1:8090), RB_CLI, RB_DATADIR, PORT (8091),
TSN_URL (http://127.0.0.1:18080), TSN_KEYID, TSN_PUBKEY (x-only hex).
"""
import importlib.util, json, os, queue, re, secrets, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(__file__))
from btc import *

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("shrincs", os.path.join(HERE, "..", "vendor", "shrincs", "shrincs.py"))
shr = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(shr)

DIR = os.environ.get("PG_DIR", "/home/pqnet/playground"); os.makedirs(DIR, exist_ok=True)
es = Esplora(os.environ.get("ESPLORA", "http://127.0.0.1:3000"))
FAUCET = os.environ.get("FAUCET", "http://127.0.0.1:8090")
CLI = [os.environ.get("RB_CLI", "rbitcoin-cli"), "--datadir", os.environ.get("RB_DATADIR", ""), "--network", "signet"]
CTX, DEPTH, CSV_BLOCKS, FEERATE = b"bitcoin/tapscript", 8, 10, 2
USERS, RP, LP = ["u0", "u1", "u2"], ["r0", "r1", "r2", "r3"], ["l0", "l1", "l2", "l3"]
NEW_USERS = ["u0"]   # new vaults: one user key, as Surge vaults are today. Older vaults keep 2 of 3.
OP_NUMEQUALVERIFY = 0x9d
TSN = {"url": os.environ.get("TSN_URL", ""), "keyid": os.environ.get("TSN_KEYID", ""), "pub": os.environ.get("TSN_PUBKEY", "")}
TSN_ON = all(TSN.values())
LIMITS = {"ip": (10, 3600), "all": (60, 3600)}
seen = {}; jobs = {}; work = queue.Queue(); vlock = threading.Lock()
MAX_QUEUE = 20; busy = set(); jlock = threading.Lock(); rlock = threading.Lock()   # one queued or running job per vault

# ---------- vault files ----------
def vpath(vid): return os.path.join(DIR, vid + ".json")
def vsave(v):
    tmp = vpath(v["id"]) + ".tmp"
    with open(tmp, "w") as f: json.dump(v, f); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, vpath(v["id"]))
def vload(vid):
    if not re.fullmatch(r"[0-9a-f]{16}", vid) or not os.path.exists(vpath(vid)): raise KeyError("no such vault")
    return json.load(open(vpath(vid)))

# ---------- scripts (same shape as pq/demo.py) ----------
def spk_of(v, n): return bytes.fromhex(v["keys"][n]["pk"])
def users(v): return [n for n in USERS if n in v["keys"]]
def user_check(v, verify):
    """The user's part of a leaf: one key on its own, or 2 of 3."""
    u = users(v)
    if len(u) == 1: return push(shrincs_key(spk_of(v, u[0]))) + bytes([OP_CHECKSHRINCSVERIFY if verify else OP_CHECKSHRINCS])
    return k_of_n(v, u, 2, verify)
def k_of_n(v, names, k, verify):
    s = push(shrincs_key(spk_of(v, names[0]))) + bytes([OP_CHECKSHRINCS])
    for n in names[1:]: s += push(shrincs_key(spk_of(v, n))) + bytes([OP_CHECKSHRINCSADD])
    return s + push_int(k) + bytes([OP_NUMEQUALVERIFY if verify else OP_NUMEQUAL])
def tsn_key(v, name):
    return bytes.fromhex(v["tsn"]["pub"]) if v.get("tsn") else xonly(v[name])
def leaves(v):
    u = user_check(v, True)
    return {"repay_mpc": u + push(tsn_key(v, "tsn_repay")) + bytes([OP_CHECKSIG]),
            "repay_pq": u + k_of_n(v, RP, 3, False),
            "liq_mpc": push(tsn_key(v, "tsn_liq")) + bytes([OP_CHECKSIG]),
            "liq_pq": k_of_n(v, LP, 3, False),
            "exit": push_int(CSV_BLOCKS) + bytes([OP_CSV, OP_DROP]) + user_check(v, False)}
ORDER = ["repay_mpc", "repay_pq", "liq_mpc", "liq_pq", "exit"]
def who(v):
    u = "user key" if len(users(v)) == 1 else "2 of 3 user keys"
    return {"repay_mpc": f"{u} + TSN key (cb-mpc today)", "repay_pq": f"{u} + TSN (3 of 4 SHRINCS keys)",
            "liq_mpc": "TSN key alone (cb-mpc today)", "liq_pq": "TSN (3 of 4 SHRINCS keys)", "exit": f"{u} after {CSV_BLOCKS} blocks"}
def vtree(v):
    L = leaves(v); root, paths = build_tree([L[n] for n in ORDER])
    return L, root, {n: paths[i] for i, n in enumerate(ORDER)}, p2mr_spk(root)

# ---------- signing ----------
def sig_len(v, n, stateless):
    c = v["keys"][n]["ctr"]
    return shr.SHRINCS_SL_SIGNATURE_SIZE if stateless or c >= DEPTH else 548 + 16 * c + 4
def sh_sign(v, n, msg, stateless):
    k = v["keys"][n]
    if stateless: step(f"Stateless SHRINCS signature with the {ROLE.get(n, n)} (5,777 bytes)"); return shr.shrincs_sign(msg, CTX, bytes.fromhex(k["sk"]), None, None)
    step(f"SHRINCS signature with the {ROLE.get(n, n)} (leaf {k['ctr'] + 1} of its counter)")
    c = k["ctr"]; k["ctr"] = c + 1; vsave(v)                  # counter saved before signing
    return shr.shrincs_sign(msg, CTX, bytes.fromhex(k["sk"]), c, None)

def tsn_sign(v, leaf, tx, msg):
    """Asks the demo cb-mpc cluster for the Schnorr signature. Every party re-checks the
    request against the pqnet chain before it signs."""
    step("TSN: each cb-mpc party rebuilds the vault and checks the coin on chain, then 3 of 4 sign a Schnorr share")
    f = v["funding"]; L, root, paths, vspk = vtree(v)
    sid = "pqnet-" + v["id"] + "-" + secrets.token_hex(6)
    body = {"keyid": v["tsn"]["keyid"], "sessionid": sid, "message": msg.hex(), "validation_type": "pqnet_p2mr_spend",
            "bitcoin_tx_hex": tx.ser(False).hex(),
            "tx_object": {"leaf": leaf, "user_keys": [v["keys"][n]["pk"] for n in users(v)],
                          "repay_party_keys": [v["keys"][n]["pk"] for n in RP], "liq_party_keys": [v["keys"][n]["pk"] for n in LP],
                          "exit_blocks": CSV_BLOCKS, "input_index": 0, "prevouts": [{"value": f["value"], "script_pubkey": vspk.hex()}]}}
    req = urllib.request.Request(TSN["url"] + "/api/v1/signgen", json.dumps(body).encode(), {"Content-Type": "application/json"})
    try: urllib.request.urlopen(req, timeout=30).read()
    except urllib.error.HTTPError as e: raise RuntimeError("signer refused: " + e.read().decode()[:300])
    for _ in range(90):
        time.sleep(1)
        st = json.load(urllib.request.urlopen(f"{TSN['url']}/api/v1/signgen/status?sessionid={sid}", timeout=15))
        if st.get("status") == "signing_completed":
            sig = bytes.fromhex(st.get("bitcoin_bip340") or st["signature"])
            if len(sig) != 64: raise RuntimeError("signer returned a %d-byte signature" % len(sig))
            return sig
        if st.get("status") == "signing_failed": raise RuntimeError("signer refused: " + str(st.get("error"))[:300])
    raise RuntimeError("signer did not answer in 90 s")

def multi(sign, names, signers): return [sign(n) if n in signers else b"" for n in reversed(names)]
def witness_items(v, leaf, s, e, override=None):
    u = users(v); one = len(u) == 1
    pick = lambda default: override if override is not None else default
    signers = pick(set(u) if one else {"u0", "u2"})
    return {"repay_mpc": lambda: [e("tsn_repay")] + multi(s, u, signers),
            "repay_pq": lambda: multi(s, RP, {"r0", "r1", "r2"}) + multi(s, u, signers),
            "liq_mpc": lambda: [e("tsn_liq")],
            "liq_pq": lambda: multi(s, LP, pick({"l0", "l1", "l3"})),
            "exit": lambda: multi(s, u, pick(set(u) if one else {"u1", "u2"}))}[leaf]()

def build(v, leaf, dest_spk, stateless, override=None):
    L, root, paths, vspk = vtree(v)
    f = v["funding"]
    tx = Tx(vin=[TxIn(bytes.fromhex(f["txid"])[::-1], f["vout"], CSV_BLOCKS if leaf == "exit" else 0xfffffffd)],
            vout=[TxOut(f["value"] - 1000, dest_spk)])
    lh = leaf_hash(L[leaf]); spent = [(f["value"], vspk)]
    def sign(fake):
        h0, h3 = sighash_tapscript(tx, 0, spent, lh, 0x00), sighash_tapscript(tx, 0, spent, lh, 0x03)
        if fake: s, e = (lambda n: b"\x00" * sig_len(v, n, stateless)), (lambda n: b"\x00" * 64)
        # A cheat never reaches the Schnorr check (it fails on the user or party count first), so it
        # gets a dummy instead of asking the cluster to sign a transaction nobody will broadcast.
        elif v.get("tsn"): s, e = (lambda n: sh_sign(v, n, h3, stateless)), (lambda n: b"\x00" * 64 if override is not None else tsn_sign(v, leaf, tx, h0))
        else: s, e = (lambda n: sh_sign(v, n, h3, stateless)), (lambda n: schnorr_sign(h0, v[n]))
        tx.vin[0].witness = witness_items(v, leaf, s, e, override) + [L[leaf], control_block(paths[leaf])]
    sign(True); fee = tx.vsize() * FEERATE + 2; tx.vout[0].value = f["value"] - fee
    t = time.time(); sign(False); took = time.time() - t
    items = tx.vin[0].witness[:-2]
    return tx, {"vsize": tx.vsize(), "weight": len(tx.ser(False)) * 3 + len(tx.ser()), "fee_sat": fee,
                "witness_bytes": sum(len(x) for x in tx.vin[0].witness), "sign_seconds": round(took, 1),
                "signatures": [len(x) for x in items], "leaf_script_bytes": len(L[leaf])}

def faucet_address():
    return json.load(urllib.request.urlopen(FAUCET, timeout=10))["faucet_address"]

# ---------- jobs ----------
def job_open(ip):
    v = {"id": secrets.token_hex(8), "created": int(time.time()), "keys": {}, "spend": None, "cheats": []}
    if TSN_ON: v["tsn"] = {"keyid": TSN["keyid"], "pub": TSN["pub"]}
    else: v["tsn_repay"], v["tsn_liq"] = secrets.randbelow(N - 1) + 1, secrets.randbelow(N - 1) + 1
    t = time.time()
    step(f"Making {len(NEW_USERS + RP + LP)} SHRINCS key pairs: 1 for you, 4 + 4 for the TSN's post-quantum leaves")
    for n in NEW_USERS + RP + LP:
        sk, pk = shr.shrincs_keygen(secrets.token_bytes(48), bytes([shr.FXMSS_SHAPE_UNBALANCED, DEPTH]))
        v["keys"][n] = {"sk": sk.hex(), "pk": pk.hex(), "ctr": 0}
    v["keygen_seconds"] = round(time.time() - t, 1)
    if TSN_ON: step("Taking the TSN's Schnorr key from the cb-mpc cluster (one key, held as shares by 4 parties)")
    step("Hashing the 5 leaf scripts into a Merkle root: that root is the P2MR address")
    L, root, paths, vspk = vtree(v); v["address"] = p2mr_address(root)
    step("Sending 0.01 tBTC from the faucet to the vault address")
    req = urllib.request.Request(FAUCET, json.dumps({"address": v["address"]}).encode(),
                                 {"Content-Type": "application/json", "X-Forwarded-For": ip})
    try:
        r = json.load(urllib.request.urlopen(req, timeout=60))
    except urllib.error.HTTPError as e:
        raise RuntimeError("faucet: " + json.loads(e.read().decode()).get("error", "error"))
    v["funding"] = {"txid": r["txid"], "vout": 0, "value": round(r["amount_tbtc"] * 1e8)}
    vsave(v); return public(v)

def job_spend(vid, leaf, stateless):
    with vlock:
        v = vload(vid)
        if v["spend"]: raise RuntimeError("this vault is already closed")
        if leaf == "exit":
            age = confirmations(v["funding"]["txid"])
            if age < CSV_BLOCKS: raise RuntimeError(f"exit opens after {CSV_BLOCKS} blocks; {CSV_BLOCKS - age} to go (about {(CSV_BLOCKS - age) * 30} s)")
        step(f"Building the spend through the {leaf} leaf: reveal its script and the Merkle path to the root")
        tx, info = build(v, leaf, addr_to_spk(faucet_address()), stateless)
        step("Broadcasting to the pqnet node, which checks every signature")
        info["txid"] = es.broadcast(tx.ser().hex()); info["leaf"] = leaf; info["stateless"] = stateless
        v = vload(vid); v["spend"] = info; vsave(v)
        return info

CHEATS = {"repay_one_user": ("repay_mpc", {"u0"}, "repay signed by only 1 of the 3 user keys"),
          "repay_no_user": ("repay_mpc", set(), "repay without the user's key"),
          "liq_two_parties": ("liq_pq", {"l0", "l1"}, "liquidation signed by only 2 of the 4 signer parties"),
          "exit_early": ("exit", None, f"exit before the {CSV_BLOCKS}-block timelock")}
def cheats_for(v):
    return [c for c in CHEATS if c != ("repay_one_user" if len(users(v)) == 1 else "repay_no_user")]
def job_cheat(vid, case):
    with vlock:
        v = vload(vid)
        if v["spend"]: raise RuntimeError("this vault is already closed")
        leaf, override, label = CHEATS[case]
        step(f"Signing the cheat for real: {label}")
        tx, info = build(v, leaf, addr_to_spk(faucet_address()), False, override)
        step("Asking the node whether it would accept it (testmempoolaccept, nothing broadcast)")
        r = subprocess.run(CLI + ["testmempoolaccept", json.dumps([tx.ser().hex()])], capture_output=True, text=True, timeout=60)
        res = json.loads(r.stdout)[0] if r.returncode == 0 else {"allowed": False, "reject-reason": r.stderr.strip()[:200]}
        if case == "exit_early" and confirmations(v["funding"]["txid"]) >= CSV_BLOCKS:
            label += " (timelock has already passed for this vault, so this one is allowed)"
        out = {"case": case, "what": label, "allowed": res.get("allowed", False), "reason": res.get("reject-reason", ""), "vsize": info["vsize"]}
        v = vload(vid); v["cheats"].append(out); vsave(v)
        return out

def confirmations(txid):
    st = es.get(f"/tx/{txid}")["status"]
    if not st.get("confirmed"): return 0
    return int(es.get("/blocks/tip/height", raw=True)) - st["block_height"] + 1

def public(v):
    L, root, paths, vspk = vtree(v)
    return {"id": v["id"], "address": v["address"], "funding": v["funding"], "keygen_seconds": v.get("keygen_seconds"),
            "users": len(users(v)), "cheat_cases": cheats_for(v),
            "leaves": [{"name": n, "who": who(v)[n], "script_bytes": len(L[n]), "script": L[n].hex()} for n in ORDER],
            "confirmations": confirmations(v["funding"]["txid"]), "csv_blocks": CSV_BLOCKS,
            "spend": v["spend"], "cheats": v["cheats"],
            "signer": "cb-mpc, 3 of 4 parties" if v.get("tsn") else "local stand-in key"}

CUR = {"job": None}   # one worker thread, so one running job at a time
def step(msg):
    """Shown on the page as the next line of the job's checklist."""
    j = jobs.get(CUR["job"])
    if j is not None: j["steps"].append(msg)
ROLE = {"u0": "user key", "u1": "user key 2", "u2": "user key 3", **{f"r{i}": f"TSN repay key {i + 1}" for i in range(4)},
        **{f"l{i}": f"TSN liquidation key {i + 1}" for i in range(4)}}
def worker():
    while True:
        jid, fn, args, vid = work.get()
        jobs[jid]["state"] = "running"; CUR["job"] = jid
        try: jobs[jid].update(state="done", result=fn(*args))
        except Exception as e: jobs[jid].update(state="error", error=str(e)[:300])
        jobs[jid]["finished"] = time.time()
        with jlock: busy.discard(vid)
threading.Thread(target=worker, daemon=True).start()
def submit(fn, *args, vid=None):
    """Returns the job, or None when the queue is full or this vault already has a job."""
    with jlock:
        now = time.time()
        for k in [k for k, j in jobs.items() if now - j.get("finished", now) > 3600]: del jobs[k]
        if work.qsize() >= MAX_QUEUE or (vid and vid in busy): return None
        if vid: busy.add(vid)
        jid = secrets.token_hex(8); jobs[jid] = {"id": jid, "state": "queued", "queued_ahead": work.qsize(), "steps": []}
        work.put((jid, fn, args, vid)); return jobs[jid]
def accepted(handler, job):
    if job is None: return handler.reply(429, {"error": "busy: this vault already has a step running, or the queue is full"})
    return handler.reply(202, job)

# ---------- HTTP ----------
class H(BaseHTTPRequestHandler):
    def reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)
    def body(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n > 512: raise ValueError("too large")
        return json.loads(self.rfile.read(n) or b"{}")
    def do_GET(self):
        p = self.path.split("?")[0].rstrip("/").split("/")
        try:
            if len(p) == 4 and p[2] == "job": return self.reply(200, jobs[p[3]])
            if len(p) == 4 and p[2] == "vault": return self.reply(200, public(vload(p[3])))
        except KeyError: return self.reply(404, {"error": "not found"})
        except Exception as e: return self.reply(502, {"error": str(e)[:200]})
        self.reply(404, {"error": "not found"})
    def do_POST(self):
        p = self.path.split("?")[0].rstrip("/").split("/")
        try: b = self.body()
        except Exception: return self.reply(400, {"error": "bad request"})
        ip = (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[-1].strip()
        if p == ["", "pg", "vault"]:
            with rlock:                                   # check and reserve together
                now = time.time()
                for kind, key in (("ip", ip), ("all", "")):
                    n, win = LIMITS[kind]; hits = [t for t in seen.get((kind, key), []) if now - t < win]; seen[(kind, key)] = hits
                    if len(hits) >= n: return self.reply(429, {"error": "too many vaults opened, try again later"})
                for kind, key in (("ip", ip), ("all", "")): seen[(kind, key)].append(now)
                job = submit(job_open, ip)
                if not job:
                    for kind, key in (("ip", ip), ("all", "")): seen[(kind, key)].remove(now)
            return accepted(self, job)
        if len(p) == 5 and p[2] == "vault" and p[4] in ("spend", "cheat"):
            try: v = vload(p[3])
            except KeyError: return self.reply(404, {"error": "no such vault"})
            if v["spend"]: return self.reply(409, {"error": "this vault is already closed"})
            if p[4] == "spend":
                if b.get("leaf") not in ORDER: return self.reply(400, {"error": "leaf must be one of " + ", ".join(ORDER)})
                return accepted(self, submit(job_spend, p[3], b["leaf"], bool(b.get("stateless")), vid=p[3]))
            if b.get("case") not in cheats_for(v): return self.reply(400, {"error": "case must be one of " + ", ".join(cheats_for(v))})
            if any(c["case"] == b["case"] for c in v["cheats"]): return self.reply(409, {"error": "already tried on this vault"})
            return accepted(self, submit(job_cheat, p[3], b["case"], vid=p[3]))
        self.reply(404, {"error": "not found"})
    def log_message(self, *a): pass

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("PORT", "8091"))), H).serve_forever()
