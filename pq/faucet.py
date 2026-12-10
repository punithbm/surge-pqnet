"""surge-pqnet faucet: POST /faucet {"address": "tb1..."} sends a fixed amount.

Listens on 127.0.0.1 only; Caddy forwards /faucet to it and sets X-Forwarded-For
from the connection (incoming values are not trusted by Caddy's default).
Env: FAUCET_KEYS (the demo's keys.json), ESPLORA (default http://127.0.0.1:3000),
FAUCET_SAT (default 100000000 = 1 tBTC), PORT (default 8090).
"""
import json, os, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(__file__))
from btc import *

K = json.load(open(os.environ["FAUCET_KEYS"]))
es = Esplora(os.environ.get("ESPLORA", "http://127.0.0.1:3000"))
AMOUNT = int(os.environ.get("FAUCET_SAT", "100000000"))
LEAF = push(xonly(K["faucet"])) + bytes([OP_CHECKSIG])
ROOT, PATHS = build_tree([LEAF]); SPK = p2mr_spk(ROOT); ADDR = p2mr_address(ROOT)
LIMITS = {"address": (1, 3600), "ip": (10, 3600), "all": (120, 3600)}   # (count, seconds)
seen = {}; inflight = set(); coinbase_cache = {}; lock = threading.Lock()

def allowed(kind, key, now):
    n, win = LIMITS[kind]
    hits = [t for t in seen.get((kind, key), []) if now - t < win]
    seen[(kind, key)] = hits
    return len(hits) < n
def record(kind, key, now): seen.setdefault((kind, key), []).append(now)

def is_coinbase(txid):
    if txid not in coinbase_cache: coinbase_cache[txid] = es.get(f"/tx/{txid}")["vin"][0].get("is_coinbase", False)
    return coinbase_cache[txid]

def pick(tip):
    for u in sorted(es.get(f"/address/{ADDR}/utxo"), key=lambda u: -u["value"]):
        op = f"{u['txid']}:{u['vout']}"
        if op in inflight or u["value"] < AMOUNT + 10000: continue
        h = u["status"].get("block_height")
        if h is None: continue
        if is_coinbase(u["txid"]) and tip - h + 1 < 101: continue
        return u
    return None

def send(dest_spk):
    tip = int(es.get("/blocks/tip/height", raw=True))
    u = pick(tip)
    if not u: raise RuntimeError("faucet is empty for now, try again in a few minutes")
    inflight.add(f"{u['txid']}:{u['vout']}")
    tx = Tx(vin=[TxIn(bytes.fromhex(u["txid"])[::-1], u["vout"])], vout=[TxOut(AMOUNT, dest_spk), TxOut(0, SPK)])
    def sign():
        h0 = sighash_tapscript(tx, 0, [(u["value"], SPK)], leaf_hash(LEAF), 0x00)
        tx.vin[0].witness = [schnorr_sign(h0, K["faucet"]), LEAF, control_block(PATHS[0])]
    sign(); tx.vout[1].value = u["value"] - AMOUNT - (tx.vsize() * 2 + 2); sign()
    return es.broadcast(tx.ser().hex())

class H(BaseHTTPRequestHandler):
    def reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        self.reply(200, {"faucet_address": ADDR, "amount_tbtc": AMOUNT / 1e8, "limits": "1 per address and 10 per IP per hour"})
    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n > 512: return self.reply(413, {"error": "request too large"})
            addr = json.loads(self.rfile.read(n) or b"{}").get("address", "")
            spk = addr_to_spk(addr)
        except Exception:
            return self.reply(400, {"error": "send JSON {\"address\": \"tb1...\"} with a valid tb1 address"})
        ip = (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[-1].strip()
        now = time.time()
        with lock:
            for kind, key in (("address", spk), ("ip", ip), ("all", "")):
                if not allowed(kind, key, now): return self.reply(429, {"error": f"rate limited ({kind}), try again later"})
            try:
                txid = send(spk)
            except Exception as e:
                return self.reply(503, {"error": str(e)[:200]})
            for kind, key in (("address", spk), ("ip", ip), ("all", "")): record(kind, key, now)
        print(json.dumps({"t": int(now), "to": addr, "txid": txid}), flush=True)
        self.reply(200, {"txid": txid, "amount_tbtc": AMOUNT / 1e8, "to": addr})
    def log_message(self, *a): pass

if __name__ == "__main__":
    print("faucet", ADDR, flush=True)
    ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("PORT", "8090"))), H).serve_forever()
