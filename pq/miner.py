"""BIP325 signet miner for surge-pqnet: one ECDSA key signs every block.

  python3 -I pq/miner.py init KEYFILE            # make the key, print the challenge
  python3 -I pq/miner.py run KEYFILE PAYOUT_SPK  # mine forever at the node's block time

The challenge is Core's default shape, 1-of-1 bare multisig `51 21<pk> 51 ae`,
so only the holder of KEYFILE can extend the chain. Env: RB_CLI, RB_DATADIR,
BLOCK_TIME (seconds, default 60).
"""
import hashlib, hmac, json, os, secrets, struct, sys, time
sys.path.insert(0, os.path.dirname(__file__))
from btc import (Cli, G, N, P, _mul, ser_bytes, ser_compact, sha256, push)

SIGNET_HEADER = bytes.fromhex("ecc7daa2")

def dsha(b): return sha256(sha256(b))

# ---------- ECDSA (low-S, deterministic nonce from HMAC(key, msg)) ----------
def pubkey33(sk):
    x, y = _mul(G, sk); return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
def der(r, s):
    def i(v):
        b = v.to_bytes(32, "big").lstrip(b"\x00")
        if b[0] & 0x80: b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b
    body = i(r) + i(s); return b"\x30" + bytes([len(body)]) + body
def ecdsa_sign(sk, h32):
    z = int.from_bytes(h32, "big"); ctr = 0
    while True:
        k = int.from_bytes(hmac.new(sk.to_bytes(32, "big"), h32 + ctr.to_bytes(4, "big"), hashlib.sha256).digest(), "big") % N
        ctr += 1
        if k == 0: continue
        r = _mul(G, k)[0] % N
        s = pow(k, N - 2, N) * (z + r * sk) % N
        if r and s: return der(r, min(s, N - s))

# ---------- block pieces ----------
def merkle(hashes):
    while len(hashes) > 1:
        if len(hashes) % 2: hashes.append(hashes[-1])
        hashes = [dsha(hashes[i] + hashes[i + 1]) for i in range(0, len(hashes), 2)]
    return hashes[0]

def bip34(h):
    b = h.to_bytes((h.bit_length() + 8) // 8, "little") if h else b""
    if h and b[-1] == 0 and len(b) > 1 and not b[-2] & 0x80: b = b[:-1]
    return push(b) if h > 16 else bytes([0x50 + h]) if h else b"\x00"

def coinbase(height, value, payout_spk, commit_spk, solution):
    """Serialized coinbase: (no-witness, with-witness). solution=None leaves the bare header."""
    script_sig = bip34(height) + push(b"surge-pqnet")
    sig_push = SIGNET_HEADER + (solution or b"")
    outs = [(value, payout_spk), (0, commit_spk + push(sig_push))]
    body_in = b"\x00" * 32 + b"\xff\xff\xff\xff" + ser_bytes(script_sig) + b"\xff\xff\xff\xff"
    body_out = ser_compact(len(outs)) + b"".join(struct.pack("<q", v) + ser_bytes(s) for v, s in outs)
    base = struct.pack("<i", 1) + b"\x01" + body_in + body_out + b"\x00\x00\x00\x00"
    wit = struct.pack("<i", 1) + b"\x00\x01" + b"\x01" + body_in + body_out + b"\x01\x20" + b"\x00" * 32 + b"\x00\x00\x00\x00"
    return base, wit

def signet_solution(sk, challenge, version, prev, mroot_stripped, ntime):
    block_data = struct.pack("<i", version) + prev + mroot_stripped + struct.pack("<I", ntime)
    # to_spend: version 0, one null-ish input pushing block_data, one output paying to the challenge
    to_spend = (struct.pack("<i", 0) + b"\x01" + b"\x00" * 32 + b"\xff\xff\xff\xff" + ser_bytes(b"\x00" + push(block_data))
                + b"\x00\x00\x00\x00" + b"\x01" + struct.pack("<q", 0) + ser_bytes(challenge) + b"\x00\x00\x00\x00")
    spend_txid = dsha(to_spend)
    # to_sign, legacy SIGHASH_ALL with the challenge as scriptCode
    def to_sign(script_sig):
        return (struct.pack("<i", 0) + b"\x01" + spend_txid + b"\x00\x00\x00\x00" + ser_bytes(script_sig)
                + b"\x00\x00\x00\x00" + b"\x01" + struct.pack("<q", 0) + ser_bytes(b"\x6a") + b"\x00\x00\x00\x00")
    sighash = dsha(to_sign(challenge) + struct.pack("<I", 1))
    script_sig = b"\x00" + push(ecdsa_sign(sk, sighash) + b"\x01")          # OP_0 <sig> for CHECKMULTISIG
    return ser_bytes(script_sig) + b"\x00"                                   # scriptSig, empty witness stack

def mine_one(cli, sk, challenge, payout_spk, ntime):
    t = cli("getblocktemplate", {"rules": ["segwit", "signet"]})
    commit_spk = bytes.fromhex(t["default_witness_commitment"])
    height, prev = t["height"], bytes.fromhex(t["previousblockhash"])[::-1]
    ntime = max(ntime, t["mintime"])
    txids = [bytes.fromhex(x["txid"])[::-1] for x in t["transactions"]]
    base0, _ = coinbase(height, t["coinbasevalue"], payout_spk, commit_spk, None)
    stripped_root = merkle([dsha(base0)] + txids)
    sol = signet_solution(sk, challenge, t["version"], prev, stripped_root, ntime)
    base, wit = coinbase(height, t["coinbasevalue"], payout_spk, commit_spk, sol)
    root = merkle([dsha(base)] + txids)
    bits = bytes.fromhex(t["bits"])[::-1]
    target = bytes.fromhex(t["target"].rjust(64, "0"))
    head = struct.pack("<i", t["version"]) + prev + root + struct.pack("<I", ntime) + bits
    mid = hashlib.sha256(head[:64]); tail = head[64:]
    for nonce in range(1 << 32):
        s1 = mid.copy(); s1.update(tail + struct.pack("<I", nonce))
        if hashlib.sha256(s1.digest()).digest()[::-1] <= target:
            h = head + struct.pack("<I", nonce); break
    else:
        raise RuntimeError("nonce space exhausted")
    block = h + ser_compact(1 + len(t["transactions"])) + wit + b"".join(bytes.fromhex(x["data"]) for x in t["transactions"])
    r = cli("submitblock", block.hex())
    if r not in ("", None, "null"): raise RuntimeError(f"submitblock {height}: {r}")
    return height, dsha(h)[::-1].hex(), len(t["transactions"])

def main():
    cmd, keyfile = sys.argv[1], sys.argv[2]
    if cmd == "init":
        if os.path.exists(keyfile): sys.exit("key exists, refusing to overwrite")
        sk = secrets.randbelow(N - 1) + 1
        fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, f"{sk:064x}".encode()); os.close(fd)
        print("51" + "21" + pubkey33(sk).hex() + "51ae"); return
    sk = int(open(keyfile).read().strip(), 16)
    payout = bytes.fromhex(sys.argv[3])
    challenge = bytes.fromhex("5121" + pubkey33(sk).hex() + "51ae")
    cli = Cli(os.environ.get("RB_CLI", "rbitcoin-cli"), os.environ["RB_DATADIR"])
    spacing = int(os.environ.get("BLOCK_TIME", "60"))
    catch_up = int(os.environ.get("CATCH_UP", "0"))   # mine this many blocks back to back first
    while True:
        tip = cli("getblock", cli("getbestblockhash"), "1")
        now = int(time.time())
        if catch_up <= 0 and tip["time"] + spacing > now:
            time.sleep(min(tip["time"] + spacing - now, 5)); continue
        try:
            h, bh, n = mine_one(cli, sk, challenge, payout, max(now, tip["mediantime"] + 1))
            catch_up -= 1
            print(json.dumps({"height": h, "hash": bh, "txs": n, "t": int(time.time())}), flush=True)
        except Exception as e:
            print(json.dumps({"error": str(e)}), flush=True); time.sleep(5)

if __name__ == "__main__":
    main()
