"""Minimal Bitcoin pieces for the surge-pqnet POC: transactions, BIP340, the
BIP341/342 signature message, P2MR outputs and a JSON-RPC client.

P2MR (BIP 360 draft) spends use the BIP342 common signature message, so one
sighash function serves both the Schnorr leaves (key_version 0x00) and the
SHRINCS leaves (key_version 0x03, bip-checkshrincs draft).
"""
import base64, hashlib, json, struct, urllib.error, urllib.request
from dataclasses import dataclass, field

# ---------- hashing ----------
def sha256(b): return hashlib.sha256(b).digest()
def tagged_hash(tag, data):
    t = sha256(tag.encode())
    return sha256(t + t + data)

# ---------- serialization ----------
def ser_compact(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff: return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)
def ser_bytes(b): return ser_compact(len(b)) + b

@dataclass
class TxIn:
    txid: bytes          # internal byte order (reversed display hex)
    vout: int
    sequence: int = 0xfffffffd
    witness: list = field(default_factory=list)
    def outpoint(self): return self.txid + struct.pack("<I", self.vout)

@dataclass
class TxOut:
    value: int
    spk: bytes
    def ser(self): return struct.pack("<q", self.value) + ser_bytes(self.spk)

@dataclass
class Tx:
    version: int = 2
    vin: list = field(default_factory=list)
    vout: list = field(default_factory=list)
    locktime: int = 0
    def ser(self, witness=True):
        w = witness and any(i.witness for i in self.vin)
        out = struct.pack("<i", self.version)
        if w: out += b"\x00\x01"
        out += ser_compact(len(self.vin)) + b"".join(i.outpoint() + b"\x00" + struct.pack("<I", i.sequence) for i in self.vin)
        out += ser_compact(len(self.vout)) + b"".join(o.ser() for o in self.vout)
        if w:
            for i in self.vin:
                out += ser_compact(len(i.witness)) + b"".join(ser_bytes(x) for x in i.witness)
        return out + struct.pack("<I", self.locktime)
    def txid(self): return sha256(sha256(self.ser(False)))[::-1].hex()
    def vsize(self):
        base, total = len(self.ser(False)), len(self.ser(True))
        return (base * 3 + total + 3) // 4

# ---------- BIP341 / BIP342 signature message (SIGHASH_DEFAULT only) ----------
def sighash_tapscript(tx, idx, spent, leaf_hash, key_version, codesep_pos=0xffffffff):
    """`spent` is [(value, spk)] for every input. ext_flag = 1 (script path)."""
    m = bytes([0x00])                                    # hash_type DEFAULT
    m += struct.pack("<i", tx.version) + struct.pack("<I", tx.locktime)
    m += sha256(b"".join(i.outpoint() for i in tx.vin))
    m += sha256(b"".join(struct.pack("<q", v) for v, _ in spent))
    m += sha256(b"".join(ser_bytes(s) for _, s in spent))
    m += sha256(b"".join(struct.pack("<I", i.sequence) for i in tx.vin))
    m += sha256(b"".join(o.ser() for o in tx.vout))
    m += bytes([1 * 2 + 0])                              # spend_type: ext_flag 1, no annex
    m += struct.pack("<I", idx)
    m += leaf_hash + bytes([key_version]) + struct.pack("<I", codesep_pos)
    return tagged_hash("TapSighash", b"\x00" + m)

# ---------- BIP340 (reference algorithm) ----------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def _add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    if p1[0] == p2[0] and p1[1] != p2[1]: return None
    if p1 == p2: lam = 3 * p1[0] * p1[0] * pow(2 * p1[1], P - 2, P) % P
    else: lam = (p2[1] - p1[1]) * pow(p2[0] - p1[0], P - 2, P) % P
    x = (lam * lam - p1[0] - p2[0]) % P
    return (x, (lam * (p1[0] - x) - p1[1]) % P)
def _mul(p, n):
    r = None
    for i in range(256):
        if (n >> i) & 1: r = _add(r, p)
        p = _add(p, p)
    return r
def xonly(sk): return _mul(G, sk)[0].to_bytes(32, "big")
def schnorr_sign(msg, sk, aux=b"\x00" * 32):
    pt = _mul(G, sk); d = sk if pt[1] % 2 == 0 else N - sk
    t = (d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t + pt[0].to_bytes(32, "big") + msg), "big") % N
    R = _mul(G, k0); k = k0 if R[1] % 2 == 0 else N - k0
    e = int.from_bytes(tagged_hash("BIP0340/challenge", R[0].to_bytes(32, "big") + pt[0].to_bytes(32, "big") + msg), "big") % N
    return R[0].to_bytes(32, "big") + ((k + e * d) % N).to_bytes(32, "big")

# ---------- P2MR (BIP 360 draft) ----------
LEAF_VER = 0xc0
def leaf_hash(script): return tagged_hash("TapLeaf", bytes([LEAF_VER]) + ser_bytes(script))
def branch(a, b): return tagged_hash("TapBranch", a + b if a < b else b + a)

def build_tree(scripts):
    """Balanced-ish tree from a flat list. Returns (root, {index: [sibling hashes]})."""
    nodes = [(leaf_hash(s), [i]) for i, s in enumerate(scripts)]
    paths = {i: [] for i in range(len(scripts))}
    while len(nodes) > 1:
        nxt = []
        for j in range(0, len(nodes) - 1, 2):
            (ha, ia), (hb, ib) = nodes[j], nodes[j + 1]
            for i in ia: paths[i].append(hb)
            for i in ib: paths[i].append(ha)
            nxt.append((branch(ha, hb), ia + ib))
        if len(nodes) % 2: nxt.append(nodes[-1])
        nodes = nxt
    return nodes[0][0], paths

def p2mr_spk(root): return bytes([0x52, 0x20]) + root             # OP_2 <32-byte root>
def control_block(path): return bytes([LEAF_VER | 1]) + b"".join(path)  # BIP 360: no internal key, low bit 1

# bech32m address (witness v2)
_CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def _polymod(v):
    g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]; c = 1
    for x in v:
        b = c >> 25; c = (c & 0x1ffffff) << 5 ^ x
        for i in range(5): c ^= g[i] if (b >> i) & 1 else 0
    return c
def _conv(data, f, t):
    acc = bits = 0; out = []
    for v in data:
        acc = (acc << f) | v; bits += f
        while bits >= t: bits -= t; out.append((acc >> bits) & ((1 << t) - 1))
    if bits: out.append((acc << (t - bits)) & ((1 << t) - 1))
    return out
def p2mr_address(root, hrp="tb"):
    data = [2] + _conv(root, 8, 5)
    hx = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = _polymod(hx + data + [0] * 6) ^ 0x2bc830a3
    return hrp + "1" + "".join(_CH[d] for d in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])

# ---------- script helpers ----------
OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_NUMEQUAL, OP_CSV, OP_DROP = 0xac, 0xad, 0x9c, 0xb2, 0x75
OP_CHECKSHRINCS, OP_CHECKSHRINCSVERIFY, OP_CHECKSHRINCSADD = 0xd2, 0xd3, 0xd4
def push(b):
    if len(b) < 0x4c: return bytes([len(b)]) + b
    if len(b) <= 0xff: return b"\x4c" + bytes([len(b)]) + b
    return b"\x4d" + struct.pack("<H", len(b)) + b
def push_int(n):
    if n == 0: return b"\x00"
    if 1 <= n <= 16: return bytes([0x50 + n])
    b = n.to_bytes((n.bit_length() + 8) // 8, "little")
    return push(b)
def shrincs_key(pk48): return b"\x00" + pk48            # tapscript key version 0x00

# ---------- node access through rbitcoin-cli (unix-socket RPC) ----------
import subprocess
class Cli:
    def __init__(self, cli, datadir, network="signet"):
        self.base = [cli, "--datadir", datadir, "--network", network]
    def __call__(self, method, *params):
        args = [p if isinstance(p, str) else json.dumps(p) for p in params]
        r = subprocess.run(self.base + [method, *args], capture_output=True, text=True, timeout=300)
        if r.returncode != 0: raise RuntimeError(f"{method}: {r.stderr.strip() or r.stdout.strip()}")
        out = r.stdout.strip()
        try: return json.loads(out)
        except ValueError: return out

# ---------- address decoding (bech32 / bech32m, any witness version) ----------
def addr_to_spk(addr, hrp="tb"):
    addr = addr.strip().lower()
    if not addr.startswith(hrp + "1"): raise ValueError("not a " + hrp + "1 address")
    data = [_CH.index(c) for c in addr[len(hrp) + 1:]]
    hx = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    chk = _polymod(hx + data)
    ver = data[0]
    if chk != (1 if ver == 0 else 0x2bc830a3): raise ValueError("bad checksum")
    prog = bytes(_conv5to8(data[1:-6]))
    if not 2 <= len(prog) <= 40 or (ver == 0 and len(prog) not in (20, 32)): raise ValueError("bad program")
    return bytes([0x50 + ver if ver else 0, len(prog)]) + prog
def _conv5to8(d):
    acc = bits = 0; out = []
    for v in d:
        acc = (acc << 5) | v; bits += 5
        while bits >= 8: bits -= 8; out.append((acc >> bits) & 0xff)
    if bits >= 5 or (acc & ((1 << bits) - 1)): raise ValueError("bad padding")
    return out

# ---------- Esplora HTTP client ----------
class Esplora:
    def __init__(self, base): self.base = base.rstrip("/")
    def get(self, path, raw=False):
        with urllib.request.urlopen(self.base + path, timeout=30) as r:
            b = r.read().decode()
        return b if raw else json.loads(b)
    def broadcast(self, hexstr):
        req = urllib.request.Request(self.base + "/tx", hexstr.encode(), {"Content-Type": "text/plain"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r: return r.read().decode().strip()
        except urllib.error.HTTPError as e:
            raise RuntimeError("broadcast refused: " + e.read().decode()[:300])
