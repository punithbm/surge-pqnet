// Vault inspector: draws a P2MR vault's script tree from its five leaf scripts,
// recomputes every hash in the browser and checks the root against the chain.
// Used by the explorer (reference vault, tx pages) and the playground.
// Plain JS on purpose: the site is served over HTTP, where crypto.subtle is absent.

/* ---------- SHA-256 and the BIP 341 / BIP 360 tagged hashes ---------- */
const PQ_K = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function sha256(msg) {
  const len = msg.length, padded = new Uint8Array(((len + 9 + 63) >> 6) << 6);
  padded.set(msg); padded[len] = 0x80;
  const dv = new DataView(padded.buffer); dv.setUint32(padded.length - 4, len * 8); dv.setUint32(padded.length - 8, Math.floor(len / 0x20000000));
  const H = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]), W = new Uint32Array(64);
  const r = (x, n) => (x >>> n) | (x << (32 - n));
  for (let o = 0; o < padded.length; o += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(o + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = r(W[i-15], 7) ^ r(W[i-15], 18) ^ (W[i-15] >>> 3), s1 = r(W[i-2], 17) ^ r(W[i-2], 19) ^ (W[i-2] >>> 10);
      W[i] = (W[i-16] + s0 + W[i-7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (r(e, 6) ^ r(e, 11) ^ r(e, 25)) + ((e & f) ^ (~e & g)) + PQ_K[i] + W[i]) | 0;
      const t2 = ((r(a, 2) ^ r(a, 13) ^ r(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
  }
  const out = new Uint8Array(32), ov = new DataView(out.buffer); H.forEach((v, i) => ov.setUint32(i * 4, v)); return out;
}
const pqHex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const pqBytes = h => new Uint8Array((h.match(/../g) || []).map(x => parseInt(x, 16)));
const pqCat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const pqTag = {};
function taggedHash(tag, data) { const t = pqTag[tag] ||= sha256(new TextEncoder().encode(tag)); return sha256(pqCat(t, t, data)); }
function compactSize(n) { return n < 0xfd ? new Uint8Array([n]) : new Uint8Array([0xfd, n & 0xff, n >> 8]); }
const leafHash = scriptHex => { const s = pqBytes(scriptHex); return pqHex(taggedHash("TapLeaf", pqCat(new Uint8Array([0xc0]), compactSize(s.length), s))); };
const branchHash = (a, b) => pqHex(taggedHash("TapBranch", a < b ? pqBytes(a + b) : pqBytes(b + a)));

/* ---------- the vault tree ---------- */
// surge-pqnet pairs leaves left to right and carries an odd one up, so five
// leaves give ((repay_mpc, repay_pq), (liq_mpc, liq_pq)), exit.
const PQ_LEAF = {
  repay_mpc: {title: "Repay", kind: "mix", who: "{U} + the TSN's Schnorr key", when: "Any time borrower and TSN agree: repay, withdraw, borrow more.",
    plain: "The normal path, as it can run today. The borrower signs with post-quantum SHRINCS keys and the TSN signs with the Schnorr key cb-mpc already holds. Neither side moves the coins alone."},
  repay_pq: {title: "Repay, post-quantum", kind: "pq", who: "{U} + TSN (3 of 4 SHRINCS keys)", when: "Same as Repay, once the TSN signs with SHRINCS.",
    plain: "The same rule with no elliptic-curve key anywhere. SHRINCS has no threshold scheme, so each signer signs on its own and the script counts them: 3 of 4."},
  liq_mpc: {title: "Liquidate", kind: "sch", who: "the TSN's Schnorr key alone", when: "After the auction on Base settles.",
    plain: "Today's liquidation leaf, unchanged: one BIP340 signature from the TSN. It is the only part of the vault a quantum computer could attack, and only after this key has been seen on chain."},
  liq_pq: {title: "Liquidate, post-quantum", kind: "pq", who: "TSN (3 of 4 SHRINCS keys)", when: "After the auction on Base settles.",
    plain: "The replacement for the Schnorr liquidation leaf: the same signers, hash-based keys, counted in the script."},
  exit: {title: "Exit", kind: "pq", who: "{U}", when: "Once the coin is old enough (relative timelock).",
    plain: "The borrower's way out if the TSN disappears. It sits one level from the root, so it has the shortest proof."},
};
const PQ_ORDER = ["repay_mpc", "repay_pq", "liq_mpc", "liq_pq", "exit"];
// {U} in a "who" line is the user's part, read from the leaf script itself.
const pqWho = (who, nu) => who.replace("{U}", nu === 1 ? "the user's SHRINCS key" : "2 of 3 user SHRINCS keys");

function buildPQVault(scripts /* {name: hex} */) {
  const L = Object.fromEntries(PQ_ORDER.map(n => [n, leafHash(scripts[n])]));
  const repay = branchHash(L.repay_mpc, L.repay_pq), liq = branchHash(L.liq_mpc, L.liq_pq), loan = branchHash(repay, liq), root = branchHash(loan, L.exit);
  const hashes = {...L, repay, liq, loan, root};
  const parent = {repay_mpc: "repay", repay_pq: "repay", liq_mpc: "liq", liq_pq: "liq", repay: "loan", liq: "loan", loan: "root", exit: "root"};
  const sib = {repay_mpc: "repay_pq", repay_pq: "repay_mpc", liq_mpc: "liq_pq", liq_pq: "liq_mpc", repay: "liq", liq: "repay", loan: "exit", exit: "loan"};
  const path = n => { const p = []; for (let x = n; x !== "root"; x = parent[x]) p.push(sib[x]); return p; };
  return {scripts, hashes, path, spk: "5220" + root};
}

// Folds a revealed leaf and its control block up to a root (what the node does).
function rootFromControlBlock(scriptHex, cbHex) {
  let h = leafHash(scriptHex); const steps = [];
  for (let i = 2; i + 64 <= cbHex.length; i += 64) { const s = cbHex.slice(i, i + 64); steps.push({sibling: s, from: h}); h = branchHash(h, s); steps[steps.length - 1].to = h; }
  return {root: h, steps, leaf: leafHash(scriptHex)};
}

/* ---------- scripts, one opcode per line ---------- */
const PQ_OPS = {0x75:"OP_DROP",0x9c:"OP_NUMEQUAL",0x9d:"OP_NUMEQUALVERIFY",0xac:"OP_CHECKSIG",0xb2:"OP_CHECKSEQUENCEVERIFY",
  0xd2:"OP_CHECKSHRINCS",0xd3:"OP_CHECKSHRINCSVERIFY",0xd4:"OP_CHECKSHRINCSADD"};
// How many SHRINCS keys in this leaf are the user's: all of them in exit, none in
// liq_pq, and in the repay leaves the ones before the first ...VERIFY (one key on
// its own, or 2 of 3).
function pqUserKeys(hex, leaf) {
  if (leaf === "liq_pq" || leaf === "liq_mpc") return 0;
  const b = pqBytes(hex); let i = 0, n = 0;
  while (i < b.length) {
    const op = b[i++];
    if (op >= 1 && op <= 75) { if (op === 49) n++; i += op; continue; }
    if (op === 0x4c) { i += 1 + b[i]; continue; }
    if (op === 0x4d) { i += 2 + (b[i] | b[i + 1] << 8); continue; }
    if (leaf !== "exit" && (op === 0x9d || op === 0xd3)) return n;
  }
  return n;
}
function scriptLines(hex, leaf) {
  const b = pqBytes(hex), lines = []; let i = 0, shr = 0;
  const nu = pqUserKeys(hex, leaf);
  const role = k => leaf === "liq_pq" ? `liquidation signer ${k}` : k <= nu ? (nu === 1 ? "user key" : `user key ${k}`) : `repay signer ${k - nu}`;
  while (i < b.length) {
    const op = b[i++]; let n = -1;
    if (op >= 1 && op <= 75) n = op; else if (op === 0x4c) n = b[i++]; else if (op === 0x4d) { n = b[i] | b[i + 1] << 8; i += 2; }
    if (n >= 0) {
      const d = pqHex(b.slice(i, i + n)); i += n;
      if (n === 49 && d.startsWith("00")) lines.push({op: "OP_PUSHBYTES_49", c: "op-shr", data: d, note: `SHRINCS public key, ${role(++shr)} (version byte 00 + 48 bytes)`});
      else if (n === 32) lines.push({op: "OP_PUSHBYTES_32", c: "op-sch", data: d, note: "TSN Schnorr key (x-only), held by cb-mpc as shares"});
      else { const v = parseInt(d.match(/../g).reverse().join(""), 16); lines.push({op: `OP_PUSHBYTES_${n}`, c: "op-d", data: d, note: `${v.toLocaleString()} blocks`}); }
      continue;
    }
    if (op >= 0x51 && op <= 0x60) { lines.push({op: "OP_" + (op - 0x50), c: "op-d", note: null, num: op - 0x50}); continue; }
    const name = PQ_OPS[op] || "0x" + op.toString(16);
    const prev = lines[lines.length - 1], k = prev && prev.num;
    const note = {
      OP_CHECKSHRINCS: "verify a SHRINCS (hash-based) signature; an empty one counts 0",
      OP_CHECKSHRINCSADD: "verify the next SHRINCS signature and add it to the count",
      OP_CHECKSHRINCSVERIFY: "verify a SHRINCS (hash-based) signature, or the spend fails",
      OP_NUMEQUALVERIFY: `exactly ${k} valid signatures so far, or the spend fails`,
      OP_NUMEQUAL: `succeed only with exactly ${k} valid signatures`,
      OP_CHECKSIG: "verify a BIP340 Schnorr signature against that key",
      OP_CHECKSEQUENCEVERIFY: "fail unless this coin is at least that many blocks old (BIP 68)",
      OP_DROP: "discard the block count",
    }[name] || null;
    if (name === "OP_CHECKSEQUENCEVERIFY" && prev && prev.num) prev.note = `${prev.num} blocks`;
    lines.push({op: name, c: op >= 0xd2 && op <= 0xd4 ? "op-shr" : "op-k", note});
  }
  return lines;
}
// The key each witness item answers: items are in reverse key order (the last one is checked first).
function witnessRoles(hex, leaf) {
  const keys = scriptLines(hex, leaf).filter(l => /^OP_PUSHBYTES_(49|32)$/.test(l.op)).map(l => l.op === "OP_PUSHBYTES_32" ? "TSN Schnorr key" : l.note.split(", ")[1].split(" (")[0]);
  return keys.reverse();
}
function scriptView(hex, leaf) {
  return `<div class="sv">` + scriptLines(hex, leaf).map(l => `<div class="sv-l"><span class="${l.c}">${l.op}</span>` +
    (l.data ? ` <span class="sv-d" title="${l.data}">${l.data.length > 24 ? l.data.slice(0, 12) + "…" + l.data.slice(-8) : l.data}</span>` : "") +
    (l.note ? `<span class="sv-n">// ${pqEsc(l.note)}</span>` : "") + `</div>`).join("") + `</div>`;
}
const pqEsc = s => String(s).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"})[c]);
const pqShort = h => h.slice(0, 10) + "…" + h.slice(-6);

/* ---------- the inspector ---------- */
// opts: {address, onchainSpk, used (leaf the vault was spent through), title}
function mountInspector(el, vault, opts = {}) {
  const pos = {root: [320, 36], loan: [215, 120], exit: [540, 120], repay: [110, 210], liq: [330, 210],
    repay_mpc: [55, 304], repay_pq: [165, 304], liq_mpc: [275, 304], liq_pq: [390, 304]};
  const tag = {repay_mpc: "Repay", repay_pq: "Repay PQ", liq_mpc: "Liquidate", liq_pq: "Liquidate PQ", exit: "Exit"};
  const edges = [["root", "loan"], ["root", "exit"], ["loan", "repay"], ["loan", "liq"], ["repay", "repay_mpc"], ["repay", "repay_pq"], ["liq", "liq_mpc"], ["liq", "liq_pq"]];
  const label = {root: "Address = Merkle root", loan: "Branch", repay: "Repay branch", liq: "Liquidation branch"};
  const verified = opts.onchainSpk ? opts.onchainSpk === vault.spk : null;
  let sel = opts.used || "root";

  function svg() {
    const leafSel = PQ_LEAF[sel] ? sel : null, path = leafSel ? vault.path(leafSel) : [];
    const shown = new Set(leafSel ? [leafSel, ...path, "root"] : []);
    const ancestors = new Set(); if (leafSel) { const up = {repay_mpc: "repay", repay_pq: "repay", liq_mpc: "liq", liq_pq: "liq", repay: "loan", liq: "loan", loan: "root", exit: "root"}; for (let x = leafSel; x !== "root"; x = up[x]) ancestors.add(up[x]); }
    const e = edges.map(([a, b]) => { const [x1, y1] = pos[a], [x2, y2] = pos[b], my = (y1 + y2) / 2, on = leafSel && (ancestors.has(a) && (ancestors.has(b) || b === leafSel));
      return `<path d="M${x1},${y1 + 14} C${x1},${my} ${x2},${my} ${x2},${y2 - 14}" fill="none" stroke="${on ? "#fe7b17" : "#d9d3cc"}" stroke-width="${on ? 2.5 : 1.5}"/>`; }).join("");
    const n = Object.keys(pos).map(k => {
      const [x, y] = pos[k], leaf = PQ_LEAF[k], t = leaf ? tag[k] : label[k], w = Math.max(t.length * 6.6 + 24, 76);
      const fill = k === "root" ? "#141b34" : leaf ? (leaf.kind === "sch" ? "#1d4ed8" : leaf.kind === "mix" ? "#c2541a" : "#fe7b17") : "#4a5168";
      const dim = leafSel && !shown.has(k) && !ancestors.has(k), hashOnly = leafSel && path.includes(k);
      const used = opts.used === k ? `<text x="${x}" y="${y - 20}" text-anchor="middle" font-size="10" fill="#15803d" font-weight="600">spent through this leaf</text>` : "";
      return `<g data-k="${k}" style="cursor:pointer;opacity:${dim ? .28 : 1}">${used}
        <rect x="${x - w / 2}" y="${y - 14}" width="${w}" height="28" rx="14" fill="${hashOnly ? "#fff" : fill}" stroke="${sel === k ? "#141b34" : hashOnly ? fill : "none"}" stroke-width="2" ${hashOnly ? `stroke-dasharray="4 3"` : ""}/>
        <text x="${x}" y="${y + 4}" text-anchor="middle" font-size="12" font-weight="600" fill="${hashOnly ? fill : "#fff"}" style="pointer-events:none">${t}</text>
        ${k === "root" ? "" : `<text x="${x}" y="${y + 28}" text-anchor="middle" font-size="10" fill="#8a8a8a" style="pointer-events:none">${hashOnly ? "hash only" : vault.hashes[k].slice(0, 8) + "…"}</text>`}</g>`;
    }).join("");
    return `<svg viewBox="0 0 620 340" class="insp-svg">${e}${n}</svg>`;
  }

  function panel() {
    const k = sel, leaf = PQ_LEAF[k], nu = k === "exit" || k === "repay_mpc" || k === "repay_pq" ? pqUserKeys(vault.scripts[k], k) : 0;
    if (k === "root") return `<p class="insp-cat">Output</p><h3>The address is the Merkle root</h3>
      <p>A P2MR output is <code>OP_2 &lt;32-byte root&gt;</code> and nothing else. There is no internal key and no tweak, so there is no key path and no curve point on chain for a quantum computer to work on. The only way to spend is to reveal one leaf and prove it is under this root.</p>
      <table class="kv">${opts.address ? `<tr><td>Address</td><td class="mono"><a href="/mempool/signet/address/${pqEsc(opts.address)}">${pqEsc(opts.address)}</a></td></tr>` : ""}
      <tr><td>scriptPubKey</td><td class="mono">${vault.spk}</td></tr>
      <tr><td>Rebuilt here</td><td>${verified === null ? "from the five scripts below" : verified ? `<span class="ok">Verified.</span> Your browser hashed these ${PQ_ORDER.length} scripts into one root, and it equals the vault address on chain. So these ${PQ_ORDER.length} scripts are the only ways to spend this vault.` : `<span class="bad">does not match the chain</span>`}</td></tr></table>`;
    if (!leaf) {
      const kids = {loan: ["repay", "liq"], repay: ["repay_mpc", "repay_pq"], liq: ["liq_mpc", "liq_pq"]}[k];
      return `<p class="insp-cat">Branch</p><h3>${label[k]}</h3><p>An inner node: the hash of its two children, smaller first (TapBranch). A spend through either side shows this node only as a hash.</p>
        <table class="kv"><tr><td>Hash</td><td class="mono">${vault.hashes[k]}</td></tr>${kids.map(c => `<tr><td>${PQ_LEAF[c] ? PQ_LEAF[c].title : label[c]}</td><td class="mono">${vault.hashes[c]}</td></tr>`).join("")}</table>`;
    }
    const p = vault.path(k), cb = "c1" + p.map(s => vault.hashes[s]).join(""), bytes = vault.scripts[k].length / 2;
    return `<p class="insp-cat">Leaf · depth ${p.length}</p><h3>${leaf.title}</h3><p>${leaf.plain}</p>
      <table class="kv"><tr><td>Who signs</td><td>${pqWho(leaf.who, nu)}</td></tr><tr><td>When</td><td>${leaf.when}</td></tr>
      <tr><td>Leaf hash</td><td class="mono">${vault.hashes[k]}</td></tr>
      <tr><td>Spend reveals</td><td>this ${bytes.toLocaleString()}-byte script + a ${1 + 32 * p.length}-byte control block: <span class="mono">c1</span> then the hashes of ${p.map(s => `<span title="${vault.hashes[s]}">${s in PQ_LEAF ? PQ_LEAF[s].title : label[s]}</span>`).join(", ")}</td></tr></table>
      <details style="margin-top:4px"><summary class="muted" style="cursor:pointer">Control block hex</summary><p class="mono" style="font-size:12px">${cb}</p></details>`;
  }

  el.innerHTML = `<div class="insp">
    <div class="insp-top"><div><h2 style="margin:0">${pqEsc(opts.title || "Inside the vault")}</h2><p class="muted" style="margin:4px 0 0;font-size:14px">Click any node. Pick a leaf to see exactly what a spend through it puts on chain.</p></div>
      <div class="row" style="gap:10px;font-size:12px"><span><i class="kdot" style="background:#fe7b17"></i>SHRINCS</span><span><i class="kdot" style="background:#1d4ed8"></i>Schnorr (cb-mpc)</span><span><i class="kdot" style="background:#c2541a"></i>both</span></div></div>
    <div class="insp-body"><div class="insp-tree"></div><div class="insp-panel"></div></div><div class="insp-script"></div>
    <details class="insp-cmp"><summary>How this differs from the Taproot vault on mainnet</summary>${compareHtml()}</details></div>`;
  const draw = () => { el.querySelector(".insp-tree").innerHTML = svg(); el.querySelector(".insp-panel").innerHTML = panel();
    el.querySelector(".insp-script").innerHTML = PQ_LEAF[sel] ? `<p class="insp-cat" style="margin:14px 0 6px">Leaf script, ${(vault.scripts[sel].length / 2).toLocaleString()} bytes, one opcode per line</p>${scriptView(vault.scripts[sel], sel)}` : "";
    el.querySelectorAll("g[data-k]").forEach(g => g.onclick = () => { sel = g.dataset.k; draw(); }); };
  draw();
}

function compareHtml() {
  return `<div class="cmp"><div><h4>Taproot vault (P2TR, live today)</h4>
    <svg viewBox="0 0 300 150" class="cmp-svg"><rect x="90" y="6" width="120" height="26" rx="13" fill="#1d4ed8"/><text x="150" y="23" text-anchor="middle" fill="#fff" font-size="11" font-weight="600">Output key Q</text>
    <path d="M130 32 C130 50 70 50 70 66 M170 32 C170 50 230 50 230 66" stroke="#d9d3cc" stroke-width="1.5" fill="none"/>
    <rect x="20" y="66" width="100" height="26" rx="13" fill="#4a5168"/><text x="70" y="83" text-anchor="middle" fill="#fff" font-size="11">NUMS key</text>
    <rect x="180" y="66" width="100" height="26" rx="13" fill="#4a5168"/><text x="230" y="83" text-anchor="middle" fill="#fff" font-size="11">Merkle root</text>
    <text x="230" y="112" text-anchor="middle" font-size="10" fill="#8a8a8a">repay · liquidate · exit</text>
    <text x="150" y="140" text-anchor="middle" font-size="10" fill="#b42318">Q is a curve point, visible on chain</text></svg>
    <p>Q = NUMS + t·G. Nobody knows NUMS's private key, so the key path is closed today. A quantum computer that can take discrete logs would not need it: it computes Q's private key directly and spends by key path, skipping every script rule.</p></div>
    <div><h4>P2MR vault (this chain)</h4>
    <svg viewBox="0 0 300 150" class="cmp-svg"><rect x="80" y="6" width="140" height="26" rx="13" fill="#141b34"/><text x="150" y="23" text-anchor="middle" fill="#fff" font-size="11" font-weight="600">Merkle root = address</text>
    <path d="M150 32 L150 66" stroke="#d9d3cc" stroke-width="1.5"/>
    <rect x="40" y="66" width="220" height="26" rx="13" fill="#fe7b17"/><text x="150" y="83" text-anchor="middle" fill="#fff" font-size="11">5 leaves, SHRINCS + Schnorr</text>
    <text x="150" y="140" text-anchor="middle" font-size="10" fill="#15803d">only hashes on chain, no key path</text></svg>
    <p>No output key to attack. Funds move only by revealing a leaf. The SHRINCS leaves stay safe against a quantum computer. The two Schnorr leaves are kept so the TSN can sign with cb-mpc as it does now, and can be dropped once it signs with SHRINCS.</p></div></div>
    <table class="kv" style="margin-top:6px"><tr><td></td><td><b>P2TR today</b></td><td><b>P2MR here</b></td></tr>
    <tr><td>Witness version</td><td>v1, <span class="mono">bc1p</span></td><td>v2, <span class="mono">tb1z</span> (<span class="mono">bc1z</span> on mainnet)</td></tr>
    <tr><td>Key path</td><td>exists, closed by NUMS</td><td>does not exist</td></tr>
    <tr><td>Control block</td><td>33 + 32·depth bytes (carries the internal key)</td><td>1 + 32·depth bytes</td></tr>
    <tr><td>Leaf version, hashing</td><td colspan="2">same: 0xc0, TapLeaf and TapBranch tagged hashes, BIP 342 script rules</td></tr>
    <tr><td>Signature opcodes</td><td>OP_CHECKSIG, OP_CHECKSIGADD (Schnorr)</td><td>those, plus OP_CHECKSHRINCS / ADD / VERIFY (draft)</td></tr></table>`;
}
