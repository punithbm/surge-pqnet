// Shared header and footer for every surge-pqnet page. Edit the links here once.
const SITE = {
  name: "surge-pqnet",
  tag: "post-quantum testnet",
  links: [
    ["/", "Explorer"],
    ["/vault.html", "Vault playground"],
    ["/#/faucet", "Faucet"],
    ["/mempool/signet/", "Mempool"],
    ["https://github.com/punithbm/surge-pqnet", "GitHub"],
  ],
  footer: `Experiment. P2MR (BIP 360) and SHRINCS are draft proposals, running on our own test chain,
    not Bitcoin mainnet or signet. Node: <a href="https://github.com/punithbm/rbitcoin/tree/surge/pqnet-signet">rbitcoin fork</a>,
    built on rbitcoin's P2MR and SHRINCS draft work.`,
};
(function () {
  const here = location.pathname + (location.hash.startsWith("#/faucet") ? "#/faucet" : "");
  const links = SITE.links.map(([href, label]) => {
    const on = href === here || (href === "/" && here === "/index.html") ? " on" : "";
    return `<a class="${on.trim()}" href="${href}">${label}</a>`;
  }).join("");
  document.body.insertAdjacentHTML("afterbegin", `<header class="top"><div class="top-in">
    <a class="brand" href="/"><span class="dot"></span>${SITE.name}</a><span class="tag">${SITE.tag}</span>
    <nav class="nav">${links}</nav>
    <span class="live" title="Chain tip"><i></i><span id="tipnow">…</span></span>
    <form class="search" onsubmit="return navSearch(event)"><input id="navq" placeholder="Block, txid or tb1z address"></form>
  </div></header>`);
  document.body.insertAdjacentHTML("beforeend", `<div class="foot">${SITE.footer}</div>`);
  async function tip() {
    try { const h = await (await fetch("/api/blocks/tip/height")).text(); document.getElementById("tipnow").textContent = "block " + Number(h).toLocaleString(); } catch (_) {}
  }
  tip(); setInterval(tip, 15000);
})();
function navSearch(e) {
  e.preventDefault(); const q = document.getElementById("navq").value.trim(); if (!q) return false;
  const to = /^\d+$/.test(q) ? "block/" + q : /^tb1/i.test(q) ? "address/" + q : /^0{6,}/.test(q) ? "block/" + q : "tx/" + q;
  location.href = "/#/" + to; return false;
}
