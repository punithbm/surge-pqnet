# surge-pqnet

A Surge-shaped Bitcoin vault as a P2MR output (BIP 360 draft) with SHRINCS
post-quantum signatures (bip-checkshrincs draft), spent through every leaf on
a public custom signet.

Experiment only. P2MR and OP_CHECKSHRINCS are drafts and exist on no public
network. The node is a fork of rbitcoin (`punithbm/rbitcoin`, branch
`surge/pqnet-signet`) that runs the drafts on a custom signet.

The tree follows the next Surge vault version (V2): 2-of-3 on the user side,
separate TSN keys for repay and liquidation, and no `vaultId` push. P2MR has
no key path, so there is no internal key and no NUMS point.

| Leaf | Script | Signed by |
|---|---|---|
| repay_mpc | 2-of-3 user SHRINCS, then TSN repay Schnorr key | two users + TSN quorum |
| repay_pq | 2-of-3 user SHRINCS, then 3-of-4 repay-party SHRINCS | two users + three parties |
| liq_mpc | TSN liquidation Schnorr key | TSN quorum |
| liq_pq | 3-of-4 liquidation-party SHRINCS | three parties |
| exit | CSV timelock, then 2-of-3 user SHRINCS | two users |

The Schnorr keys stand in for the cb-mpc Lin24 quorum keys: both sign the
same BIP342 message, so the on-chain result is identical.

`pq/demo.py` funds one vault per leaf, spends it, and checks that a
2-of-4 liquidation, a 1-of-3 user repay and an early exit are refused. Vendored references are
pinned in `vendor/*/PINNED`.
