# surge-pqnet

A Surge-shaped Bitcoin vault as a P2MR output (BIP 360 draft) with SHRINCS
post-quantum signatures (bip-checkshrincs draft), spent through every leaf on
a public custom signet.

Experiment only. P2MR and OP_CHECKSHRINCS are drafts and exist on no public
network. The node is a fork of rbitcoin (`punithbm/rbitcoin`, branch
`surge/pqnet-signet`) that runs the drafts on a custom signet.

| Leaf | Script | Signed by |
|---|---|---|
| repay_mpc | user SHRINCS, then TSN Schnorr | user + TSN quorum key |
| repay_pq | user SHRINCS, then 3-of-4 party SHRINCS | user + three parties |
| liq_mpc | TSN Schnorr | TSN quorum key |
| liq_pq | 3-of-4 party SHRINCS | three parties |
| exit | CSV timelock, then user SHRINCS | user |

`pq/demo.py` funds one vault per leaf, spends it, and checks that a
2-of-4 liquidation and an early exit are refused. Vendored references are
pinned in `vendor/*/PINNED`.
