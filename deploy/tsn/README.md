# Demo TSN on the pqnet box

Four cb-mpc signer parties (3-of-4) in Docker, built from surge-signer `feat/pqnet-p2mr-spend`
(draft PR #328). Own key generation; nothing is shared with the testnet or mainnet clusters.
They sign the two Schnorr leaves of playground vaults (`pqnet_p2mr_spend`) and, once the
contracts below exist, would sign Base Sepolia admin calls with their ECDSA key.

## Why the internal TLS

The signer refuses a plain-HTTP Esplora URL at config load. The parties reach the pqnet Esplora
at `https://esplora.pqnet.internal:3443`: Caddy on the host, read-only, with a cert from the demo
CA. The name maps to the host gateway in each container and the demo CA is trusted through
`SSL_CERT_DIR` on top of the system roots. Port 3443 is not open in the security group.
With a public domain later, point both Esplora URLs at `https://<domain>/api` instead.

## Steps (root on the box)

1. `bash deploy/install.sh <sha>` for the surge-pqnet commit.
2. Image: `cd /opt/pqnet-signer && git fetch origin feat/pqnet-p2mr-spend && git checkout --detach <sha>`,
   then `docker build -t pqnet-signer:<short> -f signer/cmd/ecdsa-mpc-api/deploy/Dockerfile .`
3. `bash /opt/pqnet-deploy/deploy/tsn/setup.sh` (key generation mode). It prints `esplora tls ok`.
4. `cd /opt/pqnet-tsn && SIGNER_TAG=<short> docker compose -p pqnet-tsn up -d`
5. Key generation through the leader on `127.0.0.1:18080`:
   `POST /api/v1/keygen {"keyid":"pqnet-tsn-1","sessionid":"kg-1"}`, then poll
   `GET /api/v1/keygen/status?keyid=pqnet-tsn-1&sessionid=kg-1`. Keep `public_key_eddsa` (x-only)
   and the ECDSA address.
6. `bash /opt/pqnet-deploy/deploy/tsn/setup.sh --loan-pubkey <public_key_eddsa>`, then
   `SIGNER_TAG=<short> docker compose -p pqnet-tsn up -d --force-recreate`.
7. `/etc/pqnet/tsn.env` (root, 0640, group pqnet):
   `TSN_URL=http://127.0.0.1:18080`, `TSN_KEYID=pqnet-tsn-1`, `TSN_PUBKEY=<public_key_eddsa>`;
   `systemctl restart pqnet-playground`. New vaults now carry the cluster key.
8. Check: `bash /opt/pqnet-deploy/deploy/tsn/e2e.sh` opens two vaults, closes one through
   repay_mpc and one through liq_mpc (Schnorr signatures from the cluster) and tries one cheat.
   On the page, look for `TSN key: cb-mpc, 3 of 4 parties`.

Configs need `cluster.membership.leader_api_url` (the parties pull the roster from the leader;
without it health stays degraded and keygen is refused) and `SIGNER_ALLOW_LOCAL_KMS=1` (the share
wrapping key sits in each party's data volume: demo only). The periodic membership re-register
logs a 403 every few seconds; signing is not affected.

The leader API has no auth here (no Supabase JWT configured) and listens on 127.0.0.1 only.
That is acceptable only because nothing outside the box can reach it.
