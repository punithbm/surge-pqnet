# Run as root on the box:  bash install.sh <commit-sha>
# Installs from a root-owned checkout, never from /home/pqnet, so the service
# user cannot change what root installs.
set -eu
SHA=$1; R=/opt/pqnet-deploy
[ -d $R/.git ] || git clone -q https://github.com/punithbm/surge-pqnet.git $R
git -C $R fetch -q origin && git -C $R checkout -q --detach "$SHA"
[ -z "$(git -C $R status --porcelain)" ] || { echo "deploy tree not clean"; exit 1; }
chown -R root:root $R && chmod -R go-w $R
echo "installing $(git -C $R rev-parse --short HEAD)"
install -m 644 $R/deploy/pqnet-node.service $R/deploy/pqnet-miner.service $R/deploy/pqnet-faucet.service $R/deploy/pqnet-playground.service /etc/systemd/system/
install -m 644 $R/deploy/Caddyfile /etc/caddy/Caddyfile
install -m 644 $R/deploy/mempool/pqnet-mempool.service /etc/systemd/system/
install -m 644 $R/deploy/mempool/mempool.env /etc/pqnet/mempool.env
mkdir -p /srv/pqnet && install -m 644 $R/web/index.html $R/web/vault.html $R/web/style.css $R/web/nav.js $R/web/inspect.js /srv/pqnet/
install -d -o pqnet -g pqnet -m 700 /home/pqnet/playground
systemctl daemon-reload
systemctl restart caddy   # admin API is off, so reload cannot work
systemctl enable -q pqnet-faucet pqnet-playground
systemctl restart pqnet-faucet pqnet-playground
sleep 2; systemctl is-active caddy pqnet-node pqnet-miner pqnet-faucet pqnet-playground
