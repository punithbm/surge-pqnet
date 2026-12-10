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
install -m 644 $R/deploy/pqnet-node.service $R/deploy/pqnet-miner.service $R/deploy/pqnet-faucet.service /etc/systemd/system/
install -m 644 $R/deploy/Caddyfile /etc/caddy/Caddyfile
mkdir -p /srv/pqnet && install -m 644 $R/web/index.html /srv/pqnet/index.html
systemctl daemon-reload
systemctl restart caddy   # admin API is off, so reload cannot work
