# Run as root on the box after `git checkout <sha>` in /home/pqnet/surge-pqnet.
set -e
R=/home/pqnet/surge-pqnet
install -m 644 $R/deploy/pqnet-node.service $R/deploy/pqnet-miner.service /etc/systemd/system/
install -m 644 $R/deploy/Caddyfile /etc/caddy/Caddyfile
mkdir -p /srv/pqnet && install -m 644 $R/web/index.html /srv/pqnet/index.html
systemctl daemon-reload
systemctl restart caddy   # admin API is off, so reload cannot work
