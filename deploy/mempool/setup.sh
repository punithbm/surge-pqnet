# Run once as root on the box: the RPC password for rbitcoin.space. Never printed.
set -eu
install -d -m 755 /etc/pqnet
if [ ! -s /etc/pqnet/rpc.cookie ]; then
  PASS=$(openssl rand -hex 24)
  umask 077
  printf 'rbitcoin-space:%s' "$PASS" > /etc/pqnet/rpc.cookie
  printf 'SIGNET_RPC_PASSWORD=%s\n' "$PASS" > /etc/pqnet/mempool-secret.env
  chown pqnet:pqnet /etc/pqnet/rpc.cookie; chmod 600 /etc/pqnet/rpc.cookie /etc/pqnet/mempool-secret.env
fi
echo ok
