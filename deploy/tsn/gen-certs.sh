#!/bin/bash
# Demo CA and party certs for the pqnet TSN cluster. Run as root on the box, once.
# The CA key stays in ca/ (root, 0600) and is never mounted into a container;
# each party gets only ca.crt and its own cert and key.
set -eu
cd "$(dirname "$0")"; N=4
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT   # never fixed /tmp paths as root
mkdir -p ca && chmod 700 ca
[ -f ca/ca.key ] || openssl req -x509 -newkey rsa:2048 -noenc -keyout ca/ca.key -out ca/ca.crt -days 825 -subj "/O=surge-pqnet/CN=pqnet-tsn-ca" 2>/dev/null
for i in $(seq 0 $((N - 1))); do
  d=certs/p$i; [ -f $d/party$i.crt ] && continue
  mkdir -p $d; cn=party-$i.mpc.cluster.local
  openssl req -newkey rsa:2048 -noenc -keyout $d/party$i.key -out $tmp/p$i.csr -subj "/O=surge-pqnet/CN=$cn" 2>/dev/null
  printf "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:$cn,DNS:localhost,IP:127.0.0.1,IP:172.20.0.1$i\n" > $tmp/p$i.ext
  openssl x509 -req -in $tmp/p$i.csr -CA ca/ca.crt -CAkey ca/ca.key -CAcreateserial -out $d/party$i.crt -days 825 -sha256 -extfile $tmp/p$i.ext 2>/dev/null
  cp ca/ca.crt $d/ca.crt
  chown -R 1000:1000 $d; chmod 700 $d; chmod 600 $d/party$i.key
done
echo "certs ok"
