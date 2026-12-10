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
# Esplora over TLS for the parties (the signer refuses plain-HTTP Esplora). Served by Caddy
# on the host; the name resolves to the host gateway inside the containers.
e=esplora; mkdir -p $e
if [ ! -f $e/esplora.crt ]; then
  openssl req -newkey rsa:2048 -noenc -keyout $e/esplora.key -out $tmp/e.csr -subj "/O=surge-pqnet/CN=esplora.pqnet.internal" 2>/dev/null
  printf "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:esplora.pqnet.internal\n" > $tmp/e.ext
  openssl x509 -req -in $tmp/e.csr -CA ca/ca.crt -CAkey ca/ca.key -CAcreateserial -out $e/esplora.crt -days 825 -sha256 -extfile $tmp/e.ext 2>/dev/null
fi
mkdir -p trust && cp ca/ca.crt trust/pqnet-ca.crt && chmod 755 trust && chmod 644 trust/pqnet-ca.crt
echo "certs ok"
