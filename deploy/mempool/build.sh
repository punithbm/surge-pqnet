# Run as root on the box: build the explorer image from a pinned commit of the fork.
# punithbm/rbitcoin-space branch surge/pqnet-p2mr: upstream 0.6.0 plus P2MR labels and tags.
set -eu
REV=a5ff091e194e5b53253767dca6e0d2a8a5f6329a
D=/opt/rbitcoin-space
[ -d $D/.git ] || git clone -q https://github.com/punithbm/rbitcoin-space.git $D
git -C $D fetch -q origin && git -C $D checkout -q --detach $REV
docker build -q -f $D/Dockerfile.pqnet -t pqnet-rbs:${REV:0:7} $D
