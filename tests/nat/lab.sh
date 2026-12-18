#!/bin/sh
# One call between two sites, inside a container that has no network of its
# own. Every computer and router is a network namespace. The routers are
# Linux netfilter, the same code most home routers run.
#
#   lab.sh KIND_A KIND_B [OBSERVERS]
#
# A site is one of:
#   open     no router
#   home     a router that keeps one public port per computer
#   strict   a router that picks a new public port for every destination
#   noudp    a home router that drops UDP
#   double   a home router behind another home router
#   hotspot  a home router behind a strict carrier router
#
# The "internet" is 11.0.0.0/24. go-libp2p only punches towards addresses it
# takes for public, and nothing here can leave the container.
set -eu
A=$1 B=$2 SEEN=${3:-4}
N=/usr/local/bin/nattest

. /net.sh

MEET=
for i in 1 2 3 4; do
	plug "s$i" "11.0.0.1$i"
	ns "s$i" $N serve -seed "s$i" -listen "11.0.0.1$i" >"/tmp/lab/s$i" 2>&1 &
	id=$($N id -seed "s$i")
	MEET="$MEET${MEET:+,}/ip4/11.0.0.1$i/udp/4001/quic-v1/p2p/$id,/ip4/11.0.0.1$i/tcp/4001/p2p/$id"
done
site A "$A" 21
site B "$B" 22
for i in 1 2 3 4; do
	first "/tmp/lab/s$i" 10 || { echo "LAB public computer $i did not start" && cat "/tmp/lab/s$i" && exit 3; }
done

# An open computer knows it is public, and the caller knows where it is.
FLAGS_A= FLAGS_B=
[ "$A" != open ] || FLAGS_A=-public
[ "$B" != open ] || {
	FLAGS_B=-public
	FLAGS_A="$FLAGS_A -at /ip4/11.0.0.22/udp/4001/quic-v1,/ip4/11.0.0.22/tcp/4001"
}

# Not through ns: the signal below must reach the program itself.
ip netns exec pB $N wait -seed B -meet "$MEET" -observers "$SEEN" $FLAGS_B >/tmp/lab/b 2>/tmp/lab/b.err &
waiter=$!
first /tmp/lab/b 30 || { echo "LAB the waiting side did not come up" && cat /tmp/lab/b.err && exit 3; }

code=0
ns pA $N call -seed A -meet "$MEET" -observers "$SEEN" $FLAGS_A -peer "$($N id -seed B)" >/tmp/lab/a 2>/tmp/lab/a.err || code=$?
kill -TERM "$waiter"
wait "$waiter" || true
echo "CALL $(cat /tmp/lab/a)"
sed 's/^/WAIT /' /tmp/lab/b
sed 's/^/ERR /' /tmp/lab/a.err
exit "$code"
