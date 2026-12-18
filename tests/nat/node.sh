#!/bin/sh
# One call between two Bunker nodes at two sites, through the node's own
# meeting points. Same stand-in internet as lab.sh, with the real daemon.
#
#   node.sh KIND_A KIND_B [back|stranger]
#
# Three daemons run as meeting points on the "internet". A throwaway key
# signs the list that names them. The node at site B waits, the node at site
# A is told only B's key and calls it through the points. The two then look
# for a way that needs no point. "path" is where they ended up.
#
# With "back", every meeting point then goes off, the calling node stops, both
# sites' routers forget what they let out, and the node starts again from its
# profile. "back" says whether the two nodes found each other with no point.
#
# With "stranger", a computer nobody invited then keeps the waiting node and
# the meeting points as busy as it can, and the caller calls four more times
# meanwhile. "calls" says how many arrived and "straight" how many ended on a
# direct connection. "fds" is the waiting node's open files and "rss_kb" its
# memory: before, at the most, and after. The other fields say what the
# stranger got: connections a point carried for it, places it held, TCP
# connections the node's computer accepted before the node hung up, and
# answers the node gave to a key nobody invited, over TCP and over QUIC.
set -eu
A=$1 B=$2
D=/usr/local/bin/bunkerd
LIST=/srv/n/points.cbor
SPARE=d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a

. /net.sh
mkdir -p -m 700 /srv/n

seen() { # seen FILE WORD SECONDS: wait for a log line
	i=0
	until grep -q "\"msg\":\"$2\"" "$1" 2>/dev/null; do
		i=$((i + 1))
		[ "$i" -le $(($3 * 10)) ] || return 1
		sleep 0.1
	done
}

key() { # key NAME: a first start on loopback makes the node's key and prints it
	mkdir -m 700 "/srv/n/$1"
	$D run --profile "/srv/n/$1" --network lab --listen /ip4/127.0.0.1/udp/0/quic-v1 --invite $SPARE --show-contact >"/tmp/lab/$1.key" 2>&1 &
	seen "/tmp/lab/$1.key" contact 20 || { echo "LAB no key for $1" >&2 && cat "/tmp/lab/$1.key" >&2 && exit 3; }
	kill -TERM $! && wait $! || true
	sed -n 's/.*"public_key":"\([0-9a-f]*\)".*/\1/p' "/tmp/lab/$1.key"
}

own() { ns "p$1" ip -4 -o addr show dev wan | awk '{print $4}' | cut -d/ -f1; }

POINTS=
for i in 1 2 3; do
	plug "s$i" "11.0.0.1$i"
	at="/ip4/11.0.0.1$i/udp/4001/quic-v1,/ip4/11.0.0.1$i/tcp/4001"
	POINTS="$POINTS $(key "s$i")=$at"
	ip netns exec "s$i" $D run --profile "/srv/n/s$i" --network lab --reach network --meet \
		--listen "${at%,*}" --listen "${at#*,}" >"/tmp/lab/s$i" 2>&1 &
	MEET="${MEET:-} $!"
done
# shellcheck disable=SC2086
ISSUER=$(/usr/local/bin/meetingfixture -out $LIST -network lab $POINTS)
site A "$A" 21
site B "$B" 22
KA=$(key A)
KB=$(key B)

node() { # node LETTER PEER [FLAG]: start the node at a site, as a background job
	exec ip netns exec "p$1" $D run --profile "/srv/n/$1" --network lab --reach network \
		--listen "/ip4/$(own "$1")/udp/4001/quic-v1" --listen "/ip4/$(own "$1")/tcp/4001" \
		--invite "$2" --meeting-issuer "$ISSUER" --meeting-points $LIST $3
}

node B "$KA" "" >/tmp/lab/b 2>&1 &
WAITER=$!
seen /tmp/lab/b meeting_place_held 30 || { echo "LAB the waiting node holds no place" && cat /tmp/lab/b /tmp/lab/s1 && exit 3; }

CALLED=$(date +%s)
node A "$KB" --probe-through >/tmp/lab/a 2>&1 &
CALLER=$!
word() { sed -n "s/.*\"msg\":\"$1\",\"transport\":\"\\([a-z0-9-]*\\)\".*/\\1/p" /tmp/lab/a | head -1; }
path=none first=none
if seen /tmp/lab/a peer_verified 20; then
	first=$(word peer_verified)
	path=$first
	# The caller then looks for a way without the point and says how it ended.
	i=0
	until grep -q '"msg":"peer_direct"\|"msg":"peer_carried"' /tmp/lab/a; do
		i=$((i + 1))
		[ "$i" -le 300 ] || break
		sleep 0.1
	done
	direct=$(word peer_direct)
	[ -z "$direct" ] || path=$direct
fi
back=
if [ "${3:-}" = back ] && [ "$path" != none ]; then
	met() { grep -c '"msg":"peers_met"' "$1" || true; }
	# shellcheck disable=SC2086
	kill -TERM $MEET $CALLER
	# shellcheck disable=SC2086
	wait $MEET $CALLER || true
	forget A
	forget B
	before=$(met /tmp/lab/b)
	node A "$KB" "" >/tmp/lab/a2 2>&1 &
	back=no
	# Each node says so when it reaches an invited peer directly.
	if seen /tmp/lab/a2 peers_met 25; then
		i=0
		while [ "$(met /tmp/lab/b)" -le "$before" ] && [ "$i" -lt 50 ]; do
			i=$((i + 1))
			sleep 0.1
		done
		[ "$(met /tmp/lab/b)" -le "$before" ] || back=yes
	fi
	back=",\"back\":\"$back\""
fi
if [ "${3:-}" = stranger ] && [ "$path" != none ]; then
	F=/usr/local/bin/nattest
	fds() { ls "/proc/$WAITER/fd" | wc -l; }
	rss() { awk '/VmRSS/ {print $2}' "/proc/$WAITER/status"; }
	most() { sort -n "$1" | tail -1; }
	plug x 11.0.0.30
	THROUGH=
	for point in $POINTS; do
		at=${point#*=}
		THROUGH="$THROUGH,${point%%=*}@${at%,*}"
	done
	calm="$(fds) $(rss)"
	while :; do
		fds >>/tmp/lab/fds
		rss >>/tmp/lab/rss
		sleep 0.2
	done &
	WATCH=$!
	FLOOD=
	stranger() { # stranger NAME KIND [flags]: one kind of flood, for as long as the calls take
		name=$1
		shift
		ip netns exec x $F flood -for 120s -kind "$@" >"/tmp/lab/f-$name" 2>/dev/null &
		FLOOD="$FLOOD $!"
	}
	stranger carried carried -target "$KB" -through "${THROUGH#,}"
	stranger seat seat -through "${THROUGH#,}"
	if [ "$B" = open ]; then
		# Only a node with an address of its own can be dialed by a stranger.
		stranger silent silent -target "$KB@/ip4/$(own B)/tcp/4001"
		stranger tcp key -target "$KB@/ip4/$(own B)/tcp/4001"
		stranger quic key -target "$KB@/ip4/$(own B)/udp/4001/quic-v1"
	fi
	sleep 3
	calls=0 straight=0
	for round in 1 2 3 4; do
		# A meeting point carries a few calls a minute from one address to
		# one peer, the caller's own included. So two calls now, and two
		# when the first minute is over and the stranger may ask again too.
		while [ "$round" = 3 ] && [ $(($(date +%s) - CALLED)) -lt 63 ]; do
			sleep 1
		done
		kill -TERM $CALLER 2>/dev/null && wait $CALLER || true
		node A "$KB" --probe-through >"/tmp/lab/a$round" 2>&1 &
		CALLER=$!
		if seen "/tmp/lab/a$round" peer_verified 12; then
			calls=$((calls + 1))
			i=0
			until grep -q '"msg":"peer_direct"\|"msg":"peer_carried"' "/tmp/lab/a$round" || [ "$i" -ge 150 ]; do
				i=$((i + 1))
				sleep 0.1
			done
			! grep -q '"msg":"peer_direct"' "/tmp/lab/a$round" || straight=$((straight + 1))
		fi
	done
	# shellcheck disable=SC2086
	kill -TERM $FLOOD
	# shellcheck disable=SC2086
	wait $FLOOD || true
	sleep 4
	kill $WATCH
	got() { sed -n 's/.*"let_in":\([0-9]*\).*/\1/p' "/tmp/lab/f-$1" 2>/dev/null | grep . || echo -; }
	back=",\"calls\":\"$calls/4\",\"straight\":\"$straight/4\",\"fds\":\"${calm% *} $(most /tmp/lab/fds) $(fds)\",\"rss_kb\":\"${calm#* } $(most /tmp/lab/rss) $(rss)\",\"carried\":\"$(got carried)\",\"seats\":\"$(got seat)\",\"silent\":\"$(got silent)\",\"strange_keys\":\"$(got tcp) $(got quic)\""
fi
echo "NODE {\"a\":\"$A\",\"b\":\"$B\",\"first\":\"$first\",\"path\":\"$path\"$back}"
[ "$path" != none ] || sed 's/^/ERR /' /tmp/lab/a /tmp/lab/b
kill -TERM $(jobs -p) 2>/dev/null || true
wait || true
[ "$path" != none ]
