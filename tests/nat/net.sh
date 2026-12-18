#!/bin/sh
# The stand-in internet both labs build: every computer and router is a
# network namespace, and the routers are Linux netfilter. Sourced, not run.
mkdir -p /run/netns /tmp/lab

ns() { ip netns exec "$@"; }

ip netns add net
ns net ip link add name hub type bridge
ns net ip link set hub up

plug() { # plug NAME ADDRESS: a computer or router on the internet
	ip netns add "$1"
	ip link add name "v$1" netns net type veth peer name wan netns "$1"
	ns net ip link set "v$1" master hub up
	ns "$1" ip link set lo up
	ns "$1" ip addr add "$2/24" dev wan
	ns "$1" ip link set wan up
}

link() { # link OUTER INNER PREFIX: INNER sits behind OUTER
	ip netns add "$2"
	ip link add name lan netns "$1" type veth peer name wan netns "$2"
	ns "$1" ip addr add "$3.1/24" dev lan
	ns "$1" ip link set lan up
	ns "$2" ip link set lo up
	ns "$2" ip addr add "$3.2/24" dev wan
	ns "$2" ip link set wan up
	ns "$2" ip route add default via "$3.1"
}

nat() { # nat ROUTER [MASQUERADE options]: translate, and drop what nobody asked for
	r=$1
	shift
	ns "$r" sysctl -qw net.ipv4.ip_forward=1
	ns "$r" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE "$@"
	for chain in INPUT FORWARD; do
		ns "$r" iptables -A $chain -i wan -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
		ns "$r" iptables -A $chain -i wan -j DROP
	done
}

site() { # site LETTER KIND NUMBER: the computer is namespace p$LETTER
	case $2 in
	open) plug "p$1" "11.0.0.$3" ;;
	home | strict | noudp)
		plug "r$1" "11.0.0.$3"
		link "r$1" "p$1" "192.168.$3"
		case $2 in
		home) nat "r$1" ;;
		strict) nat "r$1" --random-fully ;;
		noudp)
			nat "r$1"
			ns "r$1" iptables -I FORWARD -p udp -j DROP
			;;
		esac
		;;
	double | hotspot)
		plug "c$1" "11.0.0.$3"
		link "c$1" "r$1" "100.64.$3"
		link "r$1" "p$1" "192.168.$3"
		if [ "$2" = hotspot ]; then nat "c$1" --random-fully; else nat "c$1"; fi
		nat "r$1"
		;;
	*)
		echo "unknown site kind $2" >&2
		exit 2
		;;
	esac
}

forget() { # forget LETTER: the site's outermost router loses every connection it let out, as after a restart
	for r in "c$1" "r$1"; do
		if ip netns list | awk '{print $1}' | grep -qx "$r"; then
			# Taking the link down makes netfilter drop what it translated to it.
			ns "$r" ip link set wan down
			ns "$r" ip link set wan up
			return
		fi
	done
}

first() { # first FILE SECONDS: wait for a first line of output
	i=0
	while [ ! -s "$1" ]; do
		i=$((i + 1))
		[ "$i" -le $(($2 * 10)) ] || return 1
		sleep 0.1
	done
}
