# Two computers behind home routers

`nattest` answers one question before the node depends on it: can two computers behind ordinary home routers reach each other directly, and does a relay carry the call when they can't?

It runs the stock go-libp2p host with its circuit relay and hole punching, at the version the node pins. The node has its own transport and does not use this code. The result says what the library does, so it is known before the node builds on it.

## The program

| Role | Where it runs | What it does |
|---|---|---|
| `serve` | A computer with a public address | Relays, and tells each caller the address it sees them at |
| `wait` | Behind a router | Reserves a slot at the relay and answers echoes |
| `call` | Behind another router | Reaches the waiting side through the relay, sends an echo, then waits for a direct connection and sends a second echo over it |

`call` prints one line of JSON: the time to connect through the relay, whether each echo came back, the address of the connection that carried it, and the hole punching events. Its exit status is 0 when an echo came back on any path.

Give `-seed NAME` to fix a test identity. Anyone who knows the name has the key, so use it for test networks only. Without it each start makes a new key.

## The router lab

```sh
python3 -B tests/nat/run.py
```

This needs Go with the module cache filled, and a Docker daemon on Linux, such as Colima on a Mac. It builds a small image from a pinned Alpine with pinned `iptables` and `iproute2`, then gives every call its own throwaway container that has no network. Inside it [lab.sh](lab.sh) builds each computer and router as a network namespace. The routers are Linux netfilter, the same code most home routers run. Four public computers stand on the lab's internet, because go-libp2p uses a public address only after four of them report the same one.

| Site | What stands between the computer and the internet |
|---|---|
| `open` | Nothing |
| `home` | A router that keeps one public port per computer and drops what nobody asked for |
| `strict` | A router that picks a new public port for every destination |
| `noudp` | A home router that drops UDP |
| `double` | A home router behind another home router |
| `hotspot` | A home router behind a strict carrier router |

Name pairs to run only those, as in `run.py home:strict --repeat 5`. `--out FILE` keeps every call's full result.

## What it showed

Run on 18 December 2026 with go-libp2p 0.52.0, on an Apple silicon Mac with Colima: nine pairs, three calls each. The caller is the first site.

| Pair | Path on each call | How |
|---|---|---|
| `home:home` | direct, direct, direct | Hole punched over UDP on the first attempt |
| `home:double` | direct, direct, direct | Hole punched over UDP on the first attempt |
| `home:open` | direct, direct, direct | Dialled the public address, no relay needed |
| `open:home` | direct, direct, direct | Through the relay first, then the home side dialled back |
| `home:strict` | relay, relay, relay | Three punch attempts failed |
| `strict:home` | relay, relay, relay | Three punch attempts failed |
| `strict:strict` | relay, relay, relay | Three punch attempts failed |
| `home:hotspot` | relay, relay, relay | Three punch attempts failed |
| `home:noudp` | relay, relay, relay | Three punch attempts failed |

An echo came back on all 27 calls. The relay carried one on each of the 24 calls that used it, and connected in 3 to 12 ms on a link with no delay. A direct connection followed on 12 calls.

What the node has to plan for:

- **A strict router on either side means the relay.** Hole punching needs a public port that stays the same for every destination. A strict router, and the carrier router behind the hotspot stand-in, give a new one each time.
- **Giving up takes about 15 seconds.** go-libp2p tries three times, five seconds each. The relayed connection keeps working during that time.
- **A site without UDP gets no direct path.** The side with UDP learned only its UDP address and the other side only its TCP address, so there was no pair to punch.
- **A computer needs about five seconds, and four public computers, before it can be punched.** go-libp2p takes an address for its own only after four public computers report the same one. A call that arrives earlier stays on the relay: go-libp2p does not try again on the same relayed connection. A list of three meeting points is one short of this default.
- **The stock relay is for getting started, not for carrying work.** By default it ends a relayed connection after two minutes or 128 KiB in either direction. The test sends 32 bytes.

## The node in the same lab

`run.py --node` puts the real daemon at the same sites. `node.sh` starts three daemons as meeting points on the stand-in internet (`bunkerd run --meet`), signs a list that names them with a throwaway key, and starts a node at each site with that list. The node at the second site is told only the first one's key. It is called through the points with `--probe-through`, and the two nodes then look for a connection of their own. The caller logs how it got there and where the two ended up.

With `--back` the lab goes on: every meeting point is switched off, the calling node is stopped, the outermost router at both sites loses every connection it let out, and the node is started again from its profile. The lab then waits to see whether the two nodes reach each other with no meeting point. They can only go back to an address they reached directly before.

| Sites | First call | Where they ended up | Back with no meeting point |
|---|---|---|---|
| home and home, home and open, open and home, home and double | meeting point | direct, QUIC | yes |
| home and no UDP, home and strict, strict and home, strict and strict, home and hotspot | meeting point | meeting point | no |

Three runs per pair, 27 in all, and every run gave the result in its row. The node has no TCP hole punch, because it dials TCP from a fresh port, so a pair without UDP stays on a meeting point. A meeting point bounds each carried connection to 30 minutes and 32 MiB in each direction.

## A stranger in the same lab

`run.py --node --stranger` adds a computer that nobody invited, with an address of its own. After the first call it does four things at once for the rest of the run, with 32 attempts going at a time for each (`nattest flood`): it asks the three meeting points for carried connections to the waiting node and never says a word on them, it asks the points for places under new keys, and, when the waiting node has an address of its own, it opens silent TCP connections to it and finishes handshakes with keys nobody invited over TCP and QUIC. Meanwhile the caller is started again and calls four more times, two at once and two a minute after the first call, when a meeting point lets the stranger ask again.

| Sites | Calls that arrived during the flood | Ended direct | Waiting node's open files, before, most, after | Its memory in MiB, before, most, after |
|---|---|---|---|---|
| home and strict | 12 of 12 | 0 | 12, 12, 12 | 29, 30, 30 |
| home and open | 12 of 12 | 12 | 12, 14, 12 | 29, 37, 35 |
| home and home | 12 of 12 | 12 | 12, 12, 12 | 30, 31, 31 |

Three runs per pair. The stranger got at most 36 carried connections in a run, which is six a minute from its address to that node at each point, 12 places, which is four for its address at each point, and no answer from the node to any of its keys. The open node's computer accepted about 150,000 of its TCP connections in a run, and the node hung up on each.

Before the six-a-minute rule the same flood got 374 carried connections in one run of home and strict, and none of the four calls arrived: the stranger kept every connection the points would carry to that node.

The stranger here is one address. Many addresses acting together, and a stranger that is itself a listed meeting point, are not in this lab.

## What it does not show

The lab is a stand-in. Real routers differ in how long they keep a port open, how they treat two computers that use the same port, and whether they let a home computer reach its own public address. Phone networks often sit behind carrier routers that this lab only imitates. All of these need calls between real networks, with `serve` on a computer that has a public address:

```sh
nattest serve -listen PUBLIC_ADDRESS
nattest wait -observers 1 -meet /ip4/PUBLIC_ADDRESS/udp/4001/quic-v1/p2p/ID,/ip4/PUBLIC_ADDRESS/tcp/4001/p2p/ID
nattest call -observers 1 -meet THE_SAME_ADDRESSES -peer ID_OF_THE_WAITING_SIDE
```

`serve` and `wait` print their identities. `-observers 1` accepts the address that a single public computer reports.
