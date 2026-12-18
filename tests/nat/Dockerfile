FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache iptables=1.8.11-r1 iproute2=6.15.0-r0
COPY nattest bunkerd meetingfixture /usr/local/bin/
COPY net.sh lab.sh node.sh /
ENTRYPOINT ["/bin/sh", "/lab.sh"]
