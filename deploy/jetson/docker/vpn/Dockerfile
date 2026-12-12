# syntax=docker/dockerfile:1
FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache wireguard-go wireguard-tools-wg iproute2 iptables iptables-legacy
COPY entrypoint.sh /usr/local/bin/radar-vpn
COPY health.sh /usr/local/bin/radar-vpn-health
RUN chmod 0755 /usr/local/bin/radar-vpn /usr/local/bin/radar-vpn-health
HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=3 CMD ["/usr/local/bin/radar-vpn-health"]
ENTRYPOINT ["/usr/local/bin/radar-vpn"]
LABEL io.phishing-radar.image="vpn"
