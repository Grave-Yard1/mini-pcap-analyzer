# mini-pcap-analyzer

![CI](https://github.com/Grave-Yard1/mini-pcap-analyzer/actions/workflows/ci.yml/badge.svg)

small offline `.pcap` parser written in C11 with no libpcap dependency and no root needed.

reads standard pcap files (little or big endian, microsec or nanosec timestamps) and gives quick stats, flows, dns queries, tls sni names, and basic anomaly hints.

## what it does

- parses Ethernet (incl. 802.1Q / QinQ vlan tags), Linux SLL, and raw IP frames
- dissects IPv4 and IPv6 (with basic extension header skipping), TCP, UDP, ICMP/ICMPv6, and counts ARP
- tracks top sources and top 5-tuple flows
- extracts DNS queries (with counts + high-entropy subdomain hint for tunneling) and TLS ClientHello SNI hostnames
- flags simple hints: port scans, syn-only bursts, cleartext ports (21, 23, 80, 110, 143), high-entropy dns labels
- basic filters: `--proto tcp|udp|icmp`, `--ip ADDR`, `--port N`
- output: text summary, `--json`, or `--packets` line mode
- built with `-std=c11 -Wall -Wextra -Werror -Wpedantic` and tested under ASan + UBSan

## build and run

```bash
git clone https://github.com/Grave-Yard1/mini-pcap-analyzer.git
cd mini-pcap-analyzer
make
./mini-pcap-analyzer capture.pcap
```

examples:

```bash
./mini-pcap-analyzer --json capture.pcap
./mini-pcap-analyzer --proto udp --port 53 capture.pcap
./mini-pcap-analyzer --packets --ip 192.168.1.10 capture.pcap
./mini-pcap-analyzer --scan-ports 15 --syn-threshold 30 capture.pcap
```

## sample output

```text
file     : sample_le.pcap
packets  : 23 (matched=22, bytes=1458, truncated=0, duration=3.000s)
protocols: tcp=17 udp=4 icmp=1 icmp6=0 arp=1 ipv6=1 other=0

top sources:
  10.0.0.50        pkts=12     bytes=648      dst_ports=12 syn=12
  192.168.1.10     pkts=8      bytes=640      dst_ports=3 syn=1

dns queries (3):
  A     x2   portal.example.edu
  TXT   x1   txt.example.org
  TXT   x1   a9f3k8q2m7z1x5c4v6b0.tun.example.net  [high-entropy]

tls sni (1):
  x1   secret.example.edu

hints:
  [warn] possible port scan from 10.0.0.50 (12 unique dst ports)
  [warn] high syn-only burst from 10.0.0.50 (12 syn packets)
  [warn] high-entropy dns label (possible tunneling): a9f3k8q2m7z1x5c4v6b0.tun.example.net
```

## tests

generates synthetic little-endian and big-endian pcaps in a temp dir (no real captures in git):

```bash
make test
make san   # AddressSanitizer + UndefinedBehaviorSanitizer
```

## license

MIT - see [LICENSE](LICENSE)
