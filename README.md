# mini-pcap-analyzer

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

## tests

generates synthetic little-endian and big-endian pcaps in a temp dir (no real captures in git):

```bash
make test
make san   # AddressSanitizer + UndefinedBehaviorSanitizer
```

## license

MIT - see [LICENSE](LICENSE)
