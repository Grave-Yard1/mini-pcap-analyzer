# mini-pcap-analyzer

small offline `.pcap` parser written in C11 with no libpcap dependency and no root needed.

reads standard pcap files (little or big endian, microsec or nanosec timestamps) and gives quick protocol stats, top talkers, dns queries, and a few basic anomaly hints.

## what it does

- parses Ethernet (incl. 802.1Q / QinQ vlan tags), Linux SLL, and raw IP frames
- dissects IPv4, TCP (flags + ports), UDP (ports + DNS query names/types), ICMP, and notes ARP/IPv6
- flags simple hints:
  - possible port scan (many unique dst ports from one source ip)
  - high syn-only burst
  - cleartext ports (21, 23, 80, 110, 143)
- text summary, `--json` output, and `--packets` line mode
- built with strict warnings (`-std=c11 -Wall -Wextra -Werror -Wpedantic`) and tested under ASan + UBSan

## build and run

```bash
git clone https://github.com/Grave-Yard1/mini-pcap-analyzer.git
cd mini-pcap-analyzer
make
./mini-pcap-analyzer capture.pcap
```

options:

```bash
./mini-pcap-analyzer --json capture.pcap
./mini-pcap-analyzer --packets capture.pcap
./mini-pcap-analyzer --scan-ports 15 --syn-threshold 30 capture.pcap
```

## tests

generates synthetic little-endian and big-endian pcaps in a temp dir (no real captures checked into git):

```bash
make test
make san   # AddressSanitizer + UndefinedBehaviorSanitizer
```

## license

MIT - see [LICENSE](LICENSE)
