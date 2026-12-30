#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./mini-pcap-analyzer}"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

python3 tests/gen_fixture.py "$TMPDIR"

LE_JSON="$("$BIN" --json --scan-ports 10 --syn-threshold 10 "$TMPDIR/sample_le.pcap")"
BE_JSON="$("$BIN" --json --scan-ports 10 --syn-threshold 10 "$TMPDIR/sample_be.pcap")"
UDP_JSON="$("$BIN" --json --proto udp --port 53 "$TMPDIR/sample_le.pcap")"

python3 - "$LE_JSON" "$BE_JSON" "$UDP_JSON" <<'PY'
import json, sys

le = json.loads(sys.argv[1])
be = json.loads(sys.argv[2])
uf = json.loads(sys.argv[3])

assert le["packets"] == 23, le["packets"]
assert le["protocols"]["tcp"] == 17, le["protocols"]
assert le["protocols"]["udp"] == 4, le["protocols"]
assert le["protocols"]["icmp"] == 1, le["protocols"]
assert le["protocols"]["arp"] == 1, le["protocols"]
assert le["protocols"]["ipv6"] == 1, le["protocols"]
assert le["truncated"] == 0, le["truncated"]

assert le["packets"] == be["packets"]
assert le["protocols"] == be["protocols"]
assert le["dns_queries"] == be["dns_queries"]
assert le["tls_sni"] == be["tls_sni"]

dns_map = {d["name"]: d for d in le["dns_queries"]}
assert dns_map["portal.example.edu"]["count"] == 2, dns_map
assert dns_map["a9f3k8q2m7z1x5c4v6b0.tun.example.net"]["high_entropy"] is True, dns_map

sni_names = {s["name"] for s in le["tls_sni"]}
assert "secret.example.edu" in sni_names, sni_names
assert len(le["top_flows"]) > 0

hint_kinds = {h["kind"] for h in le["hints"]}
assert "port_scan" in hint_kinds, le["hints"]
assert "syn_burst" in hint_kinds, le["hints"]
assert "cleartext_http" in hint_kinds, le["hints"]
assert "dns_high_entropy" in hint_kinds, le["hints"]

assert uf["matched"] == 4, uf
assert uf["protocols"]["tcp"] == 0, uf
print("json, ipv6, tls sni, filter + endian checks ok")
PY

"$BIN" --scan-ports 10 --syn-threshold 10 "$TMPDIR/sample_le.pcap" | grep -q "possible port scan from 10.0.0.50"
"$BIN" --scan-ports 10 --syn-threshold 10 "$TMPDIR/sample_le.pcap" | grep -q "secret.example.edu"
"$BIN" --packets --proto tcp --port 80 "$TMPDIR/sample_le.pcap" | grep -q "192.168.1.10:51000 -> 93.184.216.34:80"

if "$BIN" "$TMPDIR/bad.pcap" >/dev/null 2>&1; then
    echo "expected failure on bad.pcap" >&2
    exit 1
fi

echo "all mini-pcap-analyzer tests passed"
