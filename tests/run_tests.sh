#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./mini-pcap-analyzer}"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

python3 tests/gen_fixture.py "$TMPDIR"

# little-endian json checks
LE_JSON="$("$BIN" --json --scan-ports 10 --syn-threshold 10 "$TMPDIR/sample_le.pcap")"
BE_JSON="$("$BIN" --json --scan-ports 10 --syn-threshold 10 "$TMPDIR/sample_be.pcap")"

python3 - "$LE_JSON" "$BE_JSON" <<'PY'
import json, sys

le = json.loads(sys.argv[1])
be = json.loads(sys.argv[2])

assert le["packets"] == 19, le["packets"]
assert le["protocols"]["tcp"] == 15, le["protocols"]
assert le["protocols"]["udp"] == 2, le["protocols"]
assert le["protocols"]["icmp"] == 1, le["protocols"]
assert le["protocols"]["arp"] == 1, le["protocols"]
assert le["truncated"] == 0, le["truncated"]

# endian parity
assert le["packets"] == be["packets"]
assert le["protocols"] == be["protocols"]
assert le["dns_queries"] == be["dns_queries"]

dns_names = {d["name"] for d in le["dns_queries"]}
assert "portal.example.edu" in dns_names, dns_names
assert "txt.example.org" in dns_names, dns_names

hint_kinds = {h["kind"] for h in le["hints"]}
assert "port_scan" in hint_kinds, le["hints"]
assert "syn_burst" in hint_kinds, le["hints"]
assert "cleartext_http" in hint_kinds, le["hints"]
print("json + endian parity checks ok")
PY

# text & packet line mode
"$BIN" --scan-ports 10 --syn-threshold 10 "$TMPDIR/sample_le.pcap" | grep -q "possible port scan from 10.0.0.50"
"$BIN" --scan-ports 10 --syn-threshold 10 "$TMPDIR/sample_le.pcap" | grep -q "portal.example.edu"
"$BIN" --packets "$TMPDIR/sample_le.pcap" | grep -q "192.168.1.10:51000 -> 93.184.216.34:80"

# bad pcap should exit non-zero cleanly
if "$BIN" "$TMPDIR/bad.pcap" >/dev/null 2>&1; then
    echo "expected failure on bad.pcap" >&2
    exit 1
fi

echo "all mini-pcap-analyzer tests passed"
