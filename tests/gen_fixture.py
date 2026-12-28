#!/usr/bin/env python3
"""Generate small synthetic pcap fixtures for testing."""

from __future__ import annotations

from pathlib import Path
import socket
import struct
import sys


def eth_frame(payload: bytes, eth_type: int = 0x0800, vlan_id: int | None = None) -> bytes:
    dst = b"\x00\x11\x22\x33\x44\x55"
    src = b"\x66\x77\x88\x99\xaa\xbb"
    if vlan_id is not None:
        return dst + src + struct.pack("!HHH", 0x8100, vlan_id, eth_type) + payload
    return dst + src + struct.pack("!H", eth_type) + payload


def ipv4(src_ip: str, dst_ip: str, proto: int, payload: bytes) -> bytes:
    total = 20 + len(payload)
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total,
        1,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return hdr + payload


def tcp(sport: int, dport: int, flags: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHLLBBHHH", sport, dport, 1000, 0, (5 << 4), flags, 64240, 0, 0) + payload


def udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def icmp_echo(icmp_type: int = 8, code: int = 0) -> bytes:
    return struct.pack("!BBHHH", icmp_type, code, 0, 1, 1) + b"ping"


def dns_query(domain: str, qtype: int) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in domain.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def write_pcap(path: Path, packets: list[tuple[int, int, bytes]], *, big_endian: bool = False) -> None:
    endian = ">" if big_endian else "<"
    magic = 0xA1B2C3D4
    with path.open("wb") as fh:
        fh.write(struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, 1))
        for sec, usec, frame in packets:
            fh.write(struct.pack(endian + "IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)


def build_packets() -> list[tuple[int, int, bytes]]:
    pkts: list[tuple[int, int, bytes]] = []
    t = 1700000000

    # normal tcp + http (port 80)
    pkts.append((t, 1000, eth_frame(ipv4("192.168.1.10", "93.184.216.34", 6, tcp(51000, 80, 0x02)))))
    pkts.append((t, 2000, eth_frame(ipv4("93.184.216.34", "192.168.1.10", 6, tcp(80, 51000, 0x12)))))
    pkts.append((t, 3000, eth_frame(ipv4("192.168.1.10", "93.184.216.34", 6, tcp(51000, 80, 0x18, b"GET / HTTP/1.1\r\n\r\n")))))

    # vlan-tagged dns query (A) + regular dns query (TXT)
    q1 = dns_query("portal.example.edu", 1)
    q2 = dns_query("txt.example.org", 16)
    pkts.append((t + 1, 0, eth_frame(ipv4("192.168.1.10", "8.8.8.8", 17, udp(53001, 53, q1)), vlan_id=10)))
    pkts.append((t + 1, 500, eth_frame(ipv4("192.168.1.10", "1.1.1.1", 17, udp(53002, 53, q2)))))

    # icmp echo
    pkts.append((t + 2, 0, eth_frame(ipv4("192.168.1.10", "8.8.8.8", 1, icmp_echo(8)))))

    # arp frame
    pkts.append((t + 2, 100, eth_frame(b"\x00" * 28, eth_type=0x0806)))

    # port scan + syn burst from 10.0.0.50 (12 ports)
    for idx, dport in enumerate(range(20, 32)):
        pkts.append((t + 3, idx * 100, eth_frame(ipv4("10.0.0.50", "192.168.1.20", 6, tcp(40000 + idx, dport, 0x02)))))

    return pkts


if __name__ == "__main__":
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("tests")
    out_dir.mkdir(parents=True, exist_ok=True)
    pkts = build_packets()
    write_pcap(out_dir / "sample_le.pcap", pkts, big_endian=False)
    write_pcap(out_dir / "sample_be.pcap", pkts, big_endian=True)
    (out_dir / "bad.pcap").write_bytes(b"not-a-pcap-file")
