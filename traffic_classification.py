#!/usr/bin/env python3
"""Traffic Classification System

Classifies network packets by protocol type (TCP/UDP/ICMP),
maintains statistics, displays classification results, and
analyzes traffic distribution from a pcap file.
"""

from __future__ import annotations

import argparse
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, Optional


PCAP_GLOBAL_HEADER_LEN = 24
PCAP_PACKET_HEADER_LEN = 16
ETHERNET_HEADER_LEN = 14


@dataclass
class PacketRecord:
    index: int
    ts_sec: int
    ts_usec: int
    incl_len: int
    orig_len: int
    protocol: str
    src_ip: Optional[str]
    dst_ip: Optional[str]


class PcapError(Exception):
    pass


def ip_to_str(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def read_pcap_packets(file_path: Path) -> Iterator[PacketRecord]:
    with file_path.open("rb") as f:
        gh = f.read(PCAP_GLOBAL_HEADER_LEN)
        if len(gh) != PCAP_GLOBAL_HEADER_LEN:
            raise PcapError("Invalid pcap: global header is incomplete")

        magic = gh[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian = "<"  # little-endian
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian = ">"  # big-endian
        else:
            raise PcapError("Unsupported pcap format or bad magic number")

        index = 0
        while True:
            ph = f.read(PCAP_PACKET_HEADER_LEN)
            if not ph:
                break
            if len(ph) != PCAP_PACKET_HEADER_LEN:
                raise PcapError("Invalid pcap: truncated packet header")

            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(f"{endian}IIII", ph)
            frame = f.read(incl_len)
            if len(frame) != incl_len:
                raise PcapError("Invalid pcap: truncated packet data")

            index += 1
            protocol, src_ip, dst_ip = classify_frame(frame)
            yield PacketRecord(
                index=index,
                ts_sec=ts_sec,
                ts_usec=ts_usec,
                incl_len=incl_len,
                orig_len=orig_len,
                protocol=protocol,
                src_ip=src_ip,
                dst_ip=dst_ip,
            )


def classify_frame(frame: bytes) -> tuple[str, Optional[str], Optional[str]]:
    if len(frame) < ETHERNET_HEADER_LEN:
        return "OTHER", None, None

    eth_type = struct.unpack("!H", frame[12:14])[0]
    if eth_type != 0x0800:  # IPv4
        return "OTHER", None, None

    ip_start = ETHERNET_HEADER_LEN
    if len(frame) < ip_start + 20:
        return "OTHER", None, None

    version_ihl = frame[ip_start]
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(frame) < ip_start + ihl:
        return "OTHER", None, None

    proto_num = frame[ip_start + 9]
    src_ip = ip_to_str(frame[ip_start + 12 : ip_start + 16])
    dst_ip = ip_to_str(frame[ip_start + 16 : ip_start + 20])

    if proto_num == 6:
        proto = "TCP"
    elif proto_num == 17:
        proto = "UDP"
    elif proto_num == 1:
        proto = "ICMP"
    else:
        proto = "OTHER"

    return proto, src_ip, dst_ip


def print_packet_table(records: list[PacketRecord]) -> None:
    if not records:
        print("No packets to display.")
        return

    header = f"{'#':>5} {'Timestamp':>17} {'Protocol':>8} {'Length':>8} {'Source':>16} {'Destination':>16}"
    print(header)
    print("-" * len(header))

    for r in records:
        ts = f"{r.ts_sec}.{r.ts_usec:06d}"
        src = r.src_ip if r.src_ip else "-"
        dst = r.dst_ip if r.dst_ip else "-"
        print(f"{r.index:>5} {ts:>17} {r.protocol:>8} {r.incl_len:>8} {src:>16} {dst:>16}")


def print_statistics(records: list[PacketRecord]) -> None:
    total_packets = len(records)
    total_bytes = sum(r.incl_len for r in records)

    counts: Dict[str, int] = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
    bytes_by_proto: Dict[str, int] = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}

    for r in records:
        counts[r.protocol] = counts.get(r.protocol, 0) + 1
        bytes_by_proto[r.protocol] = bytes_by_proto.get(r.protocol, 0) + r.incl_len

    print("\nTraffic Statistics")
    print("------------------")
    print(f"Total packets: {total_packets}")
    print(f"Total bytes:   {total_bytes}")

    print("\nTraffic Distribution (by packet count)")
    print("--------------------------------------")
    print(f"{'Protocol':<8} {'Packets':>10} {'Percent':>10} {'Bytes':>12} {'Byte %':>10}")

    for proto in ("TCP", "UDP", "ICMP", "OTHER"):
        c = counts[proto]
        b = bytes_by_proto[proto]
        pct_packets = (c / total_packets * 100) if total_packets else 0
        pct_bytes = (b / total_bytes * 100) if total_bytes else 0
        print(f"{proto:<8} {c:>10} {pct_packets:>9.2f}% {b:>12} {pct_bytes:>9.2f}%")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Classify network traffic from a pcap file into TCP, UDP, ICMP, and OTHER; "
            "display packet-level results and summary statistics."
        )
    )
    parser.add_argument("pcap_file", type=Path, help="Path to input .pcap file")
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Show only first N packet classifications (0 means show all)",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if not args.pcap_file.exists():
        raise SystemExit(f"Error: file not found: {args.pcap_file}")

    records = list(read_pcap_packets(args.pcap_file))

    if args.limit > 0:
        display_records = records[: args.limit]
    else:
        display_records = records

    print_packet_table(display_records)
    if args.limit > 0 and len(records) > args.limit:
        print(f"\nDisplayed {args.limit} of {len(records)} packets.")

    print_statistics(records)


if __name__ == "__main__":
    main()
