"""Write CAN frames and UDP packets to one .pcapng file that Wireshark can open."""
from __future__ import annotations

import ipaddress
import struct
import time

CAN, IP = 0, 1                             # interface numbers in the file
_LINK_TYPES = ((227, b"CAN"), (101, b"Ethernet"))  # SocketCAN, raw IP


def _block(kind: int, body: bytes) -> bytes:
    body += b"\0" * (-len(body) % 4)
    size = struct.pack("<I", len(body) + 12)
    return struct.pack("<I", kind) + size + body + size


class Capture:
    def __init__(self, path):
        self._file = open(path, "wb")
        self._file.write(_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        for link, name in _LINK_TYPES:
            option = struct.pack("<HH", 2, len(name)) + name + b"\0" * (-len(name) % 4) + struct.pack("<HH", 0, 0)
            self._file.write(_block(1, struct.pack("<HHI", link, 0, 0) + option))

    def _packet(self, interface: int, data: bytes) -> None:
        now = time.time_ns() // 1000
        self._file.write(_block(6, struct.pack("<IIIII", interface, now >> 32, now & 0xFFFFFFFF,
                                               len(data), len(data)) + data))

    def can(self, frame_id: int, data: bytes, extended: bool = False) -> None:
        self._packet(CAN, struct.pack(">IB3x", frame_id | (0x80000000 if extended else 0), len(data)) + data)

    def udp(self, source: tuple[str, int], target: tuple[str, int], payload: bytes) -> None:
        udp = struct.pack(">HHHH", source[1], target[1], 8 + len(payload), 0) + payload
        header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                             ipaddress.IPv4Address(source[0]).packed, ipaddress.IPv4Address(target[0]).packed)
        total = sum(struct.unpack(">10H", header))
        total = (total & 0xFFFF) + (total >> 16)
        total = ~(total + (total >> 16)) & 0xFFFF
        self._packet(IP, header[:10] + struct.pack(">H", total) + header[12:] + udp)

    def close(self) -> None:
        self._file.close()
