"""SOME/IP and SOME/IP-SD messages as bytes. All numbers are big-endian."""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

# Message types
REQUEST, REQUEST_NO_RETURN, NOTIFICATION, RESPONSE, ERROR = 0x00, 0x01, 0x02, 0x80, 0x81
# Return codes
E_OK, E_NOT_OK, E_UNKNOWN_SERVICE, E_UNKNOWN_METHOD = 0x00, 0x01, 0x02, 0x03
E_WRONG_INTERFACE_VERSION, E_MALFORMED_MESSAGE = 0x08, 0x09

SD_SERVICE, SD_METHOD = 0xFFFF, 0x8100
FIND, OFFER, SUBSCRIBE, SUBSCRIBE_ACK = 0x00, 0x01, 0x06, 0x07

_HEADER = struct.Struct(">HHIHHBBBB")


@dataclass
class Message:
    service: int
    method: int
    payload: bytes = b""
    client: int = 0
    session: int = 0
    interface: int = 1
    type: int = REQUEST
    code: int = E_OK

    def encode(self) -> bytes:
        # The length field counts the 8 header bytes after itself, plus the payload.
        return _HEADER.pack(self.service, self.method, 8 + len(self.payload), self.client, self.session,
                            1, self.interface, self.type, self.code) + self.payload

    def reply(self, payload: bytes = b"", code: int = E_OK) -> "Message":
        kind = RESPONSE if code == E_OK else ERROR
        return Message(self.service, self.method, payload, self.client, self.session, self.interface, kind, code)


def decode(data: bytes) -> list[Message]:
    """All messages in one UDP packet. Raises ValueError on bad data."""
    found = []
    while data:
        if len(data) < 16:
            raise ValueError("SOME/IP header is too short")
        service, method, length, client, session, protocol, interface, kind, code = _HEADER.unpack_from(data)
        if protocol != 1:
            raise ValueError(f"unknown protocol version {protocol}")
        if length < 8 or len(data) < 8 + length:
            raise ValueError(f"bad SOME/IP length {length}")
        found.append(Message(service, method, data[16:8 + length], client, session, interface, kind, code))
        data = data[8 + length:]
    return found


@dataclass
class Entry:
    """One service discovery entry. TTL 0 means: stop the offer or subscription."""
    type: int
    service: int
    instance: int
    major: int
    ttl: int
    group: int = 0                           # event group, for SUBSCRIBE and SUBSCRIBE_ACK
    endpoint: tuple[str, int] | None = None  # UDP address, for OFFER and SUBSCRIBE


def encode_sd(entries: list[Entry], session: int, reboot: bool = True) -> bytes:
    entry_bytes, option_bytes, options = b"", b"", 0
    for e in entries:
        index, counts = 0, 0
        if e.endpoint:
            index, counts = options, 0x10  # one option in the first option run
            option_bytes += struct.pack(">HBB4sBBH", 9, 0x04, 0, ipaddress.IPv4Address(e.endpoint[0]).packed,
                                        0, 0x11, e.endpoint[1])  # 0x04 = IPv4 endpoint, 0x11 = UDP
            options += 1
        last = e.group if e.type in (SUBSCRIBE, SUBSCRIBE_ACK) else 0  # minor version 0 for OFFER
        entry_bytes += struct.pack(">BBBBHHII", e.type, index, 0, counts, e.service, e.instance,
                                   e.major << 24 | e.ttl, last)
    flags = 0xC0 if reboot else 0x40  # reboot flag, and "unicast is supported"
    payload = (struct.pack(">B3xI", flags, len(entry_bytes)) + entry_bytes
               + struct.pack(">I", len(option_bytes)) + option_bytes)
    return Message(SD_SERVICE, SD_METHOD, payload, 0, session, 1, NOTIFICATION).encode()


def decode_sd(payload: bytes) -> list[Entry]:
    """Entries of one SD message. Raises ValueError on bad data."""
    try:
        size, = struct.unpack_from(">I", payload, 4)
        options_at = 8 + size
        options_size, = struct.unpack_from(">I", payload, options_at)
        if size % 16 or options_at + 4 + options_size > len(payload):
            raise ValueError("bad SD array length")
        options, at, end = [], options_at + 4, options_at + 4 + options_size
        while at < end:
            length, kind = struct.unpack_from(">HB", payload, at)
            endpoint = None
            if kind == 0x04 and length == 9:
                address, protocol, port = struct.unpack_from(">4sxBH", payload, at + 4)
                if protocol == 0x11:
                    endpoint = (str(ipaddress.IPv4Address(address)), port)
            options.append(endpoint)
            at += 3 + length
        entries = []
        for i in range(8, options_at, 16):
            kind, first, _, counts, service, instance, major_ttl, last = struct.unpack_from(">BBBBHHII", payload, i)
            run = options[first:first + (counts >> 4)]
            entries.append(Entry(kind, service, instance, major_ttl >> 24, major_ttl & 0xFFFFFF, last & 0xFFFF,
                                 next((o for o in run if o), None)))
        return entries
    except struct.error as error:
        raise ValueError(f"bad SD message: {error}") from error
