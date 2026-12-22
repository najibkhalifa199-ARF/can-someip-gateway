"""Checksum and counter check for safety-related CAN messages.

This follows the idea of AUTOSAR E2E protection (CRC and alive counter).
It is a simple version for this demo, not a certified E2E profile.
"""
from __future__ import annotations


def crc8(data: bytes) -> int:
    """CRC-8 SAE J1850: polynomial 0x1D, start 0xFF, final XOR 0xFF."""
    crc = 0xFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc << 1 ^ 0x1D if crc & 0x80 else crc << 1) & 0xFF
    return crc ^ 0xFF


def checksum(frame_id: int, data: bytes) -> int:
    """CRC over the CAN ID and all bytes after the checksum byte, which is byte 0."""
    return crc8(frame_id.to_bytes(2, "little") + data[1:])


class CounterCheck:
    """Accepts a 4-bit counter that moves 1 to `max_step` steps. Rejects a repeated frame."""

    def __init__(self, max_step: int = 3):
        self.max_step = max_step
        self.last: int | None = None

    def accept(self, counter: int) -> bool:
        step = None if self.last is None else (counter - self.last) % 16
        self.last = counter  # always follow the sender, so the check recovers after a gap
        return step is None or 1 <= step <= self.max_step
