"""The translation rules. No sockets and no clock here, so every rule is easy to test."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

import cantools

from . import someip
from .config import Config, Event, Service, pack, unpack
from .protect import CounterCheck, checksum


@dataclass
class CanFrame:
    id: int
    data: bytes
    extended: bool = False


@dataclass
class _Sent:
    time: float
    value: float
    valid: bool


class Gateway:
    def __init__(self, config: Config):
        self.config = config
        self.stats = Counter()
        self._messages = {(m.frame_id, m.is_extended_frame): m for m in config.database.messages}
        self._counters = {name: CounterCheck() for name in config.protected}
        self._values: dict[tuple[str, str], tuple[float, float]] = {}  # signal -> (value, time)
        self._sent: dict[tuple[int, int], _Sent] = {}
        self._session = Counter()

    # CAN to SOME/IP ------------------------------------------------------------

    def on_can(self, frame: CanFrame, now: float) -> None:
        """Store the values of one CAN frame, if the frame is good."""
        message = self._messages.get((frame.id, frame.extended))
        if message is None:
            self.stats["can_unknown"] += 1
            return
        try:
            values = message.decode(frame.data, decode_choices=False)
        except (cantools.database.DecodeError, ValueError):
            self.stats["can_bad_length"] += 1
            return
        rule = self.config.protected.get(message.name)
        if rule:
            if values[rule.checksum] != checksum(frame.id, frame.data):
                self.stats["can_bad_checksum"] += 1
                return
            if not self._counters[message.name].accept(values[rule.counter]):
                self.stats["can_bad_counter"] += 1
                return
        self.stats["can_ok"] += 1
        for name, value in values.items():
            self._values[message.name, name] = (value, now)

    def read(self, message: str, signal: str, timeout: float, now: float) -> tuple[float, bool]:
        """Last value, and whether it is still fresh."""
        value, time = self._values.get((message, signal), (0, None))
        return value, time is not None and now - time <= timeout

    def due_events(self, now: float) -> list[tuple[Service, Event, someip.Message]]:
        """Events to send now. Call this often, for example every 10 ms."""
        due = []
        for service in self.config.services.values():
            for event in service.events:
                value, valid = self.read(event.message, event.signal, event.timeout, now)
                key, last = (service.id, event.id), self._sent.get((service.id, event.id))
                if last is None:
                    send = valid  # say nothing until the first real value
                elif valid != last.valid:
                    send = True   # losing or regaining a signal is urgent: ignore min_interval
                else:
                    age = now - last.time
                    changed = valid and value != last.value and abs(value - last.value) >= event.min_change
                    repeat = event.max_interval is not None and age >= event.max_interval
                    send = (changed and age >= event.min_interval) or repeat
                if send:
                    self._sent[key] = _Sent(now, value, valid)
                    due.append((service, event, self.notification(service, event, now)))
        return due

    def notification(self, service: Service, event: Event, now: float) -> someip.Message:
        value, valid = self.read(event.message, event.signal, event.timeout, now)
        self._session[service.id, event.id] = self._session[service.id, event.id] % 0xFFFF + 1
        return someip.Message(service.id, event.id, pack(event.type, value) + bytes([valid]), 0,
                              self._session[service.id, event.id], service.version, someip.NOTIFICATION)

    # SOME/IP to CAN ------------------------------------------------------------

    def on_request(self, request: someip.Message, now: float) -> tuple[someip.Message | None, CanFrame | None]:
        """Answer one method call. Returns (reply, CAN frame to send). Both can be None."""
        if request.type not in (someip.REQUEST, someip.REQUEST_NO_RETURN):
            return None, None
        code, payload, frame = self._call(request, now)
        self.stats["requests_ok" if code == someip.E_OK else "requests_rejected"] += 1
        reply = None if request.type == someip.REQUEST_NO_RETURN else request.reply(payload, code)
        return reply, frame

    def _call(self, request, now) -> tuple[int, bytes, CanFrame | None]:
        service = self.config.services.get(request.service)
        if service is None:
            return someip.E_UNKNOWN_SERVICE, b"", None
        if request.interface != service.version:
            return someip.E_WRONG_INTERFACE_VERSION, b"", None
        method = service.methods.get(request.method)
        if method is None:
            return someip.E_UNKNOWN_METHOD, b"", None
        if not method.writes:
            if request.payload:
                return someip.E_MALFORMED_MESSAGE, b"", None
            value, valid = self.read(method.message, method.signal, method.timeout, now)
            return someip.E_OK, pack(method.type, value) + bytes([valid]), None
        if len(request.payload) != len(pack(method.type, 0)):
            return someip.E_MALFORMED_MESSAGE, b"", None
        value = unpack(method.type, request.payload)
        if value not in method.allowed:
            return someip.E_NOT_OK, b"", None
        message = self.config.database.get_message_by_name(method.message)
        values = {s.name: s.initial or 0 for s in message.signals}
        values[method.signal] = value
        return someip.E_OK, b"", CanFrame(message.frame_id, message.encode(values), message.is_extended_frame)
