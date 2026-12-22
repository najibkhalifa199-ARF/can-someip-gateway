"""Connects the translation core to a CAN bus, UDP sockets and service discovery."""
from __future__ import annotations

import ipaddress
import logging
import select
import socket

import can

from . import someip
from .config import Config
from .core import CanFrame, Gateway

log = logging.getLogger("gateway")

SD_PORT = 30490           # the standard port for SOME/IP service discovery
SERVICE_PORT = 30509
SD_GROUP = "224.244.224.245"
OFFER_INTERVAL = 1.0
OFFER_TTL = 3
TTL_FOREVER = 0xFFFFFF
MAX_SUBSCRIPTIONS = 64


def udp_socket(ip: str, port: int, group: str | None = None) -> socket.socket:
    """A non-blocking UDP socket. With `group`, it also receives that multicast group."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if group:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton(ip))
        s.bind(("", port))
    else:
        s.bind((ip, port))
    s.setblocking(False)
    return s


def receive(s: socket.socket, limit: int = 200):
    """Yield the (data, sender) packets that are waiting."""
    for _ in range(limit):
        try:
            yield s.recvfrom(65535)
        except BlockingIOError:
            return
        except ConnectionResetError:
            continue  # Windows reports that an earlier receiver closed its port


class Server:
    def __init__(self, config: Config, bus: can.BusABC, ip: str, sd_target: str = SD_GROUP, capture=None):
        self.config, self.bus, self.capture = config, bus, capture
        self.core = Gateway(config)
        self.address = (ip, SERVICE_PORT)
        self.sd_address = (ip, SD_PORT)
        self.sd_target = (sd_target, SD_PORT)
        multicast = ipaddress.IPv4Address(sd_target).is_multicast
        self.service_socket = udp_socket(*self.address)
        self.sd_socket = udp_socket(*self.sd_address, group=sd_target if multicast else None)
        self._subscribers: dict[tuple[int, int, tuple[str, int]], float] = {}  # -> end time
        self._next_offer = 0.0
        self._sd_session = 0

    def wait(self, seconds: float) -> None:
        select.select([self.service_socket, self.sd_socket], [], [], seconds)

    def step(self, now: float) -> None:
        """Do all the work that is waiting. Call this in a loop."""
        while (message := self.bus.recv(0)) is not None:
            if message.is_error_frame or message.is_remote_frame:
                continue
            if self.capture:
                self.capture.can(message.arbitration_id, bytes(message.data), message.is_extended_id)
            self.core.on_can(CanFrame(message.arbitration_id, bytes(message.data), message.is_extended_id), now)
        for data, sender in receive(self.service_socket):
            self._on_service_packet(data, sender, now)
        for data, sender in receive(self.sd_socket):
            if sender != self.sd_address:  # multicast also brings back our own packets
                self._on_sd_packet(data, sender, now)
        self._subscribers = {k: end for k, end in self._subscribers.items() if end > now}
        for service, event, message in self.core.due_events(now):
            for (service_id, group, endpoint) in self._subscribers:
                if (service_id, group) == (service.id, event.group):
                    self._send(message.encode(), endpoint)
        if now >= self._next_offer:
            self._next_offer = now + OFFER_INTERVAL
            self._offer(OFFER_TTL)

    def close(self) -> None:
        self._offer(0)  # TTL 0 tells clients that the services are gone
        self.service_socket.close()
        self.sd_socket.close()

    def _send(self, data: bytes, target: tuple[str, int]) -> None:
        self._transmit(self.service_socket, self.address, data, target)

    def _send_sd(self, entries: list[someip.Entry], target: tuple[str, int]) -> None:
        self._sd_session = self._sd_session % 0xFFFF + 1
        self._transmit(self.sd_socket, self.sd_address, someip.encode_sd(entries, self._sd_session), target)

    def _transmit(self, s, source, data, target) -> None:
        try:
            s.sendto(data, target)
        except OSError as error:
            log.warning("cannot send to %s:%d: %s", *target, error)
            return
        if self.capture:
            self.capture.udp(source, target, data)

    def _offer(self, ttl: int) -> None:
        self._send_sd([self._offer_entry(s, ttl) for s in self.config.services.values()], self.sd_target)

    def _offer_entry(self, service, ttl: int) -> someip.Entry:
        return someip.Entry(someip.OFFER, service.id, service.instance, service.version, ttl, endpoint=self.address)

    def _on_service_packet(self, data: bytes, sender, now: float) -> None:
        if self.capture:
            self.capture.udp(sender, self.address, data)
        try:
            requests = someip.decode(data)
        except ValueError as error:
            log.warning("bad packet from %s:%d: %s", *sender, error)
            return
        for request in requests:
            reply, frame = self.core.on_request(request, now)
            if frame:
                try:
                    self.bus.send(can.Message(arbitration_id=frame.id, data=frame.data, is_extended_id=frame.extended))
                    if self.capture:
                        self.capture.can(frame.id, frame.data, frame.extended)
                except can.CanError as error:
                    log.warning("cannot send CAN frame: %s", error)
                    reply = request.reply(code=someip.E_NOT_OK) if reply else None
            if reply:
                self._send(reply.encode(), sender)

    def _on_sd_packet(self, data: bytes, sender, now: float) -> None:
        if self.capture:
            self.capture.udp(sender, self.sd_address, data)
        try:
            entries = [e for m in someip.decode(data) if (m.service, m.method) == (someip.SD_SERVICE, someip.SD_METHOD)
                       for e in someip.decode_sd(m.payload)]
        except ValueError as error:
            log.warning("bad discovery packet from %s:%d: %s", *sender, error)
            return
        for entry in entries:
            if entry.type == someip.FIND:
                found = [s for s in self.config.services.values()
                         if entry.service in (s.id, 0xFFFF) and entry.instance in (s.instance, 0xFFFF)]
                if found:
                    self._send_sd([self._offer_entry(s, OFFER_TTL) for s in found], sender)
            elif entry.type == someip.SUBSCRIBE:
                self._on_subscribe(entry, sender, now)

    def _on_subscribe(self, entry: someip.Entry, sender, now: float) -> None:
        service = self.config.services.get(entry.service)
        events = [e for e in service.events if e.group == entry.group] if service else []
        key = (entry.service, entry.group, entry.endpoint)
        if entry.ttl == 0:
            self._subscribers.pop(key, None)
            return
        is_new = key not in self._subscribers
        ok = (events and entry.instance == service.instance and entry.major == service.version
              and entry.endpoint and entry.endpoint[0] == sender[0]  # only send data to the host that asked
              and (not is_new or len(self._subscribers) < MAX_SUBSCRIPTIONS))
        self._send_sd([someip.Entry(someip.SUBSCRIBE_ACK, entry.service, entry.instance, entry.major,
                                    entry.ttl if ok else 0, entry.group)], sender)  # TTL 0 means "refused"
        if not ok:
            return
        self._subscribers[key] = float("inf") if entry.ttl == TTL_FOREVER else now + entry.ttl
        if is_new:  # send the current values, so the client does not wait for the next change
            for event in events:
                if self.core.read(event.message, event.signal, event.timeout, now)[1]:
                    self._send(self.core.notification(service, event, now).encode(), entry.endpoint)
