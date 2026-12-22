"""A small SOME/IP client: finds a service, subscribes to its events and calls methods."""
from __future__ import annotations

from . import someip
from .server import SD_PORT, receive, udp_socket


class Client:
    def __init__(self, ip: str, port: int = 40000, client_id: int = 0x0042):
        self.address, self.client_id = (ip, port), client_id
        self.socket = udp_socket(ip, port)
        self.sd_socket = udp_socket(ip, SD_PORT)
        self.services: dict[int, tuple[str, int]] = {}  # service id -> address
        self._session = self._sd_session = 0

    def step(self) -> list[tuple[str, object]]:
        """Read all waiting packets. Returns ("offer" | "ack" | "message", content) pairs."""
        news = []
        for data, sender in receive(self.sd_socket):
            for message in someip.decode(data):
                for entry in someip.decode_sd(message.payload):
                    if entry.type == someip.OFFER and entry.ttl and entry.endpoint:
                        if entry.service not in self.services:
                            news.append(("offer", entry))
                        self.services[entry.service] = entry.endpoint
                    elif entry.type == someip.OFFER:
                        self.services.pop(entry.service, None)
                    elif entry.type == someip.SUBSCRIBE_ACK:
                        news.append(("ack", entry))
        for data, _ in receive(self.socket):
            news += [("message", m) for m in someip.decode(data)]
        return news

    def subscribe(self, service: int, group: int, instance: int = 1, version: int = 1, ttl: int = 10) -> None:
        self._sd_session += 1
        entry = someip.Entry(someip.SUBSCRIBE, service, instance, version, ttl, group, self.address)
        self.sd_socket.sendto(someip.encode_sd([entry], self._sd_session), (self.services[service][0], SD_PORT))

    def call(self, service: int, method: int, payload: bytes = b"") -> int:
        self._session += 1
        request = someip.Message(service, method, payload, self.client_id, self._session)
        self.socket.sendto(request.encode(), self.services[service])
        return self._session

    def close(self) -> None:
        self.socket.close()
        self.sd_socket.close()
