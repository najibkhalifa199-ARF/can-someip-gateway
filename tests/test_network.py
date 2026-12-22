"""Tests with real UDP sockets on this computer and a virtual CAN bus."""
import time

import can
import pytest

from test_core import DBC, DOORS, DYNAMICS, MAPPING, SPEED, brake_frame

from gateway import someip
from gateway.client import Client
from gateway.config import load
from gateway.server import SD_GROUP, SD_PORT, Server, receive, udp_socket


@pytest.fixture
def setup():
    vehicle, bus = (can.Bus(interface="virtual", channel="test") for _ in range(2))
    server, client = Server(load(MAPPING, DBC), bus, "127.0.0.1", sd_target="127.0.0.2"), Client("127.0.0.2")
    yield server, client, vehicle
    for item in (server, client):
        item.close()
    for item in (vehicle, bus):
        item.shutdown()


def run(server, client, now):
    """One round at gateway time `now`. Returns what the client received."""
    news = []
    for _ in range(4):
        server.step(now)
        time.sleep(0.02)
        news += client.step()
    return news


def send(vehicle, frame):
    vehicle.send(can.Message(arbitration_id=frame.id, data=frame.data, is_extended_id=False))


def speed_events(news):
    return [m for kind, m in news if kind == "message" and (m.service, m.method) == (DYNAMICS, SPEED)]


def test_offer_subscribe_event(setup):
    server, client, vehicle = setup
    assert {e.service for kind, e in run(server, client, 0) if kind == "offer"} == {DYNAMICS, DOORS}
    send(vehicle, brake_frame(50, 0))
    assert speed_events(run(server, client, 0.1)) == []  # not subscribed yet
    client.subscribe(DYNAMICS, group=1, ttl=10)
    news = run(server, client, 0.15)
    assert [e.ttl for kind, e in news if kind == "ack"] == [10]
    assert len(speed_events(news)) == 1  # the current value comes at once


def test_subscription_ends_after_its_ttl(setup):
    server, client, vehicle = setup
    run(server, client, 0)
    client.subscribe(DYNAMICS, group=1, ttl=5)
    run(server, client, 0)
    send(vehicle, brake_frame(50, 0))
    assert speed_events(run(server, client, 4))
    send(vehicle, brake_frame(90, 1))
    assert not speed_events(run(server, client, 6))


def test_unknown_group_is_refused(setup):
    server, client, _ = setup
    run(server, client, 0)
    client.subscribe(DYNAMICS, group=99)
    assert [e.ttl for kind, e in run(server, client, 0) if kind == "ack"] == [0]


def test_nobody_can_subscribe_for_another_host(setup):
    server, client, _ = setup
    run(server, client, 0)
    entry = someip.Entry(someip.SUBSCRIBE, DYNAMICS, 1, 1, 10, 1, ("127.0.0.3", 40000))
    client.sd_socket.sendto(someip.encode_sd([entry], 1), ("127.0.0.1", SD_PORT))
    assert [e.ttl for kind, e in run(server, client, 0) if kind == "ack"] == [0]


def test_method_call_reaches_the_can_bus(setup):
    server, client, vehicle = setup
    run(server, client, 0)
    client.call(DOORS, 1, b"\x02")
    assert [m.code for kind, m in run(server, client, 0) if kind == "message"] == [someip.E_OK]
    frame = vehicle.recv(1)
    assert (frame.arbitration_id, bytes(frame.data)) == (769, b"\x02")


def test_garbage_does_not_stop_the_gateway(setup):
    server, client, _ = setup
    run(server, client, 0)
    for data in (b"", b"hello", bytes(40), b"\xff" * 100):
        client.socket.sendto(data, server.address)
        client.sd_socket.sendto(data, server.sd_address)
    run(server, client, 0)
    client.call(DYNAMICS, 1)
    assert [m.code for kind, m in run(server, client, 0) if kind == "message"] == [someip.E_OK]


def test_multicast_offer():
    bus = can.Bus(interface="virtual", channel="multicast")
    server = Server(load(MAPPING, DBC), bus, "127.0.0.1")
    listener = udp_socket("127.0.0.1", SD_PORT, SD_GROUP)
    try:
        server.step(0)
        time.sleep(0.05)
        [(data, _)] = receive(listener)
        assert len(someip.decode_sd(someip.decode(data)[0].payload)) == 2
    finally:
        listener.close()
        server.close()
        bus.shutdown()
