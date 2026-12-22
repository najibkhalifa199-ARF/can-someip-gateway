import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from gateway import someip  # noqa: E402
from gateway.config import ConfigError, load  # noqa: E402
from gateway.core import CanFrame, Gateway  # noqa: E402
from gateway.protect import CounterCheck, checksum, crc8  # noqa: E402

DBC, MAPPING = ROOT / "demo/vehicle.dbc", ROOT / "demo/mapping.toml"
DYNAMICS, DOORS, SPEED, BRAKE = 0x1234, 0x1235, 0x8001, 0x8002


@pytest.fixture
def gateway():
    return Gateway(load(MAPPING, DBC))


def brake_frame(speed, counter, pressed=0):
    data = bytearray(struct.pack("<BBHBB", 0, counter % 16, round(speed * 100), pressed, 0))
    data[0] = checksum(416, data)
    return CanFrame(416, bytes(data))


def speeds(gateway, now):
    """Speed events that are due: [(value, valid)]"""
    return [struct.unpack(">fB", m.payload) for _, e, m in gateway.due_events(now) if e.id == SPEED]


# Bytes ----------------------------------------------------------------------

def test_header_bytes():
    message = someip.Message(0x1234, 0x8001, struct.pack(">f", 100.0), session=1, type=someip.NOTIFICATION)
    assert message.encode().hex(" ") == "12 34 80 01 00 00 00 0c 00 00 00 01 01 01 02 00 42 c8 00 00"


def test_two_messages_in_one_packet():
    a, b = someip.Message(1, 2, b"x"), someip.Message(3, 4)
    assert someip.decode(a.encode() + b.encode()) == [a, b]


@pytest.mark.parametrize("data", [b"\x12", bytes(16), someip.Message(1, 2, b"abc").encode()[:-1]])
def test_bad_packets_raise(data):
    with pytest.raises(ValueError):
        someip.decode(data)


def test_service_discovery_round_trip():
    entries = [someip.Entry(someip.OFFER, 0x1234, 1, 1, 3, endpoint=("192.168.1.10", 30509)),
               someip.Entry(someip.SUBSCRIBE, 0x1235, 1, 1, 10, 7, ("192.168.1.20", 40000)),
               someip.Entry(someip.SUBSCRIBE_ACK, 0x1235, 1, 1, 0, 7)]
    [message] = someip.decode(someip.encode_sd(entries, 1))
    assert someip.decode_sd(message.payload) == entries


def test_cut_discovery_messages_never_crash():
    payload = someip.encode_sd([someip.Entry(someip.SUBSCRIBE, 1, 1, 1, 10, 7, ("10.0.0.1", 5))], 1)[16:]
    for size in range(len(payload)):
        with pytest.raises(ValueError):
            someip.decode_sd(payload[:size])


def test_crc8_check_value():
    assert crc8(b"123456789") == 0x4B  # published check value of CRC-8 SAE J1850


def test_counter():
    check = CounterCheck()
    assert [check.accept(c) for c in (14, 15, 0, 0, 2, 9, 10)] == [True, True, True, False, True, False, True]


# CAN to SOME/IP -------------------------------------------------------------

def test_signal_becomes_event(gateway):
    assert gateway.due_events(0) == []  # nothing known yet
    gateway.on_can(brake_frame(100, 0), 0)
    assert speeds(gateway, 0) == [(100.0, 1)]


def test_small_change_is_not_sent(gateway):
    gateway.on_can(brake_frame(100, 0), 0)
    speeds(gateway, 0)
    gateway.on_can(brake_frame(100.4, 1), 0.06)
    assert speeds(gateway, 0.06) == []
    gateway.on_can(brake_frame(100.5, 2), 0.08)
    assert speeds(gateway, 0.08) == [(100.5, 1)]


def test_min_interval_limits_the_rate(gateway):
    sent = 0
    for i in range(100):  # 1 s, a big change every 10 ms
        gateway.on_can(brake_frame(i, i), i * 0.01)
        sent += len(speeds(gateway, i * 0.01))
    assert 15 <= sent <= 20


def test_value_is_repeated_after_max_interval(gateway):
    sent = []
    for i in range(51):  # 1 s at a constant speed
        gateway.on_can(brake_frame(80, i), i * 0.02)
        sent += speeds(gateway, i * 0.02)
    assert sent == [(80.0, 1)] * 3  # at 0, 0.5 and 1.0 s


def test_lost_can_message_makes_the_value_invalid(gateway):
    gateway.on_can(brake_frame(100, 0), 0)
    speeds(gateway, 0)
    assert speeds(gateway, 0.10) == []
    assert speeds(gateway, 0.11) == [(100.0, 0)]
    gateway.on_can(brake_frame(90, 1), 0.12)
    assert speeds(gateway, 0.12) == [(90.0, 1)]  # back at once


def test_bad_frames_are_thrown_away(gateway):
    gateway.on_can(brake_frame(100, 0), 0)
    bad = bytearray(brake_frame(250, 1).data)
    bad[3] ^= 1
    gateway.on_can(CanFrame(416, bytes(bad)), 0.01)        # wrong checksum
    gateway.on_can(brake_frame(250, 0), 0.02)              # repeated counter
    gateway.on_can(CanFrame(416, b"\x01"), 0.03)           # too short
    gateway.on_can(CanFrame(0x7FF, b""), 0.04)             # unknown ID
    assert gateway.read("BrakeData", "VehicleSpeed", 1, 0.05) == (100.0, True)
    assert dict(gateway.stats) == {"can_ok": 1, "can_bad_checksum": 1, "can_bad_counter": 1,
                                   "can_bad_length": 1, "can_unknown": 1}


# SOME/IP to CAN -------------------------------------------------------------

def test_method_call_becomes_can_frame(gateway):
    reply, frame = gateway.on_request(someip.Message(DOORS, 1, b"\x02", client=5, session=9), 0)
    assert frame == CanFrame(769, b"\x02")
    assert (reply.type, reply.code, reply.client, reply.session) == (someip.RESPONSE, someip.E_OK, 5, 9)


def test_read_method(gateway):
    gateway.on_can(brake_frame(42, 0), 0)
    reply, frame = gateway.on_request(someip.Message(DYNAMICS, 1), 0.01)
    assert struct.unpack(">fB", reply.payload) == (42.0, 1) and frame is None


@pytest.mark.parametrize("request_, code", [
    (someip.Message(0x9999, 1), someip.E_UNKNOWN_SERVICE),
    (someip.Message(DOORS, 0x77, b"\x02"), someip.E_UNKNOWN_METHOD),
    (someip.Message(DOORS, 1, b"\x02", interface=2), someip.E_WRONG_INTERFACE_VERSION),
    (someip.Message(DOORS, 1, b"\x02\x02"), someip.E_MALFORMED_MESSAGE),
    (someip.Message(DOORS, 1, b"\x03"), someip.E_NOT_OK),
])
def test_bad_calls_never_reach_the_can_bus(gateway, request_, code):
    reply, frame = gateway.on_request(request_, 0)
    assert (reply.type, reply.code, frame) == (someip.ERROR, code, None)


def test_replies_are_never_answered(gateway):
    """Two gateways must not be able to send errors to each other forever."""
    assert gateway.on_request(someip.Message(DOORS, 1, type=someip.ERROR), 0) == (None, None)


# Mapping file ---------------------------------------------------------------

@pytest.mark.parametrize("old, new, text", [
    ("BrakeData.VehicleSpeed", "BrakeData.Nothing", "not in the DBC"),
    ('signal = "BrakeData.VehicleSpeed"\n  type = "float32"', 'signal = "BrakeData.VehicleSpeed"\n  type = "uint8"', "too small"),
    ("allowed = [1, 2]", "allowed = [1, 9]", "cannot be sent"),
    ("allowed = [1, 2]", "", "list of allowed values"),
    ("id = 0x8002", "id = 0x8001", "used twice"),
    ('type = "uint8"', "", "missing entry"),
])
def test_mistakes_in_the_mapping_are_found_at_start(tmp_path, old, new, text):
    content = MAPPING.read_text()
    assert old in content
    (tmp_path / "m.toml").write_text(content.replace(old, new))
    with pytest.raises(ConfigError, match=text):
        load(tmp_path / "m.toml", DBC)
