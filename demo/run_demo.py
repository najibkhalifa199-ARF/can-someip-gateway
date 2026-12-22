"""A 6 second demo that needs no hardware.

  brake ECU + door ECU  --virtual CAN-->  gateway  --real UDP on this PC-->  client

The brake ECU has two faults on purpose: it is silent at 3.0 s, and it sends bad checksums at 4.5 s.
"""
import math
import struct
import sys
import time
from pathlib import Path

import can

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))

from gateway import someip  # noqa: E402
from gateway.capture import Capture  # noqa: E402
from gateway.client import Client  # noqa: E402
from gateway.config import load  # noqa: E402
from gateway.protect import checksum  # noqa: E402
from gateway.server import Server  # noqa: E402

GATEWAY_IP, CLIENT_IP = "127.0.0.1", "127.0.0.2"
DYNAMICS, DOORS = 0x1234, 0x1235
SECONDS = 6.0


class BrakeECU:
    def __init__(self, db):
        self.bus = can.Bus(interface="virtual", channel="demo")
        self.message, self.counter, self.next = db.get_message_by_name("BrakeData"), 0, 0.0

    def step(self, t):
        if t < self.next:
            return
        self.next += 0.020
        if 3.0 <= t < 3.4:
            return  # fault 1: silent
        data = bytearray(self.message.encode({
            "Checksum": 0, "Counter": self.counter, "VehicleSpeed": 50 * (1 - math.cos(t)), "BrakePressed": int(t > 4)}))
        self.counter = (self.counter + 1) % 16
        data[0] = checksum(self.message.frame_id, data)
        if 4.5 <= t < 4.7:
            data[0] ^= 0xFF  # fault 2: bad checksum
        self.bus.send(can.Message(arbitration_id=self.message.frame_id, data=data, is_extended_id=False))


class DoorECU:
    def __init__(self, db):
        self.bus = can.Bus(interface="virtual", channel="demo")
        self.status, self.command = db.get_message_by_name("DoorStatus"), db.get_message_by_name("DoorCommand")
        self.locked, self.next = 0, 0.0

    def step(self, t):
        while (m := self.bus.recv(0)) is not None:
            if m.arbitration_id == self.command.frame_id:
                request = self.command.decode(m.data, decode_choices=False)["LockRequest"]
                self.locked = {1: 0, 2: 1}.get(request, self.locked)
                self.next = t
        if t >= self.next:
            self.next = t + 0.2
            self.bus.send(can.Message(arbitration_id=self.status.frame_id, is_extended_id=False,
                                      data=self.status.encode({"DoorLocked": self.locked})))


def describe(m):
    if m.type == someip.ERROR:
        return f"call 0x{m.service:04X}.0x{m.method:04X} refused, return code {m.code}"
    if (m.service, m.method) == (DYNAMICS, 0x8001):
        value, valid = struct.unpack(">fB", m.payload)
        return f"event SpeedChanged       {value:6.2f} km/h  {'valid' if valid else 'NOT VALID'}"
    if (m.service, m.method) == (DYNAMICS, 0x8002):
        return f"event BrakeStateChanged  {'pressed' if m.payload[0] else 'released':11}  {'valid' if m.payload[1] else 'NOT VALID'}"
    if (m.service, m.method) == (DOORS, 0x8001):
        return f"event DoorLockChanged    {'locked' if m.payload[0] else 'unlocked':11}  {'valid' if m.payload[1] else 'NOT VALID'}"
    if (m.service, m.method) == (DYNAMICS, 0x0001):
        return f"GetSpeed answered {struct.unpack('>fB', m.payload)[0]:.2f} km/h"
    return f"call 0x{m.service:04X}.0x{m.method:04X} accepted"


def main():
    config = load(HERE / "mapping.toml", HERE / "vehicle.dbc")
    capture = Capture(HERE / "demo.pcapng")
    brake, door = BrakeECU(config.database), DoorECU(config.database)
    bus = can.Bus(interface="virtual", channel="demo")
    server = Server(config, bus, GATEWAY_IP, sd_target=CLIENT_IP, capture=capture)
    client = Client(CLIENT_IP)

    calls = [(1.5, "GetSpeed()", DYNAMICS, 0x0001, b""), (2.0, "SetDoorLock(lock)", DOORS, 0x0001, b"\x02"),
             (2.5, "SetDoorLock(99)", DOORS, 0x0001, b"\x63")]
    shown_at, last_state = -1.0, {}
    start = time.monotonic()
    try:
        while (t := time.monotonic() - start) < SECONDS:
            brake.step(t)
            door.step(t)
            server.step(t)
            for kind, item in client.step():
                if kind == "offer":
                    print(f"{t:5.2f} s  found service 0x{item.service:04X} at {item.endpoint[0]}:{item.endpoint[1]}, subscribing")
                    client.subscribe(item.service, group=1)
                elif kind == "ack":
                    print(f"{t:5.2f} s  subscription to 0x{item.service:04X} {'accepted' if item.ttl else 'refused'}")
                else:
                    if (item.service, item.method) == (DYNAMICS, 0x8001):  # do not print every speed event
                        if item.payload[4] == last_state.get("valid") and t - shown_at < 0.5:
                            continue
                        shown_at, last_state["valid"] = t, item.payload[4]
                    elif item.type == someip.NOTIFICATION:
                        if last_state.get((item.service, item.method)) == item.payload:
                            continue
                        last_state[item.service, item.method] = item.payload
                    print(f"{t:5.2f} s  {describe(item)}")
            if calls and t >= calls[0][0]:
                _, name, service, method, payload = calls.pop(0)
                print(f"{t:5.2f} s  client calls {name}")
                client.call(service, method, payload)
            server.wait(0.002)
    finally:
        server.close()
        client.close()
        capture.close()
        for b in (bus, brake.bus, door.bus):
            b.shutdown()
    print("\nGateway counters:")
    for name, count in sorted(server.core.stats.items()):
        print(f"  {name:18} {count}")
    print(f"Wireshark file: {HERE / 'demo.pcapng'}")


if __name__ == "__main__":
    main()
