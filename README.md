# CAN to SOME/IP gateway

Translates between two vehicle networks: signals on a CAN bus and services on automotive Ethernet.

![Simulated ECUs, the gateway, and a client, with the demo result](docs/overview.png)

## What it does

- **CAN to Ethernet:** decodes signals with a DBC and sends them as SOME/IP events
- **Ethernet to CAN:** turns SOME/IP method calls into CAN frames, only for signals and values you allow
- **Service discovery:** offers services and accepts subscriptions (SOME/IP-SD, multicast or unicast)
- **Safety checks:** drops frames with a wrong checksum or counter, and tells clients when a value is too old
- **Rate control:** sends on change, with a shortest and longest time between events
- **Wireshark capture:** writes CAN and Ethernet traffic to one `.pcapng` file

The translation is set in one file, [`demo/mapping.toml`](demo/mapping.toml). Adding a signal needs no code:

```toml
[[service.event]]
name = "SpeedChanged"
id = 0x8001
group = 1
signal = "BrakeData.VehicleSpeed"
type = "float32"
min_change = 0.5       # km/h
min_interval_ms = 50
timeout_ms = 100       # older than this: the value is marked as not valid
```

## Run the demo

Needs Python 3.11 or newer. No hardware is needed: the CAN bus is virtual and the ECUs are simulated.
The SOME/IP messages go through real UDP sockets.

```
pip install -r requirements.txt
python demo/run_demo.py
```

```
 0.00 s  found service 0x1234 at 127.0.0.1:30509, subscribing
 0.00 s  subscription to 0x1234 accepted
 2.00 s  client calls SetDoorLock(lock)
 2.02 s  event DoorLockChanged    locked       valid
 2.50 s  client calls SetDoorLock(99)
 2.50 s  call 0x1235.0x0001 refused, return code 1
 3.10 s  event SpeedChanged        99.43 km/h  NOT VALID
 3.41 s  event SpeedChanged        98.20 km/h  valid
```

(Some lines are left out.) On macOS, first run `sudo ifconfig lo0 alias 127.0.0.2`.

Open the result in Wireshark. The two options tell it which ports carry SOME/IP:

```
wireshark -d udp.port==30509,someip -d udp.port==30490,someip demo/demo.pcapng
```

## Run it on a CAN interface

```
python -m gateway --dbc demo/vehicle.dbc --map demo/mapping.toml --interface socketcan --channel can0 --ip 192.168.1.10
```

It uses [python-can](https://python-can.readthedocs.io), which supports SocketCAN, PEAK, Vector, Kvaser and others.
So far I have tested the gateway with a virtual CAN bus only.

## How it works

| File | Job |
|---|---|
| `gateway/core.py` | The translation rules. No sockets and no clock, so it is easy to test |
| `gateway/config.py` | Loads the mapping and checks it against the DBC before start |
| `gateway/someip.py` | SOME/IP and SOME/IP-SD messages as bytes |
| `gateway/protect.py` | CRC-8 (SAE J1850) and counter check |
| `gateway/server.py` | CAN bus, UDP sockets, subscriptions |
| `gateway/client.py` | Small client for the demo and the tests |
| `gateway/capture.py` | Writes the `.pcapng` file |

## Limits

- This is a demonstration, not production or safety-certified software.
- The checksum and counter follow the idea of AUTOSAR E2E, but they are not an official E2E profile.
- UDP and classic CAN only. No SOME/IP over TCP, no SOME/IP-TP, no CAN FD output.
- Method calls are not authenticated. A real vehicle needs that too, for example with TLS or SecOC.

## Tests

```
pip install pytest
python -m pytest
```
