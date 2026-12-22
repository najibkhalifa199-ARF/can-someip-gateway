"""Run the gateway on a real or virtual CAN bus."""
from __future__ import annotations

import argparse
import logging
import sys
import time

import can

from .capture import Capture
from .config import ConfigError, load
from .server import SD_GROUP, Server


def main() -> int:
    p = argparse.ArgumentParser(prog="gateway", description=__doc__)
    p.add_argument("--dbc", required=True)
    p.add_argument("--map", required=True, help="mapping file (.toml)")
    p.add_argument("--ip", required=True, help="IPv4 address of this computer on the vehicle network")
    p.add_argument("--interface", default="socketcan", help="python-can interface, for example socketcan, pcan, vector")
    p.add_argument("--channel", default="can0")
    p.add_argument("--bitrate", type=int, default=500_000)
    p.add_argument("--sd", default=SD_GROUP, help="service discovery address (default: %(default)s)")
    p.add_argument("--capture", help="also write all traffic to this .pcapng file")
    args = p.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    try:
        config = load(args.map, args.dbc)
        bus = can.Bus(interface=args.interface, channel=args.channel, bitrate=args.bitrate)
    except (ConfigError, can.CanError, OSError, ValueError) as error:
        print(f"Cannot start: {error}", file=sys.stderr)
        return 1
    capture = Capture(args.capture) if args.capture else None
    try:
        server = Server(config, bus, args.ip, args.sd, capture)
    except OSError as error:
        print(f"Cannot open the network: {error}", file=sys.stderr)
        bus.shutdown()
        return 1
    logging.info("gateway is running with %d services; press Ctrl+C to stop", len(config.services))
    try:
        while True:
            server.step(time.monotonic())
            server.wait(0.005)
    except KeyboardInterrupt:
        logging.info("stopped: %s", dict(server.core.stats))
    finally:
        server.close()
        bus.shutdown()
        if capture:
            capture.close()
    return 0


raise SystemExit(main())
