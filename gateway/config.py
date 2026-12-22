"""Load the mapping file and check it against the DBC before anything starts."""
from __future__ import annotations

import struct
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

import cantools

TYPES = {"uint8": "B", "uint16": "H", "uint32": "I", "int16": "h", "int32": "i", "float32": "f"}


class ConfigError(Exception):
    pass


def pack(kind: str, value: float) -> bytes:
    return struct.pack(">" + TYPES[kind], value if kind == "float32" else round(value))


def unpack(kind: str, data: bytes) -> float:
    return struct.unpack(">" + TYPES[kind], data)[0]


@dataclass
class Event:
    name: str
    id: int
    group: int
    message: str
    signal: str
    type: str
    timeout: float
    min_change: float = 0.0
    min_interval: float = 0.0
    max_interval: float | None = None


@dataclass
class Method:
    name: str
    id: int
    type: str
    message: str
    signal: str
    writes: bool
    timeout: float = 0.0
    allowed: list = field(default_factory=list)


@dataclass
class Service:
    name: str
    id: int
    instance: int
    version: int
    events: list[Event]
    methods: dict[int, Method]


@dataclass
class Protection:
    checksum: str
    counter: str


@dataclass
class Config:
    database: object
    services: dict[int, Service]
    protected: dict[str, Protection]


def load(mapping_path: str | Path, dbc_path: str | Path) -> Config:
    database = cantools.database.load_file(str(dbc_path))
    try:
        with open(mapping_path, "rb") as f:
            raw = tomllib.load(f)
        services = {}
        for s in raw["service"]:
            if s["id"] in services:
                raise ConfigError(f"service id 0x{s['id']:04X} is used twice")
            events = [_event(e, database) for e in s.get("event", [])]
            methods = [_method(m, database) for m in s.get("method", [])]
            ids = [x.id for x in events + methods]
            if len(ids) != len(set(ids)):
                raise ConfigError(f"{s['name']}: an event or method id is used twice")
            services[s["id"]] = Service(s["name"], s["id"], s["instance"], s["version"], events,
                                        {m.id: m for m in methods})
        protected = {}
        for p in raw.get("protect", []):
            for key in ("checksum", "counter"):
                _signal(f"{p['message']}.{p[key]}", database)
            check = database.get_message_by_name(p["message"]).get_signal_by_name(p["checksum"])
            if check.start != 0 or check.length != 8:
                raise ConfigError(f"{p['message']}: the checksum must be byte 0")
            protected[p["message"]] = Protection(p["checksum"], p["counter"])
        config = Config(database, services, protected)
        _check_ranges(config)
        return config
    except KeyError as error:
        raise ConfigError(f"{mapping_path}: missing entry {error}") from error
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"{mapping_path}: {error}") from error


def _signal(path: str, database) -> tuple[str, str]:
    message, _, signal = path.partition(".")
    try:
        database.get_message_by_name(message).get_signal_by_name(signal)
    except KeyError:
        raise ConfigError(f"signal {path} is not in the DBC") from None
    return message, signal


def _type(raw: dict) -> str:
    if raw["type"] not in TYPES:
        raise ConfigError(f"{raw['name']}: unknown type {raw['type']}")
    return raw["type"]


def _event(raw: dict, database) -> Event:
    if not 0x8000 <= raw["id"] <= 0xFFFE:
        raise ConfigError(f"{raw['name']}: an event id must be 0x8000 or higher")
    longest = raw.get("max_interval_ms")
    return Event(raw["name"], raw["id"], raw["group"], *_signal(raw["signal"], database), _type(raw),
                 raw["timeout_ms"] / 1000, raw.get("min_change", 0), raw.get("min_interval_ms", 0) / 1000,
                 longest / 1000 if longest else None)


def _method(raw: dict, database) -> Method:
    if not 0x0001 <= raw["id"] < 0x8000:
        raise ConfigError(f"{raw['name']}: a method id must be below 0x8000")
    if ("read" in raw) == ("write" in raw):
        raise ConfigError(f"{raw['name']}: needs either read or write")
    writes = "write" in raw
    if writes and not raw.get("allowed"):
        raise ConfigError(f"{raw['name']}: a write method needs a list of allowed values")
    return Method(raw["name"], raw["id"], _type(raw), *_signal(raw["write" if writes else "read"], database),
                  writes, 0 if writes else raw["timeout_ms"] / 1000, raw.get("allowed", []))


def _check_ranges(config: Config) -> None:
    """Find values that cannot be sent now, and not later while the gateway is running."""
    for service in config.services.values():
        for item in [*service.events, *service.methods.values()]:
            message = config.database.get_message_by_name(item.message)
            signal = message.get_signal_by_name(item.signal)
            name = f"{service.name}.{item.name}"
            if isinstance(item, Method) and item.writes:
                if item.message in config.protected:
                    raise ConfigError(f"{name}: writing to a protected message is not supported")
                for value in item.allowed:
                    try:
                        pack(item.type, value)
                        message.encode({**{s.name: s.initial or 0 for s in message.signals}, item.signal: value})
                    except (struct.error, cantools.database.EncodeError, OverflowError) as error:
                        raise ConfigError(f"{name}: value {value} cannot be sent: {error}") from error
            elif not signal.is_float:
                low = -(1 << signal.length - 1) if signal.is_signed else 0
                for raw in (low, low + (1 << signal.length) - 1):
                    try:
                        pack(item.type, raw * signal.scale + signal.offset)
                    except (struct.error, OverflowError):
                        raise ConfigError(f"{name}: {item.type} is too small for {item.signal}") from None
