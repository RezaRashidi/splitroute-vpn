"""Low-level IPv4, CIDR, port, fwmark, and table ID validators."""

from __future__ import annotations

import ipaddress
from typing import Any

from .constants import PORT_SPEC_RE, RESERVED_TABLES, SAFE_HOST_RE


def _validate_ipv4(value: str, field: str) -> str:
    try:
        return str(ipaddress.IPv4Address(str(value).strip()))
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 address for {field}: {value!r}") from exc


def _validate_host_or_ip(value: str, field: str) -> str:
    text = str(value).strip()
    if not text:
        raise ValueError(f"Missing server host/IP for {field}")
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        if SAFE_HOST_RE.match(text):
            return text
        raise ValueError(f"Invalid host/IP for {field}: {value!r}")


def _validate_cidr(value: str, field: str) -> str:
    try:
        return str(ipaddress.IPv4Network(str(value).strip(), strict=False))
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 CIDR for {field}: {value!r}") from exc


def _validate_interface_cidr(value: str, field: str) -> str:
    try:
        return str(ipaddress.IPv4Interface(str(value).strip()))
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 interface CIDR for {field}: {value!r}") from exc


def _validate_fwmark(value: str) -> str:
    text = str(value).strip().lower()
    parsed = int(text, 16) if text.startswith("0x") else int(text, 10)
    if parsed <= 0 or parsed > 0xFFFFFFFF:
        raise ValueError(f"fwmark out of range: {value!r}")
    return hex(parsed)


def _validate_table_id(value: Any, field: str) -> int:
    table_id = int(value)
    if not (1 <= table_id <= 32765) or table_id in RESERVED_TABLES:
        raise ValueError(f"Invalid or reserved routing table_id for {field}: {table_id}")
    return table_id


def _validate_ports(value: str, field: str) -> str:
    text = str(value).strip()
    if not text:
        return ""
    if not PORT_SPEC_RE.match(text):
        raise ValueError(f"Invalid port spec for {field}: {value!r}")
    for token in text.split(","):
        for part in token.split(":"):
            p = int(part)
            if not (1 <= p <= 65535):
                raise ValueError(f"Port out of range in {field}: {p}")
    return text
