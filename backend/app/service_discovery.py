import ipaddress
import re

from scapy.packet import Packet


MAX_RECORDS = 64
MAX_SERVICES = 16
MAX_SSDP_BYTES = 8192

SERVICE_PATTERN = re.compile(
    r"(_[a-z0-9-]{1,62}\._(?:tcp|udp))\.local$"
)

SSDP_TYPE_PATTERN = re.compile(
    r"urn:[a-z0-9.-]{1,100}:"
    r"(?:device|service):[a-z0-9_-]{1,100}:[0-9]{1,5}"
)


def dns_name(value):
    try:
        if isinstance(value, bytes):
            value = value.decode("ascii")

        if not isinstance(value, str):
            return None

        value = value.rstrip(".").lower()

        if not value or len(value) > 253:
            return None

        if any(ord(c) < 32 or ord(c) > 126 for c in value):
            return None

        return value

    except UnicodeError:
        return None


def iter_positive_records(dns_packet):
    remaining = MAX_RECORDS

    for section in ("an", "ar"):
        entries = getattr(dns_packet, section, None)

        if not entries:
            continue

        if not isinstance(entries, (list, tuple)):
            entries = [entries]

        for first in entries[:MAX_RECORDS]:
            record = first

            while remaining > 0 and isinstance(record, Packet):
                if not hasattr(record, "rrname"):
                    break

                remaining -= 1

                try:
                    valid = (
                        int(record.ttl) > 0
                        and int(record.rclass) & 0x7fff == 1
                    )
                except (AttributeError, ValueError, TypeError):
                    valid = False

                if valid:
                    yield record

                record = record.payload

            if remaining <= 0:
                return


def extract_dns_sd_services(dns_packet, source_ip):
    try:
        source = ipaddress.ip_address(source_ip)
    except ValueError:
        return []

    if not getattr(dns_packet, "qr", 0):
        return []

    if source.is_multicast or source.is_unspecified or source.is_loopback:
        return []

    addresses = {}
    targets = {}
    pointers = set()

    for record in iter_positive_records(dns_packet):
        name = dns_name(record.rrname)

        if not name:
            continue

        try:
            record_type = int(record.type)

            if record_type in (1, 28):
                address = ipaddress.ip_address(str(record.rdata))

                if name.endswith(".local"):
                    addresses.setdefault(name, set()).add(address)

            elif record_type == 33:
                target = dns_name(record.target)

                if target and target.endswith(".local"):
                    if 0 < int(record.port) <= 65535:
                        targets.setdefault(name, set()).add(target)

            elif record_type == 12:
                instance = dns_name(record.rdata)

                if (
                    instance
                    and SERVICE_PATTERN.fullmatch(name)
                    and instance.endswith("." + name)
                ):
                    pointers.add((name, instance))

        except (AttributeError, ValueError, TypeError):
            continue

    services = set()

    for service, instance in sorted(pointers):
        hosts = targets.get(instance, set())

        if len(hosts) != 1:
            continue

        host = next(iter(hosts))

        if source not in addresses.get(host, set()):
            continue

        services.add(service.removesuffix(".local"))

        if len(services) >= MAX_SERVICES:
            break

    return sorted(services)


def extract_ssdp_types(payload):
    if not isinstance(payload, bytes):
        return []

    if not payload or len(payload) > MAX_SSDP_BYTES:
        return []

    if b"\r\n\r\n" not in payload:
        return []

    try:
        header = payload.split(b"\r\n\r\n", 1)[0]
        lines = header.decode("ascii").split("\r\n")
    except UnicodeError:
        return []

    if not lines or len(lines) > 64:
        return []

    first = lines[0].strip().upper()

    if first == "NOTIFY * HTTP/1.1":
        type_header = "nt"

    elif re.fullmatch(r"HTTP/1\.[01] 200(?: .*)?", first):
        type_header = "st"

    else:
        return []

    headers = {}

    for line in lines[1:]:
        if ":" not in line:
            return []

        key, value = line.split(":", 1)

        key = key.strip().lower()
        value = value.strip().lower()

        if key in headers and headers[key] != value:
            return []

        headers[key] = value

    if type_header == "nt":
        if headers.get("nts") != "ssdp:alive":
            return []

    value = headers.get(type_header, "")

    if SSDP_TYPE_PATTERN.fullmatch(value):
        return [value]

    return []
