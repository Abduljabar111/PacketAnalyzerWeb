import ctypes as c
import socket
import struct

api = c.WinDLL("iphlpapi.dll")

arp = api.SendARP
arp.argtypes = [
    c.c_uint32,
    c.c_uint32,
    c.c_void_p,
    c.POINTER(c.c_uint32),
]
arp.restype = c.c_uint32


def ip_number(ip: str) -> int:
    return struct.unpack("<I", socket.inet_aton(ip))[0]


def resolve_mac(target: str, source_ip: str) -> str | None:
    mac = (c.c_ubyte * 8)()
    length = c.c_uint32(8)

    result = arp(
        ip_number(target),
        ip_number(source_ip),
        mac,
        c.byref(length),
    )

    if result != 0 or length.value != 6:
        return None

    raw = bytes(mac[:6])

    if raw == bytes(6) or raw[0] & 1:
        return None

    return ":".join(f"{b:02x}" for b in raw)
