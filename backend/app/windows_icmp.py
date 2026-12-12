import ctypes as c
import socket
import struct
import math

api = c.WinDLL("iphlpapi", use_last_error=True)

api.IcmpCreateFile.argtypes = []
api.IcmpCreateFile.restype = c.c_void_p

api.IcmpCloseHandle.argtypes = [c.c_void_p]
api.IcmpCloseHandle.restype = c.c_int

echo = api.IcmpSendEcho2Ex
echo.argtypes = [
    c.c_void_p, c.c_void_p, c.c_void_p, c.c_void_p,
    c.c_uint32, c.c_uint32, c.c_void_p, c.c_uint16,
    c.c_void_p, c.c_void_p, c.c_uint32, c.c_uint32
]
echo.restype = c.c_uint32


def ip_number(ip: str) -> int:
    return struct.unpack("<I", socket.inet_aton(ip))[0]


def icmp_echo_reply(
    target: str,
    source_ip: str,
    timeout_seconds: float,
    retries: int,
) -> bool:
    source = ip_number(source_ip)
    destination = ip_number(target)
    timeout_ms = max(1, math.ceil(timeout_seconds * 1000))

    handle = api.IcmpCreateFile()

    if handle in (None, c.c_void_p(-1).value):
        raise c.WinError(c.get_last_error())

    try:
        data = c.create_string_buffer(b"PacketAnalyzer")

        for _ in range(max(0, retries) + 1):
            reply = c.create_string_buffer(512)

            count = echo(
                handle, None, None, None,
                source, destination,
                data, len(data.value), None,
                reply, len(reply), timeout_ms
            )

            if count:
                address, status = struct.unpack_from(
                    "<II", reply.raw
                )

                if status == 0 and address == destination:
                    return True

        return False

    finally:
        api.IcmpCloseHandle(handle)
