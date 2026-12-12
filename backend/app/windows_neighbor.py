import ctypes as c
import socket


class SOCKADDR_INET(c.Union):
    _fields_ = [
        ("family", c.c_uint16),
        ("raw", c.c_ubyte * 28),
        ("alignment", c.c_uint32),
    ]


class MIB_IPNET_ROW2(c.Structure):
    _fields_ = [
        ("Address", SOCKADDR_INET),
        ("InterfaceIndex", c.c_uint32),
        ("InterfaceLuid", c.c_uint64),
        ("PhysicalAddress", c.c_ubyte * 32),
        ("PhysicalAddressLength", c.c_uint32),
        ("State", c.c_int32),
        ("Flags", c.c_uint8),
        ("ReachabilityTime", c.c_uint32),
    ]


class MIB_IPNET_TABLE2(c.Structure):
    _fields_ = [
        ("NumEntries", c.c_uint32),
        ("Table", MIB_IPNET_ROW2 * 1),
    ]


api = c.WinDLL("iphlpapi.dll")

get_table = api.GetIpNetTable2
get_table.argtypes = [
    c.c_uint16,
    c.POINTER(c.c_void_p),
]
get_table.restype = c.c_uint32

free_table = api.FreeMibTable
free_table.argtypes = [c.c_void_p]
free_table.restype = None


def read_neighbors(
    interface_index: int,
) -> list[tuple[str, str | None, int]]:

    if not isinstance(interface_index, int) or interface_index <= 0:
        raise ValueError("Invalid Windows interface index")

    if (
        c.sizeof(MIB_IPNET_ROW2) != 88
        or MIB_IPNET_TABLE2.Table.offset != 8
    ):
        raise RuntimeError("Unsupported Windows neighbor table layout")

    pointer = c.c_void_p()

    result = get_table(socket.AF_INET, c.byref(pointer))

    if result != 0:
        raise OSError(result, "GetIpNetTable2 failed")

    if not pointer.value:
        raise RuntimeError("Empty neighbor table pointer")

    try:
        table = MIB_IPNET_TABLE2.from_address(pointer.value)
        base = pointer.value + MIB_IPNET_TABLE2.Table.offset
        row_size = c.sizeof(MIB_IPNET_ROW2)

        records = []

        for i in range(table.NumEntries):
            row = MIB_IPNET_ROW2.from_address(
                base + i * row_size
            )

            if row.InterfaceIndex != interface_index:
                continue

            if row.Address.family != socket.AF_INET:
                continue

            ip = socket.inet_ntoa(
                bytes(row.Address.raw[4:8])
            )

            mac = (
                ":".join(
                    f"{b:02x}"
                    for b in row.PhysicalAddress[:6]
                )
                if row.PhysicalAddressLength == 6
                else None
            )

            records.append((ip, mac, int(row.State)))

        return records

    finally:
        free_table(pointer)
