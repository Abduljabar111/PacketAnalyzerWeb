import secrets
import time
from datetime import datetime, timezone
from threading import Event, Lock

from scapy.all import (
    Ether, IP, UDP, BOOTP, DHCP,
    AsyncSniffer, sendp, get_if_hwaddr,
)

from app.dhcp_discovery import (
    extract_dhcp_server,
    valid_mac,
)


class DhcpActiveError(RuntimeError):
    pass


class ActiveDhcpDiscovery:
    COOLDOWN_SECONDS = 30
    RESPONSE_TIMEOUT = 5

    def __init__(self, interface_resolver):
        self._resolve_interface = interface_resolver
        self._lock = Lock()
        self._last_attempt = None

    def scan(self):
        if not self._lock.acquire(blocking=False):
            raise DhcpActiveError(
                "A DHCP discovery scan is already running."
            )

        try:
            now = time.monotonic()

            if (
                self._last_attempt is not None
                and now - self._last_attempt
                < self.COOLDOWN_SECONDS
            ):
                raise DhcpActiveError(
                    "Please wait before scanning again."
                )

            self._last_attempt = now

            return self._discover()

        finally:
            self._lock.release()

    def _discover(self):
        interface = self._resolve_interface()
        mac = valid_mac(get_if_hwaddr(interface))

        if mac is None:
            raise DhcpActiveError(
                "Invalid local interface MAC address."
            )

        raw_mac = bytes.fromhex(mac.replace(":", ""))
        xid = secrets.randbits(32)

        ready = Event()
        accepting = Event()
        results = {}
        result_lock = Lock()

        started_at = datetime.now(timezone.utc)
        started = time.monotonic()

        def handle(packet):
            if not accepting.is_set():
                return

            if not all(
                layer in packet
                for layer in (Ether, IP, UDP, BOOTP, DHCP)
            ):
                return

            if int(packet[UDP].dport) != 68:
                return

            destination = str(packet[Ether].dst).lower()

            if destination not in (
                mac,
                "ff:ff:ff:ff:ff:ff",
            ):
                return

            bootp = packet[BOOTP]

            if bootp.xid != xid:
                return

            if int(bootp.htype) != 1:
                return

            if int(bootp.hlen) != 6:
                return

            if bytes(bootp.chaddr)[:6] != raw_mac:
                return

            observation = extract_dhcp_server(
                packet, interface
            )

            if observation is None:
                return

            if observation.message_type != "Offer":
                return

            key = (
                observation.server_ip,
                observation.source_ip,
                observation.source_mac,
                observation.relay_ip,
            )

            with result_lock:
                if key not in results and len(results) >= 256:
                    return

                results[key] = observation

        packet = (
            Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
            / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=68, dport=67)
            / BOOTP(
                op=1,
                xid=xid,
                chaddr=raw_mac,
                flags=0x8000,
            )
            / DHCP(options=[
                ("message-type", "discover"),
                ("param_req_list", [1, 3, 6, 51, 54]),
                "end",
            ])
        )

        sniffer = AsyncSniffer(
            iface=interface,
            filter="udp and (port 67 or port 68)",
            prn=handle,
            store=False,
            started_callback=ready.set,
        )

        sniffer.start()

        try:
            if not ready.wait(5):
                raise DhcpActiveError(
                    "DHCP capture could not start."
                )

            accepting.set()

            sendp(
                packet,
                iface=interface,
                verbose=False,
                count=1,
            )

            time.sleep(self.RESPONSE_TIMEOUT)

        finally:
            accepting.clear()

            if not ready.is_set():
                ready.wait(2)

            if ready.is_set() and sniffer.running:
                sniffer.stop(join=False)

            sniffer.join(timeout=5)

            if sniffer.thread is not None and sniffer.thread.is_alive():
                raise DhcpActiveError(
                    "DHCP capture did not terminate cleanly."
                )

        with result_lock:
            servers = [
                item.model_dump(mode="json")
                for item in results.values()
            ]

        return {
            "source": "Active DHCP discovery",
            "interface": interface,
            "started_at": started_at.isoformat(),
            "completed_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "duration_ms": round(
                (time.monotonic() - started) * 1000
            ),
            "requests_sent": 1,
            "server_count": len({
                item["server_ip"] for item in servers
            }),
            "sender_record_count": len(servers),
            "servers": servers,
        }
