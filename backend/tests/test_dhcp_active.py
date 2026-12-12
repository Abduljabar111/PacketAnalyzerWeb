import unittest
from unittest.mock import patch

from scapy.all import Ether, IP, UDP, BOOTP, DHCP

from app.dhcp_active import (
    ActiveDhcpDiscovery,
    DhcpActiveError,
)


LOCAL_MAC = "20:bd:1d:88:a4:dc"
SERVER_MAC = "62:44:31:60:8e:ac"
XID = 12345678


class FakeSniffer:

    def __init__(self, **kwargs):
        self.callback = kwargs["prn"]
        self.started_callback = kwargs["started_callback"]
        self.running = False
        self.thread = None

    def start(self):
        self.running = True
        self.started_callback()

    def stop(self, join=True):
        self.running = False

    def join(self, timeout=None):
        pass


def make_offer(
    server="192.168.9.1",
    xid=XID,
    client_mac=LOCAL_MAC,
    sender_mac=SERVER_MAC,
    destination="ff:ff:ff:ff:ff:ff",
    dport=68,
    message=2,
):
    return (
        Ether(src=sender_mac, dst=destination)
        / IP(src=server, dst="255.255.255.255")
        / UDP(sport=67, dport=dport)
        / BOOTP(
            op=2,
            xid=xid,
            htype=1,
            hlen=6,
            chaddr=bytes.fromhex(
                client_mac.replace(":", "")
            ),
        )
        / DHCP(options=[
            ("message-type", message),
            ("server_id", server),
            ("lease_time", 86400),
            "end",
        ])
    )


class ActiveDhcpTests(unittest.TestCase):

    def run_scan(self, packets):
        sniffers = []

        def create_sniffer(**kwargs):
            sniffer = FakeSniffer(**kwargs)
            sniffers.append(sniffer)
            return sniffer

        def fake_send(packet, **kwargs):
            for response in packets:
                sniffers[0].callback(response)

        engine = ActiveDhcpDiscovery(
            lambda: "test0"
        )

        with (
            patch(
                "app.dhcp_active.AsyncSniffer",
                side_effect=create_sniffer,
            ),
            patch(
                "app.dhcp_active.get_if_hwaddr",
                return_value=LOCAL_MAC,
            ),
            patch(
                "app.dhcp_active.secrets.randbits",
                return_value=XID,
            ),
            patch(
                "app.dhcp_active.time.sleep"
            ),
            patch(
                "app.dhcp_active.sendp",
                side_effect=fake_send,
            ) as send,
        ):
            result = engine.scan()

            send.assert_called_once()

            packet = send.call_args.args[0]

            self.assertEqual(packet[BOOTP].op, 1)
            self.assertEqual(
                packet[UDP].sport, 68
            )
            self.assertEqual(
                packet[UDP].dport, 67
            )
            self.assertIn(
                ("message-type", "discover"),
                packet[DHCP].options,
            )
            self.assertEqual(
                send.call_args.kwargs["count"], 1
            )

        self.assertFalse(sniffers[0].running)

        return result

    def test_valid_offer(self):
        result = self.run_scan([make_offer()])
        self.assertEqual(result["server_count"], 1)
        self.assertEqual(result["requests_sent"], 1)

    def test_multiple_servers(self):
        result = self.run_scan([
            make_offer(),
            make_offer(server="192.168.9.2"),
        ])
        self.assertEqual(result["server_count"], 2)

    def test_duplicate_offers(self):
        result = self.run_scan([
            make_offer(),
            make_offer(),
        ])
        self.assertEqual(len(result["servers"]), 1)

    def test_wrong_transaction(self):
        result = self.run_scan([
            make_offer(xid=XID + 1),
        ])
        self.assertEqual(result["server_count"], 0)

    def test_wrong_client_mac(self):
        result = self.run_scan([
            make_offer(
                client_mac="02:11:22:33:44:55"
            ),
        ])
        self.assertEqual(result["server_count"], 0)

    def test_wrong_destination_mac(self):
        result = self.run_scan([
            make_offer(
                destination="02:11:22:33:44:55"
            ),
        ])
        self.assertEqual(result["server_count"], 0)

    def test_wrong_destination_port(self):
        result = self.run_scan([
            make_offer(dport=67),
        ])
        self.assertEqual(result["server_count"], 0)

    def test_ack_is_not_an_offer(self):
        result = self.run_scan([
            make_offer(message=5),
        ])
        self.assertEqual(result["server_count"], 0)

    def test_no_responses(self):
        result = self.run_scan([])
        self.assertEqual(result["server_count"], 0)
        self.assertEqual(result["requests_sent"], 1)

    def test_same_identifier_different_senders(self):
        result = self.run_scan([
            make_offer(),
            make_offer(
                sender_mac="02:11:22:33:44:55"
            ),
        ])
        self.assertEqual(result["server_count"], 1)
        self.assertEqual(len(result["servers"]), 2)

    def test_cooldown(self):
        engine = ActiveDhcpDiscovery(
            lambda: "test0"
        )

        with patch.object(
            engine, "_discover", return_value={}
        ) as discover:
            engine.scan()

            with self.assertRaises(DhcpActiveError):
                engine.scan()

            discover.assert_called_once()

    def test_concurrent_scan_rejected(self):
        engine = ActiveDhcpDiscovery(
            lambda: "test0"
        )

        engine._lock.acquire()

        try:
            with self.assertRaises(DhcpActiveError):
                engine.scan()
        finally:
            engine._lock.release()

    def test_lock_released_after_failure(self):
        engine = ActiveDhcpDiscovery(
            lambda: "test0"
        )

        with patch.object(
            engine,
            "_discover",
            side_effect=RuntimeError("Test failure"),
        ):
            with self.assertRaises(RuntimeError):
                engine.scan()

        self.assertFalse(engine._lock.locked())


if __name__ == "__main__":
    unittest.main()
