import asyncio
import unittest

from scapy.all import Ether, IP, TCP

from app.packet_sniffer import PacketSniffer
from app.websocket_manager import WebSocketManager


class PacketProcessingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.packet = Ether(
            src="00:11:22:33:44:55",
            dst="66:77:88:99:aa:bb",
        ) / IP(src="10.1.2.3", dst="8.8.8.8") / TCP(sport=12345, dport=443)

    def test_extracts_metadata_without_packet_payload(self) -> None:
        packet = PacketSniffer._extract_packet(self.packet)

        self.assertIsNotNone(packet)
        assert packet is not None
        self.assertEqual(packet.protocol, "TCP")
        self.assertEqual(packet.source_ip, "10.1.2.3")
        self.assertEqual(packet.destination_ip, "8.8.8.8")
        self.assertEqual(packet.source_port, 12345)
        self.assertEqual(packet.destination_port, 443)
        self.assertEqual(packet.source_mac, "00:11:22:33:44:55")
        self.assertEqual(packet.destination_mac, "66:77:88:99:aa:bb")
        self.assertIn("TCP", packet.layers)
        self.assertGreater(packet.size, 0)

    def test_retains_latest_500_packets_until_explicit_clear(self) -> None:
        manager = WebSocketManager(PacketSniffer())
        packet = PacketSniffer._extract_packet(self.packet)
        assert packet is not None

        for _ in range(501):
            manager._publish_packet(packet)

        self.assertEqual(len(manager.packet_history), 500)
        self.assertEqual(manager.packet_history[0].id, 2)
        self.assertEqual(manager.packet_history[-1].id, 501)
        self.assertEqual(manager.total_packets, 501)

        asyncio.run(manager.handle_message('{"action":"clear"}'))

        self.assertEqual(len(manager.packet_history), 0)
        self.assertEqual(manager.total_packets, 0)
        self.assertEqual(manager.packet_id, 501)


if __name__ == "__main__":
    unittest.main()
