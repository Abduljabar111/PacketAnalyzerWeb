# Changelog

Notable changes to PacketAnalyzerWeb are documented here.

## [1.0.0] - 2026-12-08

### Added

- Live packet monitoring with packet metadata, protocol filters, and a 500-packet history.
- Automatic WebSocket reconnection and replay of recent packets after reconnecting.
- Automatic packet-capture recovery with backend error logging.
- Packet analysis and metadata details, including layers, ports, MAC addresses, and summaries.
- Statistics for total packets, TCP, UDP, ICMP, and active source IPs.
- Packets-per-minute and protocol-distribution charts.
- Clear, pause, resume, and filtered JSON export controls.
- Responsive dashboard styling, loading states, and empty states.
- Backend tests, local environment example, and GitHub-oriented ignore rules.
- Public-repository README with architecture, platform setup, security guidance, troubleshooting, FAQ, roadmap, and contribution instructions.
- Step-by-step dashboard documentation in `docs/USER_GUIDE.md` and checked-in screenshots.

### Changed

- Expanded packet records with size, timestamp, direction, and available link/transport metadata.
- Made Docker Compose work without a checked-in or pre-created backend `.env` file.

### Limitations

- Packet history is in memory and is lost when the backend process restarts.
- Packet payloads are not stored or inspected.
- The API and WebSocket do not provide authentication; use only on trusted networks.
- Traffic direction is a basic private-address heuristic.
