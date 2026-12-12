# Changelog

Notable changes to PacketAnalyzerWeb are documented here.

## [1.1.0]

Internal Windows acceptance: 2026-12-09.

### Added

- Native Windows desktop application using Tauri.
- Bundled FastAPI backend and tray controls.
- About dialog, Windows autostart, and NSIS installer support.
- Local discovery with up to 4096 addresses.
- Authorized custom IPv4 scans and scan-job controls.
- Same Layer 2 and Routed Network discovery modes.
- Neighbor-cache, gateway, and passive traffic observations.
- Active mDNS and DHCP discovery.
- DNS-SD and SSDP service evidence processing.
- Windows DHCP configuration information.
- MAC-only observations and identity conflict handling.
- Device classification, network roles, and diagnostics.
- English/Arabic localization and RTL support.
- Light and dark interface themes.
- Persistent language, theme, and scan-range preferences.
- Device CSV/JSON export and packet JSON export.
- Observed TCP/UDP connections and live traffic statistics.
- DNS query and response metadata.

### Security and reliability

- Loopback-only desktop backend.
- Local HTTP and WebSocket access validation.
- Same-origin preference updates and export requests.
- Bounded scan ranges, export sizes, and preference storage.
- Improved device identity handling.
- Bounded WebSocket queues and packet history.

### Internal acceptance

- Backend automated tests: 289/289 passed.
- Installation acceptance: 11/11 passed.
- About verification: 7/7 passed.
- Packet stress test: 100,000 packets passed.

### Known limitations

- Some manufacturers and device categories remain unknown.
- Service evidence uses a 300-second observation lifetime.
- Extended service-expiry testing remains pending.
- Extended multi-network and long-duration testing remain pending.
- Docker and development proxy compatibility require validation.
- Third-party distribution review remains pending.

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
