# PacketAnalyzerWeb

**A lightweight, metadata-only live packet dashboard.**

[![Version](https://img.shields.io/badge/version-1.1.0-22d3ee.svg)](CHANGELOG.md)

PacketAnalyzerWeb captures IP traffic visible to a local Scapy process and streams packet metadata to a React dashboard over WebSockets. Discover devices on the directly connected local IPv4 subnet, inspect recent traffic, view protocol statistics, and export displayed records without saving packet payloads.

**Project version:** 1.1.0 · [User guide](docs/USER_GUIDE.md) · [Changelog](CHANGELOG.md) · [Component licenses](LICENSE)

> **Authorized use only.** Capture traffic only on systems and networks you own or are explicitly authorized to monitor. Packet metadata can still contain sensitive information.

## Contents

- [Project overview](#project-overview)
- [Features](#features)
- [Architecture](#architecture)
- [How packet capture works](#how-packet-capture-works)
- [WebSocket streaming and history](#websocket-streaming-and-history)
- [Packet analysis](#packet-analysis)
- [Active connections](#active-connections)
- [Statistics, charts, and network insights](#statistics-charts-and-network-insights)
- [Device discovery](#device-discovery)
- [Screenshots](#screenshots)
- [Repository layout](#repository-layout)
- [Requirements](#requirements)
- [Installation](#installation)
- [Windows setup](#windows-setup)
- [Desktop mode](#desktop-mode)
- [Linux setup](#linux-setup)
- [Production mode](#production-mode)
- [Docker Compose](#docker-compose)
- [Configuration](#configuration)
- [Tests and build](#tests-and-build)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Security notice](#security-notice)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Limitations](#limitations)
- [Release notes](#release-notes)
- [License](#license)

## Project overview

The project has three deployment pieces:

1. A **FastAPI backend** uses Scapy to observe packets on a selected interface, extracts compact metadata, keeps up to 500 records in process memory, and merges bounded local ARP discovery with passive traffic/name observations.
2. A **React + TypeScript frontend** connects over WebSocket, displays the stream, and calculates retained-window statistics and charts. The backend provides live five-second bandwidth and packet-rate metrics. In production, FastAPI serves the built frontend so only one service is needed; development mode uses Vite separately.
3. An optional **Tauri desktop shell** starts a bundled FastAPI sidecar on a loopback-only random port and shows the existing web UI in a native Windows window. It does not open a browser, and the standalone web deployment remains available.

Packet payloads are not stored, sent to the browser, or included in JSON exports. This is a learning and monitoring dashboard, not a replacement for Wireshark, an IDS, a firewall, or a forensic capture system.

## Features

- Live packet monitoring for IPv4 and IPv6 packets visible to Scapy.
- Automatic WebSocket reconnection and replay of up to 500 retained metadata records.
- Connection indicators: **Connected**, **Reconnecting**, and **Disconnected**.
- Packet table with All, TCP, UDP, and ICMP filters.
- **Analyze** view with IPs, protocol, size, timestamp, direction, and a basic protocol explanation.
- **Details** view with available layers, ports, MAC addresses, and Scapy packet summary.
- Statistics for total packets, TCP, UDP, ICMP, and unique active source IPs.
- Packets-per-minute and protocol-distribution charts.
- ARP discovery of devices on the selected interface's directly connected local IPv4 subnet, capped at 4096 addresses.
- Merged device observations from local-interface data, ARP responses, the operating-system neighbor cache, captured traffic, DNS/mDNS answers, and passive NetBIOS node-status responses.
- Device discovery diagnostics for selected interface, local IP, CIDR, gateway, target range/count, ARP replies, and passive/DNS/mDNS/NetBIOS discovery counts.
- Device IP/MAC, asynchronous reverse-DNS hostname, locally looked-up vendor, Online/Offline state, and last-seen time.
- Heuristic categories for computers, mobile devices, network devices, printers, IoT, and unknown devices, with inferred gateway/router/access-point/managed-switch roles.
- Category tabs and per-device discovery-source labels, including ARP, local ARP cache, gateway, passive traffic, DNS, mDNS, NetBIOS, and reverse DNS.
- English and Arabic interface localization with right-to-left layout support.
- Hostname enrichment from observed local DNS A/AAAA answers and reverse DNS, with retry after temporary lookup failures.
- Total, online, and offline device cards; top talkers by source packet count; DNS query/response details and address answers.
- Bidirectional TCP/UDP flow view with endpoints, packet/byte counts, idle expiry, and recent TCP FIN/RST handling.
- Live download/upload rates and packets per second, computed as five-second rolling averages.
- Automatic device refresh every 60 seconds and a manual **Refresh Devices** control.
- **Clear Packets**, **Pause Capture**, **Resume Capture**, and filtered **Export JSON** controls.
- Capture worker retry and backend logging when capture exits or raises an error.
- Windows `start.bat` one-command startup and FastAPI production hosting for built frontend assets.
- Optional Tauri desktop deployment for Windows 10/11 with a native window, application icon, About/version dialog, system tray, and Start with Windows toggle.
- Windows NSIS installer and portable desktop build support.
- Responsive interface, loading indicator, and empty-state guidance.
- Docker configuration retained for compatibility review.

## Architecture

```mermaid
flowchart LR
    NIC["Authorized network interface"] -->|visible frames| SCAPY["Scapy PacketSniffer"]
    SCAPY -->|metadata, DNS questions and address answers| WORKER["Capture worker thread"]
    WORKER -->|thread-safe handoff| MANAGER["FastAPI WebSocketManager"]
    MANAGER -->|latest 500 in memory| HISTORY["Packet history"]
    MANAGER -->|per-client async queue| WS["WebSocket /ws/packets"]
    WS <-->|JSON packets and controls| CLIENT["React + TypeScript dashboard"]
    MANAGER -->|5-second rate buckets| METRICS["Live bandwidth and packet rates"]
    METRICS -->|live_stats messages| WS
    NIC -->|directly connected subnet only| ARP["Scapy ARP discovery"]
    NIC --> CACHE["Local OS neighbor cache"]
    SCAPY -->|observed local traffic and DNS/mDNS/NBNS| PASSIVE["Passive device and name discovery"]
    ARP --> MERGE["Merged device state and diagnostics"]
    CACHE --> MERGE
    PASSIVE --> MERGE
    MERGE -->|device snapshot and diagnostics| API["REST /api/devices"]
    CLIENT <-->|device refresh| API
    CLIENT --> TABLE["Packet table and filters"]
    CLIENT --> INSPECT["Analyze and Details panels"]
    CLIENT --> FLOWS["Observed active TCP/UDP flows"]
    CLIENT --> STATS["Statistics, charts, DNS, and network insights"]
    CLIENT --> EXPORT["JSON download"]
    DIST["Built frontend assets"] -->|production| CLIENT
```

`/health` reports backend status. Packet capture starts when a WebSocket client connects; the capture thread is stopped during application shutdown. `GET /api/devices` returns the last discovery snapshot, `POST /api/devices/scan` refreshes it, and `GET /api/devices/diagnostics` reports the latest scan scope and warnings. Packet history and the device cache are process-local and are not backed by a database.

## How packet capture works

1. The backend constructs a Scapy `PacketSniffer`. `SNIFF_INTERFACE` selects an interface; an empty value lets Scapy use its default.
2. When the first dashboard WebSocket connects, the manager starts a daemon capture thread if one is not already running.
3. Scapy calls the packet handler with `store=False` and a short timeout. The handler ignores frames without an IPv4 or IPv6 layer.
4. The sniffer classifies TCP, UDP, ICMP, or OTHER and extracts source/destination IPs, size, timestamp, direction heuristic, layers, available ports/MAC addresses, TCP flags, and a packet summary. DNS question names and query types are extracted; DNS responses may include A/AAAA address answers. It does not retain payload bytes.
5. The manager stores the metadata record, updates short-lived rate buckets, and broadcasts it to connected clients. If capture exits unexpectedly, the manager logs the event and retries.

The packet summary is metadata generated by Scapy; it is **not** a byte-for-byte capture and does not include payload data. Packet size reflects the observed Scapy packet length.

## WebSocket streaming and history

The default endpoint is `ws://localhost:8000/ws/packets` (or `wss://` when the frontend page is served over HTTPS). Set `VITE_WEBSOCKET_URL` to override it.

- The frontend retries a lost connection every two seconds and updates the connection indicator.
- On connection, the backend sends capture status followed by retained packet records.
- Packet records include a stream ID and increasing packet ID so the frontend can avoid duplicates during replay.
- The backend keeps at most 500 metadata records in memory. Temporary browser/backend WebSocket interruptions do not clear that history.
- The dashboard also limits its in-browser packet list to 500 records.
- WebSocket control messages are JSON: `{"action":"pause"}`, `{"action":"resume"}`, or `{"action":"clear"}`.
- Pause, resume, and clear affect the shared backend stream, including other connected dashboards.

This is **temporary reconnect recovery**, not durable storage. Restarting the backend clears its in-memory packet history.

The backend sends JSON messages of these types:

| Message | Purpose |
| --- | --- |
| `capture_status` | Current pause state, stream ID, total packet count, and latest packet ID. |
| `packet` | One packet metadata record. |
| `live_stats` | Five-second rolling averages for inbound bytes/s, outbound bytes/s, and packets/s, sent every second. |
| `cleared` | Confirms a clear operation and identifies the stream cutoff. |

## Packet analysis

Each packet row has **Analyze** and **Details** actions:

- **Analyze** opens a side panel with source and destination IP, protocol, size, timestamp, traffic direction, and a short protocol-based explanation. The explanation is a fixed description, not an AI verdict or security assessment.
- **Details** opens a metadata view with the packet overview, observed protocol layers, optional transport ports, optional link-layer MAC addresses, and Scapy's full summary string. Missing optional fields are shown as unavailable.

The analyzer does not decode application payloads or determine whether a packet is malicious.

## Active connections

Open **Connections** to see bidirectional TCP/UDP flows found in retained packet metadata. The endpoint pair is canonicalized, so packets in both directions contribute to the same flow. Each row shows protocol, endpoints and ports, packet count, bytes, and last-seen time. Flows expire after 60 seconds without observed packets; a latest TCP FIN or RST marks that flow closed.

This is an **observed-flow view**, not an operating-system socket inventory or proof that a TCP handshake completed. It is derived from the latest 500 retained packets, so very high traffic can evict flow evidence before the 60-second timeout.

## Statistics, charts, and network insights

Packet counts and charts use the latest retained client-side records (up to 500):

- **Total packets** counts packets since the last clear, not just the current 500-record window.
- **TCP**, **UDP**, and **ICMP** cards count those protocols in the retained window.
- **Active source IPs** is the number of unique source IP addresses in the retained window.
- **Packets per minute** shows ten recent minute buckets based on packet timestamps.
- **Protocol distribution** displays TCP, UDP, ICMP, and OTHER from the retained window.
- **Device statistics** show discovered, online, and offline devices, plus the busiest source IP from the retained packet window.
- **Top network devices** ranks the five most frequent source IPs and shows each source's share of retained packets. This is a source-packet count, not byte volume.
- **Recent domains** combines observed DNS questions and responses, showing query types and up to the captured A/AAAA answers. DNS-over-HTTPS, DNS-over-TLS, and other encrypted DNS names are not decoded.

The **Download rate**, **Upload rate**, and **Packets per second** cards show backend-computed five-second rolling averages refreshed every second. Download/upload use the existing private-IP direction heuristic and include only packets classified as inbound/outbound; local or external-to-external packets are excluded from those two byte rates. Packet rate includes all captured IP packets. Rates are process-local and return to zero after traffic stops.

Filtering the table does not change the statistics or charts. JSON export does respect the selected table filter.

## Device discovery

PacketAnalyzerWeb combines active discovery, passive network
observations, and operating-system neighbor information.

### Discovery sources

- ARP and ICMP observations.
- Operating-system neighbor cache and default gateway.
- Passive network traffic and DHCP observations.
- DNS, mDNS, NetBIOS, LLMNR, and reverse DNS.
- Optional active mDNS discovery.
- Observed DNS-SD and SSDP service evidence.

Local IPv4 discovery supports subnets containing up to
4096 addresses, subject to network scope restrictions.
Local ARP requests are processed in batches of 256.

### Authorized custom scans

Custom scans support up to 4096 unique authorized targets
across at most 16 range entries per job.

Same Layer 2 mode uses ARP for directly connected targets.
Routed Network mode supports ICMP-based discovery.

Use these features only on explicitly authorized networks.

### Device identification

Device records may include IP addresses, MAC addresses,
hostnames, vendors, discovery sources, inferred categories,
network roles, last-seen timestamps, and device status.

MAC-only observations and identity conflict handling
are supported.

Device classification is heuristic. Unknown manufacturers
and device categories are expected in some cases.

### DHCP and service discovery

The application supports passive DHCP server observations,
active DHCP discovery, Windows DHCP configuration information,
and bounded DNS-SD and SSDP service evidence processing.

Service evidence uses a 300-second observation lifetime.

### Preferences and exports

Language, theme, and saved scan ranges are stored locally.

Windows preferences location:

`%APPDATA%/PacketAnalyzerWeb/preferences.json`

Up to 128 scan-range preferences can be stored.
Per-job scan limits remain unchanged.

Device records can be exported in CSV and JSON formats.
Packet metadata can be exported in JSON format.

Exports may contain sensitive network information.

## Screenshots

Illustrative screenshots from earlier interface revisions using sample network data. The current interface may differ.

### Dashboard

![PacketAnalyzerWeb dashboard showing connection status, packet counts, and capture controls](docs/screenshots/dashboard.png)

### Packet analysis

![Analysis panel with packet overview and a basic protocol explanation](docs/screenshots/packet-analysis.png)

### Statistics and charts

![Packets-per-minute and protocol-distribution charts using sample traffic](docs/screenshots/traffic-charts.png)

### Device discovery

![Devices page showing synthetic private-range examples, vendor and hostname fields, online status, and last-seen time](docs/screenshots/devices.png)

## Repository layout

```text
PacketAnalyzerWeb/
├── backend/
│   ├── app/
│   │   ├── device_discovery.py
│   │   ├── main.py
│   │   ├── models.py
│   │   ├── packet_sniffer.py
│   │   └── websocket_manager.py
│   ├── tests/               # Backend unit tests
│   ├── desktop_entry.py     # PyInstaller API entry point for desktop mode
│   ├── Dockerfile           # Builds frontend and serves it from FastAPI
│   ├── .env.example         # Optional capture interface setting
│   ├── requirements.txt
│   └── requirements-desktop.txt
├── frontend/
│   ├── Dockerfile           # Optional Vite development container
│   ├── src/
│   │   ├── components/      # Packet inspector, insights, live rates, statistics, charts
│   │   ├── pages/           # Overview, Devices, and Connections
│   │   ├── services/        # WebSocket, device API, and flow derivation
│   │   └── i18n.tsx         # English/Arabic strings and RTL language state
│   ├── package.json
│   ├── package-lock.json
│   └── src-tauri/           # Tauri window, tray, icon, and Windows bundle settings
├── docs/
│   ├── screenshots/         # Dashboard, packet analysis, charts, and devices
│   └── USER_GUIDE.md
├── tools/
│   └── build-desktop.ps1    # Builds the bundled FastAPI sidecar and Tauri target
├── docker-compose.yml
├── start.bat
├── .dockerignore
├── CHANGELOG.md
├── LICENSE
└── README.md
```

## Requirements

- Python 3.10 or later (the backend container uses Python 3.12).
- Node.js 20 or later and npm.
- Scapy capture support and permission to capture on the selected interface.
- Windows: Npcap installed and available to Scapy.
- Docker deployment is experimental and not currently validated.

## Installation

For a one-command Windows startup, run `start.bat` from the repository root. It prepares dependencies if needed, builds the frontend, starts FastAPI, waits for `/health`, and opens the production dashboard at <http://127.0.0.1:8000>. Native development uses separate backend and Vite terminals.

### Windows setup

1. Install Python 3.10+ and Node.js 20+. Install the current Npcap release if capturing on Windows.
2. For regular use, double-click `start.bat` (or run it from Command Prompt). It creates `backend\.venv` and installs dependencies as needed, builds the frontend, starts FastAPI, waits for health, and opens the production dashboard.
3. For development, open PowerShell in the repository root and prepare the backend:

   ```powershell
   Set-Location .\backend
   py -3 -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   Copy-Item .env.example .env
   ```

4. Edit `backend\.env` and set `SNIFF_INTERFACE` to a Scapy-recognized adapter name if the default interface is not appropriate. Leave it empty to use Scapy's default.
5. Start the backend. Run the terminal elevated only if your adapter/Scapy setup requires administrator privileges:

   ```powershell
   .\.venv\Scripts\uvicorn.exe app.main:app --reload
   ```

6. In a second PowerShell terminal, from the repository root, install and start the frontend:

   ```powershell
   Set-Location .\frontend
   npm ci
   npm run dev
   ```

7. Open <http://localhost:5173>. The Vite proxy forwards API and WebSocket traffic to port 8000.

If PowerShell cannot find or capture from an adapter, confirm Npcap is installed, check the exact interface name Scapy sees, and try an elevated backend terminal. Do not run the frontend as administrator unless there is a separate need.

### Desktop mode

The desktop target is an additional local deployment option. Docker compatibility remains unvalidated.

To build on Windows 10 or 11, install Node.js 20+, Python 3.12, Rust stable (Rust 1.94+ is required by the current autostart plugin), Microsoft C++ Build Tools with the MSVC toolchain and Windows SDK, and WebView2 Runtime. Install Npcap in WinPcap API-compatible mode for packet capture.

From the repository root, run:

```powershell
npm --prefix frontend ci
npm --prefix frontend run desktop:dev
```

For a release build, run `npm --prefix frontend run desktop:build`. This packages the frontend and FastAPI backend together and creates a Windows NSIS installer under `frontend/src-tauri/target/release/bundle/nsis/`. The portable desktop build uses the `PacketAnalyzerWeb.exe` launcher; it extracts the embedded backend to the app's local cache when started.

Launch `PacketAnalyzerWeb.exe` from the installed Start menu entry or portable folder. The app opens in its own desktop window and starts its backend automatically; no browser or separate service startup is needed. Closing the window hides the app to the system tray. Use its tray menu to reopen it, open **About** (including version), toggle **Start with Windows**, or quit and stop the backend. The installer embeds the WebView2 bootstrapper; an active Npcap installation is still required for packet capture.

If a specific capture adapter is needed, create `%APPDATA%\PacketAnalyzerWeb\.env` and set `SNIFF_INTERFACE` to the Scapy interface name. The desktop backend reads this per-user configuration; it does not bundle the development `.env` file.

### Linux setup

1. Install Python 3.10+, Python venv/pip support, Node.js 20+, and npm using your distribution's package manager.
2. In a terminal at the repository root:

   ```bash
   cd backend
   python3 -m venv .venv
   . .venv/bin/activate
   python -m pip install -r requirements.txt
   cp .env.example .env
   ```

3. Edit `backend/.env` and set `SNIFF_INTERFACE` if needed. Leave it empty to use Scapy's default interface.
4. Start the backend:

   ```bash
   uvicorn app.main:app --reload
   ```

   If packet capture permissions are missing, configure the required capture capability using your distribution's security guidance or run only the backend with the privileges required by your environment. For example, an administrator may launch the virtual-environment executable directly:

   ```bash
   sudo -E "$(pwd)/.venv/bin/uvicorn" app.main:app --host 127.0.0.1 --port 8000
   ```

5. In a second terminal at the repository root:

   ```bash
   cd frontend
   npm ci
   npm run dev
   ```

6. Open <http://localhost:5173>. Check <http://localhost:8000/health> for backend status.

Prefer granting only the required capture capability to the backend process over running unrelated services with elevated privileges.

### Production mode

Build the static frontend once and run FastAPI as the single application service. Run these commands from the repository root after installing the dependencies:

```bash
npm --prefix frontend ci
npm --prefix frontend run build
cd backend
FRONTEND_DIST="$(pwd)/../frontend/dist" .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open <http://localhost:8000>. FastAPI serves the built React files, REST API, and WebSocket on the same origin. On Windows, `start.bat` performs these steps automatically.

### Docker Compose

Docker configuration is retained for compatibility review.

Compatibility with the current loopback-only security
middleware has not yet been validated.

Do not expose the container API to external networks
or disable security checks to work around connection failures.

Native Windows and desktop deployment are preferred.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `SNIFF_INTERFACE` | Empty | Scapy interface name. Empty delegates interface selection to Scapy. |
| `FRONTEND_DIST` | `<project>/frontend/dist` | Built frontend directory served by FastAPI when it contains `index.html` and `assets/`. |
| `VITE_WEBSOCKET_URL` | `ws(s)://<page-host>/ws/packets` | Optional frontend WebSocket endpoint override. |

Native backend configuration belongs in `backend/.env` when launching from `backend/`. Docker Compose reads its interpolation variables from the project-root `.env` or the shell environment. Do not commit local `.env` files.

## Tests and build

Backend tests (run from `backend/`):

```bash
python -m unittest discover -s tests -v
```

Frontend production build and TypeScript check (run from `frontend/`):

```bash
npm ci
npm run build
```

The backend health endpoint is `GET /health`. It reports service status and whether capture has started or is paused; capture starts when a WebSocket client first connects. Device routes are `GET /api/devices`, `POST /api/devices/scan`, and `GET /api/devices/diagnostics`.

## Troubleshooting

### The dashboard says Reconnecting or Disconnected

- Confirm the backend is running and `http://localhost:8000/health` responds.
- Confirm `VITE_WEBSOCKET_URL` points to the correct backend host and port. Restart Vite after changing Vite environment variables.
- Check the backend logs for capture or bind errors. The browser may connect even if capture permissions are insufficient; in that case, the packet table remains empty and backend logs are the best next check.
- When using HTTPS, the browser requires a secure `wss://` endpoint rather than an insecure `ws://` connection.

### No packets appear

- Packet capture begins when a dashboard WebSocket connects. Wait for traffic visible on that interface.
- Confirm Scapy can access the selected interface and has the necessary privileges.
- Check `SNIFF_INTERFACE`; use an interface name Scapy recognizes or leave it empty to use the default.
- The sniffer records IPv4 and IPv6 packets. It ignores frames without an IP layer.
- Docker compatibility with local-access security checks remains unvalidated.

### Device discovery fails or shows no devices

- Check backend permissions and confirm Scapy can access the selected interface; ARP discovery may require elevated/raw-socket privileges.
- Set `SNIFF_INTERFACE` to the authorized adapter connected to the LAN. An empty value selects the default IPv4 route interface.
- Active IPv4 ARP scanning is limited to a directly connected private/link-local subnet of at most 4096 addresses. Larger networks and interfaces without a directly connected IPv4 subnet are rejected.
- Passive discovery uses observed in-scope traffic, DNS/mDNS answers, and NetBIOS node-status responses; packet capture must be running to learn these.
- A scan can return no ARP peers if devices are offline, isolated by Wi-Fi client isolation, or do not answer ARP. The Devices diagnostics panel shows the scan range, response count, and common permission/isolation warnings.
- Hostname resolution depends on reverse-DNS records or observed DNS/mDNS/NetBIOS responses and can remain blank. Vendor information comes from Scapy's local OUI database.

### Desktop application does not start

- On a packaged install, confirm WebView2 Runtime is present and that Windows Defender or another security product has not quarantined the executable.
- Packet capture still requires a working Npcap installation. To choose a non-default interface, set `SNIFF_INTERFACE` in `%APPDATA%\PacketAnalyzerWeb\.env`.
- When building from source, verify the Rust toolchain, Rust 1.94+, MSVC C++ Build Tools, and Windows SDK prerequisites in [Desktop mode](#desktop-mode).

### Backend starts but capture stops or retries

Capture errors and unexpected capture-loop exits are logged by the backend. Resolve interface, driver, or permission errors in those logs; the capture worker retries after an unexpected exit.

### Export appears empty or has fewer records than expected

Export contains only packets currently visible under the selected table filter and is limited to the dashboard's retained packet window. Select **All** to include every displayed protocol.

### Port 8000 or 5173 is already in use

Stop the existing service or configure a different port. If you change the backend port, update `VITE_WEBSOCKET_URL` to match.

## FAQ

**Does the app save packet history across backend restarts?**  
No. The backend keeps up to 500 metadata records in memory. A temporary WebSocket reconnect can replay them, but restarting the backend loses them.

**Does Analyze use AI or detect threats?**  
No. It shows a basic explanation based on the protocol label. It is not a detection engine or security verdict.

**Does the app capture packet payloads?**  
No. It extracts metadata and a Scapy summary only. Payload bytes are not sent to the browser or exported.

**Why does traffic direction sometimes look surprising?**  
Direction is a simple private-address heuristic. It does not inspect routing tables, interface roles, NAT, or firewall state.

**Do Pause and Clear affect other users?**  
Yes. The current backend stream is shared. Pause, resume, and clear commands affect all connected dashboards.

**Can I expose the dashboard publicly?**  
Not safely as configured. The API and WebSocket have no authentication or authorization. Keep them on localhost or a trusted, restricted network until access controls are added.

**What does Clear Packets reset?**  
It clears the backend history and resets the total-since-clear count for all connected dashboards. New packets are collected as usual unless capture is paused.

## Security notice

- Monitor only networks you own or are authorized to inspect.
- The backend validates local client addresses, Host headers,
  and Origin headers for HTTP and WebSocket connections.
- The desktop backend binds to 127.0.0.1 only.
- Local access validation does not replace authentication.
- Do not expose the API or development server externally.
- Network metadata and exported records may be sensitive.
- Reverse DNS uses the operating system's configured resolver.
- Saved preferences may contain private network ranges.
- Grant capture privileges only where required.
- Docker and development proxy compatibility require review.

## Roadmap

Possible future improvements include:

- Improved manufacturer and device-category recognition.
- Extended service-evidence expiry testing.
- Extended multi-network and long-duration testing.
- Additional frontend and integration tests.
- Docker and development proxy compatibility validation.
- Improved diagnostics and deployment documentation.

## Contributing

Contributions and bug reports are welcome. Before opening a pull request:

1. Open an issue describing the problem or proposed change; keep changes focused.
2. Do not include packet captures, secrets, private addresses from real environments, or other sensitive material in commits or screenshots. Use synthetic/documentation addresses for examples.
3. Run backend tests from `backend/` with `python -m unittest discover -s tests -v`.
4. Run `npm ci` and `npm run build` from `frontend/`.
5. Update the README, user guide, and changelog when behavior or setup changes.
6. Explain platform-specific capture requirements and manually verified limitations.

Keep changes consistent with the existing Python and TypeScript patterns. Security reports should be sent privately to the maintainers rather than posted with sensitive capture details in a public issue.

## Limitations

- History is in-memory only and is lost when the backend process restarts.
- Capture sees only traffic available to the configured interface and process permissions.
- Direction is a private-IP heuristic and may not reflect actual network routing.
- Active flows use the latest 500 packets and expire after one minute idle; they are not OS socket data.
- Bandwidth direction depends on private-IP classification; local and external packets are not included in download/upload rates.
- DNS monitoring only sees plaintext DNS questions and captured A/AAAA answers.
- No payload inspection, threat detection, GeoIP, or authentication is provided.
- Docker Desktop on Windows/macOS may not expose host traffic to the backend container.

## Release notes

### 1.1.0

Expanded network discovery, DHCP observations, service
evidence, device classification, local preferences,
exports, local-access security, and Windows desktop support.

Internal Windows acceptance: December 9, 2026.

Recorded internal acceptance results:

- Backend automated tests: 289/289 passed.
- Installation acceptance: 11/11 passed.
- About verification: 7/7 passed.
- Packet stress test: 100,000 packets passed.
- Office network discovery and normal quit: passed.
- Arabic/English and light/dark interface modes: passed.

These are internal results, not independent certification.

Extended testing and third-party distribution review
remain pending.

### 1.0.0

Initial packet metadata monitoring, protocol statistics,
packet inspection, charts, and capture controls.

See [CHANGELOG.md](CHANGELOG.md) for details.

## License

PacketAnalyzerWeb uses component-specific licensing:

- [Backend: GPL-2.0-only](backend/LICENSE).
- [Frontend and Tauri: MIT](frontend/LICENSE).
- [Other original project files: MIT](LICENSES/MIT.txt).

See [LICENSE](LICENSE) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Third-party components retain their original licenses.
Binary redistribution remains under review.
