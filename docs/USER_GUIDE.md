# PacketAnalyzerWeb User Guide

This guide explains how to start the application and use each dashboard feature. For platform prerequisites and native and desktop setup guidance, see the [README installation guide](../README.md#installation) and [Desktop mode](../README.md#desktop-mode).

## 1. Start the application

On Windows, run `start.bat` from the repository root for a one-command production startup. It builds the frontend, starts FastAPI, waits for health, and opens the browser. For native development, start the backend and Vite frontend separately; they listen on port `8000` and `5173`.

Open <http://localhost:8000> for production mode or <http://localhost:5173> for Vite development mode. The backend health endpoint is <http://localhost:8000/health>. Packet capture begins when the dashboard establishes its WebSocket connection; before that, the health response may report `capture_running: false`.

### Desktop mode on Windows

The Tauri desktop build opens the same dashboard in a native window and starts the bundled FastAPI backend automatically. Launch `PacketAnalyzerWeb.exe`; do not run `start.bat` as well. The tray menu can reopen the window, show **About** with the version number, toggle **Start with Windows**, or quit the application. Closing the window keeps the app and capture backend running in the tray; choose **Quit** to stop both.

To select a capture adapter, create `%APPDATA%\PacketAnalyzerWeb\.env` and set `SNIFF_INTERFACE` to the adapter name Scapy reports. The desktop app loads this per-user file at startup.

## 2. Understand the dashboard

The dashboard has six main areas:

1. **Navigation and language** — Switch between Overview, Devices, Connections, and DHCP Servers. Use the language selector to choose English or Arabic; English is the default, and Arabic changes the interface direction to right-to-left. Language and theme preferences can be saved locally.
2. **Toolbar** — Clear Packets, Pause/Resume Capture, and Export JSON on Overview.
3. **Live traffic** — Five-second download/upload and packet-rate statistics.
4. **Connection and network insights** — WebSocket state, packet and device counters, top talkers, and recent DNS activity.
5. **Charts** — Recent packets per minute and protocol distribution.
6. **Recent packets** — A newest-first table, protocol filters, and per-packet actions.

The dashboard is responsive. On narrow screens the packet table may scroll horizontally to reveal the Actions column.

## 3. Connection status

The status indicator describes the browser's connection to the backend:

- **Connected** — The WebSocket is open and messages can be sent/received.
- **Reconnecting** — The connection was interrupted; the frontend retries approximately every two seconds.
- **Disconnected** — The client is not currently connected, including the initial page state.

When a connection is restored, the backend replays its retained packet metadata. The browser also de-duplicates replayed records. If the backend itself restarted, the previous process's history is gone and cannot be replayed.

## 4. Read the packet table

Each row displays source IP, destination IP, protocol, packet size, timestamp, and two actions. The newest packet appears first. The table shows up to 500 records in the browser.

Use the filter buttons above the table:

- **All** — Show every retained protocol.
- **TCP**, **UDP**, or **ICMP** — Show only that protocol.

The filter changes the table and the set of records included in JSON export. It does not change the statistics or charts.

## 5. Analyze a packet

Choose **Analyze** in a packet row to open the analysis side panel. It shows:

- Source and destination IP addresses
- Protocol and packet size
- Capture timestamp
- Basic traffic direction
- A short explanation of the protocol's common purpose

The explanation is a static, protocol-based description. It does not assess risk, inspect payloads, or use AI.

Close the panel with its close button or by clicking outside the panel.

## 6. Inspect packet details

Choose **Details** in a row for the full metadata view. In addition to the packet overview, it can show:

- Layer names Scapy observed
- Source and destination transport ports when TCP/UDP ports are available
- Source and destination MAC addresses when link-layer data is available
- Scapy's packet summary string

Optional values that were not present in the captured packet are marked unavailable. “Full packet summary” means the Scapy summary text, not the raw bytes or payload.

## 7. View active connections

Choose **Connections** to view recent bidirectional TCP/UDP flows. Source and destination endpoints are normalized into one pair, so packets traveling either direction add to the same flow. The table shows endpoints/ports, protocol, packet and byte totals, and last-seen time.

A flow expires after 60 seconds without observed packets. A latest TCP FIN or RST excludes the flow from the active list. The data is derived from the latest 500 retained packets, not the operating system's socket table; it does not prove that a TCP handshake completed and can lose evidence during very high traffic.

## 8. Read statistics and charts

Packet counts and charts describe the latest retained browser records (up to 500):

- **Total packets** is the number counted since the last clear. It may exceed 500 because the table window is bounded.
- **TCP**, **UDP**, and **ICMP** show the protocol counts in the retained window. OTHER packets appear in the distribution chart.
- **Active source IPs** counts unique source addresses in that same window.
- **Packets per minute** plots ten recent minute intervals. Empty minutes remain visible with zero-height bars.
- **Protocol distribution** shows the relative count of TCP, UDP, ICMP, and OTHER records.
- **Download rate** and **Upload rate** show five-second rolling averages in bytes per second, refreshed once per second.
- **Packets per second** shows a five-second average across captured IP packets.

Download/upload rates use the private-IP direction heuristic and include only packets classified as inbound or outbound. Local and external-to-external packets are excluded from those byte rates. These estimates are not routing or firewall decisions.

The Overview also shows network insights:

- **Total/Online/Offline devices** use the latest device scan snapshot.
- **Most active device** is the most frequent source IP in the retained packet list.
- **Top network devices** ranks the top five source IPs, with each percentage based on source packets divided by the retained packet count. It measures packet count, not bytes.
- **Recent domains** combines plaintext DNS questions and responses, showing observed query types and captured A/AAAA address answers. DNS-over-HTTPS, DNS-over-TLS, and other encrypted DNS names are not decoded.

## 9. Discover local devices

Choose **Devices** in the top navigation. A scan runs when the dashboard starts and refreshes automatically every 60 seconds. Choose **Refresh Devices** to request a scan immediately. The diagnostics panel reports:

- Selected capture interface, local IP, directly connected network CIDR, and detected gateway
- ARP scan target range and number of target addresses
- Number of ARP responses received
- Distinct-device counts found by ARP and the local neighbor cache, plus devices learned from passive traffic, DNS, mDNS, and NetBIOS
- Warnings for no ARP responses, possible client isolation, unresolved network scope, and interface/driver permission errors

Use **All**, **Computers**, **Mobile Devices**, **Network Devices**, **Printers / IoT**, and **Unknown** tabs to filter the device table. Categories and any highlighted roles (Gateway, Router, Access Point, or Managed Switch) are inferred heuristically from local vendor and hostname data plus observed services/protocols. They are hints, not definitive identification.

The device table merges observations from multiple sources and labels each device with its known sources:

- **ARP** replies and the local interface's own address
- **Local ARP Cache** entries from the selected interface's operating-system neighbor table, plus the configured **Default Gateway**. Incomplete and unreachable cache entries are not device identities.
- **Passive Traffic** for devices seen in captured packets; an Ethernet next-hop MAC is not assigned to the remote IP endpoint
- **DHCP** client requests observed on the selected interface. A MAC-only DHCP observation can include the hostname supplied by the client when it matches the Ethernet source MAC.
- **DNS** and **mDNS** for matching observed address answers; mDNS responders are also recorded when a response has no address answer
- **NetBIOS** and **LLMNR** for names observed in response traffic
- **Reverse DNS** for hostnames returned by the configured resolver
- **Same Layer 2** ARP and multicast observations, including devices with a different private IPv4 subnet from the selected interface
- IPv4 and MAC addresses when supported by the observation; MAC-only devices display an unknown IP instead of a fabricated address
- Hostname, when reverse DNS, mDNS, NetBIOS, or an observed local DNS answer provides one
- Vendor, when the local Scapy manufacturer database recognizes the MAC prefix
- **Online**, **Offline**, or **Unknown** status; cache reads and scan attempts do not refresh last confirmed observation time

The automatic local scan uses ARP and ICMP on the selected interface's directly connected IPv4 subnet (or the default IPv4 route interface when `SNIFF_INTERFACE` is empty). It accepts private or link-local subnets up to 4096 addresses; repeated scans are rate-limited. Neighbor-cache reads are local and filtered to the selected scope.

For other explicitly authorized private IPv4 targets, use **Custom Scan Ranges**. Add one or more individual IPv4 addresses, CIDR ranges, or `first - last` ranges; edit, remove, and enable/disable saved ranges; select an interface, timeout, retry count, and mode; then start or stop the scan. The server validates the ranges, deduplicates targets, and caps a job at 4096 unique addresses across at most 16 range entries. Timeouts are limited to 0.25–3 seconds and retries to 0–1. **Same Layer 2** uses ARP only for directly connected routes; **Routed Network** uses ICMP through the operating system's route and does not assign a next-hop MAC to a remote IP. Public, loopback, link-local, multicast, reserved, and unspecified targets are rejected for custom scans; routes through recognized VPN or virtual adapters are also rejected. These controls do not bypass firewall policy or prove that a silent target is absent.

Passive observations require packet capture to be active. Names can be learned from observed mDNS, LLMNR, and NetBIOS responses. Optional active mDNS discovery is also available. DHCP observations are limited to client requests whose Ethernet source matches the client MAC in the DHCP message. The app does not query router lease databases or use cloud lookups. A failed ping is not proof that a device does not exist. Client isolation, VLANs, switched-network visibility, and host firewalls can limit results; routed devices generally do not expose their MAC addresses across a router.

A device remains **Online** for three minutes after its last confirmed observation; after that it becomes **Offline**. **Unknown** means the app has identity/cache evidence but no recent confirmed observation. Offline history and timestamps are kept in backend memory and are lost when the backend restarts. ARP discovery needs the relevant interface and raw-socket permissions. Hostnames may be blank when no name is observed or returned by the configured resolver. Reverse-DNS requests use the operating system's resolver and can retry after ten minutes. A delayed result for a replaced or ambiguous IP/MAC identity is discarded. DNS answer enrichment runs asynchronously so it does not block packet capture. Vendor names use Scapy's local manufacturer database; randomized/local and multicast MACs are not assigned an OUI vendor. Device categories are evidence-based hints, not definitive hardware identification.

## 10. Pause and resume capture

Choose **Pause Capture** to stop the capture loop from adding new packets. Existing packet records remain visible. Choose **Resume Capture** to continue.

Capture controls operate on the shared backend. Pausing or resuming from one dashboard affects every dashboard connected to that backend. The capture thread starts again if it is not running when capture is resumed.

Pause and resume are disabled while the WebSocket is unavailable. Clear can empty the current dashboard immediately while disconnected; the backend clear is sent after the client reconnects.

## 11. Clear packet history

Choose **Clear Packets** to clear the backend's in-memory packet history and reset the total-since-clear count. The clear is shared across connected dashboards. New packets are collected immediately unless capture is paused.

Clear does not stop capture or persist an archive. Once cleared, the old in-memory records are not recoverable.

## 12. Export JSON

Choose **Export JSON** to download the records currently visible in the table as a `.json` file.

- The selected protocol filter is applied to the export.
- Export is disabled when the current filter has no records.
- The export includes packet metadata only: it does not contain payload bytes.
- The dashboard can hold at most 500 records, so export does not retrieve older records from disk or a database.

## 13. Troubleshooting

### The dashboard remains Reconnecting

1. Open <http://localhost:8000/health> and confirm that the backend responds.
2. Check that the backend is listening on port `8000`.
3. Confirm `VITE_WEBSOCKET_URL`, if set, points to the correct WebSocket endpoint.
4. Restart the Vite server after changing frontend environment variables.
5. If the page uses HTTPS, configure a secure `wss://` endpoint.

### The dashboard connects but no packets appear

1. Confirm packet capture has started; connecting the dashboard starts it.
2. Generate or wait for traffic visible to the selected interface.
3. Check backend logs for Scapy permission, driver, or interface errors.
4. Check `SNIFF_INTERFACE` or try leaving it empty to use Scapy's default.
5. On Windows, confirm Npcap is installed. On Linux, ensure the backend process has the required capture permission.
6. Docker deployment remains unvalidated.

The sniffer extracts IPv4/IPv6 traffic and ignores non-IP frames. Empty results do not necessarily mean the network is idle; traffic may be on a different interface or unavailable to the process.

### Device discovery returns an error or no devices

1. Confirm `SNIFF_INTERFACE` points to the authorized LAN adapter and that Scapy can open it.
2. Check backend logs and ensure the backend has the raw-socket permissions required for ARP.
3. Discovery rejects subnets larger than 4096 addresses and interfaces without a directly connected private/link-local IPv4 subnet.
4. Wi-Fi client isolation and offline hosts can prevent ARP responses. Reverse-DNS hostnames are optional and depend on configured DNS records.

### Pause/Resume or Clear has no effect

Check the connection indicator. Pause and resume require a connected WebSocket. Clear empties the local view immediately and is queued for the backend if the WebSocket is disconnected; once delivered, it also applies to every client sharing that backend.

### The chart looks empty

The packets-per-minute chart covers only ten recent minutes. Older retained packets can remain in the table and protocol chart while falling outside that time range.

### JSON export omits packets

Select **All** to remove the protocol filter, then export again. Only currently displayed records are exported.

## 14. Data and privacy

Packet metadata and history are held in memory by the backend and are lost when that process stops. The frontend keeps its current bounded list in browser memory. The application does not store or transmit packet payloads, but addresses, ports, MAC addresses, times, and packet summaries can still be sensitive.

The API and WebSocket have no authentication. Use this application only on localhost or a trusted, access-restricted network. See the [README security notice](../README.md#security-notice) before deploying or exposing ports.


## 15. DHCP server discovery

The DHCP Servers page provides DHCP server observations
and Windows DHCP configuration information.

Active DHCP discovery is available for authorized
local network troubleshooting.

## 16. Device exports and preferences

Device records can be exported in CSV and JSON formats.
Packet records can be exported in JSON format.

Language, theme, and saved scan ranges are stored locally.

Windows preferences location:

`%APPDATA%/PacketAnalyzerWeb/preferences.json`

Treat exports and saved network ranges as sensitive.

## 17. Deployment limitations

Keep the application on localhost.

Docker and development proxy compatibility with local-access
security checks require further validation.

Do not disable security checks or expose the API externally.
