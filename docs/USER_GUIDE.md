# PacketAnalyzerWeb User Guide

This guide explains how to start the application and use each dashboard feature. For platform prerequisites and full native/Docker setup commands, see the [README installation guide](../README.md#installation).

## 1. Start the application

Start the backend and frontend using one of the setup methods in the README. For native development, the backend listens on port `8000` and the Vite frontend on port `5173`.

Open <http://localhost:5173> in a browser. The backend health endpoint is <http://localhost:8000/health>. Packet capture begins when the dashboard establishes its WebSocket connection; before that, the health response may report `capture_running: false`.

## 2. Understand the dashboard

The dashboard has four main areas:

1. **Toolbar** — Clear Packets, Pause/Resume Capture, and Export JSON.
2. **Connection and statistics** — WebSocket state and the packet counters.
3. **Charts** — Recent packets per minute and protocol distribution.
4. **Recent packets** — A newest-first table, protocol filters, and per-packet actions.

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

## 7. Read statistics and charts

The statistics and charts describe the latest retained browser records (up to 500):

- **Total packets** is the number counted since the last clear. It may exceed 500 because the table window is bounded.
- **TCP**, **UDP**, and **ICMP** show the protocol counts in the retained window. OTHER packets appear in the distribution chart.
- **Active source IPs** counts unique source addresses in that same window.
- **Packets per minute** plots ten recent minute intervals. Empty minutes remain visible with zero-height bars.
- **Protocol distribution** shows the relative count of TCP, UDP, ICMP, and OTHER records.

The traffic-direction field is only a basic private-address heuristic. It is not a routing or firewall decision.

## 8. Pause and resume capture

Choose **Pause Capture** to stop the capture loop from adding new packets. Existing packet records remain visible. Choose **Resume Capture** to continue.

Capture controls operate on the shared backend. Pausing or resuming from one dashboard affects every dashboard connected to that backend. The capture thread starts again if it is not running when capture is resumed.

Pause and resume are disabled while the WebSocket is unavailable. Clear can empty the current dashboard immediately while disconnected; the backend clear is sent after the client reconnects.

## 9. Clear packet history

Choose **Clear Packets** to clear the backend's in-memory packet history and reset the total-since-clear count. The clear is shared across connected dashboards. New packets are collected immediately unless capture is paused.

Clear does not stop capture or persist an archive. Once cleared, the old in-memory records are not recoverable.

## 10. Export JSON

Choose **Export JSON** to download the records currently visible in the table as a `.json` file.

- The selected protocol filter is applied to the export.
- Export is disabled when the current filter has no records.
- The export includes packet metadata only: it does not contain payload bytes.
- The dashboard can hold at most 500 records, so export does not retrieve older records from disk or a database.

## 11. Troubleshooting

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
6. With Docker, remember the container sees only traffic available in its network namespace.

The sniffer extracts IPv4/IPv6 traffic and ignores non-IP frames. Empty results do not necessarily mean the network is idle; traffic may be on a different interface or unavailable to the process.

### Pause/Resume or Clear has no effect

Check the connection indicator. Pause and resume require a connected WebSocket. Clear empties the local view immediately and is queued for the backend if the WebSocket is disconnected; once delivered, it also applies to every client sharing that backend.

### The chart looks empty

The packets-per-minute chart covers only ten recent minutes. Older retained packets can remain in the table and protocol chart while falling outside that time range.

### JSON export omits packets

Select **All** to remove the protocol filter, then export again. Only currently displayed records are exported.

## 12. Data and privacy

Packet metadata and history are held in memory by the backend and are lost when that process stops. The frontend keeps its current bounded list in browser memory. The application does not store or transmit packet payloads, but addresses, ports, MAC addresses, times, and packet summaries can still be sensitive.

The API and WebSocket have no authentication. Use this application only on localhost or a trusted, access-restricted network. See the [README security notice](../README.md#security-notice) before deploying or exposing ports.
