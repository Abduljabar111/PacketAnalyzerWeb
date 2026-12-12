export interface PacketInfo {
  id: number;
  stream_id: string;
  source_ip: string;
  destination_ip: string;
  protocol: string;
  size: number;
  timestamp: string;
  direction: string;
  layers: string[];
  source_port: number | null;
  destination_port: number | null;
  source_mac: string | null;
  destination_mac: string | null;
  domain?: string | null;
  dns_message_type?: "query" | "response" | null;
  dns_query_type?: number | null;
  dns_answers?: string[];
  tcp_flags?: string | null;
  summary: string;
}

export interface LiveStats {
  download_bytes_per_second: number;
  upload_bytes_per_second: number;
  packets_per_second: number;
  sample_seconds: number;
}

export interface DeviceInfo {
  device_id: string;
  ip_address: string | null;
  ip_addresses: string[];
  mac_address: string | null;
  hostname: string | null;
  vendor: string | null;
  inferred_vendor?: string | null;
  mac_is_locally_administered?: boolean | null;
  status: "Online" | "Offline" | "Unknown";
  last_seen: string | null;
  last_confirmed_at: string | null;
  last_successful_reachability_check: string | null;
  last_scan_attempt: string | null;
  last_cache_read: string | null;
  interface: string | null;
  network_cidrs: string[];
  discovery_mode: "local" | "same_l2" | "routed" | "mac_only";
  identity_confidence: "verified" | "observed" | "unverified";
  identity_conflicts: string[];
  discovery_sources?: DiscoverySource[];
  category?: DeviceCategory;
  device_type?: DeviceType;
  classification_confidence?: "high" | "medium" | "low" | "unknown";
  classification_reasons?: string[];
  network_roles?: DeviceRole[];
}

export type DiscoverySource =
  | "Local Interface"
  | "ARP"
  | "Local ARP Cache"
  | "Gateway Neighbor"
  | "Default Gateway"
  | "Passive Traffic"
  | "DNS"
  | "mDNS"
  | "NetBIOS"
  | "Reverse DNS"
  | "ICMP"
  | "LLMNR"
  | "DHCP"
  | "LLDP"
  | "CDP"
  | "SSDP"
  | "ONVIF";

export type DeviceCategory =
  | "Computer"
  | "Mobile Device"
  | "Network Device"
  | "Printer"
  | "IoT Device"
  | "VoIP Device"
  | "Storage Device"
  | "Camera"
  | "Unknown";

export type DeviceType =
  | "Desktop Computer"
  | "Laptop"
  | "Server"
  | "Mobile Phone"
  | "Tablet"
  | "Router"
  | "Switch"
  | "Wireless Access Point"
  | "IP Phone"
  | "PBX / VoIP System"
  | "Printer"
  | "IP Camera"
  | "DVR / NVR"
  | "NAS / Storage"
  | "IoT Device"
  | "Unknown";

export type DeviceRole = "Gateway" | "Router" | "Access Point" | "Managed Switch";

export type DiscoveryWarning =
  | "no_arp_responses"
  | "client_isolation_possible"
  | "interface_permissions"
  | "scope_unavailable"
  | "scan_error";

export interface DeviceDiagnostics {
  scan_in_progress: boolean;
  current_scan_started_at: string | null;
  last_scan_completed_at: string | null;
  selected_interface: string | null;
  local_ip: string | null;
  network_cidr: string | null;
  gateway: string | null;
  scan_target_range: string | null;
  scan_target_count: number;
  arp_response_count: number;
  icmp_response_count: number;
  arp_discovery_count: number;
  requests_sent: number;
  responses_received: number;
  valid_observations: number;
  rejected_observations: number;
  dhcp_discovery_count?: number;
  rejection_reasons: Record<string, number>;
  unique_confirmed_devices: number;
  newly_discovered_devices: number;
  unresolved_targets: number;
  identity_conflicts: number;
  scan_duration_ms: number;
  passive_discovery_count?: number;
  dns_discovery_count?: number;
  mdns_discovery_count?: number;
  llmnr_discovery_count?: number;
  netbios_discovery_count?: number;
  neighbor_cache_discovery_count: number;
  per_interface_results: Record<string, Record<string, number>>;
  per_network_results: Record<string, Record<string, number>>;
  warnings: DiscoveryWarning[];
  last_scan_at: string | null;
  last_scan_error: string | null;
}

export interface ScanJobInfo {
  scan_id: string;
  status: "queued" | "running" | "completed" | "stopped" | "failed";
  ranges: string[];
  interface: string | null;
  mode: "same_l2" | "routed";
  total_targets: number;
  completed_targets: number;
  responses_received: number;
  valid_observations: number;
  started_at: string;
  finished_at: string | null;
  error: string | null;
}

export type ConnectionStatus = "connected" | "reconnecting" | "disconnected";

export interface CaptureStatus {
  paused: boolean;
  stream_id: string;
  total_packets: number;
  last_packet_id: number;
}

export type PacketStreamMessage =
  | { type: "packet"; packet: PacketInfo }
  | ({ type: "capture_status" } & CaptureStatus)
  | ({ type: "live_stats" } & LiveStats)
  | { type: "cleared"; stream_id: string; last_packet_id: number };

export type StreamAction = "pause" | "resume" | "clear";

const websocketProtocol = window.location.protocol === "https:" ? "wss:" : "ws:";
const websocketUrl =
  import.meta.env.VITE_WEBSOCKET_URL ??
  `${websocketProtocol}//${window.location.host}/ws/packets`;
const RECONNECT_DELAY_MS = 2000;

function isPacketInfo(value: unknown): value is PacketInfo {
  if (!value || typeof value !== "object") return false;
  const packet = value as Partial<PacketInfo>;
  return (
    typeof packet.id === "number" &&
    typeof packet.stream_id === "string" &&
    typeof packet.source_ip === "string" &&
    typeof packet.destination_ip === "string" &&
    typeof packet.protocol === "string" &&
    typeof packet.size === "number" &&
    typeof packet.timestamp === "string" &&
    typeof packet.direction === "string" &&
    Array.isArray(packet.layers) &&
    (packet.domain === undefined || packet.domain === null || typeof packet.domain === "string") &&
    (packet.dns_message_type === undefined ||
      packet.dns_message_type === null ||
      packet.dns_message_type === "query" ||
      packet.dns_message_type === "response") &&
    (packet.dns_query_type === undefined ||
      packet.dns_query_type === null ||
      typeof packet.dns_query_type === "number") &&
    (packet.dns_answers === undefined ||
      (Array.isArray(packet.dns_answers) &&
        packet.dns_answers.every((answer) => typeof answer === "string"))) &&
    (packet.tcp_flags === undefined ||
      packet.tcp_flags === null ||
      typeof packet.tcp_flags === "string") &&
    typeof packet.summary === "string"
  );
}

function isLiveStats(value: Record<string, unknown>): value is Record<string, number> {
  return (
    typeof value.download_bytes_per_second === "number" &&
    Number.isFinite(value.download_bytes_per_second) &&
    typeof value.upload_bytes_per_second === "number" &&
    Number.isFinite(value.upload_bytes_per_second) &&
    typeof value.packets_per_second === "number" &&
    Number.isFinite(value.packets_per_second) &&
    typeof value.sample_seconds === "number" &&
    Number.isFinite(value.sample_seconds)
  );
}

export function connectToPacketStream(
  onMessage: (message: PacketStreamMessage) => void,
  onStatusChange: (status: ConnectionStatus) => void,
): { send: (action: StreamAction) => boolean; close: () => void } {
  let socket: WebSocket | null = null;
  let reconnectTimer: number | undefined;
  let closed = false;

  const connect = () => {
    if (closed) return;
    onStatusChange("reconnecting");
    let activeSocket: WebSocket;
    try {
      activeSocket = new WebSocket(websocketUrl);
    } catch (error) {
      console.error("Could not open packet WebSocket.", error);
      reconnectTimer = window.setTimeout(connect, RECONNECT_DELAY_MS);
      return;
    }
    socket = activeSocket;

    activeSocket.addEventListener("open", () => {
      onStatusChange("connected");
    });

    activeSocket.addEventListener("message", (event: MessageEvent<string>) => {
      try {
        const message: unknown = JSON.parse(event.data);
        if (!message || typeof message !== "object") return;
        const data = message as Record<string, unknown>;

        if (data.type === "packet" && isPacketInfo(data.packet)) {
          onMessage({ type: "packet", packet: data.packet });
        } else if (
          data.type === "capture_status" &&
          typeof data.paused === "boolean" &&
          typeof data.stream_id === "string" &&
          typeof data.total_packets === "number" &&
          typeof data.last_packet_id === "number"
        ) {
          onMessage({
            type: "capture_status",
            paused: data.paused,
            stream_id: data.stream_id,
            total_packets: data.total_packets,
            last_packet_id: data.last_packet_id,
          });
        } else if (
          data.type === "cleared" &&
          typeof data.stream_id === "string" &&
          typeof data.last_packet_id === "number"
        ) {
          onMessage({
            type: "cleared",
            stream_id: data.stream_id,
            last_packet_id: data.last_packet_id,
          });
        } else if (data.type === "live_stats" && isLiveStats(data)) {
          onMessage({
            type: "live_stats",
            download_bytes_per_second: data.download_bytes_per_second,
            upload_bytes_per_second: data.upload_bytes_per_second,
            packets_per_second: data.packets_per_second,
            sample_seconds: data.sample_seconds,
          });
        }
      } catch (error) {
        console.error("Could not read packet data from the server.", error);
      }
    });

    activeSocket.addEventListener("close", () => {
      if (closed) return;
      onStatusChange("reconnecting");
      reconnectTimer = window.setTimeout(connect, RECONNECT_DELAY_MS);
    });

    activeSocket.addEventListener("error", () => activeSocket.close());
  };

  connect();

  return {
    send: (action) => {
      if (!socket || socket.readyState !== WebSocket.OPEN) return false;
      socket.send(JSON.stringify({ action }));
      return true;
    },
    close: () => {
      closed = true;
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer);
      socket?.close();
    },
  };
}
