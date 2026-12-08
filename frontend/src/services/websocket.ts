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
  summary: string;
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
  | { type: "cleared"; stream_id: string; last_packet_id: number };

export type StreamAction = "pause" | "resume" | "clear";

const websocketProtocol = window.location.protocol === "https:" ? "wss:" : "ws:";
const websocketUrl =
  import.meta.env.VITE_WEBSOCKET_URL ??
  `${websocketProtocol}//${window.location.hostname}:8000/ws/packets`;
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
    typeof packet.summary === "string"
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
