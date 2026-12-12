import type { PacketInfo } from "./websocket";

export interface ActiveConnection {
  protocol: "TCP" | "UDP";
  endpointA: string;
  endpointB: string;
  packetCount: number;
  bytes: number;
  lastSeen: string;
  lastSeenMs: number;
  tcpFlags: string | null;
}

function formatEndpoint(address: string, port: number | null): string {
  if (port === null) return address;
  return address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`;
}

export function deriveActiveConnections(
  packets: PacketInfo[],
  now: number,
  idleTimeoutMs = 60_000,
): ActiveConnection[] {
  const flows = new Map<string, ActiveConnection>();

  for (const packet of packets) {
    if (packet.protocol !== "TCP" && packet.protocol !== "UDP") continue;
    const timestamp = new Date(packet.timestamp).getTime();
    if (!Number.isFinite(timestamp) || now - timestamp > idleTimeoutMs) {
      continue;
    }

    const endpoints = [
      formatEndpoint(packet.source_ip, packet.source_port),
      formatEndpoint(packet.destination_ip, packet.destination_port),
    ].sort((left, right) => left.localeCompare(right));
    const key = `${packet.protocol}|${endpoints[0]}|${endpoints[1]}`;
    const flow = flows.get(key);
    if (flow) {
      flow.packetCount += 1;
      flow.bytes += packet.size;
      if (timestamp >= flow.lastSeenMs) {
        flow.lastSeen = packet.timestamp;
        flow.lastSeenMs = timestamp;
        flow.tcpFlags = packet.tcp_flags ?? null;
      }
    } else {
      flows.set(key, {
        protocol: packet.protocol,
        endpointA: endpoints[0],
        endpointB: endpoints[1],
        packetCount: 1,
        bytes: packet.size,
        lastSeen: packet.timestamp,
        lastSeenMs: timestamp,
        tcpFlags: packet.tcp_flags ?? null,
      });
    }
  }

  return [...flows.values()]
    .filter((flow) => flow.protocol !== "TCP" || !/[FR]/.test(flow.tcpFlags ?? ""))
    .sort((left, right) => right.lastSeenMs - left.lastSeenMs);
}


export class ActiveConnectionStore {
  private flows = new Map<string, ActiveConnection>();
  private readonly limit = 4096;
  private readonly timeout = 60_000;

  clear() {
    this.flows.clear();
  }

  observe(packet: PacketInfo) {
    if (packet.protocol !== "TCP" && packet.protocol !== "UDP") return;

    const timestamp = new Date(packet.timestamp).getTime();
    if (!Number.isFinite(timestamp)) return;

    const endpoints = [
      formatEndpoint(packet.source_ip, packet.source_port),
      formatEndpoint(packet.destination_ip, packet.destination_port),
    ].sort((a, b) => a.localeCompare(b));

    const key = `${packet.protocol}|${endpoints[0]}|${endpoints[1]}`;
    const existing = this.flows.get(key);

    if (existing && timestamp < existing.lastSeenMs) return;

    if (packet.protocol === "TCP" && /[FR]/.test(packet.tcp_flags ?? "")) {
      this.flows.delete(key);
      return;
    }

    const previous = existing && timestamp - existing.lastSeenMs <= this.timeout
      ? existing : undefined;

    this.flows.delete(key);
    this.flows.set(key, {
      protocol: packet.protocol,
      endpointA: endpoints[0],
      endpointB: endpoints[1],
      packetCount: (previous?.packetCount ?? 0) + 1,
      bytes: (previous?.bytes ?? 0) + packet.size,
      lastSeen: packet.timestamp,
      lastSeenMs: timestamp,
      tcpFlags: packet.tcp_flags ?? null,
    });

    while (this.flows.size > this.limit) {
      const oldest = this.flows.keys().next().value;
      if (oldest === undefined) break;
      this.flows.delete(oldest);
    }
  }

  snapshot(now: number): ActiveConnection[] {
    for (const [key, flow] of this.flows) {
      if (now - flow.lastSeenMs > this.timeout) {
        this.flows.delete(key);
      }
    }

    return [...this.flows.values()]
      .sort((a, b) => b.lastSeenMs - a.lastSeenMs);
  }
}
