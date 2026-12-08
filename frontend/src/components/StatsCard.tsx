import type { ConnectionStatus } from "../services/websocket";

interface StatsCardProps {
  totalPackets: number;
  tcpCount: number;
  udpCount: number;
  icmpCount: number;
  activeSourceIps: number;
  connectionStatus: ConnectionStatus;
}

const statusLabels: Record<ConnectionStatus, string> = {
  connected: "Connected",
  reconnecting: "Reconnecting",
  disconnected: "Disconnected",
};

export function StatsCard({
  totalPackets,
  tcpCount,
  udpCount,
  icmpCount,
  activeSourceIps,
  connectionStatus,
}: StatsCardProps) {
  const stats = [
    { label: "Total packets", value: totalPackets },
    { label: "TCP", value: tcpCount },
    { label: "UDP", value: udpCount },
    { label: "ICMP", value: icmpCount },
    { label: "Active source IPs", value: activeSourceIps },
  ];

  return (
    <section aria-label="Packet statistics">
      <div className="mb-4 flex justify-end">
        <span className={`status-pill status-${connectionStatus}`}>
          <span className="status-dot" />
          {statusLabels[connectionStatus]}
        </span>
      </div>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {stats.map((stat, index) => (
          <article className="stat-card" key={stat.label}>
            <p className="text-sm text-slate-400">{stat.label}</p>
            <p className={`mt-3 text-3xl font-semibold tracking-tight ${index === 0 ? "text-cyan-300" : "text-white"}`}>
              {stat.value.toLocaleString()}
            </p>
            <p className="mt-2 text-xs text-slate-500">
              {index === 0 ? "Since last clear" : "In latest 500 packets"}
            </p>
          </article>
        ))}
      </div>
    </section>
  );
}
