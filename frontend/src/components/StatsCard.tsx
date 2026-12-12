import type { ConnectionStatus } from "../services/websocket";
import { useLocale, type TranslationKey } from "../i18n";

interface StatsCardProps {
  totalPackets: number;
  tcpCount: number;
  udpCount: number;
  icmpCount: number;
  activeSourceIps: number;
  connectionStatus: ConnectionStatus;
}

const statusLabels: Record<ConnectionStatus, TranslationKey> = {
  connected: "connected",
  reconnecting: "reconnecting",
  disconnected: "disconnected",
};

export function StatsCard({
  totalPackets,
  tcpCount,
  udpCount,
  icmpCount,
  activeSourceIps,
  connectionStatus,
}: StatsCardProps) {
  const { t } = useLocale();
  const stats: { label: TranslationKey; value: number }[] = [
    { label: "totalPackets", value: totalPackets },
    { label: "tcp", value: tcpCount },
    { label: "udp", value: udpCount },
    { label: "icmp", value: icmpCount },
    { label: "activeSourceIps", value: activeSourceIps },
  ];

  return (
    <section aria-label={t("packetStatistics")}>
      <div className="mb-4 flex justify-end">
        <span className={`status-pill status-${connectionStatus}`}>
          <span className="status-dot" />
          {t(statusLabels[connectionStatus])}
        </span>
      </div>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {stats.map((stat, index) => (
          <article className="stat-card" key={stat.label}>
            <p className="text-sm text-slate-400">{t(stat.label)}</p>
            <p className={`mt-3 text-3xl font-semibold tracking-tight ${index === 0 ? "text-cyan-300" : "text-white"}`}>
              {stat.value.toLocaleString()}
            </p>
            <p className="mt-2 text-xs text-slate-500">
              {t(index === 0 ? "sinceLastClear" : "latestPackets")}
            </p>
          </article>
        ))}
      </div>
    </section>
  );
}
