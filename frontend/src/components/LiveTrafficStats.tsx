import type { LiveStats } from "../services/websocket";
import { useLocale } from "../i18n";

interface LiveTrafficStatsProps {
  stats: LiveStats;
}

function formatByteRate(bytesPerSecond: number): string {
  if (bytesPerSecond >= 1_000_000) {
    return `${(bytesPerSecond / 1_000_000).toFixed(2)} MB/s`;
  }
  if (bytesPerSecond >= 1_000) {
    return `${(bytesPerSecond / 1_000).toFixed(1)} KB/s`;
  }
  return `${Math.round(bytesPerSecond).toLocaleString()} B/s`;
}

export function LiveTrafficStats({ stats }: LiveTrafficStatsProps) {
  const { t } = useLocale();
  const cards = [
    { label: t("downloadRate"), value: formatByteRate(stats.download_bytes_per_second) },
    { label: t("uploadRate"), value: formatByteRate(stats.upload_bytes_per_second) },
    { label: t("packetsPerSecond"), value: stats.packets_per_second.toFixed(1) },
  ];

  return (
    <section className="grid gap-3 sm:grid-cols-3" aria-label={t("liveBandwidth")}>
      {cards.map((card, index) => (
        <article className="stat-card" key={card.label}>
          <p className="text-sm text-slate-400">{card.label}</p>
          <p className={`mt-3 truncate text-2xl font-semibold tracking-tight ${index < 2 ? "text-cyan-300" : "text-white"}`}>
            <bdi dir="ltr">{card.value}{index === 2 ? <span className="ml-1 text-sm font-medium text-slate-500"> pkt/s</span> : null}</bdi>

          </p>
          <p className="mt-2 text-xs text-slate-500">
            {t("rollingAverage")}
          </p>
        </article>
      ))}
    </section>
  );
}
