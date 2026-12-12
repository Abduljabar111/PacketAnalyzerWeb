import type { CSSProperties } from "react";
import { useLocale } from "../i18n";

export interface MinuteBucket {
  label: string;
  count: number;
}

interface TrafficChartsProps {
  minuteBuckets: MinuteBucket[];
  protocolCounts: Record<string, number>;
}

const protocolColors: Record<string, string> = {
  TCP: "#22d3ee",
  UDP: "#818cf8",
  ICMP: "#34d399",
  OTHER: "#fbbf24",
};

export function TrafficCharts({ minuteBuckets, protocolCounts }: TrafficChartsProps) {
  const { t } = useLocale();
  const entries = Object.entries(protocolCounts).filter(([, count]) => count > 0);
  const total = entries.reduce((sum, [, count]) => sum + count, 0);
  let offset = 0;
  const gradient = total
    ? entries
        .map(([protocol, count]) => {
          const start = (offset / total) * 100;
          offset += count;
          return `${protocolColors[protocol] ?? "#94a3b8"} ${start}% ${(offset / total) * 100}%`;
        })
        .join(", ")
    : "#334155 0% 100%";
  const maxCount = Math.max(1, ...minuteBuckets.map((bucket) => bucket.count));

  return (
    <section className="grid gap-4 lg:grid-cols-2" aria-label={t("protocolDistribution")}>
      <article className="panel-card">
        <div className="mb-5">
          <h2 className="text-sm font-semibold text-white">{t("packetsPerMinute")}</h2>
          <p className="mt-1 text-xs text-slate-500">{t("recentTenMinutes")}</p>
        </div>
        <svg className="h-48 w-full" viewBox="0 0 600 200" role="img" aria-label={t("packetsPerMinute")}>
          {[0, 1, 2, 3].map((line) => {
            const y = 20 + line * 48;
            return <line key={line} x1="30" x2="590" y1={y} y2={y} stroke="#1e293b" strokeDasharray="4 5" />;
          })}
          {minuteBuckets.map((bucket, index) => {
            const height = (bucket.count / maxCount) * 128;
            const x = 42 + index * 55;
            return (
              <g key={`${bucket.label}-${index}`}>
                <rect
                  x={x}
                  y={166 - height}
                  width="30"
                  height={Math.max(height, 2)}
                  rx="5"
                  fill="#22d3ee"
                  opacity={bucket.count ? "0.85" : "0.2"}
                />
                <text x={x + 15} y="188" textAnchor="middle" fill="#64748b" fontSize="10">
                  {bucket.label}
                </text>
              </g>
            );
          })}
        </svg>
      </article>

      <article className="panel-card">
        <div className="mb-5">
          <h2 className="text-sm font-semibold text-white">{t("protocolDistribution")}</h2>
          <p className="mt-1 text-xs text-slate-500">
            {t("retainedPacketCount").replace("{count}", total.toLocaleString())}
          </p>
        </div>
        <div className="flex min-h-48 flex-wrap items-center justify-center gap-8">
          <div
            className="protocol-donut"
            style={{ background: `conic-gradient(${gradient})` } as CSSProperties}
            role="img"
            aria-label={`${t("protocolDistribution")} · ${total} ${t("packets").toLowerCase()}`}
          >
            <div className="protocol-donut-center">
              <span className="text-2xl font-semibold text-white">{total.toLocaleString()}</span>
              <span className="mt-1 text-[10px] uppercase tracking-wider text-slate-500">{t("packets")}</span>
            </div>
          </div>
          <ul className="space-y-3">
            {Object.entries(protocolColors).map(([protocol, color]) => (
              <li className="flex items-center gap-2 text-sm" key={protocol}>
                <span className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: color }} />
                <span className="w-12 text-slate-300">{protocol === "OTHER" ? t("other") : protocol}</span>
                <span className="font-mono text-slate-500">{(protocolCounts[protocol] ?? 0).toLocaleString()}</span>
              </li>
            ))}
          </ul>
        </div>
      </article>
    </section>
  );
}
