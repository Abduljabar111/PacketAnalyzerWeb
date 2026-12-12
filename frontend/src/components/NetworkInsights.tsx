import type { DeviceInfo } from "../services/websocket";
import { useLocale } from "../i18n";

export interface TopTalker {
  ip: string;
  packetCount: number;
  percentage: number;
}

export interface RecentDomain {
  domain: string;
  queryCount: number;
  responseCount: number;
  queryTypes: string[];
  answerIps: string[];
  lastSeen: string;
}

interface NetworkInsightsProps {
  devices: DeviceInfo[];
  topTalkers: TopTalker[];
  recentDomains: RecentDomain[];
}

export function NetworkInsights({
  topTalkers,
  recentDomains,
}: NetworkInsightsProps) {
  const { t, language } = useLocale();
  const normalizedDomain = (entry: RecentDomain) =>
    entry.domain.replace(/\.+$/, "").toLowerCase();

  const isReverseDns = (entry: RecentDomain) => {
    const domain = normalizedDomain(entry);
    return (
      domain.endsWith(".in-addr.arpa") ||
      domain.endsWith(".ip6.arpa")
    );
  };

  const isServiceDiscovery = (entry: RecentDomain) =>
    !isReverseDns(entry) &&
    /(?:^|\.)_[^.]+\._(?:tcp|udp)(?:\.|$)/i.test(
      normalizedDomain(entry)
    );

  const isOtherPtr = (entry: RecentDomain) =>
    !isReverseDns(entry) &&
    !isServiceDiscovery(entry) &&
    entry.queryTypes.some(
      (type) => type.toUpperCase() === "PTR"
    );

  const domainGroups = [
    {
      label: language === "ar"
        ? "\u0627\u0644\u0646\u0637\u0627\u0642\u0627\u062a"
        : "Domains",
      entries: recentDomains.filter(
        (entry) =>
          !isReverseDns(entry) &&
          !isServiceDiscovery(entry) &&
          !isOtherPtr(entry)
      ),
    },
    {
      label: language === "ar"
        ? "\u0627\u0644\u0627\u0633\u062a\u0639\u0644\u0627\u0645\u0627\u062a \u0627\u0644\u0639\u0643\u0633\u064a\u0629 (PTR)"
        : "Reverse DNS (PTR)",
      entries: recentDomains.filter(isReverseDns),
    },
    {
      label: language === "ar"
        ? "\u0627\u0643\u062a\u0634\u0627\u0641 \u0627\u0644\u062e\u062f\u0645\u0627\u062a (DNS-SD)"
        : "Service Discovery (DNS-SD)",
      entries: recentDomains.filter(isServiceDiscovery),
    },
    {
      label: language === "ar"
        ? "\u0633\u062c\u0644\u0627\u062a PTR \u0627\u0644\u0623\u062e\u0631\u0649"
        : "Other PTR Records",
      entries: recentDomains.filter(isOtherPtr),
    },
  ];
  return (
    <div className="space-y-4">


      <section className="grid gap-4 lg:grid-cols-2">
        <article className="panel-card">
          <div className="mb-4">
            <h2 className="text-sm font-semibold text-white">{t("topNetworkDevices")}</h2>
            <p className="mt-1 text-xs text-slate-500">{t("sourceCounts")}</p>
          </div>
          {topTalkers.length === 0 ? (
            <p className="py-6 text-center text-sm text-slate-500">{t("waitingForActivity")}</p>
          ) : (
            <div className="space-y-3">
              {topTalkers.map((talker) => (
                <div className="grid grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-3 text-sm" key={talker.ip}>
                  <span className="break-all font-mono text-cyan-200" title={talker.ip}><bdi dir="ltr">{talker.ip}</bdi></span>
                  <span className="font-mono text-slate-300">{talker.packetCount.toLocaleString()}</span>
                  <span className="w-14 text-right text-xs text-slate-500">{talker.percentage.toFixed(1)}%</span>
                </div>
              ))}
            </div>
          )}
        </article>

        <article className="panel-card">
          <div className="mb-4">
            <h2 className="text-sm font-semibold text-white">{t("recentDomains")}</h2>
            <p className="mt-1 text-xs text-slate-500">{t("dnsActivityDescription")}</p>
          </div>
          {recentDomains.length === 0 ? (
            <p className="py-6 text-center text-sm text-slate-500">{t("noDnsQueries")}</p>
          ) : (
            <div className="space-y-3">
              {domainGroups.filter((group) => group.entries.length > 0).map((group) => (
                <div className="space-y-3" key={group.label}>
                  <h3 className="border-b border-slate-800 pb-2 text-xs font-semibold text-slate-400">
                    {group.label}
                  </h3>
                  {group.entries.map((entry) => (
                <div className="grid grid-cols-[minmax(0,1fr)_auto] items-start gap-3 text-sm" key={entry.domain}>
                  <div className="min-w-0">
                    <span className="block truncate font-mono text-cyan-200"><bdi dir="ltr">{entry.domain}</bdi></span>
                    <span className="mt-1 block truncate text-[0.68rem] text-slate-500">
                      {entry.answerIps.length > 0
                        ? `${t("answers")}: ${entry.answerIps.slice(0, 3).join(", ")}${entry.answerIps.length > 3 ? ` +${entry.answerIps.length - 3}` : ""}`
                        : t("noAddressAnswers")}
                    </span>
                  </div>
                  <span className="text-right text-xs text-slate-500">
                    {entry.queryTypes.length > 0 ? `${entry.queryTypes.join("/")} · ` : ""}
                    {entry.queryCount}Q / {entry.responseCount}R
                    <span className="mt-1 block">{new Date(entry.lastSeen).toLocaleTimeString()}</span>
                  </span>
                </div>
                  ))}
                </div>
              ))}
            </div>
          )}
        </article>
      </section>
    </div>
  );
}
