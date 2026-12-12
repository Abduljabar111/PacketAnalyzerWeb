import type { ActiveConnection } from "../services/connections";
import { useLocale } from "../i18n";

interface ConnectionsProps {
  connections: ActiveConnection[];
}

export default function Connections({ connections }: ConnectionsProps) {
  const { t } = useLocale();
  return (
    <section className="panel-card overflow-hidden p-0">
      <div className="border-b border-slate-800 px-5 py-5 sm:px-6">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.18em] text-cyan-400">
              {t("recentTransportFlows")}
            </p>
            <h2 className="mt-1 text-lg font-semibold text-white">{t("activeConnections")}</h2>
          </div>
          <p className="text-xs text-slate-500">
            {connections.length.toLocaleString()} {t("activeExpire")}
          </p>
        </div>
        <p className="mt-3 max-w-3xl text-xs leading-5 text-slate-500">
          {t("flowDescription")}
        </p>
      </div>

      {connections.length === 0 ? (
        <p className="px-5 py-12 text-center text-sm text-slate-500">
          {t("noFlows")}
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="min-w-[760px] w-full text-left text-sm">
            <thead className="bg-slate-900/70 text-[0.68rem] uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-5 py-3 font-semibold">{t("protocol")}</th>
                <th className="px-5 py-3 font-semibold">{t("endpointA")}</th>
                <th className="px-5 py-3 font-semibold">{t("endpointB")}</th>
                <th className="px-5 py-3 text-right font-semibold">{t("packets")}</th>
                <th className="px-5 py-3 text-right font-semibold">{t("bytes")}</th>
                <th className="px-5 py-3 text-right font-semibold">{t("lastSeen")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {connections.map((connection) => (
                <tr
                  className="text-slate-300 hover:bg-slate-900/45"
                  key={`${connection.protocol}|${connection.endpointA}|${connection.endpointB}`}
                >
                  <td className="px-5 py-3">
                    <span className="rounded-md border border-cyan-900/70 bg-cyan-950/40 px-2 py-1 text-xs font-semibold text-cyan-200">
                      {connection.protocol}
                    </span>
                  </td>
                  <td className="px-5 py-3 font-mono text-xs">{connection.endpointA}</td>
                  <td className="px-5 py-3 font-mono text-xs">{connection.endpointB}</td>
                  <td className="px-5 py-3 text-right font-mono">
                    {connection.packetCount.toLocaleString()}
                  </td>
                  <td className="px-5 py-3 text-right font-mono">
                    {connection.bytes.toLocaleString()}
                  </td>
                  <td className="px-5 py-3 text-right text-xs text-slate-400">
                    {new Date(connection.lastSeen).toLocaleTimeString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
