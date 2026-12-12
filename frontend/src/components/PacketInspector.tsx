import type { PacketInfo } from "../services/websocket";
import { useLocale, type TranslationKey } from "../i18n";

interface PacketInspectorProps {
  packet: PacketInfo;
  mode: "analyze" | "details";
  onClose: () => void;
}

function Field({
  label,
  value,
  unavailable,
}: {
  label: string;
  value: string | number | null;
  unavailable: string;
}) {
  return (
    <div className="inspector-field">
      <dt>{label}</dt>
      <dd>{value ?? unavailable}</dd>
    </div>
  );
}

export function PacketInspector({ packet, mode, onClose }: PacketInspectorProps) {
  const { t } = useLocale();
  const analyzed = mode === "analyze";
  const explanationKey: TranslationKey = packet.protocol === "TCP"
    ? "explanationTcp"
    : packet.protocol === "UDP"
      ? "explanationUdp"
      : packet.protocol === "ICMP"
        ? "explanationIcmp"
        : "explanationOther";
  const explanation = t(explanationKey)
    .replace("{source}", packet.source_ip)
    .replace("{destination}", packet.destination_ip)
    .replace("{protocol}", packet.protocol);
  const directions: Record<string, TranslationKey> = {
    Local: "directionLocal",
    Outbound: "directionOutbound",
    Inbound: "directionInbound",
    External: "directionExternal",
  };
  const direction = directions[packet.direction] ? t(directions[packet.direction]) : packet.direction;

  return (
    <div className="inspector-backdrop" onMouseDown={(event) => {
      if (event.target === event.currentTarget) onClose();
    }}>
      <aside
        className="inspector-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="inspector-title"
      >
        <div className="flex items-start justify-between border-b border-slate-800 px-6 py-5">
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.18em] text-cyan-400">
              {t("packetLabel")} {packet.id.toString().padStart(6, "0")}
            </p>
            <h2 id="inspector-title" className="mt-2 text-xl font-semibold text-white">
              {analyzed ? t("packetAnalysis") : t("packetDetails")}
            </h2>
          </div>
          <button aria-label={t("closeDetails")} className="close-button" onClick={onClose} type="button">
            ×
          </button>
        </div>

        <div className="space-y-6 overflow-y-auto px-6 py-6">
          {analyzed && (
            <section>
              <h3 className="section-label">{t("basicExplanation")}</h3>
              <p className="mt-3 rounded-xl border border-cyan-900/60 bg-cyan-950/30 p-4 text-sm leading-6 text-cyan-100">
                {explanation}
              </p>
            </section>
          )}

          <section>
            <h3 className="section-label">{t("packetOverview")}</h3>
            <dl className="mt-3 grid grid-cols-2 gap-3">
              <Field label={t("sourceIp")} value={packet.source_ip} unavailable={t("notAvailable")} />
              <Field label={t("destinationIp")} value={packet.destination_ip} unavailable={t("notAvailable")} />
              <Field label={t("protocol")} value={packet.protocol} unavailable={t("notAvailable")} />
              <Field label={t("packetSize")} value={`${packet.size.toLocaleString()} ${t("bytes").toLowerCase()}`} unavailable={t("notAvailable")} />
              <Field label={t("timestamp")} value={new Date(packet.timestamp).toLocaleString()} unavailable={t("notAvailable")} />
              <Field label={t("trafficDirection")} value={direction} unavailable={t("notAvailable")} />
            </dl>
          </section>

          {!analyzed && (
            <>
              <section>
                <h3 className="section-label">{t("layerInformation")}</h3>
                <div className="mt-3 flex flex-wrap gap-2">
                  {packet.layers.map((layer, index) => (
                    <span className="layer-chip" key={`${layer}-${index}`}>{layer}</span>
                  ))}
                </div>
              </section>
              <section>
                <h3 className="section-label">{t("transportMetadata")}</h3>
                <dl className="mt-3 grid grid-cols-2 gap-3">
                  <Field label={t("sourcePort")} value={packet.source_port} unavailable={t("notAvailable")} />
                  <Field label={t("destinationPort")} value={packet.destination_port} unavailable={t("notAvailable")} />
                  <Field label={t("sourceMac")} value={packet.source_mac} unavailable={t("notAvailable")} />
                  <Field label={t("destinationMac")} value={packet.destination_mac} unavailable={t("notAvailable")} />
                </dl>
              </section>
              <section>
                <h3 className="section-label">{t("fullPacketSummary")}</h3>
                <pre className="mt-3 overflow-x-auto rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs leading-5 text-slate-300">
                  {packet.summary}
                </pre>
              </section>
            </>
          )}
        </div>
      </aside>
    </div>
  );
}
