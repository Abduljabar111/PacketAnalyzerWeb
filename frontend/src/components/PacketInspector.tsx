import type { PacketInfo } from "../services/websocket";

interface PacketInspectorProps {
  packet: PacketInfo;
  mode: "analyze" | "details";
  onClose: () => void;
}

const protocolExplanations: Record<string, string> = {
  TCP: "reliable, connection-oriented communication with ordered delivery.",
  UDP: "connectionless communication with low overhead and no delivery guarantee.",
  ICMP: "network diagnostics and control messaging, such as reachability checks.",
  OTHER: "network communication using a protocol not classified as TCP, UDP, or ICMP.",
};

function Field({ label, value }: { label: string; value: string | number | null }) {
  return (
    <div className="inspector-field">
      <dt>{label}</dt>
      <dd>{value ?? "Not available"}</dd>
    </div>
  );
}

export function PacketInspector({ packet, mode, onClose }: PacketInspectorProps) {
  const analyzed = mode === "analyze";
  const explanation = `This ${packet.protocol} packet was sent from ${packet.source_ip} to ${packet.destination_ip} and is commonly used for ${protocolExplanations[packet.protocol] ?? protocolExplanations.OTHER}`;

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
              Packet {packet.id.toString().padStart(6, "0")}
            </p>
            <h2 id="inspector-title" className="mt-2 text-xl font-semibold text-white">
              {analyzed ? "Packet analysis" : "Packet details"}
            </h2>
          </div>
          <button aria-label="Close packet details" className="close-button" onClick={onClose} type="button">
            ×
          </button>
        </div>

        <div className="space-y-6 overflow-y-auto px-6 py-6">
          {analyzed && (
            <section>
              <h3 className="section-label">Basic explanation</h3>
              <p className="mt-3 rounded-xl border border-cyan-900/60 bg-cyan-950/30 p-4 text-sm leading-6 text-cyan-100">
                {explanation}
              </p>
            </section>
          )}

          <section>
            <h3 className="section-label">Packet overview</h3>
            <dl className="mt-3 grid grid-cols-2 gap-3">
              <Field label="Source IP" value={packet.source_ip} />
              <Field label="Destination IP" value={packet.destination_ip} />
              <Field label="Protocol" value={packet.protocol} />
              <Field label="Packet size" value={`${packet.size.toLocaleString()} bytes`} />
              <Field label="Timestamp" value={new Date(packet.timestamp).toLocaleString()} />
              <Field label="Traffic direction" value={packet.direction} />
            </dl>
          </section>

          {!analyzed && (
            <>
              <section>
                <h3 className="section-label">Layer information</h3>
                <div className="mt-3 flex flex-wrap gap-2">
                  {packet.layers.map((layer, index) => (
                    <span className="layer-chip" key={`${layer}-${index}`}>{layer}</span>
                  ))}
                </div>
              </section>
              <section>
                <h3 className="section-label">Transport and link metadata</h3>
                <dl className="mt-3 grid grid-cols-2 gap-3">
                  <Field label="Source port" value={packet.source_port} />
                  <Field label="Destination port" value={packet.destination_port} />
                  <Field label="Source MAC" value={packet.source_mac} />
                  <Field label="Destination MAC" value={packet.destination_mac} />
                </dl>
              </section>
              <section>
                <h3 className="section-label">Full packet summary</h3>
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
