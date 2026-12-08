import type { PacketInfo } from "../services/websocket";

interface PacketTableProps {
  packets: PacketInfo[];
  loading: boolean;
  onAnalyze: (packet: PacketInfo) => void;
  onDetails: (packet: PacketInfo) => void;
}

export function PacketTable({ packets, loading, onAnalyze, onDetails }: PacketTableProps) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[920px] text-left text-sm">
        <thead className="bg-slate-950/60 text-xs uppercase tracking-wider text-slate-400">
          <tr>
            <th className="px-5 py-4 font-medium">Source IP</th>
            <th className="px-5 py-4 font-medium">Destination IP</th>
            <th className="px-5 py-4 font-medium">Protocol</th>
            <th className="px-5 py-4 font-medium">Size</th>
            <th className="px-5 py-4 font-medium">Timestamp</th>
            <th className="px-5 py-4 font-medium">Actions</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800">
          {packets.length === 0 ? (
            <tr>
              <td className="px-5 py-14 text-center" colSpan={6}>
                {loading ? (
                  <span className="inline-flex items-center gap-3 text-slate-400">
                    <span className="loading-spinner" />
                    Waiting for captured packets...
                  </span>
                ) : (
                  <span className="text-slate-500">
                    No packets to display. Resume capture or wait for network traffic.
                  </span>
                )}
              </td>
            </tr>
          ) : (
            packets.map((packet) => (
              <tr
                className="transition-colors hover:bg-slate-800/40"
                key={`${packet.stream_id}-${packet.id}`}
              >
                <td className="whitespace-nowrap px-5 py-4 font-mono text-slate-200">
                  {packet.source_ip}
                </td>
                <td className="whitespace-nowrap px-5 py-4 font-mono text-slate-200">
                  {packet.destination_ip}
                </td>
                <td className="px-5 py-4">
                  <span className="rounded-md bg-sky-400/10 px-2.5 py-1 text-xs font-medium text-sky-300">
                    {packet.protocol}
                  </span>
                </td>
                <td className="whitespace-nowrap px-5 py-4 text-slate-300">{packet.size.toLocaleString()} B</td>
                <td className="whitespace-nowrap px-5 py-4 text-slate-400">
                  {new Date(packet.timestamp).toLocaleTimeString()}
                </td>
                <td className="whitespace-nowrap px-5 py-3">
                  <div className="flex gap-2">
                    <button className="action-button" onClick={() => onAnalyze(packet)} type="button">
                      Analyze
                    </button>
                    <button className="action-button action-button-muted" onClick={() => onDetails(packet)} type="button">
                      Details
                    </button>
                  </div>
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}
