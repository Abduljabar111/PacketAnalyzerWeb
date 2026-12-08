import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { PacketInspector } from "../components/PacketInspector";
import { PacketTable } from "../components/PacketTable";
import { StatsCard } from "../components/StatsCard";
import { TrafficCharts } from "../components/TrafficCharts";
import {
  connectToPacketStream,
  type ConnectionStatus,
  type PacketInfo,
  type PacketStreamMessage,
  type StreamAction,
} from "../services/websocket";

const filters = ["All", "TCP", "UDP", "ICMP"] as const;
type PacketFilter = (typeof filters)[number];
const MAX_PACKETS = 500;

interface InspectorState {
  packet: PacketInfo;
  mode: "analyze" | "details";
}

export default function Dashboard() {
  const [packets, setPackets] = useState<PacketInfo[]>([]);
  const [totalPackets, setTotalPackets] = useState(0);
  const [filter, setFilter] = useState<PacketFilter>("All");
  const [connectionStatus, setConnectionStatus] = useState<ConnectionStatus>("disconnected");
  const [capturePaused, setCapturePaused] = useState(false);
  const [inspector, setInspector] = useState<InspectorState | null>(null);
  const [clock, setClock] = useState(Date.now());
  const packetList = useRef<PacketInfo[]>([]);
  const packetKeys = useRef(new Set<string>());
  const streamRef = useRef({ streamId: "", lastPacketId: 0 });
  const clearCutoff = useRef<{ streamId: string; packetId: number } | null>(null);
  const pendingClear = useRef(false);
  const connection = useRef<ReturnType<typeof connectToPacketStream> | null>(null);

  const applyClear = useCallback((streamId?: string, packetId?: number) => {
    packetList.current = [];
    packetKeys.current.clear();
    setPackets([]);
    setTotalPackets(0);
    if (streamId) {
      clearCutoff.current = { streamId, packetId: packetId ?? 0 };
    } else if (streamRef.current.streamId) {
      clearCutoff.current = {
        streamId: streamRef.current.streamId,
        packetId: streamRef.current.lastPacketId,
      };
    }
  }, []);

  const handleMessage = useCallback((message: PacketStreamMessage) => {
    if (message.type === "capture_status") {
      if (streamRef.current.streamId && streamRef.current.streamId !== message.stream_id) {
        clearCutoff.current = null;
      }
      streamRef.current = {
        streamId: message.stream_id,
        lastPacketId: Math.max(
          streamRef.current.streamId === message.stream_id ? streamRef.current.lastPacketId : 0,
          message.last_packet_id,
        ),
      };
      setCapturePaused(message.paused);
      if (!pendingClear.current) {
        setTotalPackets((count) => Math.max(count, message.total_packets));
      }
      return;
    }

    if (message.type === "cleared") {
      pendingClear.current = false;
      streamRef.current = {
        streamId: message.stream_id,
        lastPacketId: Math.max(streamRef.current.lastPacketId, message.last_packet_id),
      };
      applyClear(message.stream_id, message.last_packet_id);
      return;
    }

    const packet = message.packet;
    if (pendingClear.current) return;
    const cutoff = clearCutoff.current;
    if (cutoff?.streamId === packet.stream_id && packet.id <= cutoff.packetId) return;

    const key = `${packet.stream_id}:${packet.id}`;
    if (packetKeys.current.has(key)) return;
    packetKeys.current.add(key);

    const currentStream = streamRef.current;
    if (currentStream.streamId !== packet.stream_id) {
      streamRef.current = { streamId: packet.stream_id, lastPacketId: 0 };
    }
    const previousId = streamRef.current.lastPacketId;
    if (packet.id > previousId) {
      streamRef.current.lastPacketId = packet.id;
      setTotalPackets((count) => count + Math.max(1, packet.id - previousId));
    }

    const nextPackets = [packet, ...packetList.current].slice(0, MAX_PACKETS);
    if (packetList.current.length === MAX_PACKETS) {
      const dropped = packetList.current[MAX_PACKETS - 1];
      packetKeys.current.delete(`${dropped.stream_id}:${dropped.id}`);
    }
    packetList.current = nextPackets;
    setPackets(nextPackets);
  }, [applyClear]);

  useEffect(() => {
    connection.current = connectToPacketStream(handleMessage, (status) => {
      setConnectionStatus(status);
      if (status === "connected" && pendingClear.current) {
        connection.current?.send("clear");
      }
    });
    const clockTimer = window.setInterval(() => setClock(Date.now()), 10_000);
    return () => {
      window.clearInterval(clockTimer);
      connection.current?.close();
      connection.current = null;
    };
  }, [handleMessage]);

  const visiblePackets = useMemo(
    () =>
      filter === "All"
        ? packets
        : packets.filter((packet) => packet.protocol === filter),
    [filter, packets],
  );

  const protocolCounts = useMemo(() => {
    const counts: Record<string, number> = { TCP: 0, UDP: 0, ICMP: 0, OTHER: 0 };
    for (const packet of packets) counts[packet.protocol] = (counts[packet.protocol] ?? 0) + 1;
    return counts;
  }, [packets]);

  const activeSourceIps = useMemo(
    () => new Set(packets.map((packet) => packet.source_ip)).size,
    [packets],
  );

  const minuteBuckets = useMemo(() => {
    const currentMinute = Math.floor(clock / 60_000) * 60_000;
    return Array.from({ length: 10 }, (_, index) => {
      const start = currentMinute - (9 - index) * 60_000;
      const end = start + 60_000;
      const count = packets.filter((packet) => {
        const timestamp = new Date(packet.timestamp).getTime();
        return timestamp >= start && timestamp < end;
      }).length;
      return {
        label: new Date(start).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        count,
      };
    });
  }, [clock, packets]);

  const sendAction = (action: StreamAction) => {
    if (!connection.current?.send(action) && action === "clear") {
      pendingClear.current = true;
    }
  };

  const clearPackets = () => {
    applyClear();
    pendingClear.current = true;
    sendAction("clear");
  };

  const exportPackets = () => {
    const blob = new Blob([JSON.stringify(visiblePackets, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `packets-${new Date().toISOString().replace(/[:.]/g, "-")}.json`;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <main className="min-h-screen bg-slate-950 px-4 py-7 text-slate-100 sm:px-7 lg:px-10">
      <div className="mx-auto max-w-[1500px]">
        <header className="mb-7 flex flex-col gap-5 border-b border-slate-800 pb-6 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.24em] text-cyan-400">
              Network operations · Live telemetry
            </p>
            <h1 className="mt-2 text-3xl font-semibold tracking-tight text-white sm:text-4xl">
              Packet<span className="text-cyan-400">Analyzer</span>
            </h1>
            <p className="mt-2 max-w-2xl text-sm text-slate-400">
              Inspect packet metadata captured on an authorized network interface.
            </p>
          </div>
          <div className="toolbar">
            <button className="toolbar-button toolbar-danger" onClick={clearPackets} type="button">
              Clear Packets
            </button>
            {capturePaused ? (
              <button
                className="toolbar-button toolbar-primary"
                disabled={connectionStatus !== "connected"}
                onClick={() => sendAction("resume")}
                type="button"
              >
                Resume Capture
              </button>
            ) : (
              <button
                className="toolbar-button"
                disabled={connectionStatus !== "connected"}
                onClick={() => sendAction("pause")}
                type="button"
              >
                Pause Capture
              </button>
            )}
            <button
              className="toolbar-button"
              disabled={visiblePackets.length === 0}
              onClick={exportPackets}
              type="button"
            >
              Export JSON
            </button>
          </div>
        </header>

        <div className="space-y-5">
          <StatsCard
            totalPackets={totalPackets}
            tcpCount={protocolCounts.TCP}
            udpCount={protocolCounts.UDP}
            icmpCount={protocolCounts.ICMP}
            activeSourceIps={activeSourceIps}
            connectionStatus={connectionStatus}
          />

          <TrafficCharts minuteBuckets={minuteBuckets} protocolCounts={protocolCounts} />

          <section className="panel-card overflow-hidden p-0">
            <div className="flex flex-col gap-4 border-b border-slate-800 px-5 py-5 sm:flex-row sm:items-center sm:justify-between sm:px-6">
              <div>
                <h2 className="text-lg font-semibold text-white">Recent packets</h2>
                <p className="mt-1 text-xs text-slate-500">
                  Retaining the latest {MAX_PACKETS} packets · {visiblePackets.length} shown
                </p>
              </div>
              <div className="flex flex-wrap gap-2" aria-label="Filter packets">
                {filters.map((option) => (
                  <button
                    aria-pressed={filter === option}
                    className={`filter-button ${filter === option ? "filter-button-active" : ""}`}
                    key={option}
                    onClick={() => setFilter(option)}
                    type="button"
                  >
                    {option}
                  </button>
                ))}
              </div>
            </div>
            <PacketTable
              packets={visiblePackets}
              loading={connectionStatus !== "disconnected"}
              onAnalyze={(packet) => setInspector({ packet, mode: "analyze" })}
              onDetails={(packet) => setInspector({ packet, mode: "details" })}
            />
          </section>
        </div>
        <footer className="mt-6 flex flex-col justify-between gap-2 border-t border-slate-900 pt-4 text-xs text-slate-600 sm:flex-row">
          <span>Packet payloads are not stored or displayed.</span>
          <span>Capture only traffic you own or are authorized to monitor.</span>
        </footer>
      </div>
      {inspector && (
        <PacketInspector
          packet={inspector.packet}
          mode={inspector.mode}
          onClose={() => setInspector(null)}
        />
      )}
    </main>
  );
}
