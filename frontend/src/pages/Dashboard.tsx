import { loadPreferences, savePreferences } from "../services/preferences";
import { downloadExport } from "../services/exportDownload";
import { AppIcon } from "../components/AppIcon";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import DevicesPage from "./Devices";
import DhcpServersPage from "./DhcpServers";
import { NetworkInsights, type RecentDomain, type TopTalker } from "../components/NetworkInsights";
import { LiveTrafficStats } from "../components/LiveTrafficStats";
import { PacketInspector } from "../components/PacketInspector";
import { PacketTable } from "../components/PacketTable";
import { StatsCard } from "../components/StatsCard";
import { TrafficCharts } from "../components/TrafficCharts";
import ConnectionsPage from "./Connections";
import { getDeviceDiagnostics, getLocalDevices, scanLocalDevices } from "../services/devices";
import { ActiveConnectionStore } from "../services/connections";
import { useLocale } from "../i18n";
import {
  connectToPacketStream,
  type ConnectionStatus,
  type DeviceDiagnostics,
  type DeviceInfo,
  type LiveStats,
  type PacketInfo,
  type PacketStreamMessage,
  type StreamAction,
} from "../services/websocket";

const filters = ["All", "TCP", "UDP", "ICMP"] as const;
type PacketFilter = (typeof filters)[number];
const MAX_PACKETS = 500;
const DEVICE_REFRESH_INTERVAL_MS = 60_000;
const initialLiveStats: LiveStats = {
  download_bytes_per_second: 0,
  upload_bytes_per_second: 0,
  packets_per_second: 0,
  sample_seconds: 5,
};
const dnsTypeNames: Record<number, string> = {
  1: "A",
  2: "NS",
  5: "CNAME",
  12: "PTR",
  15: "MX",
  16: "TXT",
  28: "AAAA",
  33: "SRV",
  65: "HTTPS",
};

interface InspectorState {
  packet: PacketInfo;
  mode: "analyze" | "details";
}

export default function Dashboard() {
  const { language, setLanguage, t } = useLocale();
  const [theme, setTheme] = useState<"dark" | "light">(() =>
    localStorage.getItem("packet-analyzer-theme") === "light"
      ? "light" : "dark"
  );
  const [aboutOpen, setAboutOpen] = useState(false);

  const [themeReady, setThemeReady] = useState(false);

  useEffect(() => {
    let active = true;
    void loadPreferences()
      .then((preferences) => {
        if (active) {
          setTheme(preferences.theme);
          setThemeReady(true);
        }
      })
      .catch((error) => console.error("Theme load failed.", error));
    return () => { active = false; };
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("packet-analyzer-theme", theme);
    if (themeReady) savePreferences({ theme });
  }, [theme, themeReady]);
  const [page, setPage] = useState<"overview" | "devices" | "connections" | "dhcp">("overview");
  const [packets, setPackets] = useState<PacketInfo[]>([]);
  const [totalPackets, setTotalPackets] = useState(0);
  const [filter, setFilter] = useState<PacketFilter>("All");
  const [connectionStatus, setConnectionStatus] = useState<ConnectionStatus>("disconnected");
  const [liveStats, setLiveStats] = useState<LiveStats>(initialLiveStats);
  const [capturePaused, setCapturePaused] = useState(false);
  const [inspector, setInspector] = useState<InspectorState | null>(null);
  const [clock, setClock] = useState(Date.now());
  const [devices, setDevices] = useState<DeviceInfo[]>([]);
  const [devicesLoading, setDevicesLoading] = useState(false);
  const [devicesError, setDevicesError] = useState<string | null>(null);
  const [devicesUpdatedAt, setDevicesUpdatedAt] = useState<number | null>(null);
  const [deviceDiagnostics, setDeviceDiagnostics] = useState<DeviceDiagnostics | null>(null);
  const packetList = useRef<PacketInfo[]>([]);
  const flowStore = useRef(new ActiveConnectionStore());
  const packetKeys = useRef(new Set<string>());
  const streamRef = useRef({ streamId: "", lastPacketId: 0 });
  const clearCutoff = useRef<{ streamId: string; packetId: number } | null>(null);
  const pendingClear = useRef(false);
  const connection = useRef<ReturnType<typeof connectToPacketStream> | null>(null);

  const deviceScanRunning = useRef(false);
  const deviceTranslation = useRef(t);

  useEffect(() => {
    deviceTranslation.current = t;
  }, [t]);

  const refreshDevices = useCallback(async () => {
    if (deviceScanRunning.current) return;

    deviceScanRunning.current = true;
    setDevicesLoading(true);
    setDevicesError(null);

    let scanError: string | null = null;
    let polling = true;
    let timer: number | undefined;

    const pollDevices = async () => {
      try {
        const [nextDevices, diagnostics] = await Promise.all([
          getLocalDevices(),
          getDeviceDiagnostics(),
        ]);

        if (polling) {
          setDevices(nextDevices);
          setDeviceDiagnostics(diagnostics);
        }
      } catch (error) {
        console.debug("Device snapshot temporarily unavailable.", error);
      }
    };

    const schedulePoll = () => {
      if (!polling) return;

      void pollDevices().finally(() => {
        if (polling) {
          timer = window.setTimeout(schedulePoll, 1000);
        }
      });
    };

    schedulePoll();

    try {
      await scanLocalDevices();
    } catch (error) {
      scanError = error instanceof Error ? error.message : deviceTranslation.current("connectionError");
      console.error("Could not scan local network devices.", error);
    } finally {
      polling = false;
      if (timer !== undefined) window.clearTimeout(timer);
    }

    try {
      const [nextDevices, diagnostics] = await Promise.all([
        getLocalDevices(),
        getDeviceDiagnostics(),
      ]);

      setDevices(nextDevices);
      setDeviceDiagnostics(diagnostics);
      setDevicesUpdatedAt(Date.now());
      setDevicesError(scanError);
    } catch (error) {
      const message = error instanceof Error ? error.message : deviceTranslation.current("connectionError");
      setDevicesError(scanError ?? message);
      console.error("Could not load local network discovery data.", error);
    } finally {
      deviceScanRunning.current = false;
      setDevicesLoading(false);
    }
  }, []);

  const applyClear = useCallback((streamId?: string, packetId?: number) => {
    packetList.current = [];
    flowStore.current.clear();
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
        flowStore.current.clear();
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

    if (message.type === "live_stats") {
      setLiveStats({
        download_bytes_per_second: message.download_bytes_per_second,
        upload_bytes_per_second: message.upload_bytes_per_second,
        packets_per_second: message.packets_per_second,
        sample_seconds: message.sample_seconds,
      });
      return;
    }

    if (message.type !== "packet") return;
    const packet = message.packet;
    if (pendingClear.current) return;
    const cutoff = clearCutoff.current;
    if (cutoff?.streamId === packet.stream_id && packet.id <= cutoff.packetId) return;

    const key = `${packet.stream_id}:${packet.id}`;
    if (packetKeys.current.has(key)) return;
    packetKeys.current.add(key);

    const currentStream = streamRef.current;
    if (currentStream.streamId !== packet.stream_id) {
      flowStore.current.clear();
      streamRef.current = { streamId: packet.stream_id, lastPacketId: 0 };
    }
    const previousId = streamRef.current.lastPacketId;
    if (packet.id > previousId) {
      streamRef.current.lastPacketId = packet.id;
      setTotalPackets((count) => count + Math.max(1, packet.id - previousId));
    }

    flowStore.current.observe(packet);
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
      if (status !== "connected") setLiveStats(initialLiveStats);
      if (status === "connected" && pendingClear.current) {
        connection.current?.send("clear");
      }
    });
    const clockTimer = window.setInterval(() => setClock(Date.now()), 1_000);
    return () => {
      window.clearInterval(clockTimer);
      connection.current?.close();
      connection.current = null;
    };
  }, [handleMessage]);

  useEffect(() => {
    void refreshDevices();
    const deviceTimer = window.setInterval(() => void refreshDevices(), DEVICE_REFRESH_INTERVAL_MS);
    return () => window.clearInterval(deviceTimer);
  }, [refreshDevices]);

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

  const deviceStatistics = useMemo(() => {
    const online = devices.filter(
      (device) => device.status === "Online"
    );

    return {
      discovered: devices.length,
      online: online.length,
      offline: devices.filter(
        (device) => device.status === "Offline"
      ).length,
      unknown: devices.filter(
        (device) => device.status === "Unknown"
      ).length,
    };
  }, [devices]);

  const topTalkers = useMemo<TopTalker[]>(() => {
    const counts = new Map<string, number>();
    for (const packet of packets) {
      counts.set(packet.source_ip, (counts.get(packet.source_ip) ?? 0) + 1);
    }
    return [...counts.entries()]
      .sort((left, right) => right[1] - left[1] || left[0].localeCompare(right[0]))
      .slice(0, 5)
      .map(([ip, packetCount]) => ({
        ip,
        packetCount,
        percentage: packets.length ? (packetCount / packets.length) * 100 : 0,
      }));
  }, [packets]);

  const recentDomains = useMemo<RecentDomain[]>(() => {
    const domains = new Map<string, RecentDomain>();
    for (const packet of packets) {
      if (!packet.domain) continue;
      const domain = packet.domain.toLowerCase();
      const existing = domains.get(domain);
      const entry = existing ?? {
        domain,
        queryCount: 0,
        responseCount: 0,
        queryTypes: [],
        answerIps: [],
        lastSeen: packet.timestamp,
      };
      if ((packet.dns_message_type ?? "query") === "response") {
        entry.responseCount += 1;
      } else {
        entry.queryCount += 1;
      }
      if (packet.dns_query_type !== null && packet.dns_query_type !== undefined) {
        const queryType = dnsTypeNames[packet.dns_query_type] ?? `TYPE${packet.dns_query_type}`;
        if (!entry.queryTypes.includes(queryType)) entry.queryTypes.push(queryType);
      }
      for (const answer of packet.dns_answers ?? []) {
        if (!entry.answerIps.includes(answer)) entry.answerIps.push(answer);
      }
      if (new Date(packet.timestamp).getTime() > new Date(entry.lastSeen).getTime()) {
        entry.lastSeen = packet.timestamp;
      }
      domains.set(domain, entry);
    }
    return [...domains.values()].slice(0, 8);
  }, [packets]);

  const activeConnections = useMemo(
    () => flowStore.current.snapshot(clock),
    [clock, packets],
  );

  const minuteBuckets = useMemo(() => {
    const currentMinute = Math.floor(clock / 60_000) * 60_000;
    const firstMinute = currentMinute - 9 * 60_000;
    const counts = Array<number>(10).fill(0);

    for (const packet of packets) {
      const timestamp = new Date(packet.timestamp).getTime();
      if (!Number.isFinite(timestamp)) continue;

      const index = Math.floor(
        (timestamp - firstMinute) / 60_000
      );

      if (index >= 0 && index < counts.length) {
        counts[index] += 1;
      }
    }

    return counts.map((count, index) => ({
      label: new Date(
        firstMinute + index * 60_000
      ).toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
      }),
      count,
    }));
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
    downloadExport(
      `packets-${new Date().toISOString().replace(/[:.]/g, "-")}.json`,
      JSON.stringify(visiblePackets, null, 2),
      "application/json",
    );
  };

  return (
    <main className="min-h-screen bg-slate-950 px-4 py-7 text-slate-100 sm:px-7 lg:px-10">
      {aboutOpen && (
        <div
          className="about-overlay"
          onClick={() => setAboutOpen(false)}
        >
          <section
            className="panel-card about-dialog"
            role="dialog"
            aria-modal="true"
            aria-label="PacketAnalyzer"
            onClick={(event) => event.stopPropagation()}
            onKeyDown={(event) => {
              if (event.key === "Escape") setAboutOpen(false);
            }}
          >
            <img
              className="about-logo"
              src="/PacketAnalyzer-Logo.png"
              alt={language === "ar" ? "شعار PacketAnalyzer" : "PacketAnalyzer logo"}
            />
            <h2 className="text-2xl font-semibold text-white">
              PacketAnalyzer
            </h2>
            <p className="mt-2 text-slate-400">{language === "ar" ? "\u0627\u0644\u0625\u0635\u062f\u0627\u0631 1.1.0" : "Version 1.1.0"}</p>
            <div className="my-5 border-t border-slate-700 pt-5">
              <p className="text-sm text-slate-400">
                {language === "ar" ? "\u062a\u0637\u0648\u064a\u0631" : "Developed by"}
              </p>
              <p className="mt-1 text-xl font-semibold text-cyan-400">
                {language === "ar" ? "\u0639\u0628\u062f\u0627\u0644\u062c\u0628\u0627\u0631 \u0627\u0644\u0639\u0632\u0628" : "Abduljabar Al-azab"}
              </p>
              <p className="mt-2 text-sm text-slate-400">
                {language === "ar" ? "\u0645\u0647\u0646\u062f\u0633 \u0627\u0644\u0628\u0646\u064a\u0629 \u0627\u0644\u062a\u062d\u062a\u064a\u0629 \u0644\u0644\u0634\u0628\u0643\u0627\u062a \u0648\u0627\u0644\u062e\u0648\u0627\u062f\u0645" : "Network & Server Infrastructure Engineer"}
              </p>
              <p className="mt-3 text-sm text-cyan-400" dir="ltr">
                +966508172306
              </p>
            </div>
            <p className="text-sm text-slate-400">
              {language === "ar" ? "\u062d\u0642\u0648\u0642 \u0627\u0644\u0646\u0634\u0631 \u00a9 2026 \u0639\u0628\u062f\u0627\u0644\u062c\u0628\u0627\u0631 \u0627\u0644\u0639\u0632\u0628" : "Copyright \u00a9 2026 Abduljabar Al-azab"}
            </p>
            <p className="mt-1 text-xs text-slate-400">
              {language === "ar"
                ? "\u062c\u0645\u064a\u0639 \u0627\u0644\u062d\u0642\u0648\u0642 \u0645\u062d\u0641\u0648\u0638\u0629"
                : "All rights reserved."}
            </p>
            <button
              autoFocus
              type="button"
              className="toolbar-button mt-6"
              onClick={() => setAboutOpen(false)}
            >
              {language === "ar" ? "\u0625\u063a\u0644\u0627\u0642" : "Close"}
            </button>
          </section>
        </div>
      )}
      <div className="mx-auto max-w-[1500px]">
        <header className="mb-5 flex flex-col gap-4 border-b border-slate-800 pb-4">
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.24em] text-cyan-400">
              {t("networkOperations")}
            </p>
            <h1 className="brand-lockup mt-2 text-3xl font-semibold tracking-tight text-white sm:text-4xl">
              <img className="brand-icon" src="/icons/128x128.png" alt="" aria-hidden="true" />
              <span>Packet<span className="text-cyan-400">Analyzer</span></span>
            </h1>
            <p className="mt-2 max-w-2xl text-sm text-slate-400">
              {t("dashboardIntro")}
            </p>
          </div>
          <div className="flex w-full items-center gap-3 overflow-x-auto whitespace-nowrap pb-2 [&_button]:h-10 [&_select]:h-10 [&_button]:shrink-0 [&_select]:shrink-0">
            <nav className="flex shrink-0 flex-nowrap items-center gap-2" aria-label={t("mainNavigation")}>
              <button
                aria-pressed={page === "overview"}
                className={`filter-button ${page === "overview" ? "filter-button-active" : ""}`}
                onClick={() => setPage("overview")}
                type="button"
              >
                <AppIcon name="dashboard" />{t("overview")}
              </button>
              <button
                aria-pressed={page === "devices"}
                className={`filter-button ${page === "devices" ? "filter-button-active" : ""}`}
                onClick={() => setPage("devices")}
                type="button"
              >
                <AppIcon name="computer" />{t("devices")}
              </button>
              <button
                aria-pressed={page === "connections"}
                className={`filter-button ${page === "connections" ? "filter-button-active" : ""}`}
                onClick={() => setPage("connections")}
                type="button"
              >
                <AppIcon name="network" />{t("connections")}
              </button>
              <button
                aria-pressed={page === "dhcp"}
                className={`filter-button ${page === "dhcp" ? "filter-button-active" : ""}`}
                onClick={() => setPage("dhcp")}
                type="button"
              >
                <AppIcon name="server" />{t("dhcpServers")}
              </button>
            </nav>
            {page === "overview" && (
              <div className="toolbar !flex !flex-nowrap !items-center shrink-0 border-s border-slate-700 ps-3">
                {capturePaused ? (
                  <button
                    className="toolbar-button toolbar-primary"
                    disabled={connectionStatus !== "connected"}
                    onClick={() => sendAction("resume")}
                    type="button"
                  >
                    <AppIcon name="play" />{t("resumeCapture")}
                  </button>
                ) : (
                  <button
                    className="toolbar-button"
                    disabled={connectionStatus !== "connected"}
                    onClick={() => sendAction("pause")}
                    type="button"
                  >
                    <AppIcon name="pause" />{t("pauseCapture")}
                  </button>
                )}
                <button className="toolbar-button toolbar-danger" onClick={clearPackets} type="button">
                  <AppIcon name="trash" />{t("clearPackets")}
                </button>
                <button
                  className="toolbar-button"
                  disabled={visiblePackets.length === 0}
                  onClick={exportPackets}
                  type="button"
                >
                  <AppIcon name="download" />{t("exportJson")}
                </button>
              </div>
            )}
            <div className="flex shrink-0 flex-nowrap items-center gap-2 border-s border-slate-700 ps-3">
              <button
                type="button"
                className="toolbar-button"
                data-theme-toggle="true"
                aria-pressed={theme === "light"}
                aria-label={theme === "dark"
                  ? (language === "ar" ? "\u0627\u0644\u0648\u0636\u0639 \u0627\u0644\u0641\u0627\u062a\u062d" : "Light Mode")
                  : (language === "ar" ? "\u0627\u0644\u0648\u0636\u0639 \u0627\u0644\u062f\u0627\u0643\u0646" : "Dark Mode")}
                title={theme === "dark"
                  ? (language === "ar" ? "\u0627\u0644\u0648\u0636\u0639 \u0627\u0644\u0641\u0627\u062a\u062d" : "Light Mode")
                  : (language === "ar" ? "\u0627\u0644\u0648\u0636\u0639 \u0627\u0644\u062f\u0627\u0643\u0646" : "Dark Mode")}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  justifyContent: "center",
                  width: "2.6rem",
                  minWidth: "2.6rem",
                  padding: 0,
                  alignSelf: "stretch",
                  flexShrink: 0
                }}
                onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
              >
                <AppIcon name={theme === "dark" ? "sun" : "moon"} />
              </button>
              <button
                data-app-about="true"
                type="button"
                className="toolbar-button"
                onClick={() => setAboutOpen(true)}
              >
                <AppIcon name="info" />{language === "ar" ? "\u062d\u0648\u0644 \u0627\u0644\u062a\u0637\u0628\u064a\u0642" : "About"}
              </button>
              <button
                type="button"
                className="toolbar-button"
                data-language-toggle="true"
                style={{
                  display: "inline-flex",
                  flexDirection: "row",
                  alignItems: "center",
                  justifyContent: "center",
                  flexWrap: "nowrap",
                  whiteSpace: "nowrap",
                  gap: "8px",
                  minWidth: "110px",
                  backgroundColor: theme === "dark" ? "#143e4e" : "#cffafe",
                  borderColor: theme === "dark" ? "#286075" : "#0891b2",
                  color: theme === "dark" ? "#e6f5fa" : "#155e75"
                }}
                onClick={() => setLanguage(language === "ar" ? "en" : "ar")}
                title={language === "ar" ? "Switch to English" : "\u0627\u0644\u062a\u0628\u062f\u064a\u0644 \u0625\u0644\u0649 \u0627\u0644\u0639\u0631\u0628\u064a\u0629"}
              >
                <svg
                  width="18"
                  height="18"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  aria-hidden="true"
                  focusable="false"
                  style={{
                    display: "block",
                    flexShrink: 0
                  }}
                >
                  <path d="m5 8 6 6" />
                  <path d="m4 14 6-6 2-3" />
                  <path d="M2 5h12" />
                  <path d="M7 2h1" />
                  <path d="m14 22 5-11 5 11" />
                  <path d="M16 18h6" />
                </svg>
                <span
                  dir={language === "ar" ? "ltr" : "rtl"}
                  style={{
                    display: "inline-block",
                    whiteSpace: "nowrap",
                    lineHeight: "18px",
                    flexShrink: 0
                  }}
                >
                  {language === "ar" ? "English" : "\u0627\u0644\u0639\u0631\u0628\u064a\u0629"}
                </span>
              </button>
            </div>
          </div>
        </header>

        {page === "dhcp" ? (
          <DhcpServersPage />
        ) : page === "devices" ? (
          <DevicesPage
            devices={devices}
            diagnostics={deviceDiagnostics}
            loading={devicesLoading}
            error={devicesError}
            lastUpdated={devicesUpdatedAt}
            onRefresh={() => void refreshDevices()}
          />
        ) : page === "connections" ? (
          <ConnectionsPage connections={activeConnections} />
        ) : (
          <div className="space-y-5">
            <LiveTrafficStats stats={liveStats} />

            <section className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              {[
                {
                  label: language === "ar" ? "الأجهزة المكتشفة" : "Discovered devices",
                  value: deviceStatistics.discovered,
                  color: "text-sky-400",
                },
                {
                  label: language === "ar" ? "الأجهزة المتصلة" : "Online devices",
                  value: deviceStatistics.online,
                  color: "text-emerald-400",
                },
                {
                  label: language === "ar" ? "الأجهزة غير المتصلة" : "Offline devices",
                  value: deviceStatistics.offline,
                  color: "text-slate-400",
                },
                {
                  label: language === "ar" ? "حالة غير معروفة" : "Unknown status",
                  value: deviceStatistics.unknown,
                  color: "text-amber-400",
                },
              ].map((item) => (
                <article className="stat-card" key={item.label}>
                  <p className="text-sm text-slate-400">{item.label}</p>
                  <p className={`mt-3 text-2xl font-semibold ${item.color}`}>
                    {item.value.toLocaleString()}
                  </p>
                </article>
              ))}
            </section>

            <p className="text-xs text-slate-400">
              {language === "ar"
                ? "إحصائيات الأجهزة مستقلة عن عناوين IP لمصادر الحزم. قد تشمل الأجهزة المكتشفة شبكات متعددة وسجلات سابقة."
                : "Device statistics are independent of packet source IPs. Discovered devices may include multiple networks and historical records."}
            </p>
            <NetworkInsights
              devices={devices}
              topTalkers={topTalkers}
              recentDomains={recentDomains}
            />
            <StatsCard
              totalPackets={totalPackets}
              tcpCount={protocolCounts.TCP}
              udpCount={protocolCounts.UDP}
              icmpCount={protocolCounts.ICMP}
              activeSourceIps={activeSourceIps}
              connectionStatus={connectionStatus}
            />

            <p className="text-xs text-slate-400">
              {language === "ar"
                ? `تعتمد الإحصائيات على آخر ${MAX_PACKETS} حزمة.`
                : `Protocol counts, source IPs and charts use up to the latest ${MAX_PACKETS} retained packets.`}
            </p>

            <TrafficCharts minuteBuckets={minuteBuckets} protocolCounts={protocolCounts} />

            <section className="panel-card overflow-hidden p-0">
              <div className="flex flex-col gap-4 border-b border-slate-800 px-5 py-5 sm:flex-row sm:items-center sm:justify-between sm:px-6">
                <div>
                  <h2 className="text-lg font-semibold text-white">{t("recentPackets")}</h2>
                  <p className="mt-1 text-xs text-slate-500">
                  {t("retainingLatest")} {MAX_PACKETS} {t("packets").toLowerCase()} · {visiblePackets.length} {t("shown")}
                  </p>
                </div>
                <div className="flex flex-wrap gap-2" aria-label={t("filterPackets")}>
                  {filters.map((option) => (
                    <button
                      aria-pressed={filter === option}
                      className={`filter-button ${filter === option ? "filter-button-active" : ""}`}
                      key={option}
                      onClick={() => setFilter(option)}
                      type="button"
                    >
                      {option === "All" ? t("all") : option}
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
        )}
        <footer className="mt-6 flex flex-col justify-between gap-2 border-t border-slate-900 pt-4 text-xs text-slate-600 sm:flex-row">
          <span>{t("footerMetadata")}</span>
          <span>{t("footerAuthorization")}</span>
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
