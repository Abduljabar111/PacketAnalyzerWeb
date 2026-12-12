import { AppIcon } from "../components/AppIcon";
import { useEffect, useRef, useState } from "react";
import { useLocale } from "../i18n";

interface WindowsDhcp {
  interface: string;
  read_at: string;
  configuration: {
    Description: string;
    DHCPEnabled: boolean;
    DHCPServer: string | null;
    DHCPLeaseObtained: string | null;
    DHCPLeaseExpires: string | null;
    IPAddress: string[];
    IPSubnet: string[];
    DefaultIPGateway: string[];
    DNSServerSearchOrder: string[];
  };
}

interface ObservedServer {
  server_ip: string;
  interface: string;
  source_ip: string | null;
  source_mac: string | null;
  server_mac: string | null;
  relay_ip: string | null;
  message_type: string;
  subnet_mask: string | null;
  gateways: string[];
  dns_servers: string[];
  lease_seconds: number | null;
  observed_at: string;
}

interface ActiveDhcpResult {
  source: string;
  interface: string;
  started_at: string;
  completed_at: string;
  duration_ms: number;
  requests_sent: number;
  server_count: number;
  sender_record_count: number;
  servers: ObservedServer[];
}

function parseDate(value: string | null | undefined) {
  if (!value) return null;
  const match = value.match(/Date\((-?\d+)/);
  const date = new Date(match ? Number(match[1]) : value);
  return Number.isFinite(date.getTime()) ? date : null;
}

async function readApi<T>(path: string, signal: AbortSignal): Promise<T> {
  const response = await fetch(path, {
    signal,
    cache: "no-store",
  });
  if (!response.ok) throw new Error(String(response.status));
  return response.json() as Promise<T>;
}

export default function DhcpServersPage() {
  const { t, language } = useLocale();

  const [windows, setWindows] = useState<WindowsDhcp | null>(null);
  const [servers, setServers] = useState<ObservedServer[]>([]);
  const [windowsError, setWindowsError] = useState(false);
  const [observedError, setObservedError] = useState(false);
  const [loading, setLoading] = useState(true);
  const [refresh, setRefresh] = useState(0);

  const [activeResult, setActiveResult] =
    useState<ActiveDhcpResult | null>(null);

  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] =
    useState<"cooldown" | "failed" | null>(null);

  const [cooldownUntil, setCooldownUntil] = useState(0);
  const [clock, setClock] = useState(Date.now());

  const scanLock = useRef(false);
  const scanController = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => scanController.current?.abort();
  }, []);

  useEffect(() => {
    if (!cooldownUntil) return;

    const timer = window.setInterval(() => {
      const now = Date.now();
      setClock(now);

      if (now >= cooldownUntil) {
        setCooldownUntil(0);
      }
    }, 250);

    return () => window.clearInterval(timer);
  }, [cooldownUntil]);

  const cooldown = Math.max(
    0,
    Math.ceil((cooldownUntil - clock) / 1000)
  );

  async function discoverServers() {
    if (scanLock.current || Date.now() < cooldownUntil) return;

    scanLock.current = true;
    setScanning(true);
    setScanError(null);
    setActiveResult(null);

    const controller = new AbortController();
    scanController.current = controller;

    const timeout = window.setTimeout(
      () => controller.abort(),
      30000
    );

    try {
      const response = await fetch("/api/dhcp/scan", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ authorized: true }),
        signal: controller.signal,
        cache: "no-store",
      });

      if (response.status === 429) {
        setScanError("cooldown");
        return;
      }

      if (!response.ok) {
        throw new Error(String(response.status));
      }

      const result =
        await response.json() as ActiveDhcpResult;

      setActiveResult(result);
      setRefresh(value => value + 1);

    } catch {
      setScanError("failed");

    } finally {
      window.clearTimeout(timeout);
      scanController.current = null;
      scanLock.current = false;

      const now = Date.now();
      setClock(now);
      setCooldownUntil(now + 30000);
      setScanning(false);
    }
  }


  useEffect(() => {
    const controller = new AbortController();
    let active = true;

    async function loadWindows() {
      setLoading(true);

      try {
        const result = await readApi<WindowsDhcp | null>(
          "/api/dhcp/windows", controller.signal
        );

        if (!active) return;
        setWindows(result);
        setWindowsError(false);
      } catch {
        if (!active) return;
        setWindows(null);
        setWindowsError(true);
      } finally {
        if (active) setLoading(false);
      }
    }

    void loadWindows();

    return () => {
      active = false;
      controller.abort();
    };
  }, [refresh]);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    let timer: number | undefined;

    async function loadObserved() {
      try {
        const result = await readApi<ObservedServer[]>(
          "/api/dhcp/servers", controller.signal
        );

        if (!active) return;
        setServers(result);
        setObservedError(false);
      } catch {
        if (!active) return;
        setServers([]);
        setObservedError(true);
      } finally {
        if (active) {
          timer = window.setTimeout(
            () => void loadObserved(), 5000
          );
        }
      }
    }

    void loadObserved();

    return () => {
      active = false;
      controller.abort();
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [refresh]);

  const config = windows?.configuration;
  const unavailable = t("notAvailable");

  const addressList = (
    values?: string[] | string | null
  ): string[] =>
    Array.isArray(values)
      ? values
      : typeof values === "string"
        ? [values]
        : [];

  const addresses = addressList(config?.IPAddress);
  const subnets = addressList(config?.IPSubnet);

  const ipv4 = addresses.filter(ip => !ip.includes(":"));
  const ipv6 = addresses.filter(ip => ip.includes(":"));

  const ipv4Masks = addresses
    .map((ip, index) => !ip.includes(":") ? subnets[index] : null)
    .filter(Boolean);

  const ipv6Prefixes = addresses
    .map((ip, index) =>
      ip.includes(":")
        ? `${ip}/${subnets[index] ?? "?"}`
        : null
    )
    .filter(Boolean);

  const formatInterface = (value: string) =>
    windows?.interface === value && config?.Description
      ? config.Description
      : value;

  const formatMessage = (value: string) => {
    if (value === "Offer") return t("dhcpOffer");
    if (value === "ACK") return t("dhcpAck");
    if (value === "NAK") return t("dhcpNak");
    return value;
  };

  const hasSenderConflict = (records: ObservedServer[]) => {
    const groups = new Map<string, Set<string>>();

    for (const server of records) {
      if (!server.source_mac) continue;

      const key = JSON.stringify([
        server.interface, server.server_ip
      ]);

      const senders = groups.get(key) ?? new Set<string>();
      senders.add(server.source_mac.toLowerCase());
      groups.set(key, senders);
    }

    return [...groups.values()].some(
      senders => senders.size > 1
    );
  };

  const formatDate = (value?: string | null) =>
    parseDate(value)?.toLocaleString(language === "ar" ? "ar-SA" : "en-GB", { calendar: "gregory" }) ?? unavailable;

  const formatLease = (seconds?: number | null) => {
    if (seconds === null || seconds === undefined) return unavailable;
    if (seconds % 3600 === 0) return `${seconds / 3600} ${t("dhcpHours")}`;
    return `${seconds} ${t("dhcpSeconds")}`;
  };

  const obtained = parseDate(config?.DHCPLeaseObtained);
  const expires = parseDate(config?.DHCPLeaseExpires);
  const lease = obtained && expires && expires >= obtained
    ? (expires.getTime() - obtained.getTime()) / 1000
    : null;

  const interfaceCounts = new Map<string, Set<string>>();

  for (const server of servers) {
    const ids = interfaceCounts.get(server.interface) ?? new Set<string>();
    ids.add(server.server_ip);
    interfaceCounts.set(server.interface, ids);
  }

  const multiple = [...interfaceCounts.values()].some(ids => ids.size > 1);

  const field = (label: string, value?: string | null) => (
    <div className="flex flex-col gap-1 border-b border-slate-800 py-3 sm:flex-row sm:justify-between">
      <span className="text-sm text-slate-400">{label}</span>
      <span dir="auto" className="whitespace-pre-line break-all text-sm font-medium text-slate-100">
        {value || unavailable}
      </span>
    </div>
  );

  return (
    <div className="space-y-5">
      <section className="panel-card">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-xl font-semibold text-white">{t("dhcpServers")}</h2>
            <p className="mt-2 text-sm text-slate-400">{t("dhcpIntro")}</p>
          </div>
          <button
            type="button"
            className="toolbar-button toolbar-primary"
            disabled={loading}
            onClick={() => setRefresh(value => value + 1)}
          >
            <AppIcon name="refresh" />
            {loading ? t("dhcpLoading") : t("dhcpRefresh")}
          </button>
        </div>
      </section>

      <div className="grid gap-4 sm:grid-cols-3">
        <div className="stat-card">
          <p className="text-sm text-slate-400">{t("dhcpConfigured")}</p>
          <p dir="ltr" className="mt-3 text-2xl font-semibold text-cyan-400">
            {config?.DHCPEnabled ? config.DHCPServer || unavailable : unavailable}
          </p>
        </div>
        <div className="stat-card">
          <p className="text-sm text-slate-400">{t("dhcpObserved")}</p>
          <p className="mt-3 text-2xl font-semibold text-white">
            {observedError || loading
              ? unavailable
              : new Set(servers.map(server =>
                  JSON.stringify([server.interface, server.server_ip])
                )).size}
          </p>
        </div>
        <div className="stat-card">
          <p className="text-sm text-slate-400">{t("dhcpStatus")}</p>
          <p className={`mt-3 text-xl font-semibold ${config?.DHCPEnabled ? "text-emerald-400" : "text-slate-400"}`}>
            {!config ? unavailable : config.DHCPEnabled ? t("enabled") : t("dhcpDisabled")}
          </p>
        </div>
      </div>

      <section className="panel-card">
        <h3 className="text-lg font-semibold text-white">{t("dhcpWindowsSource")}</h3>
        {windowsError && <p className="mt-3 text-sm text-red-400">{t("dhcpWindowsError")}</p>}
        {config && (
          <div className="mt-3">
            {field(t("dhcpAdapter"), config.Description)}
            {field(t("dhcpConfigured"), config.DHCPServer)}
            {field(t("dhcpIpv4"), ipv4.join(", "))}
            {field(t("dhcpIpv4Mask"), ipv4Masks.join(", "))}
            {field(t("dhcpIpv6"), ipv6.join("\n"))}
            {field(t("dhcpIpv6Prefix"), ipv6Prefixes.join("\n"))}
            {field(t("dhcpIpv4Gateway"), addressList(config.DefaultIPGateway).filter(ip => !ip.includes(":")).join(", "))}
            {field(t("dhcpIpv6Gateway"), addressList(config.DefaultIPGateway).filter(ip => ip.includes(":")).join("\n"))}
            {field(t("dhcpIpv4Dns"), addressList(config.DNSServerSearchOrder).filter(ip => !ip.includes(":")).join(", "))}
            {field(t("dhcpIpv6Dns"), addressList(config.DNSServerSearchOrder).filter(ip => ip.includes(":")).join("\n"))}
            {field(t("dhcpObtained"), formatDate(config.DHCPLeaseObtained))}
            {field(t("dhcpExpires"), formatDate(config.DHCPLeaseExpires))}
            {field(t("dhcpLease"), formatLease(lease))}
            {field(t("dhcpReadAt"), formatDate(windows?.read_at))}
          </div>
        )}
        {!config && !windowsError && (
          <p className="mt-3 text-sm text-slate-400">
            {loading ? t("dhcpLoading") : unavailable}
          </p>
        )}
      </section>

      <section className="panel-card">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="text-lg font-semibold text-white">
              {t("dhcpActiveSource")}
            </h3>
            <p className="mt-2 text-sm text-slate-400">
              {t("dhcpActiveHelp")}
            </p>
          </div>

          <button
            type="button"
            className="toolbar-button toolbar-primary"
            disabled={scanning || cooldown > 0}
            onClick={() => void discoverServers()}
          >
            {scanning
              ? t("dhcpScanning")
              : cooldown > 0
                ? `${t("dhcpWait")} (${cooldown} ${t("dhcpSeconds")})`
                : t("dhcpDiscoverButton")}
          </button>
        </div>

        {scanning && (
          <div role="status" className="mt-4 flex items-center gap-3 text-sm text-cyan-400">
            <span className="h-5 w-5 animate-spin rounded-full border-2 border-slate-700 border-t-cyan-400" />
            {t("dhcpScanning")}
          </div>
        )}

        {scanError && (
          <p role="alert" className="mt-4 text-sm text-amber-400">
            {scanError === "cooldown"
              ? t("dhcpCooldownError")
              : t("dhcpActiveError")}
          </p>
        )}

        {!activeResult && !scanning && !scanError && (
          <p className="mt-5 text-sm text-slate-500">
            {t("dhcpActiveReady")}
          </p>
        )}

        {activeResult && (
          <div className="mt-5 space-y-4">
            <div className="grid gap-4 sm:grid-cols-3">
              <div className="stat-card">
                <p className="text-sm text-slate-400">
                  {t("dhcpRespondingServers")}
                </p>
                <p className="mt-2 text-2xl font-semibold text-cyan-400">
                  {activeResult.server_count}
                </p>
              </div>

              <div className="stat-card">
                <p className="text-sm text-slate-400">
                  {t("dhcpScanDuration")}
                </p>
                <p className="mt-2 text-2xl font-semibold text-white">
                  {(activeResult.duration_ms / 1000).toFixed(2)} {t("dhcpSeconds")}
                </p>
              </div>

              <div className="stat-card">
                <p className="text-sm text-slate-400">
                  {t("dhcpRequestsSent")}
                </p>
                <p className="mt-2 text-2xl font-semibold text-white">
                  {activeResult.requests_sent}
                </p>
              </div>
            </div>

            {field(t("interface"), formatInterface(activeResult.interface))}
            {field(t("dhcpScanCompleted"), formatDate(activeResult.completed_at))}

            {activeResult.server_count > 1 && (
              <div role="alert" className="rounded-lg border border-amber-800 bg-amber-950 p-4 text-sm text-amber-300">
                {t("dhcpMultipleWarning")}
              </div>
            )}

            {hasSenderConflict(activeResult.servers) && (
              <div role="alert" className="rounded-lg border border-amber-800 bg-amber-950 p-4 text-sm text-amber-300">
                {t("dhcpSenderConflict")}
              </div>
            )}

            {activeResult.servers.length === 0 && (
              <p className="py-5 text-center text-sm text-slate-400">
                {t("dhcpActiveEmpty")}
              </p>
            )}

            <div className="grid gap-4 lg:grid-cols-2">
              {activeResult.servers.map(server => (
                <div
                  key={JSON.stringify([
                    server.interface,
                    server.server_ip,
                    server.source_ip,
                    server.source_mac,
                    server.relay_ip
                  ])}
                  className="rounded-xl border border-slate-800 p-4"
                >
                  <h4 dir="ltr" className="text-lg font-semibold text-cyan-400">
                    {server.server_ip}
                  </h4>

                  {field(t("dhcpMessage"), formatMessage(server.message_type))}
                  {field(t("sourceIp"), server.source_ip)}
                  {field(t("dhcpSenderMac"), server.source_mac)}
                  {field(t("dhcpServerMac"), server.server_mac)}
                  {field(t("dhcpRelay"), server.relay_ip)}
                  {field(t("dhcpSubnet"), server.subnet_mask)}
                  {field(t("gateway"), server.gateways.join(", "))}
                  {field(t("dhcpDns"), server.dns_servers.join(", "))}
                  {field(t("dhcpLease"), formatLease(server.lease_seconds))}
                  {field(t("lastSeen"), formatDate(server.observed_at))}
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      <section className="panel-card">
        <h3 className="text-lg font-semibold text-white">{t("dhcpPassiveSource")}</h3>
        <p className="mt-2 text-sm text-slate-400">{t("dhcpHistorical")}</p>

        {multiple && (
          <div role="alert" className="mt-4 rounded-lg border border-amber-800 bg-amber-950 p-4 text-sm text-amber-300">
            {t("dhcpMultipleWarning")}
          </div>
        )}

        {hasSenderConflict(servers) && (
          <div role="alert" className="mt-4 rounded-lg border border-amber-800 bg-amber-950 p-4 text-sm text-amber-300">
            {t("dhcpSenderConflict")}
          </div>
        )}

        {observedError ? (
          <p className="mt-4 text-sm text-red-400">{t("dhcpObservedError")}</p>
        ) : servers.length === 0 ? (
          <div className="py-10 text-center">
            <p className="font-medium text-slate-300">
              {loading ? t("dhcpLoading") : t("dhcpNoResponses")}
            </p>
            <p className="mt-2 text-sm text-slate-500">{t("dhcpPassiveHelp")}</p>
          </div>
        ) : (
          <div className="mt-4 grid gap-4 lg:grid-cols-2">
            {servers.map(server => (
              <div key={JSON.stringify([
                server.interface,
                server.server_ip,
                server.source_ip,
                server.source_mac,
                server.relay_ip
              ])} className="rounded-xl border border-slate-800 p-4">
                <h4 dir="ltr" className="text-lg font-semibold text-cyan-400">{server.server_ip}</h4>
                {field(t("interface"), formatInterface(server.interface))}
                {field(t("dhcpMessage"), formatMessage(server.message_type))}
                {field(t("sourceIp"), server.source_ip)}
                {field(t("dhcpSenderMac"), server.source_mac)}
                {field(t("dhcpServerMac"), server.server_mac)}
                {field(t("dhcpRelay"), server.relay_ip)}
                {field(t("dhcpSubnet"), server.subnet_mask)}
                {field(t("gateway"), server.gateways.join(", "))}
                {field(t("dhcpDns"), server.dns_servers.join(", "))}
                {field(t("dhcpLease"), formatLease(server.lease_seconds))}
                {field(t("lastSeen"), formatDate(server.observed_at))}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
