import { loadPreferences, savePreferences } from "../services/preferences";
import { downloadExport, escapeCsvField } from "../services/exportDownload";
import { AppIcon, deviceIconName } from "../components/AppIcon";
import { Fragment, useEffect, useMemo, useState } from "react";
import { useLocale, type TranslationKey } from "../i18n";
import type {
  DeviceDiagnostics,
  DeviceCategory,
  DeviceInfo,
  DeviceRole,
  DiscoverySource,
  DiscoveryWarning,
  ScanJobInfo,
} from "../services/websocket";
import {
  getAuthorizedDeviceScan,
  startAuthorizedDeviceScan,
  stopAuthorizedDeviceScan,
} from "../services/devices";

interface DevicesPageProps {
  devices: DeviceInfo[];
  diagnostics: DeviceDiagnostics | null;
  loading: boolean;
  error: string | null;
  lastUpdated: number | null;
  onRefresh: () => void;
}

const warningKeys: Record<DiscoveryWarning, TranslationKey> = {
  no_arp_responses: "noArpWarning",
  client_isolation_possible: "isolationWarning",
  interface_permissions: "permissionWarning",
  scope_unavailable: "scopeWarning",
  scan_error: "scanErrorWarning",
};

const sourceNames: Record<DiscoverySource, TranslationKey> = {
  "Local Interface": "sourceLocalInterface",
  ARP: "sourceArp",
  "Local ARP Cache": "sourceArpCache",
  "Gateway Neighbor": "sourceGatewayNeighbor",
  "Default Gateway": "sourceDefaultGateway",
  "Passive Traffic": "sourcePassiveTraffic",
  DNS: "sourceDns",
  mDNS: "sourceMdns",
  NetBIOS: "sourceNetbios",
  "Reverse DNS": "sourceReverseDns",
  ICMP: "sourceIcmp",
  LLMNR: "sourceLlmnr",
  DHCP: "sourceDhcp",
  LLDP: "sourceLldp",
  CDP: "sourceCdp",
  SSDP: "sourceSsdp",
  ONVIF: "sourceOnvif",
};

const categoryNames: Record<DeviceCategory, TranslationKey> = {
  Computer: "computer",
  "Mobile Device": "mobileDevice",
  "Network Device": "networkDevice",
  Printer: "printer",
  "IoT Device": "iotDevice",
  "VoIP Device": "voipDevice",
  "Storage Device": "storageDevice",
  Camera: "camera",
  Unknown: "unknown",
};

function deviceTypeKey(deviceType: DeviceInfo["device_type"]): TranslationKey {
  const keys: Record<NonNullable<DeviceInfo["device_type"]>, TranslationKey> = {
    "Desktop Computer": "desktopComputer",
    Laptop: "laptop",
    Server: "server",
    "Mobile Phone": "mobilePhone",
    Tablet: "tablet",
    Router: "routerRole",
    Switch: "switchDevice",
    "Wireless Access Point": "accessPointRole",
    "IP Phone": "ipPhone",
    "PBX / VoIP System": "pbxSystem",
    Printer: "printer",
    "IP Camera": "ipCamera",
    "DVR / NVR": "dvrNvr",
    "NAS / Storage": "nasStorage",
    "IoT Device": "iotDevice",
    Unknown: "unknown",
  };
  return deviceType ? keys[deviceType] : "unknown";
}

const confidenceNames: Record<
  NonNullable<DeviceInfo["classification_confidence"]>,
  TranslationKey
> = {
  high: "confidenceHigh",
  medium: "confidenceMedium",
  low: "confidenceLow",
  unknown: "confidenceUnknown",
};

const confidenceColors: Record<
  NonNullable<DeviceInfo["classification_confidence"]>,
  string
> = {
  high: "text-emerald-300",
  medium: "text-amber-300",
  low: "text-orange-300",
  unknown: "text-slate-400",
};

function classificationReasonKey(
  reason: string
): TranslationKey {
  switch (reason) {
    case "default_gateway":
      return "reasonDefaultGateway";
    case "hostname_category_match":
      return "reasonHostnameCategory";
    case "hostname_type_match":
      return "reasonHostnameType";
    case "local_interface":
      return "reasonLocalInterface";
    case "network_service_evidence":
      return "reasonNetworkService";
    case "netbios_evidence":
      return "reasonNetbios";
    case "device_subtype_unknown":
      return "reasonUnknownSubtype";
    case "insufficient_evidence":
      return "reasonInsufficientEvidence";
    case "limited_classification_evidence":
      return "reasonLimitedEvidence";
    default:
      return "unknown";
  }
}

function discoveryModeKey(mode: DeviceInfo["discovery_mode"]): TranslationKey {
  if (mode === "same_l2") return "sameLayer2";
  if (mode === "routed") return "routedNetwork";
  if (mode === "mac_only") return "macOnly";
  return "localScope";
}

const roleNames: Record<DeviceRole, TranslationKey> = {
  Gateway: "gatewayRole",
  Router: "routerRole",
  "Access Point": "accessPointRole",
  "Managed Switch": "managedSwitchRole",
};

const tabs: { id: "all" | DeviceCategory | "printersIot"; label: TranslationKey }[] = [
  { id: "all", label: "allDevices" },
  { id: "Computer", label: "computers" },
  { id: "Mobile Device", label: "mobileDevices" },
  { id: "Network Device", label: "networkDevices" },
  { id: "printersIot", label: "printersIot" },
  { id: "Camera", label: "cameras" },
  { id: "VoIP Device", label: "voipDevices" },
  { id: "Storage Device", label: "storageDevices" },
  { id: "Unknown", label: "unknownDevices" },
];

type DeviceStatusFilter = "all" | DeviceInfo["status"];
type DeviceGroup = "none" | "network" | "interface" | "category" | "mode";
interface SavedScanRange {
  value: string;
  enabled: boolean;
}

function readSavedScanRanges(): SavedScanRange[] {
  try {
    const stored: unknown = JSON.parse(localStorage.getItem("packet-analyzer-scan-ranges") ?? "[]");
    if (
      Array.isArray(stored) &&
      stored.every(
        (item) =>
          item &&
          typeof item === "object" &&
          typeof item.value === "string" &&
          typeof item.enabled === "boolean",
      )
    ) {
      return stored;
    }
  } catch (error) {
    console.error("Could not read saved custom scan ranges.", error);
  }
  return [];
}

function downloadDeviceExport(devices: DeviceInfo[], format: "csv" | "json") {
  const contents =
    format === "json"
      ? JSON.stringify(devices, null, 2)
      : [
          [
            "ip_addresses",
            "mac_address",
            "hostname",
            "vendor",
            "category",
            "device_type",
            "classification_confidence",
            "classification_reasons",
            "status",
            "identity_confidence",
            "interface",
            "network_cidrs",
            "discovery_sources",
            "last_seen",
            "last_successful_reachability_check",
            "last_scan_attempt",
            "last_cache_read",
          ],
          ...devices.map((device) => [
            device.ip_addresses.join(";"),
            device.mac_address ?? "",
            device.hostname ?? "",
            device.vendor ?? "",
            device.category ?? "Unknown",
            device.device_type ?? "Unknown",
            device.classification_confidence ?? "unknown",
            (device.classification_reasons ?? []).join(";"),
            device.status,
            device.identity_confidence,
            device.interface ?? "",
            device.network_cidrs.join(";"),
            (device.discovery_sources ?? []).join(";"),
            device.last_seen ?? "",
            device.last_successful_reachability_check ?? "",
            device.last_scan_attempt ?? "",
            device.last_cache_read ?? "",
          ]),
        ]
          .map((row) => row.map(escapeCsvField).join(","))
          .join("\r\n");
  downloadExport(
    `packet-analyzer-devices.${format}`,
    contents,
    format === "json" ? "application/json" : "text/csv;charset=utf-8",
  );
}

export default function DevicesPage({
  devices,
  diagnostics,
  loading,
  error,
  lastUpdated,
  onRefresh,
}: DevicesPageProps) {
  const { t } = useLocale();
  const [adapter, setAdapter] = useState<{
    interface: string;
    description: string;
  } | null>(null);

  useEffect(() => {
    if (!diagnostics?.selected_interface) return;
    const controller = new AbortController();

    void fetch("/api/dhcp/windows", {
      signal: controller.signal,
      cache: "no-store",
    })
      .then(async (response) => {
        if (!response.ok) return;
        const result = await response.json();
        if (
          !controller.signal.aborted &&
          typeof result?.interface === "string" &&
          typeof result?.configuration?.Description === "string"
        ) {
          setAdapter({
            interface: result.interface,
            description: result.configuration.Description,
          });
        }
      })
      .catch(() => undefined);

    return () => controller.abort();
  }, [diagnostics?.selected_interface, lastUpdated]);

  const formatInterface = (value?: string | null) =>
    value && adapter?.interface === value
      ? adapter.description
      : value;

  const [selectedTab, setSelectedTab] = useState<(typeof tabs)[number]["id"]>("all");
  const [statusFilter, setStatusFilter] = useState<DeviceStatusFilter>("all");
  const [search, setSearch] = useState("");
  const [groupBy, setGroupBy] = useState<DeviceGroup>("none");
  const [scanRanges, setScanRanges] = useState<SavedScanRange[]>(readSavedScanRanges);
  const [newScanRange, setNewScanRange] = useState("");
  const [scanInterface, setScanInterface] = useState("");
  const [scanMode, setScanMode] = useState<"same_l2" | "routed">("routed");
  const [timeoutSeconds, setTimeoutSeconds] = useState(1);
  const [scanRetries, setScanRetries] = useState(0);
  const [scanJob, setScanJob] = useState<ScanJobInfo | null>(null);
  const [customScanError, setCustomScanError] = useState<string | null>(null);
  const [rangeError, setRangeError] = useState<string | null>(null);

  const [scanRangesReady, setScanRangesReady] = useState(false);

  useEffect(() => {
    let active = true;
    void loadPreferences()
      .then((preferences) => {
        if (active) {
          setScanRanges(preferences.scan_ranges);
          setScanRangesReady(true);
        }
      })
      .catch((error) => console.error("Scan ranges load failed.", error));
    return () => { active = false; };
  }, []);

  useEffect(() => {
    localStorage.setItem("packet-analyzer-scan-ranges", JSON.stringify(scanRanges));
    if (scanRangesReady) {
      savePreferences({ scan_ranges: scanRanges });
    }
  }, [scanRanges, scanRangesReady]);

  useEffect(() => {
    if (!scanInterface && diagnostics?.selected_interface) {
      setScanInterface(diagnostics.selected_interface);
    }
  }, [diagnostics?.selected_interface, scanInterface]);

  useEffect(() => {
    if (!scanJob || (scanJob.status !== "queued" && scanJob.status !== "running")) return;
    let active = true;
    let timer: number | undefined;
    const poll = async () => {
      try {
        const nextJob = await getAuthorizedDeviceScan(scanJob.scan_id);
        if (!active) return;
        setCustomScanError(null);
        setScanJob(nextJob);
        if (nextJob.status === "completed" || nextJob.status === "stopped") {
          void onRefresh();
        } else if (nextJob.status === "failed") {
          setCustomScanError(nextJob.error ?? t("customScanFailed"));
        } else {
          timer = window.setTimeout(poll, 500);
        }
      } catch (scanError) {
        if (active) {
          setCustomScanError(
            scanError instanceof Error ? scanError.message : t("customScanFailed"),
          );
          timer = window.setTimeout(poll, 1000);
        }
      }
    };
    void poll();
    return () => {
      active = false;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [onRefresh, scanJob?.scan_id, scanJob?.status, t]);

  const addScanRange = () => {
    const value = newScanRange.trim();
    if (!value) return;
    if (scanRanges.some((range) => range.value.toLocaleLowerCase() === value.toLocaleLowerCase())) {
      setRangeError(t("duplicateRange"));
      return;
    }
    setScanRanges((ranges) => [...ranges, { value, enabled: true }]);
    setNewScanRange("");
    setRangeError(null);
  };

  const editScanRange = (index: number, value: string) => {
    if (
      scanRanges.some(
        (range, rangeIndex) =>
          rangeIndex !== index &&
          range.value.trim().toLocaleLowerCase() === value.trim().toLocaleLowerCase(),
      )
    ) {
      setRangeError(t("duplicateRange"));
      return;
    }
    setRangeError(null);
    setScanRanges((ranges) =>
      ranges.map((item, itemIndex) =>
        itemIndex === index ? { ...item, value } : item,
      ),
    );
  };

  const startCustomScan = async () => {
    setCustomScanError(null);
    try {
      const job = await startAuthorizedDeviceScan({
        ranges: scanRanges.filter((range) => range.enabled).map((range) => range.value),
        interface: scanInterface.trim() || null,
        mode: scanMode,
        timeout_seconds: timeoutSeconds,
        retries: scanRetries,
      });
      setScanJob(job);
    } catch (scanError) {
      setCustomScanError(
        scanError instanceof Error ? scanError.message : t("customScanFailed"),
      );
    }
  };

  const stopCustomScan = async () => {
    if (!scanJob) return;
    try {
      setScanJob(await stopAuthorizedDeviceScan(scanJob.scan_id));
    } catch (scanError) {
      setCustomScanError(
        scanError instanceof Error ? scanError.message : t("customScanFailed"),
      );
    }
  };
  const categoryCounts = devices.reduce<Record<DeviceCategory, number>>(
    (counts, device) => {
      counts[device.category ?? "Unknown"] += 1;
      return counts;
    },
    {
      Computer: 0,
      "Mobile Device": 0,
      "Network Device": 0,
      Printer: 0,
      "IoT Device": 0,
      "VoIP Device": 0,
      "Storage Device": 0,
      Camera: 0,
      Unknown: 0,
    },
  );
  const visibleDevices = useMemo(() => devices.filter((device) => {
    const category = device.category ?? "Unknown";
    const categoryMatches =
      selectedTab === "all" ||
      (selectedTab === "printersIot"
        ? category === "Printer" || category === "IoT Device"
        : category === selectedTab);
    const query = search.trim().toLocaleLowerCase();
    const searchable = [
      ...device.ip_addresses,
      device.mac_address ?? "",
      device.hostname ?? "",
      device.vendor ?? "",
      category,
      device.device_type ?? "",
    ].join(" ").toLocaleLowerCase();
    return (
      categoryMatches &&
      (statusFilter === "all" || device.status === statusFilter) &&
      (!query || searchable.includes(query))
    );
  }), [devices, search, selectedTab, statusFilter]);
  const orderedDevices = useMemo(() => {
    const groupValue = (device: DeviceInfo) => {
      if (groupBy === "network") return device.network_cidrs[0] ?? t("unknown");
      if (groupBy === "interface") return device.interface ?? t("unknown");
      if (groupBy === "category") return device.category ?? "Unknown";
      if (groupBy === "mode") return device.discovery_mode;
      return "";
    };
    return [...visibleDevices].sort((left, right) =>
      groupValue(left).localeCompare(groupValue(right)) ||
      (left.ip_address ?? "").localeCompare(right.ip_address ?? "", undefined, { numeric: true }) ||
      left.device_id.localeCompare(right.device_id),
    );
  }, [groupBy, t, visibleDevices]);

  return (
    <section className="space-y-5">
      <div className="panel-card flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="section-label">{t("localDiscovery")}</p>
          <h2 className="mt-2 text-xl font-semibold text-white">{t("devices")}</h2>
          <p className="mt-1 text-sm text-slate-400">{t("devicePageDescription")}</p>
          <p className="mt-2 text-xs text-slate-500">
            {lastUpdated
              ? `${t("lastScanned")} ${new Date(lastUpdated).toLocaleTimeString()} · ${t("refreshEveryMinute")}`
              : t("initialScan")}
          </p>
        </div>
        <button
          className="toolbar-button toolbar-primary inline-flex items-center justify-center gap-2"
          disabled={loading}
          onClick={onRefresh}
          type="button"
        >
          {loading && <span className="loading-spinner" aria-hidden="true" />}
          {!loading && <AppIcon name="refresh" />}
          {loading ? t("scanning") : t("refreshDevices")}
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-900/60 bg-rose-950/30 px-4 py-3 text-sm text-rose-200" role="alert">
          {t("scanFailed")}
          {diagnostics?.warnings.length ? null : `: ${t("connectionError")}`}
        </div>
      )}

      <div className="panel-card overflow-hidden p-0">
        <div className="border-b border-slate-800 px-5 py-4">
          <h3 className="font-semibold text-white">{t("detectedDevices")}</h3>
          <p className="mt-1 text-xs text-slate-500">
            {visibleDevices.length.toLocaleString()}{" "}
            {t(visibleDevices.length === 1 ? "deviceSingular" : "deviceCount")} · {t("offlineAfter")}
          </p>
          <p className="mt-2 text-xs leading-5 text-slate-500">{t("classificationHelp")}</p>
          <div className="mt-4 flex flex-wrap gap-2">
            <button className="toolbar-button" onClick={() => downloadDeviceExport(visibleDevices, "csv")} type="button">
              <AppIcon name="download" />{t("exportCsv")}
            </button>
            <button className="toolbar-button" onClick={() => downloadDeviceExport(visibleDevices, "json")} type="button">
              <AppIcon name="download" />{t("exportJson")}
            </button>
          </div>
        </div>
        <div className="flex flex-wrap gap-2 border-b border-slate-800 px-5 py-3" role="tablist" aria-label={t("detectedDevices")}>
          {tabs.map((tab, index) => {
            const count = tab.id === "all"
              ? devices.length
              : tab.id === "printersIot"
                ? categoryCounts.Printer + categoryCounts["IoT Device"]
                : categoryCounts[tab.id];
            return (
              <button
                aria-selected={selectedTab === tab.id}
                aria-controls="devices-tab-panel"
                className={`filter-button ${selectedTab === tab.id ? "filter-button-active" : ""}`}
                id={`devices-tab-${index}`}
                key={tab.id}
                onClick={() => setSelectedTab(tab.id)}
                role="tab"
                type="button"
              >
                <AppIcon name={
                  tab.id === "all" ? "dashboard" :
                  tab.id === "printersIot" ? "printer" :
                  deviceIconName(null, tab.id)
                } />
                {t(tab.label)} ({count})
              </button>
            );
          })}
        </div>
        <div className="flex flex-col gap-3 border-b border-slate-800 px-5 py-3 sm:flex-row">
          <input
            aria-label={t("searchDevices")}
            className="min-w-0 flex-1 rounded-lg border border-slate-700 bg-slate-950/70 px-3 py-2 text-sm text-slate-100 outline-none focus:border-cyan-600"
            onChange={(event) => setSearch(event.target.value)}
            placeholder={t("searchDevices")}
            type="search"
            value={search}
          />
          <label className="flex items-center gap-2 text-sm text-slate-400">
            {t("status")}
            <select
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
              onChange={(event) => setStatusFilter(event.target.value as DeviceStatusFilter)}
              value={statusFilter}
            >
              <option value="all">{t("all")}</option>
              <option value="Online">{t("online")}</option>
              <option value="Offline">{t("offline")}</option>
              <option value="Unknown">{t("unverified")}</option>
            </select>
          </label>
          <label className="flex items-center gap-2 text-sm text-slate-400">
            {t("groupBy")}
            <select
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
              onChange={(event) => setGroupBy(event.target.value as DeviceGroup)}
              value={groupBy}
            >
              <option value="none">{t("noGrouping")}</option>
              <option value="network">{t("groupByNetwork")}</option>
              <option value="interface">{t("groupByInterface")}</option>
              <option value="category">{t("groupByCategory")}</option>
              <option value="mode">{t("discoveryMode")}</option>
            </select>
          </label>
        </div>
        <div
          id="devices-tab-panel"
          role="tabpanel"
          aria-labelledby={`devices-tab-${tabs.findIndex((tab) => tab.id === selectedTab)}`}
        >
          {loading && devices.length === 0 ? (
            <div className="flex items-center justify-center gap-3 px-5 py-14 text-sm text-slate-400" role="status">
              <span className="loading-spinner" />
              {t("scanning")}
            </div>
          ) : visibleDevices.length === 0 ? (
            <div className="px-5 py-14 text-center">
              <p className="font-medium text-slate-300">
                {devices.length > 0 ? t("noDevicesInCategory") : t("noDevices")}
              </p>
              {devices.length === 0 && (
                <p className="mt-2 text-sm text-slate-500">{t("noDevicesHelp")}</p>
              )}
            </div>
          ) : (
            <div className="devices-table-scroll">
              <table className="devices-table min-w-[1400px] w-full text-sm">
              <thead className="bg-slate-900/60 text-xs uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="px-5 py-3 font-medium">{t("ipAddress")}</th>
                  <th className="px-5 py-3 font-medium">{t("macAddress")}</th>
                  <th className="px-5 py-3 font-medium">{t("hostname")}</th>
                  <th className="px-5 py-3 font-medium">{t("vendor")}</th>
                  <th className="px-5 py-3 font-medium">{t("category")}</th>
                  <th className="px-5 py-3 font-medium">{t("deviceType")}</th>
                  <th className="px-5 py-3 font-medium">{t("networkRoles")}</th>
                  <th className="px-5 py-3 font-medium">{t("networkCidr")}</th>
                  <th className="px-5 py-3 font-medium">{t("interface")}</th>
                  <th className="px-5 py-3 font-medium">{t("discoveryMode")}</th>
                  <th className="px-5 py-3 font-medium">{t("sources")}</th>
                  <th className="px-5 py-3 font-medium">{t("status")}</th>
                  <th className="px-5 py-3 font-medium">{t("lastConfirmed")}</th>
                  <th className="px-5 py-3 font-medium">{t("lastReachabilityCheck")}</th>
                  <th className="px-5 py-3 font-medium">{t("lastScanAttempt")}</th>
                  <th className="px-5 py-3 font-medium">{t("lastCacheRead")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {orderedDevices.map((device, index) => {
                  const group =
                    groupBy === "network"
                      ? device.network_cidrs[0] ?? t("unknown")
                      : groupBy === "interface"
                        ? device.interface ?? t("unknown")
                        : groupBy === "category"
                          ? t(categoryNames[device.category ?? "Unknown"])
                            : groupBy === "mode"
                              ? t(discoveryModeKey(device.discovery_mode))
                          : null;
                  const previous = orderedDevices[index - 1];
                  const previousGroup = previous
                    ? groupBy === "network"
                      ? previous.network_cidrs[0] ?? t("unknown")
                      : groupBy === "interface"
                        ? previous.interface ?? t("unknown")
                        : groupBy === "category"
                          ? t(categoryNames[previous.category ?? "Unknown"])
                            : groupBy === "mode"
                              ? t(discoveryModeKey(previous.discovery_mode))
                          : null
                    : null;
                  return (
                  <Fragment key={device.device_id}>
                  {group !== null && group !== previousGroup && (
                    <tr className="bg-slate-900/80">
                      <td className="px-5 py-2 text-xs font-semibold uppercase tracking-wide text-cyan-300" colSpan={16}>
                        {t("groupBy")}: {group}
                      </td>
                    </tr>
                  )}
                  <tr
                    className={`text-slate-300 ${device.category === "Network Device" || (device.network_roles?.length ?? 0) > 0 ? "device-network-row bg-amber-950/20 hover:bg-amber-950/35" : ""}`}
                  >
                    <td className="px-5 py-3 font-mono text-cyan-200">{device.ip_addresses.length
                        ? device.ip_addresses.map((ip) => (
                            <span className="block whitespace-nowrap" dir="ltr" key={ip}>{ip}</span>
                          ))
                        : t("notAvailable")}</td>
                    <td className="px-5 py-3 text-xs">
                      <div className="font-mono whitespace-nowrap" dir="ltr">
                        {device.mac_address ?? "\u2014"}
                      </div>
                      {device.mac_is_locally_administered === true && (
                        <div className="device-local-mac mt-1">
                          {document.documentElement.lang.startsWith("ar")
                            ? "\u0639\u0646\u0648\u0627\u0646 MAC \u0645\u062f\u0627\u0631 \u0645\u062d\u0644\u064a\u0627\u064b"
                            : "Locally administered MAC"}
                        </div>
                      )}
                    </td>
                    <td className="px-5 py-3">{device.hostname ?? "—"}</td>
                    <td className="px-5 py-3">
                      <div className="space-y-1">
                        <div className="font-medium">
                          {device.vendor ?? device.inferred_vendor ?? t("unknown")}
                        </div>
                        {!device.vendor && device.inferred_vendor && (
                          <div className="text-xs text-slate-400">
                            {document.documentElement.lang.startsWith("ar")
                              ? "\u0645\u0633\u062a\u0646\u062a\u062c \u0645\u0646 \u0627\u0633\u0645 \u0627\u0644\u062c\u0647\u0627\u0632"
                              : "Inferred from hostname"}
                          </div>
                        )}
                        {device.vendor && device.inferred_vendor && (
                          <div className="text-xs text-slate-400">
                            {document.documentElement.lang.startsWith("ar")
                              ? "\u0627\u0633\u062a\u0646\u062a\u0627\u062c \u0627\u0644\u0627\u0633\u0645"
                              : "Hostname inference"}: {device.inferred_vendor}
                          </div>
                        )}
                      </div>
                    </td>
                    <td className="px-5 py-3">
                      <span className="device-category-badge inline-flex whitespace-nowrap rounded-md border border-cyan-900/70 bg-cyan-950/35 px-2 py-1 text-xs text-cyan-100">
                        {t(categoryNames[device.category ?? "Unknown"])}
                      </span>
                    </td>
                    <td className="px-5 py-3">
                      <div className="min-w-[180px] space-y-1">
                        <div className="font-medium">
                          <AppIcon name={deviceIconName(device.device_type, device.category)} />{t(deviceTypeKey(device.device_type))}
                        </div>
                        <div className="text-xs text-slate-400">
                          {t("classificationConfidence")}:{" "}
                          <span className={`font-semibold ${confidenceColors[device.classification_confidence ?? "unknown"] ?? confidenceColors.unknown}`}>
                            {t(confidenceNames[device.classification_confidence ?? "unknown"] ?? "confidenceUnknown")}
                          </span>
                        </div>
                        {(device.classification_reasons ?? []).length > 0 && (
                          <div className="space-y-0.5 text-xs leading-relaxed text-slate-400">
                            {Array.from(new Set(device.classification_reasons ?? [])).map((reason) => (
                              <div key={reason}>
                                {t(classificationReasonKey(reason))}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </td>
                    <td className="px-5 py-3">
                      <div className="flex flex-wrap gap-1">
                        {(device.network_roles ?? []).map((role) => (
                          <span className="rounded border border-amber-700/60 bg-amber-950/40 px-1.5 py-0.5 text-[0.65rem] font-semibold text-amber-200" key={role}>
                            {t(roleNames[role])}
                          </span>
                        ))}
                        {device.network_roles?.length ? null : "—"}
                      </div>
                    </td>
                    <td className="px-5 py-3 font-mono text-xs">{device.network_cidrs.join(", ") || "—"}</td>
                    <td className="px-5 py-3 text-xs" title={device.interface ?? ""}>
                      {formatInterface(device.interface) ?? "—"}
                    </td>
                    <td className="px-5 py-3 text-xs">{t(discoveryModeKey(device.discovery_mode))}</td>
                    <td className="px-5 py-3">
                      <div className="flex flex-wrap gap-1">
                        {(device.discovery_sources ?? []).map((source) => (
                          <span className="rounded border border-slate-700 px-1.5 py-0.5 text-[0.65rem] text-slate-300" key={source}>
                            {t(sourceNames[source])}
                          </span>
                        ))}
                        {device.discovery_sources?.length ? null : "—"}
                      </div>
                    </td>
                    <td className="px-5 py-3">
                      <span className={`device-status device-status-${device.status.toLowerCase()}`}>
                        <span className="status-dot" />
                        {device.status === "Online"
                          ? t("online")
                          : device.status === "Offline"
                            ? t("offline")
                            : t("unverified")}
                      </span>
                    </td>
                    <td className="px-5 py-3 text-xs text-slate-400">
                      {device.last_confirmed_at
                        ? new Date(device.last_confirmed_at).toLocaleString()
                        : t("notAvailable")}
                    </td>
                    <td className="px-5 py-3 text-xs text-slate-400">
                      {device.last_successful_reachability_check
                        ? new Date(device.last_successful_reachability_check).toLocaleString()
                        : t("notAvailable")}
                    </td>
                    <td className="px-5 py-3 text-xs text-slate-400">
                      {device.last_scan_attempt
                        ? new Date(device.last_scan_attempt).toLocaleString()
                        : t("notAvailable")}
                    </td>
                    <td className="px-5 py-3 text-xs text-slate-400">
                      {device.last_cache_read
                        ? new Date(device.last_cache_read).toLocaleString()
                        : t("notAvailable")}
                    </td>
                  </tr>
                  </Fragment>
                  );
                })}
              </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
      <details className="panel-card collapsible-panel">
        <summary className="collapsible-summary">
          <AppIcon name="info" />
          <span>{t("discoveryDiagnostics")}</span>
          {diagnostics?.warnings.length ? (
            <span className="text-xs text-amber-400">
              {diagnostics.warnings.length} {t("discoveryWarnings")}
            </span>
          ) : null}
        </summary>
        {diagnostics ? (
          <>
            <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {([
                ["interface", formatInterface(diagnostics.selected_interface)],
                ["localIp", diagnostics.local_ip],
                ["networkCidr", diagnostics.network_cidr],
                ["gateway", diagnostics.gateway],
                ["targetRange", diagnostics.scan_target_range],
                ["arpResponses", diagnostics.arp_response_count.toLocaleString()],
                ["icmpResponses", diagnostics.icmp_response_count.toLocaleString()],
                ["arpDevices", diagnostics.arp_discovery_count.toLocaleString()],
                ["passiveDiscoveries", (diagnostics.passive_discovery_count ?? 0).toLocaleString()],
                ["dhcpDiscoveries", (diagnostics.dhcp_discovery_count ?? 0).toLocaleString()],
                ["dnsDiscoveries", (diagnostics.dns_discovery_count ?? 0).toLocaleString()],
                ["mdnsDiscoveries", (diagnostics.mdns_discovery_count ?? 0).toLocaleString()],
                ["llmnrDiscoveries", (diagnostics.llmnr_discovery_count ?? 0).toLocaleString()],
                ["netbiosDiscoveries", (diagnostics.netbios_discovery_count ?? 0).toLocaleString()],
                ["neighborCacheDevices", diagnostics.neighbor_cache_discovery_count.toLocaleString()],
                ["targetCount", diagnostics.scan_target_count.toLocaleString()],
                ["requestsSent", diagnostics.requests_sent.toLocaleString()],
                ["responsesReceived", diagnostics.responses_received.toLocaleString()],
                ["validObservations", diagnostics.valid_observations.toLocaleString()],
                ["rejectedObservations", diagnostics.rejected_observations.toLocaleString()],
                ["uniqueConfirmedDevices", diagnostics.unique_confirmed_devices.toLocaleString()],
                ["newlyDiscoveredDevices", diagnostics.newly_discovered_devices.toLocaleString()],
                ["unresolvedTargets", diagnostics.unresolved_targets.toLocaleString()],
                ["identityConflicts", diagnostics.identity_conflicts.toLocaleString()],
                ["scanDuration", `${diagnostics.scan_duration_ms.toLocaleString()} ms`],
              ] as const).map(([label, value]) => (
                <div className="inspector-field" key={label}>
                  <dt>{t(label)}</dt>
                  <dd>{value ?? "—"}</dd>
                </div>
              ))}
            </dl>
            <div className="mt-4 grid gap-3 lg:grid-cols-2">
              {([
                ["perInterfaceResults", diagnostics.per_interface_results],
                ["perNetworkResults", diagnostics.per_network_results],
              ] as const).map(([label, results]) => (
                <div className="inspector-field" key={label}>
                  <h4 className="mb-2 text-xs font-semibold">{t(label)}</h4>
                  {Object.keys(results).length ? (
                    <ul className="space-y-1 text-xs text-slate-400">
                      {Object.entries(results).map(([name, counts]) => (
                        <li key={name}>
                          <span className="font-mono text-slate-200">{name}</span>
                          {" · "}{t("targetCount")}: {counts.target_addresses ?? 0}
                          {" · "}{t("requestsSent")}: {counts.requests_sent ?? 0}
                          {" · "}{t("responsesReceived")}: {counts.responses_received ?? 0}
                          {" · "}{t("validObservations")}: {counts.valid_observations ?? 0}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-xs text-slate-500">{t("notAvailable")}</p>
                  )}
                </div>
              ))}
            </div>
            <div className="mt-3 inspector-field">
              <h4 className="mb-2 text-xs font-semibold">{t("rejectionReasons")}</h4>
              {Object.keys(diagnostics.rejection_reasons).length ? (
                <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-amber-200">
                  {Object.entries(diagnostics.rejection_reasons).map(([reason, count]) => (
                    <li key={reason}>{reason}: {count.toLocaleString()}</li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-slate-500">{t("noRejectedObservations")}</p>
              )}
            </div>
            {diagnostics.warnings.length > 0 && (
              <div className="mt-4 rounded-xl border border-amber-900/60 bg-amber-950/25 p-4" role="status">
                <h4 className="text-sm font-semibold text-amber-200">{t("discoveryWarnings")}</h4>
                <ul className="mt-2 list-inside list-disc space-y-1 text-sm text-amber-100/90">
                  {diagnostics.warnings.map((warning) => (
                    <li key={warning}>{t(warningKeys[warning])}</li>
                  ))}
                </ul>
              </div>
            )}
          </>
        ) : (
          <p className="text-sm text-slate-500">{t("waitingDiagnostics")}</p>
        )}
      </details>

      <details className="panel-card space-y-4 collapsible-panel">
        <summary className="collapsible-summary">
          <AppIcon name="scan" />
          <span>{t("customScanRanges")}</span>
          <span className="text-xs text-slate-400">
            ({scanRanges.length})
          </span>
        </summary>
        <p className="mt-1 text-sm leading-6 text-slate-400">{t("customScanSafety")}</p>
        <div className="flex flex-col gap-3 lg:flex-row lg:items-end">
          <label className="flex min-w-0 flex-1 flex-col gap-1 text-xs text-slate-400">
            {t("selectedInterface")}
            <input
              className="rounded-lg border border-slate-700 bg-slate-950/70 px-3 py-2 text-sm text-slate-100"
              onChange={(event) => setScanInterface(event.target.value)}
              placeholder={t("routeSelectedAutomatically")}
              value={scanInterface}
            />
          </label>
          <label className="flex items-center gap-2 text-sm text-slate-400">
            {t("scanTimeout")}
            <select
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
              onChange={(event) => setTimeoutSeconds(Number(event.target.value))}
              value={timeoutSeconds}
            >
              <option value={0.5}>0.5 s</option>
              <option value={1}>1 s</option>
              <option value={2}>2 s</option>
              <option value={3}>3 s</option>
            </select>
          </label>
          <label className="flex items-center gap-2 text-sm text-slate-400">
            {t("scanRetries")}
            <select
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
              onChange={(event) => setScanRetries(Number(event.target.value))}
              value={scanRetries}
            >
              <option value={0}>0</option>
              <option value={1}>1</option>
            </select>
          </label>
          <label className="flex items-center gap-2 text-sm text-slate-400">
            {t("discoveryMode")}
            <select
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
              onChange={(event) => setScanMode(event.target.value as "same_l2" | "routed")}
              value={scanMode}
            >
              <option value="same_l2">{t("sameLayer2")}</option>
              <option value="routed">{t("routedNetwork")}</option>
            </select>
          </label>
        </div>
        <div className="space-y-2">
          {scanRanges.map((range, index) => (
            <div className="flex flex-col gap-2 sm:flex-row" key={index}>
              <label className="flex items-center gap-2 text-sm text-slate-300">
                <input
                  checked={range.enabled}
                  onChange={(event) =>
                    setScanRanges((ranges) =>
                      ranges.map((item, itemIndex) =>
                        itemIndex === index ? { ...item, enabled: event.target.checked } : item,
                      ),
                    )
                  }
                  type="checkbox"
                />
                {t("enabled")}
              </label>
              <input
                aria-label={t("customScanRange")}
                className="min-w-0 flex-1 rounded-lg border border-slate-700 bg-slate-950/70 px-3 py-2 font-mono text-sm text-slate-100"
                onChange={(event) => editScanRange(index, event.target.value)}
                value={range.value}
              />
              <button
                className="toolbar-button"
                onClick={() =>
                  setScanRanges((ranges) => ranges.filter((_, itemIndex) => itemIndex !== index))
                }
                type="button"
              >
                <AppIcon name="trash" />{t("removeRange")}
              </button>
            </div>
          ))}
        </div>
        <div className="flex flex-col gap-2 sm:flex-row">
          <input
            aria-label={t("customScanRange")}
            className="min-w-0 flex-1 rounded-lg border border-slate-700 bg-slate-950/70 px-3 py-2 font-mono text-sm text-slate-100"
            onChange={(event) => setNewScanRange(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter") addScanRange();
            }}
            placeholder={t("rangeExamples")}
            value={newScanRange}
          />
          <button className="toolbar-button" onClick={addScanRange} type="button">
            <AppIcon name="plus" />{t("addRange")}
          </button>
        </div>
        {rangeError && <p className="text-sm text-amber-300" role="alert">{rangeError}</p>}
        {customScanError && <p className="text-sm text-rose-300" role="alert">{customScanError}</p>}
        <div className="flex flex-wrap items-center gap-3">
          {scanJob?.status === "queued" || scanJob?.status === "running" ? (
            <button className="toolbar-button" onClick={() => void stopCustomScan()} type="button">
              <AppIcon name="stop" />{t("stopScan")}
            </button>
          ) : (
            <button
              className="toolbar-button toolbar-primary"
              disabled={scanRanges.every((range) => !range.enabled)}
              onClick={() => void startCustomScan()}
              type="button"
            >
              <AppIcon name="scan" />{t("startAuthorizedScan")}
            </button>
          )}
          {scanJob && (
            <div className="min-w-56 flex-1" role="status">
              <div className="mb-1 flex justify-between gap-3 text-xs text-slate-400">
                <span>{t(`scanStatus${scanJob.status[0].toUpperCase()}${scanJob.status.slice(1)}` as TranslationKey)}</span>
                <span>
                  {scanJob.completed_targets.toLocaleString()} / {scanJob.total_targets.toLocaleString()}
                  {" · "}{scanJob.responses_received.toLocaleString()} {t("responsesReceived").toLocaleLowerCase()}
                </span>
              </div>
              <progress
                className="h-2 w-full accent-cyan-400"
                max={scanJob.total_targets || 1}
                value={scanJob.completed_targets}
              />
            </div>
          )}
        </div>
      </details>

    </section>
  );
}
