import type {
  DeviceCategory,
  DeviceDiagnostics,
  DeviceInfo,
  DeviceRole,
  DeviceType,
  DiscoverySource,
  DiscoveryWarning,
  ScanJobInfo,
} from "./websocket";

function isDeviceInfo(value: unknown): value is DeviceInfo {
  if (!value || typeof value !== "object") return false;
  const device = value as Partial<DeviceInfo>;
  return (
    typeof device.device_id === "string" &&
    (device.ip_address === null || typeof device.ip_address === "string") &&
    Array.isArray(device.ip_addresses) &&
    device.ip_addresses.every((address) => typeof address === "string") &&
    (device.mac_address === null || typeof device.mac_address === "string") &&
    (device.hostname === null || typeof device.hostname === "string") &&
    (device.vendor === null || typeof device.vendor === "string") &&
    (device.status === "Online" || device.status === "Offline" || device.status === "Unknown") &&
    (device.last_seen === null || typeof device.last_seen === "string") &&
    (device.last_confirmed_at === null || typeof device.last_confirmed_at === "string") &&
    (device.last_successful_reachability_check === null ||
      typeof device.last_successful_reachability_check === "string") &&
    (device.last_scan_attempt === null || typeof device.last_scan_attempt === "string") &&
    (device.last_cache_read === null || typeof device.last_cache_read === "string") &&
    (device.interface === null || typeof device.interface === "string") &&
    Array.isArray(device.network_cidrs) &&
    device.network_cidrs.every((network) => typeof network === "string") &&
    (device.discovery_mode === "local" ||
      device.discovery_mode === "same_l2" ||
      device.discovery_mode === "routed" ||
      device.discovery_mode === "mac_only") &&
    (device.identity_confidence === "verified" ||
      device.identity_confidence === "observed" ||
      device.identity_confidence === "unverified") &&
    Array.isArray(device.identity_conflicts) &&
    device.identity_conflicts.every((conflict) => typeof conflict === "string") &&
    (device.discovery_sources === undefined ||
      (Array.isArray(device.discovery_sources) &&
        device.discovery_sources.every(isDiscoverySource))) &&
    (device.category === undefined || isDeviceCategory(device.category)) &&
    (device.device_type === undefined || isDeviceType(device.device_type)) &&
    (device.classification_confidence === undefined ||
      device.classification_confidence === "high" ||
      device.classification_confidence === "medium" ||
      device.classification_confidence === "low" ||
      device.classification_confidence === "unknown") &&
    (device.classification_reasons === undefined ||
      (Array.isArray(device.classification_reasons) &&
        device.classification_reasons.every(
          (reason) => typeof reason === "string"
        ))) &&
    (device.network_roles === undefined ||
      (Array.isArray(device.network_roles) && device.network_roles.every(isDeviceRole)))
  );
}

function isDeviceCategory(value: unknown): value is DeviceCategory {
  return (
    value === "Computer" ||
    value === "Mobile Device" ||
    value === "Network Device" ||
    value === "Printer" ||
    value === "IoT Device" ||
    value === "VoIP Device" ||
    value === "Storage Device" ||
    value === "Camera" ||
    value === "Unknown"
  );
}

function isDeviceType(value: unknown): value is DeviceType {
  return (
    value === "Desktop Computer" ||
    value === "Laptop" ||
    value === "Server" ||
    value === "Mobile Phone" ||
    value === "Tablet" ||
    value === "Router" ||
    value === "Switch" ||
    value === "Wireless Access Point" ||
    value === "IP Phone" ||
    value === "PBX / VoIP System" ||
    value === "Printer" ||
    value === "IP Camera" ||
    value === "DVR / NVR" ||
    value === "NAS / Storage" ||
    value === "IoT Device" ||
    value === "Unknown"
  );
}

function isDeviceRole(value: unknown): value is DeviceRole {
  return (
    value === "Gateway" ||
    value === "Router" ||
    value === "Access Point" ||
    value === "Managed Switch"
  );
}

function isDiscoverySource(value: unknown): value is DiscoverySource {
  return (
    value === "Local Interface" ||
    value === "ARP" ||
    value === "Local ARP Cache" ||
    value === "Gateway Neighbor" ||
    value === "Default Gateway" ||
    value === "Passive Traffic" ||
    value === "DNS" ||
    value === "mDNS" ||
    value === "NetBIOS" ||
    value === "Reverse DNS" ||
    value === "ICMP" ||
    value === "LLMNR" ||
    value === "DHCP" ||
    value === "LLDP" ||
    value === "CDP" ||
    value === "SSDP" ||
    value === "ONVIF"
  );
}

function isDiscoveryWarning(value: unknown): value is DiscoveryWarning {
  return (
    value === "no_arp_responses" ||
    value === "client_isolation_possible" ||
    value === "interface_permissions" ||
    value === "scope_unavailable" ||
    value === "scan_error"
  );
}

function getErrorMessage(payload: unknown, status: number): string {
  return (
    payload &&
    typeof payload === "object" &&
    "detail" in payload &&
    typeof payload.detail === "string"
  )
    ? payload.detail
    : `Device request failed with HTTP ${status}.`;
}

function isDeviceDiagnostics(value: unknown): value is DeviceDiagnostics {
  if (!value || typeof value !== "object") return false;
  const diagnostics = value as Partial<DeviceDiagnostics>;
  return (
    (diagnostics.selected_interface === null || typeof diagnostics.selected_interface === "string") &&
    (diagnostics.local_ip === null || typeof diagnostics.local_ip === "string") &&
    (diagnostics.network_cidr === null || typeof diagnostics.network_cidr === "string") &&
    (diagnostics.gateway === null || typeof diagnostics.gateway === "string") &&
    (diagnostics.scan_target_range === null || typeof diagnostics.scan_target_range === "string") &&
    typeof diagnostics.scan_target_count === "number" &&
    typeof diagnostics.arp_response_count === "number" &&
    typeof diagnostics.icmp_response_count === "number" &&
    typeof diagnostics.arp_discovery_count === "number" &&
    typeof diagnostics.requests_sent === "number" &&
    typeof diagnostics.responses_received === "number" &&
    typeof diagnostics.valid_observations === "number" &&
    typeof diagnostics.rejected_observations === "number" &&
    !!diagnostics.rejection_reasons &&
    typeof diagnostics.rejection_reasons === "object" &&
    typeof diagnostics.unique_confirmed_devices === "number" &&
    typeof diagnostics.newly_discovered_devices === "number" &&
    typeof diagnostics.unresolved_targets === "number" &&
    typeof diagnostics.identity_conflicts === "number" &&
    typeof diagnostics.scan_duration_ms === "number" &&
    !!diagnostics.per_interface_results &&
    typeof diagnostics.per_interface_results === "object" &&
    !!diagnostics.per_network_results &&
    typeof diagnostics.per_network_results === "object" &&
    typeof diagnostics.neighbor_cache_discovery_count === "number" &&
    (diagnostics.passive_discovery_count === undefined ||
      typeof diagnostics.passive_discovery_count === "number") &&
    (diagnostics.dns_discovery_count === undefined ||
      typeof diagnostics.dns_discovery_count === "number") &&
    (diagnostics.mdns_discovery_count === undefined ||
      typeof diagnostics.mdns_discovery_count === "number") &&
    (diagnostics.llmnr_discovery_count === undefined ||
      typeof diagnostics.llmnr_discovery_count === "number") &&
    (diagnostics.netbios_discovery_count === undefined ||
      typeof diagnostics.netbios_discovery_count === "number") &&
    Array.isArray(diagnostics.warnings) &&
    diagnostics.warnings.every(isDiscoveryWarning) &&
    (diagnostics.last_scan_at === null || typeof diagnostics.last_scan_at === "string") &&
    (diagnostics.last_scan_error === null || typeof diagnostics.last_scan_error === "string")
  );
}

async function fetchDeviceList(url: string, method?: "GET" | "POST"): Promise<DeviceInfo[]> {
  const response = await fetch(url, { method });
  const payload: unknown = await response.json();

  if (!response.ok) {
    throw new Error(getErrorMessage(payload, response.status));
  }

  if (!Array.isArray(payload) || !payload.every(isDeviceInfo)) {
    throw new Error("The server returned an invalid device list.");
  }
  return payload;
}

export function scanLocalDevices(): Promise<DeviceInfo[]> {
  return fetchDeviceList("/api/devices/scan", "POST");
}

export function getLocalDevices(): Promise<DeviceInfo[]> {
  return fetchDeviceList("/api/devices");
}

export async function getDeviceDiagnostics(): Promise<DeviceDiagnostics> {
  const response = await fetch("/api/devices/diagnostics");
  const payload: unknown = await response.json();
  if (!response.ok) throw new Error(getErrorMessage(payload, response.status));
  if (!isDeviceDiagnostics(payload)) {
    throw new Error("The server returned invalid discovery diagnostics.");
  }
  return payload;
}

function isScanJobInfo(value: unknown): value is ScanJobInfo {
  if (!value || typeof value !== "object") return false;
  const job = value as Partial<ScanJobInfo>;
  return (
    typeof job.scan_id === "string" &&
    (job.status === "queued" ||
      job.status === "running" ||
      job.status === "completed" ||
      job.status === "stopped" ||
      job.status === "failed") &&
    Array.isArray(job.ranges) &&
    job.ranges.every((range) => typeof range === "string") &&
    (job.interface === null || typeof job.interface === "string") &&
    (job.mode === "same_l2" || job.mode === "routed") &&
    typeof job.total_targets === "number" &&
    typeof job.completed_targets === "number" &&
    typeof job.responses_received === "number" &&
    typeof job.valid_observations === "number" &&
    typeof job.started_at === "string" &&
    (job.finished_at === null || typeof job.finished_at === "string") &&
    (job.error === null || typeof job.error === "string")
  );
}

async function fetchScanJob(url: string, method?: "POST" | "GET" | "DELETE", body?: unknown) {
  const response = await fetch(url, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const payload: unknown = await response.json();
  if (!response.ok) throw new Error(getErrorMessage(payload, response.status));
  if (!isScanJobInfo(payload)) {
    throw new Error("The server returned invalid scan progress.");
  }
  return payload;
}

export function startAuthorizedDeviceScan(request: {
  ranges: string[];
  interface: string | null;
  mode: "same_l2" | "routed";
  timeout_seconds: number;
  retries: number;
}): Promise<ScanJobInfo> {
  return fetchScanJob("/api/devices/scans", "POST", request);
}

export function getAuthorizedDeviceScan(scanId: string): Promise<ScanJobInfo> {
  return fetchScanJob(`/api/devices/scans/${encodeURIComponent(scanId)}`, "GET");
}

export function stopAuthorizedDeviceScan(scanId: string): Promise<ScanJobInfo> {
  return fetchScanJob(`/api/devices/scans/${encodeURIComponent(scanId)}`, "DELETE");
}
