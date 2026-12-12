from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, model_validator

DiscoverySource = Literal[
    "Local Interface",
    "ARP",
    "Local ARP Cache",
    "Gateway Neighbor",
    "Default Gateway",
    "Passive Traffic",
    "DNS",
    "mDNS",
    "NetBIOS",
    "Reverse DNS",
    "ICMP",
    "LLMNR",
    "DHCP",
    "LLDP",
    "CDP",
    "SSDP",
    "ONVIF",
]

DeviceCategory = Literal[
    "Computer",
    "Mobile Device",
    "Network Device",
    "Printer",
    "IoT Device",
    "VoIP Device",
    "Storage Device",
    "Camera",
    "Unknown",
]

DeviceType = Literal[
    "Desktop Computer",
    "Laptop",
    "Server",
    "Mobile Phone",
    "Tablet",
    "Router",
    "Switch",
    "Wireless Access Point",
    "IP Phone",
    "PBX / VoIP System",
    "Printer",
    "IP Camera",
    "DVR / NVR",
    "NAS / Storage",
    "IoT Device",
    "Unknown",
]

DeviceRole = Literal["Gateway", "Router", "Access Point", "Managed Switch"]
DeviceStatus = Literal["Online", "Offline", "Unknown"]
DiscoveryMode = Literal["local", "same_l2", "routed", "mac_only"]
EvidenceConfidence = Literal["verified", "observed", "unverified"]

DiscoveryWarning = Literal[
    "no_arp_responses",
    "client_isolation_possible",
    "interface_permissions",
    "scope_unavailable",
    "scan_error",
]


class PacketInfo(BaseModel):
    id: int
    stream_id: str
    source_ip: str
    destination_ip: str
    protocol: str
    size: int
    timestamp: datetime
    direction: str
    layers: list[str]
    source_port: int | None = None
    destination_port: int | None = None
    source_mac: str | None = None
    destination_mac: str | None = None
    domain: str | None = None
    dns_message_type: Literal["query", "response"] | None = None
    dns_query_type: int | None = None
    dns_answers: list[str] = Field(default_factory=list)
    netbios_name: str | None = None
    tcp_flags: str | None = None
    summary: str


class CapturedPacket(BaseModel):
    source_ip: str
    destination_ip: str
    protocol: str
    size: int
    timestamp: datetime
    direction: str
    layers: list[str]
    source_port: int | None = None
    destination_port: int | None = None
    source_mac: str | None = None
    destination_mac: str | None = None
    capture_interface: str | None = None
    domain: str | None = None
    dns_message_type: Literal["query", "response"] | None = None
    dns_query_type: int | None = None
    dns_answers: list[str] = Field(default_factory=list)
    mdns_hostname: str | None = None
    mdns_address_records: list[tuple[str, str]] = Field(default_factory=list)
    dns_sd_services: list[str] = Field(default_factory=list)
    ssdp_types: list[str] = Field(default_factory=list)
    netbios_name: str | None = None
    tcp_flags: str | None = None
    summary: str


class LinkLayerObservation(BaseModel):
    ip_address: str | None = None
    mac_address: str
    source: Literal["ARP", "DHCP", "LLDP", "CDP"]
    interface: str
    timestamp: datetime
    confidence: EvidenceConfidence = "observed"
    hostname: str | None = None
    confirmed: bool = True


class DeviceInfo(BaseModel):
    device_id: str = ""
    ip_address: str | None = None
    ip_addresses: list[str] = Field(default_factory=list)
    mac_address: str | None = None
    hostname: str | None = None
    vendor: str | None = None
    inferred_vendor: str | None = None
    mac_is_locally_administered: bool | None = None
    status: DeviceStatus = "Unknown"
    last_seen: datetime | None = None
    last_confirmed_at: datetime | None = None
    last_successful_reachability_check: datetime | None = None
    last_scan_attempt: datetime | None = None
    last_cache_read: datetime | None = None
    interface: str | None = None
    network_cidrs: list[str] = Field(default_factory=list)
    discovery_mode: DiscoveryMode = "local"
    identity_confidence: EvidenceConfidence = "unverified"
    identity_conflicts: list[str] = Field(default_factory=list)
    discovery_sources: list[DiscoverySource] = Field(default_factory=list)
    category: DeviceCategory = "Unknown"
    device_type: DeviceType = "Unknown"
    classification_confidence: Literal[
        "high", "medium", "low", "unknown"
    ] = "unknown"
    classification_reasons: list[str] = Field(default_factory=list)
    network_roles: list[DeviceRole] = Field(default_factory=list)

    @staticmethod
    def infer_vendor_from_hostname(hostname: str | None) -> str | None:
        import re

        name = (hostname or "").casefold().strip().rstrip(".")
        name = name.split(".", 1)[0]

        patterns = {
            "Samsung": (
                r"(?:^|[^a-z0-9])sm[-_]?[txasfmgne][0-9]{3}[a-z0-9]*(?:$|[^a-z0-9])",
                r"(?:^|[^a-z0-9])galaxy[-_ ]?(?:[asfmzn][0-9]{1,3}|tab|book|watch)(?:$|[^a-z0-9])",
            ),
            "Apple": (
                r"(?:^|[^a-z0-9])(?:iphone|ipad|macbook|imac)(?:$|[^a-z])",
            ),
            "Grandstream": (
                r"(?:^|[^a-z0-9])(?:gwn|grp|gxp|ucm)[-_]?[0-9]{4}[a-z]*(?:$|[^a-z0-9])",
            ),
            "MikroTik": (
                r"(?:^|[^a-z0-9])(?:mikrotik|routerboard)(?:$|[^a-z0-9])",
            ),
            "Synology": (
                r"(?:^|[^a-z0-9])diskstation(?:$|[^a-z0-9])",
            ),
            "HP": (
                r"(?:^|[^a-z0-9])(?:laserjet|officejet|deskjet)(?:$|[^a-z])",
            ),
        }

        candidates = {
            vendor
            for vendor, rules in patterns.items()
            if any(re.search(rule, name) for rule in rules)
        }

        return next(iter(candidates)) if len(candidates) == 1 else None

    @staticmethod
    def is_locally_administered_mac(mac_address: str | None) -> bool | None:
        import re

        if not mac_address:
            return None

        normalized = mac_address.lower().replace("-", ":")

        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", normalized):
            return None

        first = int(normalized[:2], 16)

        if first & 1 or normalized == "00:00:00:00:00:00":
            return None

        return bool(first & 2)

    @model_validator(mode="after")
    def preserve_confirmed_legacy_timestamp(self) -> "DeviceInfo":
        if self.last_confirmed_at is None and self.status == "Online":
            self.last_confirmed_at = self.last_seen
        if self.ip_address is not None and self.ip_address not in self.ip_addresses:
            self.ip_addresses.insert(0, self.ip_address)
        if self.ip_address is None and self.ip_addresses:
            self.ip_address = self.ip_addresses[0]
        return self


class DeviceDiagnostics(BaseModel):
    scan_in_progress: bool = False
    current_scan_started_at: datetime | None = None
    last_scan_completed_at: datetime | None = None
    selected_interface: str | None = None
    local_ip: str | None = None
    network_cidr: str | None = None
    gateway: str | None = None
    scan_target_range: str | None = None
    scan_target_count: int = 0
    requests_sent: int = 0
    responses_received: int = 0
    valid_observations: int = 0
    rejected_observations: int = 0
    rejection_reasons: dict[str, int] = Field(default_factory=dict)
    unique_confirmed_devices: int = 0
    newly_discovered_devices: int = 0
    unresolved_targets: int = 0
    identity_conflicts: int = 0
    scan_duration_ms: int = 0
    arp_response_count: int = 0
    icmp_response_count: int = 0
    arp_discovery_count: int = 0
    passive_discovery_count: int = 0
    dhcp_discovery_count: int = 0
    dns_discovery_count: int = 0
    mdns_discovery_count: int = 0
    llmnr_discovery_count: int = 0
    netbios_discovery_count: int = 0
    neighbor_cache_discovery_count: int = 0
    per_interface_results: dict[str, dict[str, int]] = Field(default_factory=dict)
    per_network_results: dict[str, dict[str, int]] = Field(default_factory=dict)
    warnings: list[DiscoveryWarning] = Field(default_factory=list)
    last_scan_at: datetime | None = None
    last_scan_error: str | None = None


class AuthorizedScanRequest(BaseModel):
    ranges: list[str] = Field(min_length=1, max_length=16)
    interface: str | None = Field(default=None, max_length=256)
    mode: Literal["same_l2", "routed"] = "routed"
    timeout_seconds: float = Field(default=1.0, ge=0.25, le=3.0)
    retries: int = Field(default=0, ge=0, le=1)


class ScanJobInfo(BaseModel):
    scan_id: str
    status: Literal["queued", "running", "completed", "stopped", "failed"]
    ranges: list[str]
    interface: str | None = None
    mode: Literal["same_l2", "routed"] = "routed"
    total_targets: int
    completed_targets: int
    responses_received: int
    valid_observations: int
    started_at: datetime
    finished_at: datetime | None = None
    error: str | None = None
