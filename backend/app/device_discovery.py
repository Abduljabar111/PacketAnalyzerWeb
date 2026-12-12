import ipaddress
import json
import logging
import platform
import queue
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv4Network
from threading import Event, Lock, Thread
from time import monotonic
from uuid import uuid4

from scapy.all import ARP, ICMP, IP, Ether, conf, get_if_addr, get_if_hwaddr, sr, srp
from scapy.error import Scapy_Exception

from app.models import (
    CapturedPacket,
    AuthorizedScanRequest,
    DeviceCategory,
    DeviceDiagnostics,
    DeviceInfo,
    DeviceRole,
    DeviceType,
    DiscoverySource,
    DiscoveryWarning,
    LinkLayerObservation,
    ScanJobInfo,
)

logger = logging.getLogger(__name__)

MAX_SCAN_ADDRESSES = 4096
LOCAL_ARP_BATCH_SIZE = 256
MAX_CUSTOM_SCAN_TARGETS = 4096
CUSTOM_SCAN_BATCH_SIZE = 16
MAX_ICMP_CONCURRENCY = 16
CUSTOM_SCAN_INTERVAL_SECONDS = 0.02
MIN_SCAN_INTERVAL = timedelta(seconds=15)
OFFLINE_AFTER = timedelta(seconds=180)
PASSIVE_UPDATE_INTERVAL = timedelta(seconds=1)
HOSTNAME_QUEUE_LIMIT = 64
HOSTNAME_RETRY_AFTER = timedelta(minutes=10)
DNS_UPDATE_QUEUE_LIMIT = 64
MAX_EVIDENCE_PORTS = 512
MAX_EVIDENCE_PROTOCOLS = 32
NEIGHBOR_CACHE_TIMEOUT_SECONDS = 3
WINDOWS_NEIGHBOR_STATES = {
    0: "Unreachable",
    1: "Incomplete",
    2: "Probe",
    3: "Delay",
    4: "Stale",
    5: "Reachable",
    6: "Permanent",
}
REJECTED_NEIGHBOR_STATES = {"incomplete", "unreachable", "invalid"}
KNOWN_NEIGHBOR_STATES = {
    "reachable",
    "stale",
    "delay",
    "probe",
    "permanent",
}


@dataclass(slots=True)
class DeviceEvidence:
    protocols: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)
    source_endpoints: set[tuple[str, int]] = field(default_factory=set)
    destination_endpoints: set[tuple[str, int]] = field(default_factory=set)
    tcp_syn_ack_ports: set[int] = field(default_factory=set)
    dns_sd_services: set[str] = field(default_factory=set)
    ssdp_types: set[str] = field(default_factory=set)
    dns_sd_expiry: dict[str, float] = field(default_factory=dict)
    ssdp_expiry: dict[str, float] = field(default_factory=dict)

    def expire_services(self, now: float | None = None) -> bool:
        now = monotonic() if now is None else now
        changed = False

        for values, deadlines in (
            (self.dns_sd_services, self.dns_sd_expiry),
            (self.ssdp_types, self.ssdp_expiry),
        ):
            for value, deadline in tuple(deadlines.items()):
                if deadline <= now:
                    deadlines.pop(value, None)
                    if value in values:
                        values.discard(value)
                        changed = True

        return changed

    @staticmethod
    def _observe_service(values, deadlines, value, now):
        if value not in values and len(values) >= 32:
            return

        values.add(value)
        deadlines[value] = now + 300.0

    @staticmethod
    def _add_bounded(values: set, value, limit: int) -> None:
        if value in values:
            return

        if len(values) >= limit:
            return

        values.add(value)

    def observe(self, packet: CapturedPacket) -> None:
        protocol = packet.protocol.upper()
        self._add_bounded(
            self.protocols, protocol, MAX_EVIDENCE_PROTOCOLS
        )

        if protocol not in {"TCP", "UDP"}:
            return

        if protocol == "UDP":
            now = monotonic()
            self.expire_services(now)
            if packet.source_port == 5353:
                for value in getattr(packet, 'dns_sd_services', ())[:16]:
                    if len(value) <= 80:
                        self._observe_service(
                            self.dns_sd_services,
                            self.dns_sd_expiry,
                            value,
                            now,
                        )

            if 1900 in (packet.source_port, packet.destination_port):
                for value in getattr(packet, 'ssdp_types', ())[:16]:
                    if len(value) <= 256:
                        self._observe_service(
                            self.ssdp_types,
                            self.ssdp_expiry,
                            value,
                            now,
                        )

        source_port = packet.source_port
        destination_port = packet.destination_port

        if source_port is not None and 0 < source_port <= 65535:
            self._add_bounded(
                self.ports, source_port, MAX_EVIDENCE_PORTS
            )
            self._add_bounded(
                self.source_endpoints,
                (protocol, source_port),
                MAX_EVIDENCE_PORTS,
            )

            if protocol == "TCP":
                flags = (packet.tcp_flags or "").upper()

                if (
                    "S" in flags
                    and "A" in flags
                    and "R" not in flags
                    and "F" not in flags
                ):
                    self._add_bounded(
                        self.tcp_syn_ack_ports,
                        source_port,
                        MAX_EVIDENCE_PORTS,
                    )

        if destination_port is not None and 0 < destination_port <= 65535:
            self._add_bounded(
                self.destination_endpoints,
                (protocol, destination_port),
                MAX_EVIDENCE_PORTS,
            )


@dataclass(frozen=True, slots=True)
class NeighborCacheEntry:
    ip_address: str
    mac_address: str | None
    state: str


@dataclass(slots=True)
class ScanJobState:
    info: ScanJobInfo
    targets: list[str]
    target_networks: dict[str, str]
    mode: str
    stop_event: Event = field(default_factory=Event)


class DeviceDiscoveryError(Exception):
    pass


class DeviceDiscovery:
    def __init__(self, interface: str | None = None) -> None:
        self.interface = interface or None
        self._devices: dict[str, DeviceInfo] = {}
        self._ip_index: dict[tuple[str, str, str], set[str]] = {}
        self._mac_index: dict[tuple[str, str], str] = {}
        self._network: IPv4Network | None = None
        self._networks: dict[str, IPv4Network] = {}
        self._local_ip: str | None = None
        self._gateway_ip: str | None = None
        self._device_evidence: dict[str, DeviceEvidence] = {}
        self._last_scan_at: datetime | None = None
        self._last_scan_error: str | None = None
        self._lock = Lock()
        self._scan_lock = Lock()
        self._diagnostics = DeviceDiagnostics(selected_interface=self.interface)
        self._previous_scan_diagnostics: DeviceDiagnostics | None = None
        self._passive_updated_at: dict[str, datetime] = {}
        self._hostname_queue: queue.Queue[tuple[str, str, str | None]] = queue.Queue(
            maxsize=HOSTNAME_QUEUE_LIMIT
        )
        self._hostname_attempted_at: dict[str, datetime] = {}
        self._hostname_workers_started = False
        self._vendor_cache: dict[str, str | None] = {}
        self._vendor_cache_limit = 8192
        self._dns_update_queue: queue.Queue[
            tuple[str, list[str], DiscoverySource, datetime, str | None]
        ] = queue.Queue(maxsize=DNS_UPDATE_QUEUE_LIMIT)
        self._dns_worker_started = False
        self._dns_worker_lock = Lock()
        self._identity_conflicts: set[tuple[str, str]] = set()
        self._scan_jobs: dict[str, ScanJobState] = {}
        self._scan_jobs_lock = Lock()

    def scan(self, *, active_mdns: bool = False) -> list[DeviceInfo]:
        with self._scan_lock:
            now = datetime.now(timezone.utc)
            started_at = monotonic()
            confirmed_target_ips: set[str] = set()
            valid_observations = 0
            with self._lock:
                if (
                    self._last_scan_at is not None
                    and now - self._last_scan_at < MIN_SCAN_INTERVAL
                ):
                    if self._last_scan_error is not None:
                        raise DeviceDiscoveryError(self._last_scan_error)
                    return self._snapshot(now)

                self._previous_scan_diagnostics = self._diagnostics.model_copy(deep=True)
                self._last_scan_at = now
                self._diagnostics = self._diagnostics.model_copy(
                    update={
                        "unique_confirmed_devices": sum(
                            device.last_confirmed_at is not None
                            for device in self._devices.values()
                        ),
                        "identity_conflicts": len(self._identity_conflicts),
                        "selected_interface": self.interface,
                        "local_ip": None,
                        "network_cidr": None,
                        "gateway": None,
                        "scan_target_range": None,
                        "scan_target_count": 0,
                        "requests_sent": 0,
                        "responses_received": 0,
                        "valid_observations": 0,
                        "rejected_observations": 0,
                        "rejection_reasons": {},
                        "per_interface_results": {},
                        "per_network_results": {},
                        "newly_discovered_devices": 0,
                        "unresolved_targets": 0,
                        "scan_duration_ms": 0,
                        "arp_response_count": 0,
                        "icmp_response_count": 0,
                        "warnings": [],
                        "scan_in_progress": True,
                        "current_scan_started_at": now,
                        "last_scan_at": now,
                        "last_scan_error": None,
                    }
                )
                known_device_ids = set(self._devices)

            try:
                interface, network, local_ip, local_mac, gateway = self._local_scope()
                target_range, target_count = self._target_metadata(network)
                with self._lock:
                    self._network = network
                    self._networks[interface] = network
                    self._local_ip = local_ip
                    self._gateway_ip = gateway
                    self._diagnostics = self._diagnostics.model_copy(
                        update={
                            "selected_interface": interface,
                            "local_ip": local_ip,
                            "network_cidr": str(network),
                            "gateway": gateway,
                            "scan_target_range": target_range,
                            "scan_target_count": target_count,
                        }
                    )

                if network.num_addresses > MAX_SCAN_ADDRESSES:
                    raise DeviceDiscoveryError(
                        f"The connected subnet is larger than the supported {MAX_SCAN_ADDRESSES}-address discovery limit."
                    )

                neighbors = self._read_neighbor_cache(interface)
                with self._lock:
                    self._merge_device_locked(
                        local_ip,
                        local_mac,
                        "Local Interface",
                        observed_at=now,
                        interface=interface,
                        network_cidr=str(network),
                        confirmed=True,
                        reachability_check=True,
                        identity_confidence="verified",
                        scan_attempt=True,
                    )
                    confirmed_target_ips.add(local_ip)
                    if gateway is not None:
                        try:
                            gateway_address = ipaddress.IPv4Address(gateway)
                        except ipaddress.AddressValueError:
                            gateway_address = None
                        if gateway_address is not None and self._is_usable_host(
                            gateway_address,
                            network,
                        ):
                            self._merge_device_locked(
                                str(gateway_address),
                                None,
                                "Default Gateway",
                                observed_at=now,
                                interface=interface,
                                network_cidr=str(network),
                                confirmed=False,
                            )
                    for entry in neighbors:
                        try:
                            neighbor_address = ipaddress.IPv4Address(entry.ip_address)
                        except ipaddress.AddressValueError:
                            self._record_rejection_locked("invalid_neighbor_ip")
                            continue
                        if not self._is_usable_host(neighbor_address, network):
                            self._record_rejection_locked(
                                "neighbor_outside_selected_network"
                            )
                            continue
                        state = entry.state.casefold()
                        if state in REJECTED_NEIGHBOR_STATES:
                            self._record_rejection_locked(
                                f"neighbor_{state.replace(' ', '_')}"
                            )
                            continue
                        if state not in KNOWN_NEIGHBOR_STATES:
                            self._record_rejection_locked("unknown_neighbor_state")
                            continue
                        mac_address = self._usable_mac(entry.mac_address)
                        if mac_address is None:
                            self._record_rejection_locked("invalid_neighbor_mac")
                            continue
                        source: DiscoverySource = (
                            "Gateway Neighbor"
                            if str(neighbor_address) == gateway
                            else "Local ARP Cache"
                        )
                        self._merge_device_locked(
                            str(neighbor_address),
                            mac_address,
                            source,
                            observed_at=now,
                            interface=interface,
                            network_cidr=str(network),
                            confirmed=False,
                            cache_read=True,
                            identity_confidence=(
                                "verified" if state == "reachable" else "observed"
                            ),
                        )
                        valid_observations += 1

                targets = [str(address) for address in network.hosts()]
                arp_targets = [
                    target for target in targets
                    if target != local_ip
                ]
                requests = [
                    Ether(src=local_mac, dst="ff:ff:ff:ff:ff:ff")
                    / ARP(hwsrc=local_mac, psrc=local_ip, pdst=target)
                    for target in arp_targets
                ]
                answered = []
                for offset in range(0, len(requests), LOCAL_ARP_BATCH_SIZE):
                    batch = requests[offset:offset + LOCAL_ARP_BATCH_SIZE]
                    batch_answered, _ = self._scan_arp_packets(
                        batch,
                        iface=interface,
                        timeout=2,
                        retry=0 if platform.system() == "Windows" else 1,
                        inter=0.005 if platform.system() == "Windows" else 0.01,
                        verbose=False,
                        multi=True,
                    )
                    answered.extend(batch_answered)
                with self._lock:
                    valid_responses = 0
                    requested_addresses = set(arp_targets)
                    for _, response in answered:
                        if ARP not in response or int(response[ARP].op) != 2:
                            self._record_rejection_locked("not_an_arp_reply")
                            continue
                        try:
                            address = ipaddress.IPv4Address(str(response[ARP].psrc))
                        except ipaddress.AddressValueError:
                            self._record_rejection_locked("invalid_arp_sender_ip")
                            continue
                        if (
                            str(address) not in requested_addresses
                            or not self._is_usable_host(address, network)
                        ):
                            self._record_rejection_locked("arp_sender_outside_scan_scope")
                            continue

                        mac_address = self._usable_mac(str(response[ARP].hwsrc))
                        ethernet_mac = (
                            self._usable_mac(str(response[Ether].src))
                            if Ether in response
                            else mac_address
                        )
                        if mac_address is None or ethernet_mac != mac_address:
                            self._record_rejection_locked("invalid_arp_sender_mac")
                            continue

                        self._merge_device_locked(
                            str(address),
                            mac_address,
                            "ARP",
                            observed_at=datetime.now(timezone.utc),
                            interface=interface,
                            network_cidr=str(network),
                            confirmed=True,
                            reachability_check=True,
                            identity_confidence="verified",
                            scan_attempt=True,
                        )
                        confirmed_target_ips.add(str(address))
                        valid_responses += 1
                        valid_observations += 1


                requested_addresses = set(targets)
                icmp_targets = [
                    target
                    for target in targets
                    if target not in confirmed_target_ips
                ]
                icmp_responders = []
                icmp_responses = 0
                requested_icmp_addresses = set(icmp_targets)

                with ThreadPoolExecutor(max_workers=32) as executor:
                    futures = {
                        executor.submit(
                            self._icmp_echo_reply,
                            target,
                            local_ip,
                            interface,
                            1,
                            0,
                        ): target
                        for target in icmp_targets
                    }

                    for future in as_completed(futures):
                        responder_ip = futures[future]

                        if not future.result():
                            continue

                        icmp_responders.append(responder_ip)

                        with self._lock:
                                try:
                                    address = ipaddress.IPv4Address(responder_ip)
                                except ipaddress.AddressValueError:
                                    self._record_rejection_locked("invalid_icmp_sender_ip")
                                    continue
                                if (
                                    str(address) not in requested_icmp_addresses
                                    or not self._is_usable_host(address, network)
                                ):
                                    self._record_rejection_locked("icmp_sender_outside_scan_scope")
                                    continue
                                self._merge_device_locked(
                                    str(address),
                                    None,
                                    "ICMP",
                                    observed_at=datetime.now(timezone.utc),
                                    interface=interface,
                                    network_cidr=str(network),
                                    confirmed=True,
                                    reachability_check=True,
                                    identity_confidence="observed",
                                    scan_attempt=True,
                                )
                                confirmed_target_ips.add(str(address))
                                icmp_responses += 1
                                valid_observations += 1
                if platform.system() == "Windows":
                    # Post-scan neighbor cache enrichment.
                    with self._lock:
                        needs_mac = any(
                            len(ids) == 1
                            and self._devices[ids[0]].mac_address is None
                            for target in icmp_responders
                            if target in confirmed_target_ips
                            for ids in [
                                self._lookup_device_ids_locked(
                                    target, interface, str(network)
                                )
                            ]
                        )

                    if needs_mac:
                        refreshed_neighbors = self._read_neighbor_cache(interface)
                        responder_set = (
                            set(icmp_responders) & confirmed_target_ips
                        )
                        refreshed_macs: dict[str, set[str]] = {}

                        for entry in refreshed_neighbors:
                            try:
                                address = ipaddress.IPv4Address(entry.ip_address)
                            except ipaddress.AddressValueError:
                                continue

                            target = str(address)

                            if (
                                target not in responder_set
                                or not self._is_usable_host(address, network)
                            ):
                                continue

                            if entry.state.casefold() not in KNOWN_NEIGHBOR_STATES:
                                continue

                            mac = self._usable_mac(entry.mac_address)

                            if mac is None:
                                continue

                            refreshed_macs.setdefault(target, set()).add(mac)

                        with self._lock:
                            for target, macs in refreshed_macs.items():
                                if len(macs) != 1:
                                    continue

                                mac = next(iter(macs))

                                ids = self._lookup_device_ids_locked(
                                    target, interface, str(network)
                                )

                                if (
                                    len(ids) != 1
                                    or self._devices[ids[0]].mac_address is not None
                                    or (interface, mac) in self._mac_index
                                ):
                                    continue

                                self._merge_device_locked(
                                    target,
                                    mac,
                                    "Gateway Neighbor"
                                    if target == gateway
                                    else "Local ARP Cache",
                                    observed_at=datetime.now(timezone.utc),
                                    interface=interface,
                                    network_cidr=str(network),
                                    confirmed=False,
                                    cache_read=True,
                                    identity_confidence="observed",
                                )

                                valid_observations += 1

                    with self._lock:
                        arp_candidates = []

                        for target in icmp_responders:
                            ids = self._lookup_device_ids_locked(
                                target, interface, str(network)
                            )

                            if (
                                len(ids) == 1
                                and self._devices[ids[0]].mac_address is None
                            ):
                                arp_candidates.append((target, ids[0]))

                    if arp_candidates:
                        with ThreadPoolExecutor(max_workers=8) as executor:
                            pending = {
                                executor.submit(
                                    self._native_arp_mac,
                                    target,
                                    local_ip,
                                    interface,
                                    network,
                                ): (target, device_id)
                                for target, device_id in arp_candidates
                            }

                            for future in as_completed(pending):
                                target, original_id = pending[future]
                                mac = future.result()

                                if mac is None:
                                    continue

                                with self._lock:
                                    ids = self._lookup_device_ids_locked(
                                        target, interface, str(network)
                                    )

                                    if (
                                        len(ids) != 1
                                        or ids[0] != original_id
                                        or self._devices[original_id].mac_address is not None
                                        or (interface, mac) in self._mac_index
                                    ):
                                        continue

                                    self._merge_device_locked(
                                        target,
                                        mac,
                                        "ARP",
                                        observed_at=datetime.now(timezone.utc),
                                        interface=interface,
                                        network_cidr=str(network),
                                        confirmed=False,
                                        identity_confidence="observed",
                                    )
                                    valid_observations += 1


                if active_mdns:
                    confirmed_target_ips.update(
                        self._run_active_mdns(
                            interface,
                            network,
                            local_ip,
                            local_mac,
                        )
                    )

            except (DeviceDiscoveryError, OSError, Scapy_Exception, ValueError) as error:
                self._record_scan_error(
                    error,
                    scan_duration_ms=int((monotonic() - started_at) * 1000),
                )
                if isinstance(error, DeviceDiscoveryError):
                    logger.warning("Local ARP device discovery was not completed: %s", error)
                    raise
                logger.exception("Local ARP device discovery failed")
                raise DeviceDiscoveryError(str(error)) from error
            except Exception as error:
                self._record_scan_error(
                    error,
                    scan_duration_ms=int((monotonic() - started_at) * 1000),
                )
                logger.exception("Unexpected local ARP device discovery failure")
                raise DeviceDiscoveryError(str(error)) from error

            with self._lock:
                self._last_scan_error = None
                warnings: list[DiscoveryWarning] = []
                if valid_responses == 0:
                    warnings.append("no_arp_responses")
                    if icmp_responses == 0:
                        warnings.append("client_isolation_possible")
                unresolved_targets = len(requested_addresses - confirmed_target_ips)
                confirmed_count = sum(
                    device.last_confirmed_at is not None
                    for device in self._devices.values()
                )
                new_count = sum(
                    device_id not in known_device_ids
                    and self._devices[device_id].last_confirmed_at is not None
                    for device_id in self._devices
                )
                self._diagnostics = self._diagnostics.model_copy(
                    update={
                        "requests_sent": len(arp_targets) + len(icmp_targets),
                        "responses_received": len(answered) + len(icmp_responders),
                        "valid_observations": valid_observations,
                        "rejected_observations": sum(
                            self._diagnostics.rejection_reasons.values()
                        ),
                        "unique_confirmed_devices": confirmed_count,
                        "newly_discovered_devices": new_count,
                        "unresolved_targets": unresolved_targets,
                        "scan_duration_ms": int((monotonic() - started_at) * 1000),
                        "arp_response_count": len(answered),
                        "icmp_response_count": icmp_responses,
                        "per_interface_results": {
                            interface: {
                                "target_addresses": len(targets),
                                "requests_sent": len(arp_targets) + len(icmp_targets),
                                "responses_received": len(answered) + len(icmp_responders),
                                "valid_observations": valid_observations,
                            }
                        },
                        "per_network_results": {
                            str(network): {
                                "target_addresses": len(targets),
                                "requests_sent": len(arp_targets) + len(icmp_targets),
                                "responses_received": len(answered) + len(icmp_responders),
                                "valid_observations": valid_observations,
                            }
                        },
                        "warnings": warnings,
                        "last_scan_error": None,
                    }
                )
                self._last_scan_at = datetime.now(timezone.utc)
                self._diagnostics = self._diagnostics.model_copy(
                    update={
                        "scan_in_progress": False,
                        "current_scan_started_at": None,
                        "last_scan_completed_at": self._last_scan_at,
                    }
                )
                self._previous_scan_diagnostics = None
                return self._snapshot(self._last_scan_at)

    def list_devices(self) -> list[DeviceInfo]:
        with self._lock:
            return self._snapshot(datetime.now(timezone.utc))

    def diagnostics(self) -> DeviceDiagnostics:
        with self._lock:
            source_counts = {
                source: sum(source in device.discovery_sources for device in self._devices.values())
                for source in (
                    "ARP",
                    "DHCP",
                    "Passive Traffic",
                    "DNS",
                    "mDNS",
                    "LLMNR",
                    "NetBIOS",
                    "Local ARP Cache",
                    "Gateway Neighbor",
                )
            }
            current = self._diagnostics
            visible = current

            if (
                current.scan_in_progress
                and self._previous_scan_diagnostics is not None
                and self._previous_scan_diagnostics.last_scan_completed_at is not None
            ):
                visible = self._previous_scan_diagnostics

            return visible.model_copy(
                deep=True,
                update={
                    "scan_in_progress": current.scan_in_progress,
                    "current_scan_started_at": current.current_scan_started_at,
                    "arp_discovery_count": source_counts["ARP"],
                    "passive_discovery_count": source_counts["Passive Traffic"],
                    "dhcp_discovery_count": source_counts["DHCP"],
                    "dns_discovery_count": source_counts["DNS"],
                    "mdns_discovery_count": source_counts["mDNS"],
                    "llmnr_discovery_count": source_counts["LLMNR"],
                    "netbios_discovery_count": source_counts["NetBIOS"],
                    "neighbor_cache_discovery_count": (
                        source_counts["Local ARP Cache"]
                        + source_counts["Gateway Neighbor"]
                    ),
                },
            )

    @staticmethod
    def _expand_authorized_ranges(
        values: list[str],
    ) -> tuple[list[str], dict[str, str]]:
        targets: list[str] = []
        target_networks: dict[str, str] = {}
        for raw_value in values:
            value = raw_value.strip()
            if not value:
                raise DeviceDiscoveryError("Scan ranges cannot be empty.")

            addresses: list[IPv4Address]
            network_label: str
            range_match = re.fullmatch(
                r"(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3})",
                value,
            )
            try:
                if range_match is not None:
                    first = IPv4Address(range_match.group(1))
                    last = IPv4Address(range_match.group(2))
                    if int(last) < int(first):
                        raise DeviceDiscoveryError(
                            f"IP range end precedes its start: {value}"
                        )
                    count = int(last) - int(first) + 1
                    if count > MAX_CUSTOM_SCAN_TARGETS:
                        raise DeviceDiscoveryError(
                            f"Each scan is limited to {MAX_CUSTOM_SCAN_TARGETS} unique addresses."
                        )
                    addresses = [
                        IPv4Address(address)
                        for address in range(int(first), int(last) + 1)
                    ]
                    network_label = f"{first}-{last}"
                elif "/" in value:
                    network = ipaddress.IPv4Network(value, strict=False)
                    if network.num_addresses > MAX_CUSTOM_SCAN_TARGETS:
                        raise DeviceDiscoveryError(
                            f"Each scan range is limited to {MAX_CUSTOM_SCAN_TARGETS} addresses."
                        )
                    addresses = list(network.hosts())
                    if not addresses:
                        addresses = [network.network_address]
                    network_label = str(network)
                else:
                    address = IPv4Address(value)
                    addresses = [address]
                    network_label = f"{address}/32"
            except ipaddress.AddressValueError as error:
                raise DeviceDiscoveryError(f"Invalid IPv4 scan range: {value}") from error
            except ipaddress.NetmaskValueError as error:
                raise DeviceDiscoveryError(f"Invalid IPv4 CIDR range: {value}") from error

            for address in addresses:
                if (
                    not address.is_private
                    or address.is_loopback
                    or address.is_link_local
                    or address.is_multicast
                    or address.is_reserved
                    or address.is_unspecified
                ):
                    raise DeviceDiscoveryError(
                        f"Only explicitly authorized private IPv4 targets are allowed: {address}"
                    )
                normalized = str(address)
                if normalized not in target_networks:
                    targets.append(normalized)
                    target_networks[normalized] = network_label
                    if len(targets) > MAX_CUSTOM_SCAN_TARGETS:
                        raise DeviceDiscoveryError(
                            f"A scan is limited to {MAX_CUSTOM_SCAN_TARGETS} unique addresses."
                        )

        if not targets:
            raise DeviceDiscoveryError("The scan ranges do not contain usable host addresses.")
        return targets, target_networks

    @staticmethod
    def _interface_aliases(interface: object) -> set[str]:
        aliases = {str(interface)}
        for name, device in conf.ifaces.items():
            if name == interface or device is interface:
                aliases.add(str(name))
                for attribute in ("name", "network_name"):
                    alias = getattr(device, attribute, None)
                    if isinstance(alias, str) and alias:
                        aliases.add(alias)
        for attribute in ("name", "network_name"):
            alias = getattr(interface, attribute, None)
            if isinstance(alias, str) and alias:
                aliases.add(alias)
        return aliases

    @classmethod
    def _interface_is_restricted(cls, interface: object) -> bool:
        aliases = " ".join(cls._interface_aliases(interface)).casefold()
        return any(
            marker in aliases
            for marker in (
                "radmin",
                "tailscale",
                "vpn",
                "vmware",
                "virtual",
                "loopback",
                "tunnel",
                "tap-",
            )
        )

    @classmethod
    def _resolve_interface(cls, interface_name: str) -> object:
        for name, interface in conf.ifaces.items():
            if name == interface_name or interface_name in cls._interface_aliases(interface):
                return interface
        raise DeviceDiscoveryError(
            "The selected interface could not be matched to an available adapter."
        )


    def _run_active_mdns(
        self,
        interface,
        network,
        local_ip,
        local_mac,
    ) -> set[str]:
        from app.mdns_active import discover_mdns

        confirmed = set()

        try:
            responses = discover_mdns(
                interface,
                network,
                local_ip,
                local_mac,
            )
        except Exception as error:
            logger.warning(
                "Optional active mDNS discovery failed: %s",
                error,
            )
            return confirmed

        for packet in responses[:256]:
            try:
                address = ipaddress.IPv4Address(packet.source_ip)
                mac = self._usable_mac(packet.source_mac)

                if (
                    mac is None
                    or not self._is_usable_host(address, network)
                    or str(address) == local_ip
                    or packet.source_port != 5353
                    or packet.dns_message_type != "response"
                ):
                    continue

                with self._lock:
                    device_id = self._merge_device_locked(
                        str(address),
                        mac,
                        "mDNS",
                        observed_at=packet.timestamp,
                        hostname=self._mdns_hostname(
                            packet.mdns_hostname
                        ),
                        interface=interface,
                        network_cidr=str(network),
                        confirmed=True,
                        identity_confidence="observed",
                        scan_attempt=True,
                    )

                    if not device_id:
                        continue

                    evidence = self._device_evidence.setdefault(
                        device_id,
                        DeviceEvidence(),
                    )

                    evidence.observe(packet)
                    self._refresh_classification_locked(device_id)

                confirmed.add(str(address))

            except Exception:
                logger.debug(
                    "Active mDNS observation ignored",
                    exc_info=True,
                )

        return confirmed

    def _scan_arp_packets(
        self,
        requests,
        *,
        iface,
        timeout,
        retry,
        inter,
        verbose=False,
        multi=True,
    ):
        if platform.system() == "Windows":
            from app.arp_discovery import collect_arp_replies

            try:
                return collect_arp_replies(
                    requests,
                    iface=iface,
                    timeout=timeout,
                    retry=retry,
                    inter=inter,
                    verbose=verbose,
                    multi=multi,
                )
            except (RuntimeError, OSError, Scapy_Exception) as error:
                logger.warning(
                    "ARP capture failed on %s; falling back to srp: %s",
                    iface,
                    error,
                )

        return srp(
            requests,
            iface=iface,
            timeout=timeout,
            retry=retry,
            inter=inter,
            verbose=verbose,
            multi=multi,
        )

    def _native_arp_mac(
        self,
        target: str,
        source_ip: str,
        interface: str,
        network: IPv4Network,
    ) -> str | None:
        if platform.system() != "Windows":
            return None

        try:
            address = IPv4Address(target)

            if target == source_ip or not self._is_usable_host(address, network):
                return None

            route_interface, route_source, gateway = conf.route.route(target)

            selected = self._resolve_interface(interface)
            routed = self._resolve_interface(route_interface)

            selected_index = getattr(selected, "index", None)

            if (
                selected_index is None
                or selected_index != getattr(routed, "index", None)
                or route_source != source_ip
                or gateway != "0.0.0.0"
            ):
                return None

            from app.windows_arp import resolve_mac

            return self._usable_mac(resolve_mac(target, source_ip))

        except (DeviceDiscoveryError, OSError, ValueError, KeyError):
            return None

    @staticmethod
    def _icmp_echo_reply(
        target: str,
        source_ip: str,
        interface: object,
        timeout_seconds: float,
        retries: int,
    ) -> bool:
        if platform.system() == "Windows":
            from app.windows_icmp import icmp_echo_reply

            route_interface, route_source, _ = conf.route.route(target)

            try:
                def resolve_interface(value):
                    if not isinstance(value, str):
                        return value

                    device = conf.ifaces.get(value)

                    if device is not None:
                        return device

                    return conf.ifaces.dev_from_name(value)

                selected = resolve_interface(interface)
                routed = resolve_interface(route_interface)

                selected_index = getattr(selected, "index", None)
                routed_index = getattr(routed, "index", None)

                if (
                    selected_index is None
                    or selected_index != routed_index
                    or route_source != source_ip
                ):
                    return False

            except (ValueError, KeyError, OSError):
                return False

            return icmp_echo_reply(
                target,
                source_ip,
                timeout_seconds,
                retries,
            )

        answered, _ = sr(
            IP(src=source_ip, dst=target) / ICMP(),
            iface=interface,
            timeout=timeout_seconds,
            retry=retries,
            verbose=False,
            multi=True,
        )
        return any(
            IP in response
            and ICMP in response
            and int(response[ICMP].type) == 0
            and str(response[IP].src) == target
            for _, response in answered
        )

    def _canonical_interface(self, interface: str | None) -> str:
        if not interface:
            return self.interface or "default"
        aliases = self._interface_aliases(interface)
        candidates = ([self.interface] if self.interface else []) + list(self._networks)
        for candidate in candidates:
            if candidate is not None and aliases.intersection(
                self._interface_aliases(candidate)
            ):
                return candidate
        return interface

    def start_authorized_scan(
        self,
        request: AuthorizedScanRequest,
    ) -> ScanJobInfo:
        targets, target_networks = self._expand_authorized_ranges(request.ranges)
        scan_id = str(uuid4())
        now = datetime.now(timezone.utc)
        info = ScanJobInfo(
            scan_id=scan_id,
            status="queued",
            ranges=request.ranges,
            interface=request.interface,
            mode=request.mode,
            total_targets=len(targets),
            completed_targets=0,
            responses_received=0,
            valid_observations=0,
            started_at=now,
        )
        state = ScanJobState(info, targets, target_networks, request.mode)
        with self._scan_jobs_lock:
            if any(
                job.info.status in ("queued", "running")
                for job in self._scan_jobs.values()
            ):
                raise DeviceDiscoveryError(
                    "Another custom discovery scan is already queued or running."
                )
            terminal_jobs = sorted(
                (
                    job
                    for job in self._scan_jobs.values()
                    if job.info.status in ("completed", "stopped", "failed")
                ),
                key=lambda job: job.info.started_at,
            )
            while len(self._scan_jobs) >= 32 and terminal_jobs:
                expired = terminal_jobs.pop(0)
                self._scan_jobs.pop(expired.info.scan_id, None)
            if len(self._scan_jobs) >= 32:
                raise DeviceDiscoveryError(
                    "Too many custom discovery scan records are retained."
                )
            self._scan_jobs[scan_id] = state
        Thread(
            target=self._run_authorized_scan,
            args=(state, request.timeout_seconds, request.retries),
            name=f"authorized-discovery-{scan_id[:8]}",
            daemon=True,
        ).start()
        return info.model_copy(deep=True)

    def get_scan_job(self, scan_id: str) -> ScanJobInfo:
        with self._scan_jobs_lock:
            state = self._scan_jobs.get(scan_id)
            if state is None:
                raise DeviceDiscoveryError("The discovery scan was not found.")
            return state.info.model_copy(deep=True)

    def stop_authorized_scan(self, scan_id: str) -> ScanJobInfo:
        with self._scan_jobs_lock:
            state = self._scan_jobs.get(scan_id)
            if state is None:
                raise DeviceDiscoveryError("The discovery scan was not found.")
            if state.info.status in ("queued", "running"):
                state.stop_event.set()
            return state.info.model_copy(deep=True)

    def _run_authorized_scan(
        self,
        state: ScanJobState,
        timeout_seconds: float,
        retries: int,
    ) -> None:
        started = monotonic()
        try:
            if state.stop_event.is_set():
                with self._scan_jobs_lock:
                    state.info.status = "stopped"
                    state.info.finished_at = datetime.now(timezone.utc)
                return
            routes: dict[str, tuple[object, str, str, bool]] = {}
            for target in state.targets:
                if state.stop_event.is_set():
                    with self._scan_jobs_lock:
                        state.info.status = "stopped"
                        state.info.finished_at = datetime.now(timezone.utc)
                    return
                if state.mode == "same_l2":
                    if not state.info.interface:
                        raise DeviceDiscoveryError(
                            "Select a physical interface for same-Layer-2 discovery."
                        )
                    route_interface = self._resolve_interface(state.info.interface)
                    source_ip = get_if_addr(route_interface)
                    gateway = "0.0.0.0"
                else:
                    route_interface, source_ip, gateway = conf.route.route(target)
                aliases = self._interface_aliases(route_interface)
                interface_name = (
                    getattr(route_interface, "network_name", None)
                    or str(route_interface)
                )
                if (
                    state.mode == "routed"
                    and state.info.interface
                    and state.info.interface not in aliases
                ):
                    raise DeviceDiscoveryError(
                        f"Route to {target} does not use the selected interface."
                    )
                if self._interface_is_restricted(route_interface):
                    raise DeviceDiscoveryError(
                        f"Route to {target} uses a VPN or virtual interface and was rejected."
                    )
                try:
                    source_address = IPv4Address(source_ip)
                except ipaddress.AddressValueError as error:
                    raise DeviceDiscoveryError(
                        f"The operating system has no usable IPv4 route to {target}."
                    ) from error
                if (
                    not source_address.is_private
                    or source_address.is_loopback
                    or source_address.is_link_local
                ):
                    raise DeviceDiscoveryError(
                        f"The operating system route to {target} does not use a private local interface."
                    )
                routes[target] = (
                    route_interface,
                    interface_name,
                    str(source_address),
                    gateway == "0.0.0.0",
                )

            with self._scan_lock:
                with self._scan_jobs_lock:
                    state.info.status = "running"
                with self._lock:
                    known_device_ids = set(self._devices)
                confirmed_targets: set[str] = set()
                response_count = 0
                valid_count = 0
                per_interface: dict[str, dict[str, int]] = {}
                per_network: dict[str, dict[str, int]] = {}

                for start in range(0, len(state.targets), CUSTOM_SCAN_BATCH_SIZE):
                    if state.stop_event.is_set():
                        break
                    batch = state.targets[start : start + CUSTOM_SCAN_BATCH_SIZE]
                    groups: dict[
                        tuple[str, bool, str],
                        list[str],
                    ] = {}
                    for target in batch:
                        route_interface, interface_name, _, direct = routes[target]
                        del route_interface
                        network_label = state.target_networks[target]
                        groups.setdefault(
                            (interface_name, direct, network_label),
                            [],
                        ).append(target)

                    for (
                        interface_name,
                        direct,
                        network_label,
                    ), group_targets in groups.items():
                        if state.stop_event.is_set():
                            break
                        route_interface, _, source_ip, _ = routes[group_targets[0]]
                        for _ in group_targets:
                            interface_values = per_interface.setdefault(
                                interface_name,
                                {
                                    "target_addresses": 0,
                                    "requests_sent": 0,
                                    "responses_received": 0,
                                    "valid_observations": 0,
                                },
                            )
                            interface_values["target_addresses"] += 1
                            network_values = per_network.setdefault(
                                network_label,
                                {
                                    "target_addresses": 0,
                                    "requests_sent": 0,
                                    "responses_received": 0,
                                    "valid_observations": 0,
                                },
                            )
                            network_values["target_addresses"] += 1

                        arp_confirmed: set[str] = set()
                        arp_answered: list[tuple[object, object]] = []
                        if direct:
                            try:
                                source_mac = get_if_hwaddr(route_interface).lower()
                            except (OSError, Scapy_Exception) as error:
                                raise DeviceDiscoveryError(
                                    f"Could not read the selected interface MAC: {error}"
                                ) from error
                            arp_requests = [
                                Ether(src=source_mac, dst="ff:ff:ff:ff:ff:ff")
                                / ARP(
                                    hwsrc=source_mac,
                                    psrc=source_ip,
                                    pdst=target,
                                )
                                for target in group_targets
                            ]
                            arp_answered, _ = self._scan_arp_packets(
                                arp_requests,
                                iface=route_interface,
                                timeout=timeout_seconds,
                                retry=retries,
                                inter=CUSTOM_SCAN_INTERVAL_SECONDS,
                                verbose=False,
                                multi=True,
                            )
                            response_count += len(arp_answered)
                            for _, response in arp_answered:
                                if ARP not in response or int(response[ARP].op) != 2:
                                    with self._lock:
                                        self._record_rejection_locked("not_an_arp_reply")
                                    continue
                                address = str(response[ARP].psrc)
                                try:
                                    parsed_address = IPv4Address(address)
                                except ipaddress.AddressValueError:
                                    with self._lock:
                                        self._record_rejection_locked("invalid_arp_sender_ip")
                                    continue
                                mac_address = self._usable_mac(str(response[ARP].hwsrc))
                                ethernet_mac = (
                                    self._usable_mac(str(response[Ether].src))
                                    if Ether in response
                                    else mac_address
                                )
                                if (
                                    address not in group_targets
                                    or parsed_address.is_multicast
                                    or mac_address is None
                                    or ethernet_mac != mac_address
                                ):
                                    with self._lock:
                                        self._record_rejection_locked(
                                            "invalid_arp_sender_identity"
                                        )
                                    continue
                                mode = "local" if self._target_is_on_link(
                                    route_interface,
                                    source_ip,
                                    parsed_address,
                                ) else "same_l2"
                                with self._lock:
                                    self._merge_device_locked(
                                        address,
                                        mac_address,
                                        "ARP",
                                        observed_at=datetime.now(timezone.utc),
                                        interface=interface_name,
                                        network_cidr=network_label,
                                        identity_confidence="verified",
                                        discovery_mode=mode,
                                        scan_attempt=True,
                                    )
                                arp_confirmed.add(address)
                                confirmed_targets.add(address)
                                valid_count += 1

                        icmp_targets = (
                            []
                            if state.mode == "same_l2"
                            else [
                                target
                                for target in group_targets
                                if target not in arp_confirmed
                            ]
                        )
                        icmp_responders: list[str] = []
                        if icmp_targets:
                            with ThreadPoolExecutor(
                                max_workers=min(MAX_ICMP_CONCURRENCY, len(icmp_targets))
                            ) as executor:
                                replies = executor.map(
                                    lambda target: (
                                        not state.stop_event.is_set()
                                        and self._icmp_echo_reply(
                                            target,
                                            source_ip,
                                            route_interface,
                                            timeout_seconds,
                                            retries,
                                        )
                                    ),
                                    icmp_targets,
                                )
                                icmp_responders = [
                                    target
                                    for target, replied in zip(
                                        icmp_targets,
                                        replies,
                                        strict=True,
                                    )
                                    if replied
                                ]
                            response_count += len(icmp_responders)
                            for address in icmp_responders:
                                route = routes[address]
                                mode = (
                                    "local"
                                    if route[3]
                                    and self._target_is_on_link(
                                        route[0],
                                        route[2],
                                        IPv4Address(address),
                                    )
                                    else "same_l2"
                                    if route[3]
                                    else "routed"
                                )
                                with self._lock:
                                    self._merge_device_locked(
                                        address,
                                        None,
                                        "ICMP",
                                        observed_at=datetime.now(timezone.utc),
                                        interface=interface_name,
                                        network_cidr=network_label,
                                        confirmed=True,
                                        reachability_check=True,
                                        identity_confidence="observed",
                                        discovery_mode=mode,
                                        scan_attempt=True,
                                    )
                                confirmed_targets.add(address)
                                valid_count += 1

                        attempted = set(group_targets)
                        with self._lock:
                            for device_id, device in tuple(self._devices.items()):
                                if (
                                    device.interface == interface_name
                                    and attempted.intersection(device.ip_addresses)
                                ):
                                    self._devices[device_id] = device.model_copy(
                                        update={"last_scan_attempt": datetime.now(timezone.utc)}
                                    )
                        batch_responses = len(arp_answered) + len(icmp_responders)
                        batch_valid = sum(
                            target in confirmed_targets for target in group_targets
                        )
                        request_count = (
                            len(group_targets) if direct else 0
                        ) + len(icmp_targets)
                        per_interface[interface_name]["requests_sent"] += request_count
                        per_interface[interface_name]["responses_received"] += batch_responses
                        per_interface[interface_name]["valid_observations"] += batch_valid
                        per_network[network_label]["requests_sent"] += request_count
                        per_network[network_label]["responses_received"] += batch_responses
                        per_network[network_label]["valid_observations"] += batch_valid
                        with self._scan_jobs_lock:
                            state.info.completed_targets += len(group_targets)
                            state.info.responses_received = response_count
                            state.info.valid_observations = valid_count

                finished_at = datetime.now(timezone.utc)
                status = "stopped" if state.stop_event.is_set() else "completed"
                with self._scan_jobs_lock:
                    state.info.status = status
                    state.info.finished_at = finished_at
                with self._lock:
                    self._diagnostics = self._diagnostics.model_copy(
                        update={
                            "requests_sent": sum(
                                values["requests_sent"]
                                for values in per_interface.values()
                            ),
                            "responses_received": response_count,
                            "valid_observations": valid_count,
                            "rejected_observations": (
                                self._diagnostics.rejected_observations
                            ),
                            "unique_confirmed_devices": sum(
                                device.last_confirmed_at is not None
                                for device in self._devices.values()
                            ),
                            "newly_discovered_devices": sum(
                                device_id not in known_device_ids
                                and self._devices[device_id].last_confirmed_at is not None
                                for device_id in self._devices
                            ),
                            "unresolved_targets": len(
                                set(state.targets) - confirmed_targets
                            ),
                            "identity_conflicts": len(self._identity_conflicts),
                            "scan_duration_ms": int((monotonic() - started) * 1000),
                            "per_interface_results": per_interface,
                            "per_network_results": per_network,
                            "last_scan_at": finished_at,
                            "last_scan_error": None,
                        }
                    )
        except Exception as error:
            logger.exception("Authorized custom discovery scan failed")
            with self._scan_jobs_lock:
                state.info.status = "failed"
                state.info.error = str(error)
                state.info.finished_at = datetime.now(timezone.utc)
            with self._lock:
                self._diagnostics = self._diagnostics.model_copy(
                    update={"last_scan_error": str(error)}
                )

    @staticmethod
    def _target_is_on_link(
        interface: object,
        source_ip: str,
        target: IPv4Address,
    ) -> bool:
        aliases = DeviceDiscovery._interface_aliases(interface)
        for network_value, mask_value, gateway, route_interface, route_address, _ in conf.route.routes:
            if (
                gateway != "0.0.0.0"
                or route_address != source_ip
                or not aliases.intersection(
                    DeviceDiscovery._interface_aliases(route_interface)
                )
            ):
                continue
            try:
                network = IPv4Network(
                    f"{IPv4Address(network_value)}/{IPv4Address(mask_value)}",
                    strict=False,
                )
            except ipaddress.AddressValueError:
                continue
            if target in network:
                return True
        return False

    def record_packet(self, packet: CapturedPacket) -> None:
        with self._lock:
            capture_interface = self._canonical_interface(packet.capture_interface)
            network = self._networks.get(capture_interface)
            if network is None and packet.capture_interface is None:
                network = self._network
            elif network is None and not self._networks and self.interface is None:
                network = self._network
            if network is None:
                return

            # Only observed senders provide passive reachability evidence.
            # A destination address does not prove that a device is online.
            for ip_address, port in (
                (packet.source_ip, packet.source_port),
            ):
                try:
                    address = ipaddress.IPv4Address(ip_address)
                except ipaddress.AddressValueError:
                    continue
                if not self._is_usable_host(address, network):
                    continue
                self._record_passive_device_locked(
                    str(address),
                    packet.timestamp,
                    capture_interface,
                    network,
                )
                device_ids = self._lookup_device_ids_locked(
                    str(address),
                    capture_interface,
                    str(network),
                )
                if len(device_ids) != 1:
                    continue
                device_id = device_ids[0]
                evidence = self._device_evidence.setdefault(
                    device_id, DeviceEvidence()
                )
                expired = evidence.expire_services()
                previous_services = (
                    frozenset(evidence.dns_sd_services),
                    frozenset(evidence.ssdp_types),
                )
                evidence.observe(packet)
                current_services = (
                    frozenset(evidence.dns_sd_services),
                    frozenset(evidence.ssdp_types),
                )

                if expired or previous_services != current_services:
                    self._refresh_classification_locked(device_id)

            if packet.netbios_name:
                try:
                    source_address = ipaddress.IPv4Address(packet.source_ip)
                except ipaddress.AddressValueError:
                    source_address = None
                if source_address is not None and (
                    self._is_usable_host(source_address, network)
                    or self._is_local_private_ipv4(source_address)
                ):
                    source_network = (
                        str(network)
                        if source_address in network
                        else f"{source_address}/32"
                    )
                    self._merge_device_locked(
                        str(source_address),
                        None,
                        "NetBIOS",
                        observed_at=packet.timestamp,
                        hostname=packet.netbios_name,
                        interface=capture_interface,
                        network_cidr=source_network,
                        confirmed=True,
                        discovery_mode=(
                            "local" if source_address in network else "same_l2"
                        ),
                    )

        is_mdns = packet.source_port == 5353 or packet.destination_port == 5353
        is_llmnr = packet.source_port == 5355 or packet.destination_port == 5355
        if packet.dns_message_type == "response" and is_mdns:
            try:
                responder_address = ipaddress.IPv4Address(packet.source_ip)
            except ipaddress.AddressValueError:
                responder_address = None
            hostname = self._mdns_hostname(packet.mdns_hostname)
            if responder_address is not None:
                with self._lock:
                    network = self._networks.get(capture_interface) or self._network
                    if network is not None and (
                        self._is_usable_host(responder_address, network)
                        or self._is_local_private_ipv4(responder_address)
                    ):
                        in_network = responder_address in network
                        self._merge_device_locked(
                            str(responder_address),
                            None,
                            "mDNS",
                            observed_at=packet.timestamp,
                            hostname=hostname,
                            interface=capture_interface,
                            network_cidr=(
                                str(network)
                                if in_network
                                else f"{responder_address}/32"
                            ),
                            confirmed=True,
                            discovery_mode="local" if in_network else "same_l2",
                        )

        if packet.dns_message_type == "response" and is_llmnr:
            try:
                responder_address = IPv4Address(packet.source_ip)
            except ipaddress.AddressValueError:
                responder_address = None
            if responder_address is not None:
                with self._lock:
                    network = self._networks.get(capture_interface) or self._network
                    if network is not None and (
                        self._is_usable_host(responder_address, network)
                        or self._is_local_private_ipv4(responder_address)
                    ):
                        in_network = responder_address in network
                        hostname = (
                            packet.domain.strip().rstrip(".").lower()
                            if packet.domain
                            else None
                        )
                        self._merge_device_locked(
                            str(responder_address),
                            None,
                            "LLMNR",
                            observed_at=packet.timestamp,
                            hostname=hostname,
                            interface=capture_interface,
                            network_cidr=(
                                str(network)
                                if in_network
                                else f"{responder_address}/32"
                            ),
                            confirmed=True,
                            discovery_mode="local" if in_network else "same_l2",
                        )

        if packet.dns_message_type == "response" and is_mdns:
            advertised = {}

            for name, address in packet.mdns_address_records[:32]:
                hostname = self._mdns_hostname(name)
                if hostname:
                    advertised.setdefault(address, set()).add(hostname)

            for address, names in advertised.items():
                if address == packet.source_ip or len(names) != 1:
                    continue

                self.record_dns_answers(
                    next(iter(names)),
                    [address],
                    source="mDNS",
                    observed_at=packet.timestamp,
                    interface=capture_interface,
                )

        if (
            packet.dns_message_type == "response"
            and not is_mdns
            and packet.domain
            and packet.dns_answers
        ):
            source: DiscoverySource = (
                "mDNS" if is_mdns else "LLMNR" if is_llmnr else "DNS"
            )
            self.record_dns_answers(
                packet.domain,
                packet.dns_answers,
                source=source,
                observed_at=packet.timestamp,
                interface=capture_interface,
            )

    def record_link_layer(self, observation: LinkLayerObservation) -> None:
        with self._lock:
            interface = self._canonical_interface(observation.interface)
        if self.interface is not None:
            selected_aliases = self._interface_aliases(self.interface)
            observed_aliases = self._interface_aliases(interface)
            if not selected_aliases.intersection(observed_aliases):
                with self._lock:
                    self._record_rejection_locked("link_layer_wrong_interface")
                return

        mac_address = self._usable_mac(observation.mac_address)
        if mac_address is None:
            with self._lock:
                self._record_rejection_locked("invalid_link_layer_mac")
            return

        ip_address: str | None = None
        network_cidr = ""
        discovery_mode = "mac_only"
        with self._lock:
            network = self._networks.get(interface)
            if network is None and self.interface == interface:
                network = self._network
            if observation.ip_address is not None:
                try:
                    parsed_address = IPv4Address(observation.ip_address)
                except ipaddress.AddressValueError:
                    self._record_rejection_locked("invalid_link_layer_ip")
                    return
                if not self._is_local_private_ipv4(parsed_address):
                    self._record_rejection_locked("nonlocal_link_layer_ip")
                    return
                ip_address = str(parsed_address)
                if network is not None and parsed_address in network:
                    network_cidr = str(network)
                    discovery_mode = "local"
                else:
                    network_cidr = f"{parsed_address}/32"
                    discovery_mode = "same_l2"

            self._merge_device_locked(
                ip_address,
                mac_address,
                observation.source,
                observed_at=observation.timestamp,
                hostname=observation.hostname,
                interface=interface,
                network_cidr=network_cidr,
                confirmed=observation.confirmed,
                identity_confidence=observation.confidence,
                discovery_mode=discovery_mode,
            )

    @staticmethod
    def _mdns_hostname(domain: str | None) -> str | None:
        if domain is None:
            return None
        hostname = domain.strip().rstrip(".").casefold()
        labels = hostname.split(".")
        if (
            not hostname.endswith(".local")
            or any(not label or "_" in label for label in labels)
            or len(hostname) > 253
        ):
            return None
        return hostname

    def record_dns_answers(
        self,
        domain: str,
        answers: list[str],
        source: DiscoverySource = "DNS",
        observed_at: datetime | None = None,
        interface: str | None = None,
    ) -> None:
        hostname = domain.strip().rstrip(".").lower()
        if not hostname or len(hostname) > 253:
            return

        local_answers: list[str] = []
        for answer in answers:
            try:
                address = ipaddress.ip_address(answer)
            except ValueError:
                continue
            if isinstance(address, IPv4Address) and self._is_local_private_ipv4(address):
                local_answers.append(str(address))
        if not local_answers:
            return

        try:
            self._dns_update_queue.put_nowait(
                (
                    hostname,
                    local_answers,
                    source,
                    observed_at or datetime.now(timezone.utc),
                    interface,
                )
            )
        except queue.Full:
            logger.warning("DNS hostname enrichment queue is full; skipping %s", hostname)
            return

        with self._dns_worker_lock:
            if not self._dns_worker_started:
                self._dns_worker_started = True
                Thread(
                    target=self._dns_enrichment_worker,
                    name="dns-hostname-enrichment",
                    daemon=True,
                ).start()

    def _dns_enrichment_worker(self) -> None:
        while True:
            hostname, answers, source, observed_at, interface = self._dns_update_queue.get()
            try:
                with self._lock:
                    for answer in answers:
                        address = ipaddress.ip_address(answer)
                        selected_interface = interface or self.interface or "default"
                        network = (
                            self._networks.get(selected_interface)
                            or self._network
                        )
                        if network is None or not isinstance(address, ipaddress.IPv4Address):
                            continue
                        in_network = self._is_usable_host(address, network)
                        if not in_network:
                            if (
                                source not in ("mDNS", "LLMNR")
                                or not isinstance(address, IPv4Address)
                                or not self._is_local_private_ipv4(address)
                            ):
                                continue
                        network_cidr = (
                            str(network)
                            if in_network
                            else f"{address}/32"
                        )

                        candidates = self._lookup_device_ids_locked(
                            answer,
                            selected_interface,
                            network_cidr,
                        )
                        if not candidates and source in ("DNS", "mDNS"):
                            observed_hostname = hostname
                            if source == "mDNS" and (
                                not hostname.endswith(".local")
                                or "_" in hostname
                            ):
                                observed_hostname = None
                            self._merge_device_locked(
                                answer,
                                None,
                                source,
                                observed_at=observed_at,
                                hostname=observed_hostname,
                                interface=selected_interface,
                                network_cidr=network_cidr,
                                confirmed=False,
                                discovery_mode=(
                                    "local" if in_network else "same_l2"
                                ),
                            )
                        elif len(candidates) == 1:
                            device = self._devices[candidates[0]]
                            self._merge_device_locked(
                                answer,
                                device.mac_address,
                                source,
                                observed_at=observed_at,
                                hostname=hostname if device.hostname is None else None,
                                interface=selected_interface,
                                network_cidr=network_cidr,
                                confirmed=False,
                                discovery_mode=(
                                    "local" if in_network else "same_l2"
                                ),
                            )
            except Exception:
                logger.exception("Could not enrich devices from DNS response %s", hostname)
            finally:
                self._dns_update_queue.task_done()

    def _record_passive_device_locked(
        self,
        ip_address: str,
        observed_at: datetime,
        interface: str,
        network: IPv4Network,
    ) -> None:
        network_cidr = str(network)
        candidates = self._lookup_device_ids_locked(ip_address, interface, network_cidr)
        if len(candidates) > 1:
            self._record_rejection_locked("ambiguous_ip_identity")
            return
        last_update = (
            self._passive_updated_at.get(candidates[0])
            if len(candidates) == 1
            else None
        )
        if (
            len(candidates) == 1
            and "Passive Traffic" in self._devices[candidates[0]].discovery_sources
            and last_update is not None
            and observed_at - last_update < PASSIVE_UPDATE_INTERVAL
        ):
            return
        device_id = self._merge_device_locked(
            ip_address,
            None,
            "Passive Traffic",
            observed_at=observed_at,
            interface=interface,
            network_cidr=network_cidr,
            confirmed=True,
        )
        self._passive_updated_at[device_id] = observed_at

    def _lookup_device_ids_locked(
        self,
        ip_address: str,
        interface: str,
        network_cidr: str,
    ) -> list[str]:
        ids = set(
            self._ip_index.get((interface, network_cidr, ip_address), set())
        )
        # A host-specific observation can belong to a wider subnet.
        try:
            address = IPv4Address(ip_address)
            scope = IPv4Network(network_cidr, strict=False)
        except ValueError:
            return sorted(ids)

        if address not in scope:
            return sorted(ids)

        if scope.prefixlen < 32:
            ids.update(
                self._ip_index.get(
                    (interface, f"{address}/32", ip_address), set()
                )
            )
        else:
            local_scope = self._networks.get(interface)
            if local_scope is not None and address in local_scope:
                ids.update(
                    self._ip_index.get(
                        (interface, str(local_scope), ip_address), set()
                    )
                )

        return sorted(ids)

    @staticmethod
    def _address_matches_scope(ip_address: str, scope: str) -> bool:
        if not scope:
            return True
        try:
            address = IPv4Address(ip_address)
            if "-" in scope:
                first, last = scope.split("-", 1)
                return IPv4Address(first) <= address <= IPv4Address(last)
            return address in IPv4Network(scope, strict=False)
        except ValueError:
            return False

    def _index_device_locked(self, device: DeviceInfo) -> None:
        interface = device.interface or "default"
        networks = device.network_cidrs or [""]
        for network_cidr in networks:
            for ip_address in device.ip_addresses:
                if not self._address_matches_scope(ip_address, network_cidr):
                    continue
                self._ip_index.setdefault(
                    (interface, network_cidr, ip_address), set()
                ).add(device.device_id)
        if device.mac_address is not None:
            self._mac_index[(interface, device.mac_address)] = device.device_id

    def _rekey_device_locked(self, old_id: str, new_id: str) -> DeviceInfo:
        device = self._devices.pop(old_id)
        for candidate_ids in self._ip_index.values():
            candidate_ids.discard(old_id)
        self._ip_index = {
            key: ids for key, ids in self._ip_index.items() if ids
        }
        for key, device_id in tuple(self._mac_index.items()):
            if device_id == old_id:
                del self._mac_index[key]
        updated = device.model_copy(update={"device_id": new_id})
        self._devices[new_id] = updated
        self._device_evidence[new_id] = self._device_evidence.pop(
            old_id, DeviceEvidence()
        )
        for timestamps in (
            self._passive_updated_at,
            self._hostname_attempted_at,
        ):
            if old_id in timestamps:
                old_timestamp = timestamps.pop(old_id)
                current_timestamp = timestamps.get(new_id)
                if (
                    current_timestamp is None
                    or old_timestamp > current_timestamp
                ):
                    timestamps[new_id] = old_timestamp

        self._index_device_locked(updated)

        migrated_conflicts = set()
        for left, right in self._identity_conflicts:
            left = new_id if left == old_id else left
            right = new_id if right == old_id else right
            if left != right:
                migrated_conflicts.add(tuple(sorted((left, right))))

        self._identity_conflicts = migrated_conflicts
        self._refresh_conflict_labels_locked()
        return self._devices[new_id]

    def _record_identity_conflict_locked(self, left_id: str, right_id: str) -> None:
        if left_id == right_id:
            return
        conflict = tuple(sorted((left_id, right_id)))
        self._identity_conflicts.add(conflict)
        conflict_label = " <> ".join(conflict)
        for device_id in conflict:
            device = self._devices.get(device_id)
            if device is not None and conflict_label not in device.identity_conflicts:
                conflicts = [*device.identity_conflicts, conflict_label]
                self._devices[device_id] = device.model_copy(
                    update={"identity_conflicts": conflicts}
                )

    def _merge_device_locked(
        self,
        ip_address: str | None,
        mac_address: str | None,
        source: DiscoverySource,
        observed_at: datetime,
        hostname: str | None = None,
        *,
        interface: str | None = None,
        network_cidr: str | None = None,
        confirmed: bool = True,
        reachability_check: bool = False,
        cache_read: bool = False,
        identity_confidence: str | None = None,
        discovery_mode: str = "local",
        scan_attempt: bool = False,
    ) -> str:
        selected_interface = interface or self.interface or "default"
        if ip_address is not None:
            try:
                ip_address = str(ipaddress.IPv4Address(ip_address))
            except ipaddress.AddressValueError:
                self._record_rejection_locked("invalid_ip_address")
                return ""

        normalized_mac = self._usable_mac(mac_address)
        if mac_address is not None and normalized_mac is None:
            self._record_rejection_locked("invalid_mac_address")
        mac_address = normalized_mac
        if ip_address is None and mac_address is None:
            return ""

        current_network = network_cidr or (
            str(self._networks.get(selected_interface) or self._network)
            if (self._networks.get(selected_interface) or self._network) is not None
            else ""
        )
        ip_candidates = (
            self._lookup_device_ids_locked(
                ip_address,
                selected_interface,
                current_network,
            )
            if ip_address is not None
            else []
        )
        if mac_address is None and len(ip_candidates) > 1:
            self._record_rejection_locked("ambiguous_ip_identity")
            return ""
        mac_key = (
            (selected_interface, mac_address)
            if mac_address is not None
            else None
        )
        device_id = self._mac_index.get(mac_key) if mac_key is not None else None

        if device_id is None and mac_address is not None:
            unverified_candidates = [
                candidate_id
                for candidate_id in ip_candidates
                if self._devices[candidate_id].mac_address is None
            ]
            if len(ip_candidates) == 1 and len(unverified_candidates) == 1:
                old_id = unverified_candidates[0]
                device_id = f"mac|{selected_interface}|{mac_address}"
                self._rekey_device_locked(old_id, device_id)
                ip_candidates = [
                    device_id if candidate_id == old_id else candidate_id
                    for candidate_id in ip_candidates
                ]

        if device_id is None and mac_address is None and len(ip_candidates) == 1:
            device_id = ip_candidates[0]

        if device_id is None:
            device_id = (
                f"mac|{selected_interface}|{mac_address}"
                if mac_address is not None
                else f"ip|{selected_interface}|{current_network}|{ip_address}"
                if ip_address is not None
                else f"mac|{selected_interface}|unknown"
            )

        conflicting_ids = [
            candidate_id
            for candidate_id in ip_candidates
            if candidate_id != device_id
            and (
                mac_address is None
                or self._devices[candidate_id].mac_address not in (None, mac_address)
            )
        ]
        if device_id not in self._devices:
            self._devices[device_id] = DeviceInfo(
                device_id=device_id,
                ip_address=ip_address,
                ip_addresses=[ip_address] if ip_address is not None else [],
                mac_address=mac_address,
                interface=selected_interface,
                network_cidrs=[current_network] if current_network else [],
                discovery_mode="mac_only" if ip_address is None else discovery_mode,
            )
            previous = self._devices[device_id]
        else:
            previous = self._devices[device_id]

        sources = list(previous.discovery_sources)
        if source not in sources:
            sources.append(source)
        current_mac = previous.mac_address or mac_address
        current_ips = list(previous.ip_addresses)
        if ip_address is not None and ip_address not in current_ips:
            current_ips.append(ip_address)
        current_networks = list(previous.network_cidrs)
        if current_network and current_network not in current_networks:
            current_networks.append(current_network)
        current_hostname = previous.hostname or hostname
        vendor = previous.vendor or (
            self._vendor_for(current_mac) if current_mac is not None else None
        )
        confirmed_at = previous.last_confirmed_at
        if confirmed and (confirmed_at is None or observed_at > confirmed_at):
            confirmed_at = observed_at
        last_reachability = previous.last_successful_reachability_check
        if reachability_check and (
            last_reachability is None or observed_at > last_reachability
        ):
            last_reachability = observed_at
        last_cache_read = previous.last_cache_read
        if cache_read and (last_cache_read is None or observed_at > last_cache_read):
            last_cache_read = observed_at

        confidence = previous.identity_confidence
        confidence_ranks = {"unverified": 0, "observed": 1, "verified": 2}
        if (
            identity_confidence is not None
            and confidence_ranks.get(identity_confidence, 0)
            > confidence_ranks.get(previous.identity_confidence, 0)
        ):
            confidence = identity_confidence
        category, network_roles = self._classify_device(
            ip_address or "",
            current_hostname,
            vendor,
            sources,
            self._device_evidence.get(device_id),
        )
        device_type = self._device_type_for(
            category,
            ip_address or "",
            current_hostname,
            self._device_evidence.get(device_id),
        )
        device = previous.model_copy(
            update={
                "device_id": device_id,
                "ip_address": ip_address or previous.ip_address,
                "ip_addresses": current_ips,
                "mac_address": current_mac,
                "hostname": current_hostname,
                "vendor": vendor,
                "inferred_vendor": DeviceInfo.infer_vendor_from_hostname(
                    current_hostname
                ),
                "mac_is_locally_administered": DeviceInfo.is_locally_administered_mac(
                    current_mac
                ),
                "status": "Online" if confirmed_at is not None else "Unknown",
                "last_seen": confirmed_at,
                "last_confirmed_at": confirmed_at,
                "last_successful_reachability_check": last_reachability,
                "last_scan_attempt": (
                    observed_at if scan_attempt else previous.last_scan_attempt
                ),
                "last_cache_read": last_cache_read,
                "interface": selected_interface,
                "network_cidrs": current_networks,
                "discovery_mode": (
                    "mac_only" if ip_address is None else discovery_mode
                ),
                "identity_confidence": confidence,
                "discovery_sources": sources,
                "category": category,
                "device_type": device_type,
                "network_roles": network_roles,
                **self._classification_details(
                    ip_address or previous.ip_address or "",
                    current_hostname,
                    sources,
                    category,
                    device_type,
                    self._device_evidence.get(device_id),
                ),
            }
        )
        self._devices[device_id] = device
        self._index_device_locked(device)
        for conflicting_id in conflicting_ids:
            self._record_identity_conflict_locked(device_id, conflicting_id)
        if device.hostname is None and ip_address is not None:
            self._queue_hostname_lookup(device_id, ip_address, current_mac)
        return device_id

    def _record_scan_error(
        self,
        error: Exception,
        scan_duration_ms: int = 0,
    ) -> None:
        message = str(error)
        warnings: list[DiscoveryWarning] = ["scan_error"]
        with self._lock:
            if self._diagnostics.network_cidr is None:
                warnings.append("scope_unavailable")
            if self._is_permission_error(error):
                warnings.append("interface_permissions")
            self._last_scan_error = message
            self._last_scan_at = datetime.now(timezone.utc)
            self._previous_scan_diagnostics = None
            self._diagnostics = self._diagnostics.model_copy(
                update={
                    "warnings": warnings,
                    "last_scan_error": message,
                    "scan_in_progress": False,
                    "current_scan_started_at": None,
                    "last_scan_completed_at": self._last_scan_at,
                    "scan_duration_ms": scan_duration_ms,
                }
            )

    def _record_rejection_locked(self, reason: str) -> None:
        reasons = dict(self._diagnostics.rejection_reasons)
        reasons[reason] = reasons.get(reason, 0) + 1
        self._diagnostics = self._diagnostics.model_copy(
            update={
                "rejection_reasons": reasons,
                "rejected_observations": sum(reasons.values()),
            }
        )

    def resolve_capture_interface(self) -> str:
        with self._scan_lock:
            conf.ifaces.reload()
            conf.route.resync()
            interface, network, local_ip, _, gateway = self._local_scope()
            adapter = self._resolve_interface(str(interface))
            if self._interface_is_restricted(adapter):
                raise DeviceDiscoveryError(
                    "Capture on VPN or virtual interfaces is not permitted."
                )
            with self._lock:
                scope_changed = (
                    self._network != network
                    or self._local_ip != local_ip
                    or self._gateway_ip != gateway
                    or self._networks.get(interface) != network
                )
                self._network = network
                self._networks[interface] = network
                self._local_ip = local_ip
                self._gateway_ip = gateway
                if scope_changed:
                    self._last_scan_at = None
                    self._last_scan_error = None
        return str(interface)

    def _local_scope(self) -> tuple[str, IPv4Network, str, str, str | None]:
        default_interface, default_ip, default_gateway = conf.route.route("0.0.0.0")
        interface = self.interface or default_interface
        local_ip = get_if_addr(interface)
        address = ipaddress.IPv4Address(local_ip)
        if not (address.is_private or address.is_link_local) or address.is_loopback:
            raise DeviceDiscoveryError(
                "The selected interface does not have a private local IPv4 address."
            )

        networks: list[IPv4Network] = []
        gateway: str | None = None
        for network_value, mask_value, route_gateway, route_interface, route_address, _ in conf.route.routes:
            if route_interface != interface or route_address != local_ip:
                continue
            if mask_value == 0 and route_gateway != "0.0.0.0":
                gateway = str(route_gateway)
            if route_gateway != "0.0.0.0" or mask_value == 0:
                continue
            network = ipaddress.IPv4Network(
                f"{ipaddress.IPv4Address(network_value)}/{ipaddress.IPv4Address(mask_value)}",
                strict=False,
            )
            if network.prefixlen < 32 and address in network:
                networks.append(network)

        if not networks:
            raise DeviceDiscoveryError(
                "Could not determine a directly connected IPv4 subnet for the selected interface."
            )

        network = max(networks, key=lambda candidate: candidate.prefixlen)
        if gateway is None and default_interface == interface and default_ip == local_ip:
            gateway = str(default_gateway) if default_gateway != "0.0.0.0" else None
        return interface, network, local_ip, get_if_hwaddr(interface).lower(), gateway

    def _read_neighbor_cache(
        self,
        interface: str,
    ) -> list[NeighborCacheEntry]:
        system_name = platform.system()
        if system_name == "Windows":
            entries = self._read_windows_neighbor_cache(interface)
        elif system_name == "Linux":
            entries = self._read_linux_neighbor_cache(interface)
        elif system_name == "Darwin":
            entries = self._read_macos_neighbor_cache(interface)
        else:
            return []

        return entries

    @staticmethod
    def _normalize_neighbor_state(value: object) -> str:
        if isinstance(value, int):
            return WINDOWS_NEIGHBOR_STATES.get(value, "Unknown")
        if isinstance(value, str):
            state = value.strip()
            if state.isdecimal():
                return WINDOWS_NEIGHBOR_STATES.get(int(state), "Unknown")
            return state[:1].upper() + state[1:].lower()
        if isinstance(value, dict):
            candidate = value.get("value__") or value.get("Value")
            if isinstance(candidate, int):
                return WINDOWS_NEIGHBOR_STATES.get(candidate, "Unknown")
        return "Unknown"

    @staticmethod
    def _read_windows_neighbor_cache(interface: str) -> list[NeighborCacheEntry]:
        interface_index = None
        for name, device in conf.ifaces.items():
            network_name = getattr(device, "network_name", None)
            if (
                name == interface
                or getattr(device, "name", None) == interface
                or network_name == interface
            ):
                candidate_index = getattr(device, "index", None)
                if isinstance(candidate_index, int):
                    interface_index = candidate_index
                    break
        if interface_index is None:
            logger.info("No Windows interface index is available for %s", interface)
            return []

        try:
            from app.windows_neighbor import read_neighbors

            records = read_neighbors(interface_index)

            return [
                NeighborCacheEntry(
                    ip_address=address,
                    mac_address=mac,
                    state=DeviceDiscovery._normalize_neighbor_state(state),
                )
                for address, mac, state in records
            ]

        except (ImportError, AttributeError, OSError, RuntimeError, ValueError) as error:
            logger.warning(
                "Native Windows neighbor-cache query failed on %s; "
                "falling back to PowerShell: %s",
                interface,
                error,
            )

        command = (
            "$ErrorActionPreference = 'Stop'; "
            f"Get-NetNeighbor -AddressFamily IPv4 -InterfaceIndex {interface_index} "
            "| Select-Object IPAddress,LinkLayerAddress,State | ConvertTo-Json -Compress"
        )
        try:
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                capture_output=True,
                check=False,
                text=True,
                timeout=NEIGHBOR_CACHE_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.SubprocessError) as error:
            logger.warning("Could not read the Windows neighbor cache: %s", error)
            return []
        if result.returncode:
            logger.warning(
                "Windows neighbor-cache query failed on %s: %s",
                interface,
                result.stderr.strip(),
            )
            return []

        try:
            payload = json.loads(result.stdout or "null")
        except json.JSONDecodeError as error:
            logger.warning("Windows neighbor-cache output was invalid JSON: %s", error)
            return []
        records = payload if isinstance(payload, list) else [payload]
        neighbors: list[NeighborCacheEntry] = []
        for record in records:
            if not isinstance(record, dict):
                continue
            address = record.get("IPAddress")
            mac_address = record.get("LinkLayerAddress")
            neighbors.append(
                NeighborCacheEntry(
                    ip_address=address if isinstance(address, str) else "",
                    mac_address=mac_address if isinstance(mac_address, str) else None,
                    state=DeviceDiscovery._normalize_neighbor_state(record.get("State")),
                )
            )
        return neighbors

    @staticmethod
    def _read_linux_neighbor_cache(interface: str) -> list[NeighborCacheEntry]:
        try:
            result = subprocess.run(
                ["ip", "-4", "neigh", "show", "dev", interface],
                capture_output=True,
                check=False,
                text=True,
                timeout=NEIGHBOR_CACHE_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.SubprocessError) as error:
            logger.info("The ip neighbor command is unavailable: %s", error)
            result = None

        if result is not None and result.returncode == 0:
            neighbors: list[NeighborCacheEntry] = []
            for line in result.stdout.splitlines():
                fields = line.split()
                if not fields:
                    continue
                try:
                    link_layer_index = fields.index("lladdr")
                    mac_address = fields[link_layer_index + 1]
                except (ValueError, IndexError):
                    mac_address = None
                state = next(
                    (
                        field
                        for field in fields[1:]
                        if field.casefold()
                        in {*KNOWN_NEIGHBOR_STATES, *REJECTED_NEIGHBOR_STATES}
                    ),
                    "Unknown",
                )
                neighbors.append(
                    NeighborCacheEntry(fields[0], mac_address, state.title())
                )
            return neighbors
        if result is not None and result.stderr.strip():
            logger.info("The ip neighbor query failed: %s", result.stderr.strip())

        return DeviceDiscovery._read_linux_arp_file(interface)

    @staticmethod
    def _read_linux_arp_file(interface: str) -> list[NeighborCacheEntry]:
        try:
            with open("/proc/net/arp", encoding="ascii") as arp_file:
                rows = arp_file.readlines()[1:]
        except OSError as error:
            logger.info("Could not read the local ARP table: %s", error)
            return []

        neighbors: list[NeighborCacheEntry] = []
        for row in rows:
            fields = row.split()
            if len(fields) < 6 or fields[5] != interface:
                continue
            try:
                has_mac = int(fields[2], 16) & 0x2
            except ValueError:
                continue
            neighbors.append(
                NeighborCacheEntry(
                    fields[0],
                    fields[3] if has_mac else None,
                    "Reachable" if has_mac else "Incomplete",
                )
            )
        return neighbors

    @staticmethod
    def _read_macos_neighbor_cache(interface: str) -> list[NeighborCacheEntry]:
        try:
            result = subprocess.run(
                ["arp", "-an"],
                capture_output=True,
                check=False,
                text=True,
                timeout=NEIGHBOR_CACHE_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.SubprocessError) as error:
            logger.warning("Could not read the macOS neighbor cache: %s", error)
            return []
        if result.returncode:
            logger.warning("The macOS ARP cache query failed: %s", result.stderr.strip())
            return []

        interface_names = {interface.casefold()}
        for name, device in conf.ifaces.items():
            if name == interface:
                alias = getattr(device, "name", None)
                if isinstance(alias, str):
                    interface_names.add(alias.casefold())
        pattern = re.compile(
            r"\((?P<ip>\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+"
            r"(?P<mac>[0-9a-f:-]+)\s+on\s+(?P<interface>\S+)",
            re.IGNORECASE,
        )
        neighbors: list[NeighborCacheEntry] = []
        for line in result.stdout.splitlines():
            match = pattern.search(line)
            if match and match.group("interface").casefold() in interface_names:
                neighbors.append(
                    NeighborCacheEntry(
                        match.group("ip"),
                        match.group("mac"),
                        "Stale",
                    )
                )
            elif "incomplete" in line.casefold():
                ip_match = re.search(
                    r"\((?P<ip>\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+incomplete",
                    line,
                    re.IGNORECASE,
                )
                if ip_match and " on " in line:
                    on_interface = line.rsplit(" on ", maxsplit=1)[-1].split()[0]
                    if on_interface.casefold() in interface_names:
                        neighbors.append(
                            NeighborCacheEntry(ip_match.group("ip"), None, "Incomplete")
                        )
        return neighbors

    @staticmethod
    def _target_metadata(network: IPv4Network) -> tuple[str | None, int]:
        if network.prefixlen >= 31:
            first = network.network_address
            last = network.broadcast_address
            count = network.num_addresses
        else:
            first = network.network_address + 1
            last = network.broadcast_address - 1
            count = network.num_addresses - 2
        if count <= 0:
            return None, 0
        return f"{first} - {last}", count

    @staticmethod
    def _is_usable_host(address: ipaddress.IPv4Address, network: IPv4Network) -> bool:
        return (
            address in network
            and address != network.network_address
            and address != network.broadcast_address
            and not address.is_multicast
            and not address.is_loopback
        )

    @staticmethod
    def _is_local_private_ipv4(address: IPv4Address) -> bool:
        return (
            (address.is_private or address.is_link_local)
            and not address.is_loopback
            and not address.is_multicast
            and not address.is_unspecified
            and not address.is_reserved
        )

    @staticmethod
    def _usable_mac(mac_address: str | None) -> str | None:
        if not mac_address:
            return None
        normalized = mac_address.lower().replace("-", ":")
        if re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", normalized) is None:
            return None
        octets = bytes.fromhex(normalized.replace(":", ""))
        if not any(octets) or all(octet == 0xFF for octet in octets):
            return None
        if octets[0] & 0x01:
            return None
        return normalized

    def _remember_vendor(
        self, mac_address: str, vendor: str | None
    ) -> None:
        self._vendor_cache.pop(mac_address, None)

        if len(self._vendor_cache) >= self._vendor_cache_limit:
            oldest = next(iter(self._vendor_cache))
            self._vendor_cache.pop(oldest, None)

        self._vendor_cache[mac_address] = vendor

    def _vendor_for(self, mac_address: str) -> str | None:
        normalized = self._usable_mac(mac_address)
        if normalized is None:
            return None
        if normalized in self._vendor_cache:
            cached = self._vendor_cache[normalized]
            self._remember_vendor(normalized, cached)
            return cached

        try:
            first_octet = int(normalized.split(":", maxsplit=1)[0], 16)
        except ValueError:
            self._remember_vendor(normalized, None)
            return None
        if first_octet & 0x02:
            self._remember_vendor(normalized, None)
            return None

        vendor = None

        for method_name in ("_get_manuf", "_get_short_manuf"):
            try:
                lookup = getattr(conf.manufdb, method_name, None)

                if not callable(lookup):
                    continue

                candidate = lookup(normalized)

                if not isinstance(candidate, str):
                    continue

                candidate = candidate.strip()

                if not candidate:
                    continue

                if candidate.casefold() in {
                    "unknown",
                    "n/a",
                    "not available",
                    normalized.casefold(),
                    normalized[:8].casefold(),
                }:
                    continue

                vendor = candidate
                break

            except Exception:
                continue
        self._remember_vendor(normalized, vendor)
        return vendor

    def _refresh_classification_locked(self, device_id: str) -> None:
        device = self._devices.get(device_id)
        if device is None:
            return
        category, network_roles = self._classify_device(
            device.ip_address or "",
            device.hostname,
            device.vendor,
            device.discovery_sources,
            self._device_evidence.get(device_id),
        )
        device_type = self._device_type_for(
            category,
            device.ip_address or "",
            device.hostname,
            self._device_evidence.get(device_id),
        )
        self._devices[device_id] = device.model_copy(
            update={
                "category": category,
                "device_type": device_type,
                "network_roles": network_roles,
                "inferred_vendor": DeviceInfo.infer_vendor_from_hostname(
                    device.hostname
                ),
                "mac_is_locally_administered": DeviceInfo.is_locally_administered_mac(
                    device.mac_address
                ),
                **self._classification_details(
                    device.ip_address or "",
                    device.hostname,
                    device.discovery_sources,
                    category,
                    device_type,
                    self._device_evidence.get(device_id),
                ),
            }
        )

    def _classification_details(
        self,
        ip_address,
        hostname,
        sources,
        category,
        device_type,
        evidence=None,
    ):
        reasons = []

        if category == "Unknown":
            return {
                "classification_confidence": "unknown",
                "classification_reasons": ["insufficient_evidence"],
            }

        if (
            ip_address
            and ip_address == self._gateway_ip
            and category == "Network Device"
        ):
            return {
                "classification_confidence": "high",
                "classification_reasons": ["default_gateway"],
            }

        profile_category, profile_type = self._hostname_profile(
            hostname
        )

        if (
            profile_category == category
            and profile_category != "Unknown"
        ):
            reasons.append("hostname_category_match")

            if (
                profile_type == device_type
                and device_type != "Unknown"
            ):
                reasons.append("hostname_type_match")

        if category == "Computer":
            if "Local Interface" in sources:
                reasons.append("local_interface")

            if "NetBIOS" in sources:
                reasons.append("netbios_evidence")

        service_category, _ = self._service_profile(evidence)
        if service_category == category and category != "Unknown":
            reasons.append("network_service_evidence")

        strong_reasons = {
            "hostname_category_match",
            "hostname_type_match",
            "local_interface",
        }
        confidence = (
            "medium"
            if strong_reasons.intersection(reasons)
            else "low"
        )

        if device_type == "Unknown":
            reasons.append("device_subtype_unknown")

        if not reasons:
            reasons.append("limited_classification_evidence")

        return {
            "classification_confidence": confidence,
            "classification_reasons": reasons,
        }

    @staticmethod
    def _hostname_profile(hostname: str | None) -> tuple[DeviceCategory, DeviceType]:
        import re

        name = (hostname or "").casefold().strip().rstrip(".")
        name = name.split(".", 1)[0]

        def matches(pattern: str) -> bool:
            return re.search(pattern, name) is not None

        if matches(r"(?:^|[^a-z0-9])gwn[-_]?78[0-9]{2}[a-z]*(?:$|[^a-z0-9])"):
            return "Network Device", "Switch"

        if matches(r"(?:^|[^a-z0-9])gwn[-_]?76[0-9]{2}[a-z]*(?:$|[^a-z0-9])"):
            return "Network Device", "Wireless Access Point"

        if matches(r"(?:^|[^a-z0-9])(?:routerboard|router|gateway|firewall|homerouter)(?:$|[^a-z])"):
            return "Network Device", "Router"

        if matches(r"(?:^|[^a-z0-9])(?:switch|managed-switch)(?:$|[^a-z])"):
            return "Network Device", "Switch"

        if matches(r"(?:^|[^a-z0-9])(?:accesspoint|access-point|wifi-ap|wireless-ap)(?:$|[^a-z0-9])"):
            return "Network Device", "Wireless Access Point"

        if matches(r"(?:^|[^a-z0-9])(?:ucm[-_]?[0-9]+[a-z]*|pbx)(?:$|[^a-z0-9])"):
            return "VoIP Device", "PBX / VoIP System"

        if matches(r"(?:^|[^a-z0-9])(?:grp|gxp|gxp-)[-_]?[0-9]+[a-z]*(?:$|[^a-z0-9])"):
            return "VoIP Device", "IP Phone"

        if matches(r"(?:^|[^a-z0-9])ip[-_ ]?phone(?:$|[^a-z0-9])"):
            return "VoIP Device", "IP Phone"

        if matches(r"(?:^|[^a-z0-9])(?:printer|laserjet|officejet|deskjet|pixma|ecotank)(?:$|[^a-z])"):
            return "Printer", "Printer"

        if matches(r"^(?:epson|brother|xerox|canon)[-_]?[0-9a-f]{4,}$"):
            return "Printer", "Printer"

        if matches(r"(?:^|[^a-z0-9])(?:dvr|nvr)(?:$|[^a-z])"):
            return "Camera", "DVR / NVR"

        if matches(r"(?:^|[^a-z0-9])(?:camera|cctv|ipcam|ipc|cam)(?:$|[^a-z])"):
            return "Camera", "IP Camera"

        if matches(r"(?:^|[^a-z0-9])(?:nas|diskstation|storage)(?:$|[^a-z])"):
            return "Storage Device", "NAS / Storage"

        if matches(r"^(?:synology|qnap|terramaster)(?:$|[-_0-9])"):
            return "Storage Device", "NAS / Storage"

        # Explicit model-name evidence, independent of MAC vendor.

        if matches(r"(?:^|[^a-z0-9])galaxy[-_ ]?book(?:$|[^a-z])"):
            return "Computer", "Laptop"

        if matches(r"(?:^|[^a-z0-9])galaxy[-_ ]?watch(?:$|[^a-z])"):
            return "Unknown", "Unknown"

        if matches(r"(?:^|[^a-z0-9])sm[-_]?[tx][0-9]{3}[a-z0-9]*(?:$|[^a-z0-9])"):
            return "Mobile Device", "Tablet"

        if matches(r"(?:^|[^a-z0-9])sm[-_]?[asfmgne][0-9]{3}[a-z0-9]*(?:$|[^a-z0-9])"):
            return "Mobile Device", "Mobile Phone"

        if matches(r"(?:^|[^a-z0-9])(?:android[-_ ]?tv|smart[-_ ]?tv|google[-_ ]?tv)(?:$|[^a-z0-9])"):
            return "IoT Device", "IoT Device"

        if matches(r"(?:^|[^a-z0-9])(?:ipad|tablet|galaxy[-_ ]?tab)(?:$|[^a-z])"):
            return "Mobile Device", "Tablet"

        if matches(r"(?:^|[^a-z0-9])s[0-9]{2}[-_ ]ultra(?:$|[^a-z0-9])"):
            return "Mobile Device", "Mobile Phone"

        if matches(r"(?:^|[^a-z0-9])(?:iphone|galaxy|android|smartphone|pixel|oneplus|redmi|sm-s[0-9]+)(?:$|[^a-z])"):
            return "Mobile Device", "Mobile Phone"

        if matches(r"(?:^|[^a-z0-9])(?:server|srv|pdc)(?:$|[^a-z])"):
            return "Computer", "Server"

        if matches(r"(?:^|[^a-z0-9])(?:laptop|notebook|macbook|thinkpad|chromebook)(?:$|[^a-z])"):
            return "Computer", "Laptop"

        if matches(r"(?:^|[^a-z0-9])(?:desktop|workstation|imac)(?:$|[^a-z])"):
            return "Computer", "Desktop Computer"

        if matches(r"(?:^|[^a-z0-9])pc(?:$|[^a-z])") or name in {"it", "office"}:
            return "Computer", "Unknown"

        if matches(r"(?:^|[^a-z0-9])(?:doorbell|sensor|thermostat|esp32|esp8266|chromecast|smartbulb)(?:$|[^a-z])"):
            return "IoT Device", "IoT Device"

        return "Unknown", "Unknown"


    @staticmethod
    def _service_profile(
        evidence: DeviceEvidence | None,
    ) -> tuple[DeviceCategory, DeviceType]:
        if evidence is None:
            return "Unknown", "Unknown"

        import re

        profiles = set()

        if evidence.dns_sd_services.intersection({
            "_ipp._tcp",
            "_ipps._tcp",
        }):
            profiles.add(("Printer", "Printer"))

        for value in evidence.ssdp_types:
            if re.fullmatch(
                r"urn:schemas-upnp-org:device:printer:[0-9]{1,5}",
                value,
            ):
                profiles.add(("Printer", "Printer"))

            elif re.fullmatch(
                r"urn:schemas-upnp-org:device:internetgatewaydevice:[0-9]{1,5}",
                value,
            ):
                profiles.add(("Network Device", "Unknown"))

        if len(profiles) == 1:
            return next(iter(profiles))

        return "Unknown", "Unknown"

    def _classify_device(
        self,
        ip_address: str,
        hostname: str | None,
        vendor: str | None,
        sources: list[DiscoverySource],
        evidence: DeviceEvidence | None,
    ) -> tuple[DeviceCategory, list[DeviceRole]]:
        if ip_address and ip_address == self._gateway_ip:
            return "Network Device", ["Gateway", "Router"]

        category, device_type = self._hostname_profile(hostname)

        if category == "Network Device":
            roles = {
                "Router": ["Router"],
                "Switch": [],
                "Wireless Access Point": ["Access Point"],
            }
            if device_type == "Switch":
                import re

                name = (hostname or "").casefold().split(".", 1)[0]

                if re.search(
                    r"(?:^|[^a-z0-9])gwn[-_]?78[0-9]{2}[a-z]*(?:$|[^a-z0-9])",
                    name,
                ):
                    return category, ["Managed Switch"]

            return category, roles.get(device_type, [])

        if category != "Unknown":
            return category, []

        if "Local Interface" in sources:
            return "Computer", []

        # NetBIOS identifies a compatible network host.
        # Printers and storage devices may also support it.

        # Vendor and observed ports alone are not sufficient
        # to establish the physical device category.
        service_category, _ = self._service_profile(evidence)
        if service_category != "Unknown":
            return service_category, []

        return "Unknown", []

    def _device_type_for(
        self,
        category: DeviceCategory,
        ip_address: str,
        hostname: str | None,
        evidence: DeviceEvidence | None,
    ) -> DeviceType:
        if (
            category == "Network Device"
            and ip_address
            and ip_address == self._gateway_ip
        ):
            return "Router"

        inferred_category, inferred_type = self._hostname_profile(hostname)

        if inferred_category == category:
            return inferred_type

        service_category, service_type = self._service_profile(evidence)
        if service_category == category:
            return service_type

        return "Unknown"

    @staticmethod
    def _contains_any(value: str, terms: tuple[str, ...]) -> bool:
        return any(term in value for term in terms)

    @staticmethod
    def _is_permission_error(error: Exception) -> bool:
        if isinstance(error, PermissionError):
            return True
        message = str(error).lower()
        return any(
            marker in message
            for marker in (
                "permission",
                "access denied",
                "operation not permitted",
                "npcap",
                "winpcap",
                "libpcap",
            )
        )

    def _queue_hostname_lookup(
        self,
        device_id: str,
        ip_address: str,
        mac_address: str | None,
    ) -> None:
        now = datetime.now(timezone.utc)
        last_attempt = self._hostname_attempted_at.get(device_id)
        if last_attempt is not None and now - last_attempt < HOSTNAME_RETRY_AFTER:
            return
        try:
            self._hostname_queue.put_nowait((device_id, ip_address, mac_address))
        except queue.Full:
            logger.warning("Reverse-DNS lookup queue is full; skipping %s", ip_address)
            return

        self._hostname_attempted_at[device_id] = now
        if not self._hostname_workers_started:
            self._hostname_workers_started = True
            for worker_number in range(2):
                Thread(
                    target=self._hostname_worker,
                    name=f"reverse-dns-{worker_number + 1}",
                    daemon=True,
                ).start()

    def _hostname_worker(self) -> None:
        while True:
            device_id, ip_address, mac_address = self._hostname_queue.get()
            try:
                hostname = socket.gethostbyaddr(ip_address)[0].rstrip(".")
            except (OSError, UnicodeError):
                hostname = None

            if hostname:
                self._set_hostname_if_current(
                    device_id,
                    ip_address,
                    mac_address,
                    hostname,
                )
            self._hostname_queue.task_done()

    def _set_hostname_if_current(
        self,
        device_id: str,
        ip_address: str,
        mac_address: str | None,
        hostname: str,
    ) -> None:
        with self._lock:
            device = self._devices.get(device_id)
            matching_networks = (
                [
                    network_cidr
                    for network_cidr in (device.network_cidrs or [""])
                    if device_id
                    in self._lookup_device_ids_locked(
                        ip_address,
                        device.interface or "default",
                        network_cidr,
                    )
                ]
                if device is not None
                else []
            )
            if (
                device is not None
                and ip_address in device.ip_addresses
                and device.mac_address == mac_address
                and device.hostname is None
                and matching_networks
                and all(
                    self._lookup_device_ids_locked(
                        ip_address,
                        device.interface or "default",
                        network_cidr,
                    )
                    == [device_id]
                    for network_cidr in matching_networks
                )
            ):
                self._merge_device_locked(
                    ip_address,
                    mac_address,
                    "Reverse DNS",
                    observed_at=datetime.now(timezone.utc),
                    hostname=hostname,
                    interface=device.interface,
                    network_cidr=(
                        device.network_cidrs[0]
                        if device.network_cidrs
                        else None
                    ),
                    confirmed=False,
                )

    def _mark_stale_devices_locked(self, now: datetime) -> None:
        for device_id, device in tuple(self._devices.items()):
            confirmed_at = device.last_confirmed_at
            status = (
                "Unknown"
                if confirmed_at is None
                else "Online"
                if now - confirmed_at <= OFFLINE_AFTER
                else "Offline"
            )
            if device.status != status:
                self._devices[device_id] = device.model_copy(update={"status": status})

    def _refresh_conflict_labels_locked(self) -> None:
        labels = {}
        for conflict in self._identity_conflicts:
            label = " <> ".join(conflict)
            for device_id in conflict:
                labels.setdefault(device_id, []).append(label)

        for device_id, device in tuple(self._devices.items()):
            current = sorted(labels.get(device_id, []))
            if sorted(device.identity_conflicts) != current:
                self._devices[device_id] = device.model_copy(
                    update={"identity_conflicts": current}
                )

    def _prune_expired_devices_locked(self, now: datetime) -> int:
        from datetime import timedelta

        cutoff = now - timedelta(days=7)
        expired = set()

        for device_id, device in self._devices.items():
            if device.status == "Online":
                continue

            if "Local Interface" in device.discovery_sources:
                continue

            timestamps = [
                value for value in (
                    device.last_seen,
                    device.last_confirmed_at,
                )
                if isinstance(value, datetime)
            ]

            if timestamps and max(timestamps) < cutoff:
                expired.add(device_id)

        if not expired:
            return 0

        for device_id in expired:
            self._devices.pop(device_id, None)
            self._device_evidence.pop(device_id, None)
            self._passive_updated_at.pop(device_id, None)
            self._hostname_attempted_at.pop(device_id, None)

        for ids in self._ip_index.values():
            ids.difference_update(expired)

        self._ip_index = {
            key: ids for key, ids in self._ip_index.items() if ids
        }

        self._mac_index = {
            key: device_id
            for key, device_id in self._mac_index.items()
            if device_id not in expired
        }

        self._identity_conflicts = {
            conflict for conflict in self._identity_conflicts
            if not expired.intersection(conflict)
        }

        self._refresh_conflict_labels_locked()
        return len(expired)

    def _snapshot(self, now: datetime) -> list[DeviceInfo]:
        self._mark_stale_devices_locked(now)
        self._prune_expired_devices_locked(now)

        service_now = monotonic()

        for device_id, evidence in self._device_evidence.items():
            if evidence.expire_services(service_now):
                self._refresh_classification_locked(device_id)

        return sorted(
            self._devices.values(),
            key=lambda device: (
                device.interface or "",
                ipaddress.IPv4Address(device.ip_address or "255.255.255.255"),
                device.device_id,
            ),
        )
