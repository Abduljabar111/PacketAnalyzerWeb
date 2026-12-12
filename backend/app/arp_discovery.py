from threading import Event, Lock

from scapy.all import ARP, Ether, AsyncSniffer, sendp


def match_arp_reply(packet, requests_by_ip):
    if ARP not in packet or Ether not in packet:
        return None

    arp = packet[ARP]
    ethernet = packet[Ether]

    if int(arp.op) != 2:
        return None

    request = requests_by_ip.get(str(arp.psrc))

    if request is None:
        return None

    original = request[ARP]

    local_mac = str(original.hwsrc).lower()
    sender_mac = str(arp.hwsrc).lower()

    if str(arp.pdst) != str(original.psrc):
        return None

    if str(arp.hwdst).lower() != local_mac:
        return None

    if str(ethernet.dst).lower() != local_mac:
        return None

    if str(ethernet.src).lower() != sender_mac:
        return None

    try:
        raw = bytes.fromhex(sender_mac.replace(":", ""))
    except ValueError:
        return None

    if len(raw) != 6 or raw == bytes(6) or raw[0] & 1:
        return None

    if sender_mac == local_mac:
        return None

    return request, packet


def collect_arp_replies(
    requests,
    *,
    iface,
    timeout=2.0,
    retry=0,
    inter=0.005,
    verbose=False,
    multi=True,
):
    requests = list(requests)

    if not requests:
        return [], []

    requests_by_ip = {
        str(packet[ARP].pdst): packet
        for packet in requests
    }

    responses = {}
    sent_targets = set()
    lock = Lock()
    ready = Event()

    def observe(packet):
        matched = match_arp_reply(packet, requests_by_ip)

        if matched is None:
            return

        request, response = matched
        address = str(response[ARP].psrc)
        mac = str(response[ARP].hwsrc).lower()

        with lock:
            if address not in sent_targets:
                return

            responses.setdefault(
                (address, mac),
                (request, response),
            )

    sniffer = AsyncSniffer(
        iface=iface,
        filter="arp",
        prn=observe,
        store=False,
        started_callback=ready.set,
    )

    def outgoing_packets(pending):
        for packet in pending:
            with lock:
                sent_targets.add(str(packet[ARP].pdst))

            yield packet

    sniffer.start()

    try:
        if not ready.wait(5):
            raise RuntimeError(
                "ARP capture did not become ready."
            )

        pending = requests

        for attempt in range(max(0, retry) + 1):
            if not pending:
                break

            if not sniffer.running:
                raise RuntimeError(
                    "ARP capture stopped unexpectedly."
                )

            sendp(
                outgoing_packets(pending),
                iface=iface,
                inter=inter,
                verbose=verbose,
            )

            Event().wait(timeout)

            if not sniffer.running:
                raise RuntimeError(
                    "ARP capture stopped unexpectedly."
                )

            with lock:
                responded = {
                    address
                    for address, _ in responses
                }

            pending = [
                packet for packet in requests
                if str(packet[ARP].pdst) not in responded
            ]

    finally:
        if sniffer.running:
            sniffer.stop()

    with lock:
        answered = list(responses.values())

        responded = {
            address for address, _ in responses
        }

    unanswered = [
        packet for packet in requests
        if str(packet[ARP].pdst) not in responded
    ]

    return answered, unanswered
