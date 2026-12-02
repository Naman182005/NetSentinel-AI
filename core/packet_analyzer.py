import time

TCP_FLAG_NAMES = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH", "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR"}

WELL_KNOWN_APPS = {
    53: "DNS",
    80: "HTTP",
    8080: "HTTP",
    443: "HTTPS",
    8443: "HTTPS",
    22: "SSH",
    21: "FTP",
    23: "TELNET",
    25: "SMTP",
    123: "NTP",
    3389: "RDP",
    445: "SMB",
}


def guess_app_protocol(protocol, src_port, dst_port):
    if protocol == "ICMP":
        return "ICMP"
    for port in (dst_port, src_port):
        if port in WELL_KNOWN_APPS:
            return WELL_KNOWN_APPS[port]
    return protocol


def make_record(ts, src_ip, dst_ip, protocol, size, src_port=0, dst_port=0, tcp_flags="", app_protocol=None, dns_query=False, source="live"):
    flags = []
    for letter in str(tcp_flags or ""):
        name = TCP_FLAG_NAMES.get(letter)
        if name and name not in flags:
            flags.append(name)
    src_port = int(src_port or 0)
    dst_port = int(dst_port or 0)
    return {
        "ts": float(ts if ts else time.time()),
        "src_ip": str(src_ip),
        "dst_ip": str(dst_ip),
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "app_protocol": app_protocol or guess_app_protocol(protocol, src_port, dst_port),
        "size": int(size),
        "tcp_flags": flags,
        "dns_query": bool(dns_query),
        "source": source,
    }


def parse_packet(packet):
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.dns import DNS

    if IP in packet:
        ip_layer = packet[IP]
    elif IPv6 in packet:
        ip_layer = packet[IPv6]
    else:
        return None

    size = len(packet)
    ts = float(packet.time)
    src_port = dst_port = 0
    flags = ""
    dns_query = False
    app = None

    if TCP in packet:
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        flags = str(packet[TCP].flags)
    elif UDP in packet:
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    elif ICMP in packet:
        protocol = "ICMP"
    else:
        protocol = "OTHER"

    if DNS in packet:
        app = "DNS"
        dns_query = packet[DNS].qr == 0

    return make_record(ts, ip_layer.src, ip_layer.dst, protocol, size, src_port, dst_port, flags, app, dns_query, "live")
