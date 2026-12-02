PROTOCOL_NUMBERS = {"TCP": 6, "UDP": 17, "ICMP": 1, "OTHER": 0}

LIVE_FEATURES = [
    "flow_duration",
    "total_packets",
    "total_bytes",
    "fwd_packets",
    "bwd_packets",
    "avg_packet_size",
    "min_packet_size",
    "max_packet_size",
    "packet_size_std",
    "packet_rate",
    "bytes_per_sec",
    "syn_count",
    "ack_count",
    "fin_count",
    "rst_count",
    "src_port",
    "dst_port",
    "protocol",
]


def extract_features(flow):
    duration = max(flow.last - flow.start, 0.0)
    rate_base = duration if duration > 0.001 else 0.001
    return {
        "flow_duration": round(duration, 6),
        "total_packets": flow.packets,
        "total_bytes": flow.bytes,
        "fwd_packets": flow.fwd_packets,
        "bwd_packets": flow.bwd_packets,
        "avg_packet_size": round(flow.bytes / flow.packets, 3) if flow.packets else 0.0,
        "min_packet_size": flow.min_size or 0,
        "max_packet_size": flow.max_size,
        "packet_size_std": round(flow.size_std(), 3),
        "packet_rate": round(flow.packets / rate_base, 3) if duration > 0 else float(flow.packets),
        "bytes_per_sec": round(flow.bytes / rate_base, 3) if duration > 0 else float(flow.bytes),
        "syn_count": flow.flags["SYN"],
        "ack_count": flow.flags["ACK"],
        "fin_count": flow.flags["FIN"],
        "rst_count": flow.flags["RST"],
        "src_port": flow.src_port,
        "dst_port": flow.dst_port,
        "protocol": PROTOCOL_NUMBERS.get(flow.protocol, 0),
    }


def check_schema(model_features):
    missing = [f for f in model_features if f not in LIVE_FEATURES]
    return len(missing) == 0, missing
