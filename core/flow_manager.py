import math


def flow_key(record):
    a = (record["src_ip"], record["src_port"])
    b = (record["dst_ip"], record["dst_port"])
    low, high = (a, b) if a <= b else (b, a)
    return (record["protocol"], low[0], low[1], high[0], high[1])


class Flow:
    def __init__(self, record, flow_id):
        self.flow_id = flow_id
        self.src_ip = record["src_ip"]
        self.dst_ip = record["dst_ip"]
        self.src_port = record["src_port"]
        self.dst_port = record["dst_port"]
        self.protocol = record["protocol"]
        self.app_protocol = record["app_protocol"]
        self.start = record["ts"]
        self.last = record["ts"]
        self.packets = 0
        self.bytes = 0
        self.fwd_packets = 0
        self.bwd_packets = 0
        self.fwd_bytes = 0
        self.bwd_bytes = 0
        self.size_sq_sum = 0
        self.min_size = None
        self.max_size = 0
        self.flags = {"SYN": 0, "ACK": 0, "FIN": 0, "RST": 0, "PSH": 0}
        self.dns_queries = 0
        self.closed_at = None
        self.source = record.get("source", "live")

    def add(self, record):
        size = record["size"]
        self.last = max(self.last, record["ts"])
        self.packets += 1
        self.bytes += size
        self.size_sq_sum += size * size
        self.min_size = size if self.min_size is None else min(self.min_size, size)
        self.max_size = max(self.max_size, size)
        if record["src_ip"] == self.src_ip and record["src_port"] == self.src_port:
            self.fwd_packets += 1
            self.fwd_bytes += size
        else:
            self.bwd_packets += 1
            self.bwd_bytes += size
        for flag in record["tcp_flags"]:
            if flag in self.flags:
                self.flags[flag] += 1
        if record.get("dns_query"):
            self.dns_queries += 1
        if ("FIN" in record["tcp_flags"] or "RST" in record["tcp_flags"]) and self.closed_at is None:
            self.closed_at = record["ts"]

    def size_std(self):
        if self.packets < 2:
            return 0.0
        mean = self.bytes / self.packets
        variance = max(self.size_sq_sum / self.packets - mean * mean, 0.0)
        return math.sqrt(variance)


class FlowManager:
    def __init__(self, flow_timeout=30, active_timeout=120, max_flows=5000):
        self.flow_timeout = flow_timeout
        self.active_timeout = active_timeout
        self.max_flows = max_flows
        self.flows = {}
        self.total_flows = 0
        self.evicted = 0

    def update(self, record):
        key = flow_key(record)
        flow = self.flows.get(key)
        finished = []
        if flow is not None and record["ts"] - flow.last > self.flow_timeout:
            finished.append(self.flows.pop(key))
            flow = None
        if flow is None:
            self.total_flows += 1
            flow_id = f"F{int(record['ts'] * 1000) % 10**10}-{self.total_flows}"
            flow = Flow(record, flow_id)
            self.flows[key] = flow
            if len(self.flows) > self.max_flows:
                finished.extend(self._evict_oldest())
        flow.add(record)
        return flow, finished

    def _evict_oldest(self):
        overflow = len(self.flows) - self.max_flows
        oldest = sorted(self.flows.items(), key=lambda item: item[1].last)[:max(overflow, 1)]
        removed = []
        for key, flow in oldest:
            removed.append(self.flows.pop(key))
            self.evicted += 1
        return removed

    def expire(self, now):
        finished = []
        for key, flow in list(self.flows.items()):
            idle = now - flow.last
            age = now - flow.start
            closed = flow.closed_at is not None and now - flow.closed_at > 2
            if idle > self.flow_timeout or age > self.active_timeout or closed:
                finished.append(self.flows.pop(key))
        return finished

    def flush_all(self):
        finished = list(self.flows.values())
        self.flows.clear()
        return finished

    def active_count(self):
        return len(self.flows)

    def top_active(self, limit=15):
        flows = sorted(self.flows.values(), key=lambda f: f.bytes, reverse=True)[:limit]
        return [
            {
                "flow_id": f.flow_id,
                "src_ip": f.src_ip,
                "dst_ip": f.dst_ip,
                "src_port": f.src_port,
                "dst_port": f.dst_port,
                "protocol": f.protocol,
                "packets": f.packets,
                "bytes": f.bytes,
                "duration": round(f.last - f.start, 2),
            }
            for f in flows
        ]
