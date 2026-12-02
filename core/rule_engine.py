from collections import defaultdict, deque

MAX_TRACKED_KEYS = 20000


class RuleEngine:
    def __init__(self, settings):
        self.apply_settings(settings)
        self.reset()

    def apply_settings(self, settings):
        self.window = float(settings["rule_window"])
        self.port_scan_ports = int(settings["port_scan_ports"])
        self.syn_flood_syn = int(settings["syn_flood_syn"])
        self.syn_ack_ratio = float(settings["syn_ack_ratio"])
        self.packet_rate_threshold = float(settings["packet_rate_threshold"])
        self.byte_rate_threshold = float(settings["byte_rate_threshold"])
        self.connection_attempts = int(settings["connection_attempts"])
        self.dns_rate_threshold = int(settings["dns_rate_threshold"])
        self.volume_spike_factor = float(settings["volume_spike_factor"])
        self.cooldown = float(settings["alert_cooldown"])
        ports = str(settings.get("suspicious_ports", "") or "")
        self.suspicious_ports = {int(p) for p in ports.split(",") if p.strip().isdigit()}
        disabled = str(settings.get("disabled_rules", "") or "")
        self.disabled = {r.strip() for r in disabled.split(",") if r.strip()}

    def reset(self):
        self.port_events = defaultdict(deque)
        self.traffic_events = defaultdict(deque)
        self.syn_to_host = defaultdict(deque)
        self.ack_to_host = defaultdict(deque)
        self.attempts = defaultdict(deque)
        self.dns_events = defaultdict(deque)
        self.pending_port_hits = []
        self.second_counts = {}
        self.baseline_pps = None
        self.baseline_seconds = 0
        self.last_alerted = {}
        self.latest_ts = 0.0

    def add_packet(self, record):
        ts = record["ts"]
        self.latest_ts = max(self.latest_ts, ts)
        src = record["src_ip"]
        dst = record["dst_ip"]
        flags = record["tcp_flags"]
        protocol = record["protocol"]
        is_syn = protocol == "TCP" and "SYN" in flags and "ACK" not in flags
        is_udp_request = protocol == "UDP" and 0 < record["dst_port"] < record["src_port"]

        self.traffic_events[src].append((ts, record["size"]))
        second = int(ts)
        self.second_counts[second] = self.second_counts.get(second, 0) + 1

        if is_syn or is_udp_request:
            self.port_events[src].append((ts, record["dst_port"], dst))
            if record["dst_port"] in self.suspicious_ports:
                self.pending_port_hits.append(record)
        if is_syn:
            self.syn_to_host[dst].append((ts, src))
            self.attempts[(src, dst, record["dst_port"])].append(ts)
        elif protocol == "TCP" and "ACK" in flags:
            self.ack_to_host[dst].append(ts)
        if record.get("dns_query"):
            self.dns_events[src].append(ts)

    def _prune(self, store, cutoff, ts_index=0):
        for key in list(store.keys()):
            events = store[key]
            if ts_index is None:
                while events and events[0] < cutoff:
                    events.popleft()
            else:
                while events and events[0][ts_index] < cutoff:
                    events.popleft()
            if not events:
                del store[key]
        if len(store) > MAX_TRACKED_KEYS:
            for key in sorted(store, key=lambda k: len(store[k]))[: len(store) - MAX_TRACKED_KEYS]:
                del store[key]

    def _cooled(self, key, now):
        last = self.last_alerted.get(key)
        if last is not None and now - last < self.cooldown:
            return False
        self.last_alerted[key] = now
        return True

    def _indicator(self, rule, category, src, dst, port, protocol, value, threshold, description, packets=0):
        return {
            "rule": rule,
            "category": category,
            "src_ip": src,
            "dst_ip": dst,
            "src_port": 0,
            "dst_port": port,
            "protocol": protocol,
            "value": round(float(value), 2),
            "threshold": round(float(threshold), 2),
            "ratio": round(float(value) / float(threshold), 2) if threshold else 1.0,
            "description": description,
            "packets": int(packets),
        }

    def evaluate(self, now=None):
        now = now if now is not None else self.latest_ts
        cutoff = now - self.window
        for store in (self.port_events, self.traffic_events, self.syn_to_host):
            self._prune(store, cutoff)
        for store in (self.ack_to_host, self.attempts, self.dns_events):
            self._prune(store, cutoff, None)

        found = []

        for src, events in self.port_events.items():
            ports = {e[1] for e in events}
            if len(ports) >= self.port_scan_ports and self._cooled(("scan", src), now):
                targets = {e[2] for e in events}
                dst = next(iter(targets)) if len(targets) == 1 else f"{len(targets)} hosts"
                found.append(self._indicator(
                    "port_scan", "Port Scan", src, dst, 0, "TCP/UDP", len(ports), self.port_scan_ports,
                    f"{src} contacted {len(ports)} distinct destination ports in {int(self.window)}s (threshold {self.port_scan_ports}). This pattern is consistent with port scanning.",
                    packets=len(events),
                ))

        for dst, events in self.syn_to_host.items():
            syn = len(events)
            ack = len(self.ack_to_host.get(dst, ()))
            ratio = syn / max(ack, 1)
            if syn >= self.syn_flood_syn and ratio >= self.syn_ack_ratio and self._cooled(("syn", dst), now):
                sources = {e[1] for e in events}
                src = next(iter(sources)) if len(sources) == 1 else f"{len(sources)} sources"
                found.append(self._indicator(
                    "syn_flood", "SYN Flood", src, dst, 0, "TCP", syn, self.syn_flood_syn,
                    f"{dst} received {syn} SYN packets vs {ack} ACK packets in {int(self.window)}s (SYN/ACK ratio {ratio:.1f}). Many half-open connections can indicate a SYN flood.",
                    packets=syn,
                ))

        for src, events in self.traffic_events.items():
            pps = len(events) / self.window
            bps = sum(e[1] for e in events) / self.window
            if (pps >= self.packet_rate_threshold or bps >= self.byte_rate_threshold) and self._cooled(("flood", src), now):
                if pps / self.packet_rate_threshold >= bps / self.byte_rate_threshold:
                    value, threshold, unit = pps, self.packet_rate_threshold, "packets/s"
                else:
                    value, threshold, unit = bps, self.byte_rate_threshold, "bytes/s"
                found.append(self._indicator(
                    "traffic_flood", "Traffic Flood", src, "-", 0, "ANY", value, threshold,
                    f"{src} generated {value:,.0f} {unit} averaged over {int(self.window)}s (threshold {threshold:,.0f}). Unusually high send rate.",
                    packets=len(events),
                ))

        for (src, dst, port), events in self.attempts.items():
            if len(events) >= self.connection_attempts and self._cooled(("attempts", src, dst, port), now):
                found.append(self._indicator(
                    "repeated_connections", "Repeated Connections", src, dst, port, "TCP", len(events), self.connection_attempts,
                    f"{src} opened {len(events)} new connections to {dst}:{port} in {int(self.window)}s (threshold {self.connection_attempts}). Can indicate brute-force or misbehaving client.",
                    packets=len(events),
                ))

        for src, events in self.dns_events.items():
            if len(events) >= self.dns_rate_threshold and self._cooled(("dns", src), now):
                found.append(self._indicator(
                    "dns_anomaly", "DNS Anomaly", src, "-", 53, "UDP", len(events), self.dns_rate_threshold,
                    f"{src} sent {len(events)} DNS queries in {int(self.window)}s (threshold {self.dns_rate_threshold}). High query rates can be linked to tunneling or malware beaconing.",
                    packets=len(events),
                ))

        for record in self.pending_port_hits:
            key = ("port", record["src_ip"], record["dst_ip"], record["dst_port"])
            if self._cooled(key, now):
                found.append(self._indicator(
                    "suspicious_port", "Suspicious Port", record["src_ip"], record["dst_ip"], record["dst_port"], record["protocol"],
                    1, 1,
                    f"Connection attempt from {record['src_ip']} to {record['dst_ip']} on watched port {record['dst_port']}.",
                    packets=1,
                ))
        self.pending_port_hits = []

        volume = self._check_volume(now)
        if volume:
            found.append(volume)

        found = [f for f in found if f["rule"] not in self.disabled]
        if len(self.last_alerted) > MAX_TRACKED_KEYS:
            limit = now - max(self.cooldown, self.window)
            self.last_alerted = {k: v for k, v in self.last_alerted.items() if v >= limit}
        return found

    def _check_volume(self, now):
        current_second = int(now)
        window = int(self.window)
        recent = sum(self.second_counts.get(s, 0) for s in range(current_second - window, current_second)) / window
        finished = [s for s in self.second_counts if s < current_second - window]
        for s in sorted(finished):
            count = self.second_counts.pop(s)
            if self.baseline_pps is None:
                self.baseline_pps = float(count)
            else:
                self.baseline_pps = 0.95 * self.baseline_pps + 0.05 * count
            self.baseline_seconds += 1
        if self.baseline_seconds < 30 or not self.baseline_pps:
            return None
        threshold = max(self.baseline_pps * self.volume_spike_factor, 20)
        if recent >= threshold and self._cooled(("volume",), now):
            return self._indicator(
                "volume_anomaly", "Volume Anomaly", "network", "-", 0, "ANY", recent, threshold,
                f"Total traffic rose to {recent:,.0f} packets/s vs a baseline of {self.baseline_pps:,.1f} packets/s ({recent / self.baseline_pps:.1f}x). Sudden volume increase.",
            )
        return None
