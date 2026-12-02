import random
import threading
import time

from core.packet_analyzer import make_record

CLIENTS = [f"10.20.0.{n}" for n in range(20, 40)]
WEB_SERVER = "10.20.0.10"
DNS_SERVER = "10.20.0.2"
SSH_SERVER = "10.20.0.8"
RDP_SERVER = "10.20.0.9"
SCAN_TARGET = "10.20.0.5"
OUTSIDE_HOSTS = [f"198.51.100.{n}" for n in range(10, 30)]
ATTACKERS = ["198.51.100.23", "198.51.100.77", "198.51.100.99", "203.0.113.45"]
STEP_SECONDS = 0.25


def packet(src, dst, sport, dport, protocol, size, flags="", dns_query=False, app=None):
    return make_record(time.time(), src, dst, protocol, size, sport, dport, flags, app, dns_query, "demo")


class TrafficSimulator(threading.Thread):
    def __init__(self, push, get_settings, is_paused):
        super().__init__(daemon=True)
        self.push = push
        self.get_settings = get_settings
        self.is_paused = is_paused
        self.stopped = threading.Event()
        self.scenarios_run = []
        self.order = ["port_scan", "syn_flood", "brute_force", "dns_burst", "suspicious_port", "traffic_flood"]
        self.next_index = 0

    def stop(self):
        self.stopped.set()

    def web_session(self):
        client = random.choice(CLIENTS)
        server = WEB_SERVER if random.random() < 0.15 else random.choice(OUTSIDE_HOSTS)
        sport = random.randint(40000, 60000)
        dport = random.choice([443, 443, 443, 80])
        records = [
            packet(client, server, sport, dport, "TCP", 66, "S"),
            packet(server, client, dport, sport, "TCP", 66, "SA"),
            packet(client, server, sport, dport, "TCP", 54, "A"),
        ]
        for _ in range(random.randint(2, 6)):
            records.append(packet(client, server, sport, dport, "TCP", random.randint(80, 600), "PA"))
            records.append(packet(server, client, dport, sport, "TCP", random.randint(200, 1440), "PA"))
        records.append(packet(client, server, sport, dport, "TCP", 54, "FA"))
        records.append(packet(server, client, dport, sport, "TCP", 54, "FA"))
        return records

    def dns_lookup(self):
        client = random.choice(CLIENTS)
        sport = random.randint(40000, 60000)
        return [
            packet(client, DNS_SERVER, sport, 53, "UDP", 74, dns_query=True, app="DNS"),
            packet(DNS_SERVER, client, 53, sport, "UDP", 120, app="DNS"),
        ]

    def background(self):
        records = []
        for _ in range(random.randint(1, 3)):
            records += self.web_session()
        for _ in range(random.randint(0, 2)):
            records += self.dns_lookup()
        return records

    def port_scan(self, settings):
        attacker = ATTACKERS[0]
        ports = random.sample(range(1, 1024), max(settings["port_scan_ports"] * 2, 30))
        for chunk in range(0, len(ports), max(len(ports) // 6, 1)):
            records = []
            for port in ports[chunk:chunk + max(len(ports) // 6, 1)]:
                sport = random.randint(40000, 60000)
                records.append(packet(attacker, SCAN_TARGET, sport, port, "TCP", 58, "S"))
                records.append(packet(SCAN_TARGET, attacker, port, sport, "TCP", 54, "RA"))
            yield records

    def syn_flood(self, settings):
        total = settings["syn_flood_syn"] * 2
        steps = 8
        for _ in range(steps):
            yield [
                packet(f"203.0.113.{random.randint(1, 254)}", WEB_SERVER, random.randint(1024, 65000), 80, "TCP", 58, "S")
                for _ in range(total // steps)
            ]

    def brute_force(self, settings):
        total = settings["connection_attempts"] * 2
        steps = 8
        for _ in range(steps):
            records = []
            for _ in range(total // steps):
                sport = random.randint(40000, 60000)
                records.append(packet(ATTACKERS[3], SSH_SERVER, sport, 22, "TCP", 60, "S"))
                records.append(packet(SSH_SERVER, ATTACKERS[3], 22, sport, "TCP", 60, "SA"))
            yield records

    def dns_burst(self, settings):
        total = settings["dns_rate_threshold"] * 2
        steps = 8
        host = CLIENTS[3]
        for _ in range(steps):
            yield [
                packet(host, DNS_SERVER, random.randint(40000, 60000), 53, "UDP", 90, dns_query=True, app="DNS")
                for _ in range(total // steps)
            ]

    def suspicious_port(self, settings):
        ports = [int(p) for p in str(settings["suspicious_ports"]).split(",") if p.strip().isdigit()]
        if not ports:
            return
        port = ports[0]
        for _ in range(3):
            yield [packet(ATTACKERS[1], RDP_SERVER, random.randint(40000, 60000), port, "TCP", 60, "S")]

    def traffic_flood(self, settings):
        total = int(settings["packet_rate_threshold"] * settings["rule_window"] * 1.4)
        steps = max(int(settings["rule_window"] / STEP_SECONDS), 1)
        per_step = max(total // steps, 1)
        for _ in range(steps):
            yield [packet(ATTACKERS[2], WEB_SERVER, 5001, 9999, "UDP", 1400) for _ in range(per_step)]

    def next_scenario(self):
        name = self.order[self.next_index % len(self.order)]
        self.next_index += 1
        self.scenarios_run.append(name)
        return name, getattr(self, name)(self.get_settings())

    def run(self):
        next_start = time.time() + 8
        scenario = None
        while not self.stopped.is_set():
            if self.is_paused():
                time.sleep(0.2)
                next_start += 0.2
                continue
            batch = self.background()
            now = time.time()
            if scenario is None and now >= next_start:
                scenario = self.next_scenario()[1]
            if scenario is not None:
                try:
                    batch += next(scenario)
                except StopIteration:
                    scenario = None
                    next_start = time.time() + random.uniform(14, 22)
            for record in batch:
                self.push(record)
            time.sleep(STEP_SECONDS)
