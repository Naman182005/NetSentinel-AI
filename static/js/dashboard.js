const Dash = { charts: {}, openAlerts: 0 };

Dash.init = function () {
    Dash.charts.timeline = Charts.make("chart-timeline", {
        type: "line",
        data: {
            labels: [],
            datasets: [
                { label: "Packets/s", data: [], borderColor: "#38bdf8", backgroundColor: "rgba(56,189,248,0.12)", fill: true, tension: 0.3, pointRadius: 0, yAxisID: "y" },
                { label: "KB/s", data: [], borderColor: "#a78bfa", tension: 0.3, pointRadius: 0, yAxisID: "y1" },
            ],
        },
        options: {
            maintainAspectRatio: false,
            interaction: { mode: "index", intersect: false },
            scales: {
                x: { ticks: { maxTicksLimit: 8 } },
                y: { beginAtZero: true, position: "left" },
                y1: { beginAtZero: true, position: "right", grid: { drawOnChartArea: false } },
            },
        },
    });
    Dash.charts.protocol = Charts.doughnut("chart-protocol");
    Dash.charts.attacks = Charts.bar("chart-attacks", "Alerts", "#f97316");
    Dash.charts.sources = Charts.bar("chart-sources", "Packets", "#38bdf8", true);
    Dash.charts.ports = Charts.bar("chart-ports", "Packets", "#22c55e");
};

Dash.render = function (s) {
    const set = (id, value) => { document.getElementById(id).textContent = value; };
    set("s-status", s.status.charAt(0).toUpperCase() + s.status.slice(1));
    set("s-mode", s.mode_label + (s.simulated ? " (simulated data)" : ""));
    set("s-interface", s.interface || "-");
    set("s-session", s.session_id ? "Session #" + s.session_id : "No session");
    set("s-packets", NS.num(s.packets));
    set("s-bytes", NS.bytes(s.bytes));
    set("s-flows", NS.num(s.flows_total));
    set("s-active", NS.num(s.flows_active));
    set("s-threats", NS.num(s.threats));
    set("s-critical", NS.num(s.critical));
    set("s-normal", NS.num(s.normal_packets));
    set("s-suspicious", NS.num(s.suspicious_packets));
    set("s-rate", NS.num(Math.round(s.packet_rate)));
    set("s-throughput", NS.bytes(s.throughput) + "/s");
    set("s-duration", NS.duration(s.duration));
    document.getElementById("idle-banner").classList.toggle("show", s.status === "stopped" && !s.session_id);

    const t = s.timeline;
    Charts.set(Dash.charts.timeline, t.map((p) => new Date(p[0] * 1000).toLocaleTimeString([], { hour12: false })), [t.map((p) => p[1]), t.map((p) => +(p[2] / 1024).toFixed(1))]);
    const protocols = Object.entries(s.protocols);
    Charts.set(Dash.charts.protocol, protocols.map((p) => p[0]), [protocols.map((p) => p[1])]);
    const attacks = Object.entries(s.attack_distribution);
    Charts.set(Dash.charts.attacks, attacks.map((a) => a[0]), [attacks.map((a) => a[1])]);
    Charts.set(Dash.charts.sources, s.top_sources.map((x) => x.ip), [s.top_sources.map((x) => x.packets)]);
    Charts.set(Dash.charts.ports, s.top_ports.map((x) => x.service ? `${x.port} (${x.service})` : String(x.port)), [s.top_ports.map((x) => x.packets)]);
};

Dash.renderAlerts = function (alerts) {
    const body = document.getElementById("recent-alerts");
    if (!alerts.length) {
        body.innerHTML = '<tr><td colspan="8" class="empty">No alerts recorded yet.</td></tr>';
        return;
    }
    body.innerHTML = alerts.map((a) => `<tr class="clickable" onclick="location.href='/alerts?open=${a.id}'">
        <td>${NS.time(a.ts)}</td><td>${NS.sev(a.severity)}</td><td>${NS.esc(a.category)}</td>
        <td>${NS.esc(a.src_ip)}</td><td>${NS.esc(a.dst_ip)}</td><td>${NS.method(a)}</td>
        <td class="num">${a.score}</td><td>${NS.status(a.status)}</td></tr>`).join("");
};

Dash.loadAlerts = async function () {
    try {
        const data = await NS.get("/api/dashboard");
        Dash.renderAlerts(data.latest_alerts);
        document.getElementById("s-open").textContent = NS.num(data.alert_counts.open + data.alert_counts.acknowledged);
    } catch (e) {
        NS.fail(e);
    }
};

Dash.init();
NS.onStats(Dash.render);
NS.onAlert(Dash.loadAlerts);
Dash.loadAlerts();
setInterval(Dash.loadAlerts, 15000);
