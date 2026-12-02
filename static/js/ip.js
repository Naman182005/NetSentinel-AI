const IPI = { charts: {} };

IPI.el = (id) => document.getElementById(id);

IPI.loadTop = async function () {
    try {
        const rows = await NS.get("/api/ip");
        IPI.el("top-ips").innerHTML = rows.length ? rows.map((r) => `<tr class="clickable" data-ip="${NS.esc(r.ip)}"><td class="mono">${NS.esc(r.ip)}</td><td class="num">${NS.num(r.packets)}</td><td class="num">${NS.bytes(r.bytes)}</td></tr>`).join("")
            : '<tr><td colspan="3" class="empty">No traffic recorded in the last 24 hours.</td></tr>';
        IPI.el("top-ips").querySelectorAll("tr[data-ip]").forEach((tr) => {
            tr.onclick = () => { IPI.el("ip-input").value = tr.dataset.ip; IPI.analyze(); };
        });
    } catch (e) {
        NS.fail(e);
    }
};

IPI.analyze = async function () {
    const ip = IPI.el("ip-input").value.trim();
    const box = IPI.el("ip-result");
    if (!ip) { NS.toast("Enter an IP address first", "warn"); return; }
    box.innerHTML = '<div class="loading"><span class="spinner"></span></div>';
    try {
        const d = await NS.get("/api/ip/" + encodeURIComponent(ip));
        IPI.render(d);
        history.replaceState(null, "", "/ip-intelligence?ip=" + encodeURIComponent(ip));
    } catch (e) {
        box.innerHTML = `<p class="empty">${NS.esc(e.message)}</p>`;
    }
};

IPI.render = function (d) {
    const t = d.totals;
    const severity = d.threat_score >= 75 ? "CRITICAL" : d.threat_score >= 50 ? "HIGH" : d.threat_score >= 25 ? "MEDIUM" : "LOW";
    IPI.el("ip-result").innerHTML = `
        ${d.has_simulated ? '<div class="banner info show" style="margin-bottom:12px;border-color:rgba(167,139,250,.5);color:#cdbcff">Some of this activity comes from the demo simulation.</div>' : ""}
        <div class="card-head"><h2 class="mono">${NS.esc(d.ip)}</h2><span class="badge neutral">${d.private ? "Private address" : "Public address"}</span></div>
        <dl class="kv">
            <dt>Observed connections</dt><dd>${NS.num(t.connections)}</dd>
            <dt>Total packets</dt><dd>${NS.num(t.packets)} (${NS.num(t.sent_packets)} sent, ${NS.num(t.received_packets)} received)</dd>
            <dt>Total bytes</dt><dd>${NS.bytes(t.bytes)}</dd>
            <dt>First observed</dt><dd>${NS.time(t.first_seen)}</dd>
            <dt>Last observed</dt><dd>${NS.time(t.last_seen)}</dd>
            <dt>Threat score</dt><dd><strong>${d.threat_score}</strong> / 100 ${d.threat_score ? NS.sev(severity) : ""}<div class="field-help">${NS.esc(d.threat_basis)}</div></dd>
        </dl>
        <div class="grid two" style="margin-top:16px">
            <div><h3>Protocol distribution</h3><div class="chart-box short"><canvas id="ip-proto"></canvas></div></div>
            <div><h3>Activity history</h3><div class="chart-box short"><canvas id="ip-activity"></canvas></div></div>
        </div>
        <h3 style="margin:16px 0 6px">Ports contacted by this host</h3>
        <div class="table-wrap"><table><thead><tr><th class="num">Port</th><th>Service</th><th class="num">Packets</th></tr></thead><tbody>
        ${d.ports.length ? d.ports.map((p) => `<tr><td class="num">${p.port}</td><td>${NS.esc(p.service)}</td><td class="num">${NS.num(p.packets)}</td></tr>`).join("") : '<tr><td colspan="3" class="empty">This host has not initiated traffic to a destination port.</td></tr>'}
        </tbody></table></div>
        <h3 style="margin:16px 0 6px">Related alerts</h3>
        <div class="table-wrap"><table><thead><tr><th>ID</th><th>Time</th><th>Severity</th><th>Category</th><th class="num">Score</th><th>Status</th></tr></thead><tbody>
        ${d.alerts.length ? d.alerts.map((a) => `<tr class="clickable" onclick="location.href='/alerts?open=${a.id}'"><td>#${a.id}</td><td>${NS.time(a.ts)}</td><td>${NS.sev(a.severity)}</td><td>${NS.esc(a.category)}${a.simulated ? ' <span class="badge sim">SIM</span>' : ""}</td><td class="num">${a.score}</td><td>${NS.status(a.status)}</td></tr>`).join("") : '<tr><td colspan="6" class="empty">No alerts involve this address.</td></tr>'}
        </tbody></table></div>
        <p class="small" style="margin-top:12px"><a href="/traffic?ip=${encodeURIComponent(d.ip)}">Open this address in Traffic Explorer</a></p>`;

    Object.values(IPI.charts).forEach((c) => c && c.destroy());
    IPI.charts.proto = Charts.doughnut("ip-proto");
    Charts.set(IPI.charts.proto, d.protocols.map((p) => p.name), [d.protocols.map((p) => p.packets)]);
    IPI.charts.activity = Charts.make("ip-activity", {
        type: "line",
        data: { labels: [], datasets: [{ label: "Packets", data: [], borderColor: "#38bdf8", backgroundColor: "rgba(56,189,248,.12)", fill: true, tension: 0.25, pointRadius: 2 }] },
        options: { maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { ticks: { maxTicksLimit: 6 } }, y: { beginAtZero: true } } },
    });
    Charts.set(IPI.charts.activity, d.activity.map((a) => new Date(a.bucket * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false })), [d.activity.map((a) => a.packets)]);
};

IPI.init = function () {
    IPI.el("ip-go").onclick = IPI.analyze;
    IPI.el("ip-input").onkeydown = (e) => { if (e.key === "Enter") IPI.analyze(); };
    const ip = new URLSearchParams(location.search).get("ip");
    if (ip) { IPI.el("ip-input").value = ip; IPI.analyze(); }
    IPI.loadTop();
};

IPI.init();
