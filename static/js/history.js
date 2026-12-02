const Hist = { state: { page: 1, per_page: 20 } };

Hist.el = (id) => document.getElementById(id);

Hist.params = function () {
    const value = (id) => Hist.el(id).value.trim();
    return { q: value("f-q"), mode: value("f-mode"), status: value("f-status"), start: value("f-start"), end: value("f-end") };
};

Hist.sessionDuration = (s) => s.ended_at ? NS.duration(s.ended_at - s.started_at) : "-";

Hist.load = async function () {
    try {
        const data = await NS.get("/api/history/sessions", { ...Hist.params(), page: Hist.state.page, per_page: Hist.state.per_page });
        Hist.el("summary").textContent = `${NS.num(data.total)} session(s)`;
        Hist.el("rows").innerHTML = data.items.length ? data.items.map((s) => `<tr class="clickable" data-id="${s.id}">
            <td>#${s.id}</td><td>${s.mode === "demo" ? '<span class="badge sim">DEMO SIMULATION</span>' : '<span class="badge acknowledged">LIVE CAPTURE</span>'}</td>
            <td>${NS.esc(s.interface || "-")}</td><td>${NS.time(s.started_at)}</td><td>${Hist.sessionDuration(s)}</td>
            <td>${NS.status(s.status)}</td><td class="num">${NS.num(s.total_packets)}</td><td class="num">${NS.num(s.total_flows)}</td><td class="num">${NS.num(s.total_alerts)}</td></tr>`).join("")
            : '<tr><td colspan="9" class="empty">No sessions recorded yet. Sessions are saved when you stop monitoring.</td></tr>';
        Hist.el("rows").querySelectorAll("tr[data-id]").forEach((tr) => { tr.onclick = () => Hist.open(tr.dataset.id); });
        NS.pager(Hist.el("pager"), Hist.state, data.total, Hist.load);
    } catch (e) {
        NS.fail(e);
    }
};

Hist.open = async function (id) {
    Hist.el("session-title").textContent = "Session #" + id;
    Hist.el("session-body").innerHTML = '<div class="loading"><span class="spinner"></span></div>';
    NS.openModal("session-modal");
    try {
        const d = await NS.get("/api/history/sessions/" + id);
        const s = d.session;
        const sum = s.summary || {};
        const list = (obj) => Object.entries(obj || {}).map(([k, v]) => `${NS.esc(k)} (${NS.num(v)})`).join(", ") || "-";
        Hist.el("session-body").innerHTML = `
            ${sum.simulated ? '<div class="banner info show" style="margin-bottom:12px;border-color:rgba(167,139,250,.5);color:#cdbcff">This session used simulated traffic.</div>' : ""}
            <dl class="kv">
                <dt>Started</dt><dd>${NS.time(s.started_at)}</dd><dt>Ended</dt><dd>${NS.time(s.ended_at)}</dd>
                <dt>Duration (active)</dt><dd>${sum.duration_seconds !== undefined ? NS.duration(sum.duration_seconds) : Hist.sessionDuration(s)}</dd>
                <dt>Packets / bytes</dt><dd>${NS.num(s.total_packets)} / ${NS.bytes(s.total_bytes)}</dd>
                <dt>Flows / alerts</dt><dd>${NS.num(s.total_flows)} / ${NS.num(s.total_alerts)}</dd>
                <dt>Suspicious packets</dt><dd>${NS.num(sum.suspicious_packets)}</dd>
                <dt>Dropped packets</dt><dd>${NS.num(sum.dropped_packets)}</dd>
                <dt>Protocols</dt><dd>${list(sum.protocols)}</dd>
                <dt>Top sources</dt><dd>${list(sum.top_sources)}</dd>
                <dt>Top ports</dt><dd>${list(sum.top_ports)}</dd>
                <dt>Alert categories</dt><dd>${list(sum.alert_categories)}</dd>
            </dl>
            <h3 style="margin:16px 0 6px">Alerts from this session</h3>
            <div class="table-wrap"><table><thead><tr><th>ID</th><th>Time</th><th>Severity</th><th>Category</th><th>Source</th><th class="num">Score</th><th>Status</th></tr></thead><tbody>
            ${d.alerts.length ? d.alerts.map((a) => `<tr class="clickable" onclick="location.href='/alerts?open=${a.id}'"><td>#${a.id}</td><td>${NS.time(a.ts)}</td><td>${NS.sev(a.severity)}</td><td>${NS.esc(a.category)}</td><td>${NS.esc(a.src_ip)}</td><td class="num">${a.score}</td><td>${NS.status(a.status)}</td></tr>`).join("") : '<tr><td colspan="7" class="empty">No alerts in this session.</td></tr>'}
            </tbody></table></div>
            <p class="small" style="margin-top:12px"><a href="/traffic?session_id=${id}">Packet records are available in Traffic Explorer while they remain stored.</a></p>`;
    } catch (e) {
        Hist.el("session-body").innerHTML = `<p class="empty">${NS.esc(e.message)}</p>`;
    }
};

Hist.loadAnalyses = async function () {
    try {
        const rows = await NS.get("/api/history/analyses", { q: Hist.el("a-q").value.trim() });
        Hist.el("a-rows").innerHTML = rows.length ? rows.map((r) => {
            const s = r.summary;
            const text = typeof s === "object" && s ? `${NS.num(s.rows_analyzed)} rows analyzed, ${NS.num(s.attack_rows)} flagged as attacks (${(s.attack_share * 100).toFixed(1)}%)${s.overlaps_training_data ? " · overlaps training data" : ""}` : s;
            const flag = (typeof s === "object" && s && (s.model_synthetic || s.dataset_synthetic)) ? ' <span class="badge sim">SYNTHETIC</span>' : "";
            return `<tr><td>${NS.time(r.ts)}</td><td>${NS.esc(r.kind.replace("_", " "))}</td><td>${NS.esc(r.dataset_name || "-")}${flag}</td><td class="mono small">${NS.esc(r.model_id || "-")}</td><td class="wrap">${NS.esc(text)}</td></tr>`;
        }).join("") : '<tr><td colspan="5" class="empty">Nothing recorded yet.</td></tr>';
    } catch (e) {
        NS.fail(e);
    }
};

Hist.init = function () {
    const apply = () => { Hist.state.page = 1; Hist.load(); };
    Hist.el("apply").onclick = apply;
    Hist.el("f-q").oninput = NS.debounce(apply, 400);
    ["f-mode", "f-status"].forEach((id) => { Hist.el(id).onchange = apply; });
    Hist.el("reset").onclick = () => { Hist.el("filters").reset(); apply(); };
    Hist.el("a-q").oninput = NS.debounce(Hist.loadAnalyses, 400);
    document.querySelectorAll(".tab").forEach((tab) => {
        tab.onclick = () => {
            document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t === tab));
            Hist.el("tab-sessions").style.display = tab.dataset.tab === "sessions" ? "" : "none";
            Hist.el("tab-analyses").style.display = tab.dataset.tab === "analyses" ? "" : "none";
            if (tab.dataset.tab === "analyses") Hist.loadAnalyses();
        };
    });
    Hist.el("clear-history").onclick = async () => {
        if (!confirm("Delete all sessions, alerts, traffic records and analysis history? Trained models and settings are kept. This cannot be undone.")) return;
        try {
            await NS.send("/api/history", { confirm: true }, "DELETE");
            NS.toast("History cleared", "success");
            Hist.load();
        } catch (e) {
            NS.fail(e);
        }
    };
    Hist.load();
};

Hist.init();
