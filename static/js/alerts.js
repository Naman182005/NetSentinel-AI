const Alerts = { state: { page: 1, per_page: 25 }, sort: "ts", order: "desc", current: null };

Alerts.el = (id) => document.getElementById(id);

Alerts.params = function () {
    const value = (id) => Alerts.el(id).value.trim();
    return {
        q: value("f-q"), severity: value("f-severity"), status: value("f-status"), category: value("f-category"),
        method: value("f-method"), simulated: value("f-simulated"), since_minutes: value("f-since"),
        start: value("f-start"), end: value("f-end"), sort: Alerts.sort, order: Alerts.order,
    };
};

Alerts.load = async function () {
    const params = Alerts.params();
    Alerts.el("export").href = "/api/alerts/export" + NS.query(params);
    try {
        const data = await NS.get("/api/alerts", { ...params, page: Alerts.state.page, per_page: Alerts.state.per_page });
        Alerts.render(data);
    } catch (e) {
        Alerts.el("rows").innerHTML = `<tr><td colspan="9" class="empty">${NS.esc(e.message)}</td></tr>`;
    }
    Alerts.loadCounts();
};

Alerts.loadCounts = async function () {
    try {
        const meta = await NS.get("/api/alerts/meta");
        const c = meta.counts;
        const set = (id, v) => { Alerts.el(id).textContent = NS.num(v); };
        set("c-total", c.total); set("c-open", c.open); set("c-ack", c.acknowledged); set("c-resolved", c.resolved); set("c-critical", c.critical_open);
        NS.fillSelect(Alerts.el("f-category"), meta.categories, "All");
    } catch (e) {
        return;
    }
};

Alerts.render = function (data) {
    Alerts.el("summary").textContent = `${NS.num(data.total)} alert(s)`;
    const body = Alerts.el("rows");
    if (!data.items.length) {
        body.innerHTML = '<tr><td colspan="9" class="empty">No alerts match these filters.</td></tr>';
    } else {
        body.innerHTML = data.items.map((a) => `<tr class="clickable" data-id="${a.id}">
            <td>#${a.id}</td><td>${NS.time(a.ts)}</td><td>${NS.sev(a.severity)}</td><td>${NS.esc(a.category)}</td>
            <td>${NS.esc(a.src_ip)}</td><td>${NS.esc(a.dst_ip)}${a.dst_port ? ":" + a.dst_port : ""}</td>
            <td>${NS.method(a)}</td><td class="num">${a.score}</td><td>${NS.status(a.status)}</td></tr>`).join("");
        body.querySelectorAll("tr").forEach((tr) => { tr.onclick = () => Alerts.open(tr.dataset.id); });
    }
    document.querySelectorAll("th.sortable").forEach((th) => {
        th.textContent = th.textContent.replace(/ [▲▼]$/, "");
        if (th.dataset.sort === Alerts.sort) th.textContent += Alerts.order === "asc" ? " ▲" : " ▼";
    });
    NS.pager(Alerts.el("pager"), Alerts.state, data.total, Alerts.load);
};

Alerts.open = async function (id) {
    Alerts.el("alert-body").innerHTML = '<div class="loading"><span class="spinner"></span></div>';
    Alerts.el("alert-title").textContent = "Alert #" + id;
    NS.openModal("alert-modal");
    try {
        const a = await NS.get("/api/alerts/" + id);
        Alerts.current = a;
        Alerts.renderDetail(a);
    } catch (e) {
        Alerts.el("alert-body").innerHTML = `<p class="empty">${NS.esc(e.message)}</p>`;
    }
};

Alerts.renderDetail = function (a) {
    const maxPoints = Math.max(...a.reasons.map((r) => r.points), 1);
    Alerts.el("alert-title").innerHTML = `Alert #${a.id} ${NS.sev(a.severity)} ${NS.status(a.status)}`;
    Alerts.el("alert-body").innerHTML = `
        ${a.simulated ? '<div class="banner info show" style="margin-bottom:12px;border-color:rgba(167,139,250,.5);color:#cdbcff">This alert comes from the demo simulation, not real network traffic.</div>' : ""}
        <dl class="kv">
            <dt>Time</dt><dd>${NS.time(a.ts)}</dd>
            <dt>Category</dt><dd>${NS.esc(a.category)}</dd>
            <dt>Detection method</dt><dd>${NS.method(a)}</dd>
            <dt>Source</dt><dd>${NS.ipLink(a.src_ip)}${a.src_port ? ":" + a.src_port : ""}</dd>
            <dt>Destination</dt><dd>${NS.ipLink(a.dst_ip)}${a.dst_port ? ":" + a.dst_port : ""}</dd>
            <dt>Protocol</dt><dd>${NS.esc(a.protocol)}</dd>
            <dt>Threat score</dt><dd><strong>${a.score}</strong> / 100</dd>
            <dt>Model confidence</dt><dd>${a.confidence !== null ? (a.confidence * 100).toFixed(0) + "%" : "Not applicable (rule-based)"}</dd>
            <dt>Session</dt><dd>${a.session_id ? "#" + a.session_id : "-"}${a.flow_id ? " · flow " + NS.esc(a.flow_id) : ""}</dd>
        </dl>
        <h3 style="margin:16px 0 6px">Why this alert was raised</h3>
        <p>${NS.esc(a.explanation)}</p>
        <h3 style="margin:16px 0 6px">Score breakdown</h3>
        <div class="table-wrap"><table><thead><tr><th>Signal</th><th class="num">Points</th><th>Detail</th></tr></thead><tbody>
        ${a.reasons.map((r) => `<tr><td>${NS.esc(r.signal)}</td><td class="num">+${r.points}</td><td class="wrap">${NS.esc(r.detail)}</td></tr>`).join("")}
        </tbody></table></div>
        <h3 style="margin:16px 0 6px">Recommended defensive action</h3>
        <p>${NS.esc(a.recommendation)}</p>
        <p class="small"><a href="/traffic?ip=${encodeURIComponent(a.src_ip)}">View traffic from this source</a></p>`;
    Alerts.el("btn-ack").disabled = a.status !== "open";
    Alerts.el("btn-resolve").disabled = a.status === "resolved";
};

Alerts.change = async function (action) {
    if (!Alerts.current) return;
    try {
        Alerts.current = await NS.send(`/api/alerts/${Alerts.current.id}/${action}`);
        Alerts.renderDetail(Alerts.current);
        NS.toast(`Alert #${Alerts.current.id} ${Alerts.current.status}`, "success");
        Alerts.load();
    } catch (e) {
        NS.fail(e);
    }
};

Alerts.init = function () {
    const apply = () => { Alerts.state.page = 1; Alerts.load(); };
    Alerts.el("apply").onclick = apply;
    Alerts.el("f-q").oninput = NS.debounce(apply, 400);
    ["f-severity", "f-status", "f-category", "f-method", "f-simulated", "f-since"].forEach((id) => { Alerts.el(id).onchange = apply; });
    Alerts.el("reset").onclick = () => { Alerts.el("filters").reset(); apply(); };
    document.querySelectorAll("th.sortable").forEach((th) => {
        th.onclick = () => {
            if (Alerts.sort === th.dataset.sort) Alerts.order = Alerts.order === "asc" ? "desc" : "asc";
            else { Alerts.sort = th.dataset.sort; Alerts.order = "desc"; }
            apply();
        };
    });
    Alerts.el("btn-ack").onclick = () => Alerts.change("acknowledge");
    Alerts.el("btn-resolve").onclick = () => Alerts.change("resolve");
    NS.onAlert(() => { if (Alerts.state.page === 1) Alerts.load(); });
    Alerts.load();
    const open = new URLSearchParams(location.search).get("open");
    if (open && /^\d+$/.test(open)) Alerts.open(open);
};

Alerts.init();
