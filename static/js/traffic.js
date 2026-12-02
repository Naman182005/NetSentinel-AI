const Traffic = { state: { page: 1, per_page: 50 }, busy: false };

Traffic.el = (id) => document.getElementById(id);

Traffic.params = function () {
    const value = (id) => Traffic.el(id).value.trim();
    return {
        q: value("f-q"), protocol: value("f-protocol"), ip: value("f-ip"), status: value("f-status"),
        category: value("f-category"), severity: value("f-severity"), source: value("f-source"),
        since_minutes: value("f-since"), start: value("f-start"), end: value("f-end"),
    };
};

Traffic.load = async function () {
    if (Traffic.busy) return;
    Traffic.busy = true;
    const params = Traffic.params();
    Traffic.state.per_page = Number(Traffic.el("f-size").value);
    Traffic.el("export").href = "/api/traffic/export" + NS.query(params);
    try {
        const data = await NS.get("/api/traffic", { ...params, page: Traffic.state.page, per_page: Traffic.state.per_page });
        Traffic.render(data);
    } catch (e) {
        Traffic.el("rows").innerHTML = `<tr><td colspan="11" class="empty">${NS.esc(e.message)}</td></tr>`;
    } finally {
        Traffic.busy = false;
    }
};

Traffic.render = function (data) {
    const body = Traffic.el("rows");
    Traffic.el("summary").textContent = `${NS.num(data.total)} matching packet record(s)`;
    if (!data.items.length) {
        body.innerHTML = '<tr><td colspan="11" class="empty">No traffic matches these filters. Start monitoring or relax the filters.</td></tr>';
    } else {
        body.innerHTML = data.items.map((r) => `<tr class="clickable" data-flow="${NS.esc(r.flow_id)}">
            <td>${NS.time(r.ts)}</td><td>${NS.ipLink(r.src_ip)}</td><td class="num">${r.src_port || "-"}</td>
            <td>${NS.ipLink(r.dst_ip)}</td><td class="num">${r.dst_port || "-"}</td>
            <td>${NS.esc(r.app_protocol)}${r.source === "demo" ? ' <span class="badge sim">SIM</span>' : ""}</td>
            <td class="num">${r.size}</td><td class="mono small">${NS.esc(r.flow_id)}</td>
            <td>${NS.status(r.status)}</td><td>${NS.esc(r.category || "-")}</td><td>${NS.sev(r.severity)}</td></tr>`).join("");
        body.querySelectorAll("tr").forEach((tr) => {
            tr.onclick = (e) => { if (e.target.tagName !== "A") Traffic.details(tr.dataset.flow); };
        });
    }
    NS.pager(Traffic.el("pager"), Traffic.state, data.total, Traffic.load);
};

Traffic.details = async function (flowId) {
    Traffic.el("flow-title").textContent = "Flow " + flowId;
    Traffic.el("flow-body").innerHTML = '<div class="loading"><span class="spinner"></span></div>';
    NS.openModal("flow-modal");
    try {
        const d = await NS.get("/api/traffic/flow/" + encodeURIComponent(flowId));
        const s = d.summary;
        const features = d.flow && d.flow.features ? Object.entries(d.flow.features) : [];
        Traffic.el("flow-body").innerHTML = `
            <dl class="kv">
                <dt>Packets stored</dt><dd>${NS.num(s.packets)}</dd><dt>Bytes</dt><dd>${NS.bytes(s.bytes)}</dd>
                <dt>First packet</dt><dd>${NS.time(s.first_ts)}</dd><dt>Last packet</dt><dd>${NS.time(s.last_ts)}</dd>
                <dt>Data source</dt><dd>${s.source === "demo" ? "Demo simulation" : "Live capture"}</dd>
                <dt>Flow status</dt><dd>${d.flow ? NS.esc(d.flow.status) : "Still active or not yet closed"}</dd>
            </dl>
            ${d.alerts.length ? `<h3 style="margin:16px 0 6px">Related alerts</h3><ul class="list-plain">${d.alerts.map((a) => `<li><span><a href="/alerts?open=${a.id}">#${a.id}</a> ${NS.esc(a.category)}</span><span>${NS.sev(a.severity)}</span></li>`).join("")}</ul>` : ""}
            ${features.length ? `<h3 style="margin:16px 0 6px">Extracted flow features</h3><div class="table-wrap"><table><tbody>${features.map(([k, v]) => `<tr><td>${NS.esc(k)}</td><td class="num">${NS.esc(v)}</td></tr>`).join("")}</tbody></table></div>` : ""}
            <h3 style="margin:16px 0 6px">First ${d.packets.length} packets</h3>
            <div class="table-wrap"><table><thead><tr><th>Time</th><th>Source</th><th>Destination</th><th class="num">Size</th><th>Flags</th></tr></thead><tbody>
            ${d.packets.map((p) => `<tr><td class="mono">${NS.clock(p.ts)}</td><td class="mono">${NS.esc(p.src_ip)}:${p.src_port}</td><td class="mono">${NS.esc(p.dst_ip)}:${p.dst_port}</td><td class="num">${p.size}</td><td>${NS.esc(p.tcp_flags)}</td></tr>`).join("")}
            </tbody></table></div>`;
    } catch (e) {
        Traffic.el("flow-body").innerHTML = `<p class="empty">${NS.esc(e.message)}</p>`;
    }
};

Traffic.init = async function () {
    const apply = () => { Traffic.state.page = 1; Traffic.load(); };
    Traffic.el("apply").onclick = apply;
    Traffic.el("refresh").onclick = Traffic.load;
    Traffic.el("f-q").oninput = NS.debounce(apply, 400);
    ["f-protocol", "f-status", "f-category", "f-severity", "f-source", "f-since", "f-size"].forEach((id) => { Traffic.el(id).onchange = apply; });
    Traffic.el("reset").onclick = () => {
        Traffic.el("filters").reset();
        apply();
    };
    const ip = new URLSearchParams(location.search).get("ip");
    if (ip) Traffic.el("f-ip").value = ip;
    try {
        const meta = await NS.get("/api/alerts/meta");
        NS.fillSelect(Traffic.el("f-category"), meta.categories, "All");
    } catch (e) {
        NS.fail(e);
    }
    Traffic.load();
};

Traffic.init();
