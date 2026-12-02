const Mon = { interfaces: null };

Mon.el = (id) => document.getElementById(id);

Mon.loadInterfaces = async function () {
    try {
        Mon.interfaces = await NS.get("/api/monitoring/interfaces");
    } catch (e) {
        NS.fail(e);
        return;
    }
    const info = Mon.interfaces;
    const select = Mon.el("interface");
    const banner = Mon.el("capture-banner");
    if (info.available) {
        NS.fillSelect(select, info.interfaces.map((i) => ({ value: i.name, label: i.ip ? `${i.description} (${i.ip})` : i.description })));
        Mon.el("interface-help").textContent = `${info.interfaces.length} interface(s) found. Requires: ${info.help}`;
        banner.style.display = "none";
    } else {
        select.innerHTML = '<option value="">No interface available</option>';
        Mon.el("interface-help").textContent = "";
        banner.textContent = "Live capture is unavailable here: " + info.error;
        banner.style.display = "block";
    }
    Mon.refreshMode();
};

Mon.refreshMode = function () {
    const live = Mon.el("mode").value === "live";
    Mon.el("interface-field").style.display = live ? "" : "none";
    Mon.el("mode-help").textContent = live
        ? "Captures packet metadata (addresses, ports, sizes, flags) from the selected interface. Payloads are never read."
        : "Generates clearly labelled simulated traffic with scripted attack scenarios. Nothing is sent on your network.";
    Mon.buttons(NS.snapshot);
};

Mon.buttons = function (s) {
    const status = s ? s.status : "stopped";
    const live = Mon.el("mode").value === "live";
    Mon.el("btn-start").disabled = status !== "stopped" || (live && !(Mon.interfaces && Mon.interfaces.available));
    Mon.el("btn-pause").disabled = status !== "running";
    Mon.el("btn-resume").disabled = status !== "paused";
    Mon.el("btn-stop").disabled = status === "stopped";
    Mon.el("btn-clear").disabled = status !== "stopped" || !(s && s.session_id);
    Mon.el("mode").disabled = status !== "stopped";
    Mon.el("interface").disabled = status !== "stopped";
};

Mon.render = function (s) {
    Mon.buttons(s);
    const capture = s.capture;
    const rows = [
        ["Status", s.status],
        ["Data source", s.mode_label + (s.simulated ? " (simulated, not real traffic)" : "")],
        ["Interface", s.interface || "-"],
        ["Session", s.session_id ? "#" + s.session_id : "-"],
        ["Duration", NS.duration(s.duration)],
        ["Packets processed", NS.num(s.packets)],
        ["Active flows", NS.num(s.flows_active)],
        ["Alerts raised", NS.num(s.threats)],
        ["Packets seen by sniffer", s.mode === "live" ? NS.num(capture.packets_seen) : "n/a"],
        ["Parse errors", s.mode === "live" ? NS.num(capture.parse_errors) : "n/a"],
        ["Dropped (queue full)", NS.num(capture.dropped)],
        ["Queue backlog", NS.num(capture.queue)],
    ];
    Mon.el("status-kv").innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${NS.esc(v)}</dd>`).join("");

    const ml = s.ml;
    Mon.el("ml-status").textContent = !ml ? "Starts with the next session. Choose an active model on the ML Models page."
        : ml.active ? `Active: ${ml.algorithm}, trained on ${ml.dataset_name}${ml.synthetic ? " (synthetic data, demo only)" : ""}.`
        : "Not scoring flows: " + ml.reason + ". Rule-based detection is still running.";

    const feed = Mon.el("feed");
    feed.innerHTML = s.feed.length ? s.feed.map((p) => `<tr>
        <td class="mono">${NS.clock(p.ts)}</td><td class="mono">${NS.esc(p.src_ip)}:${p.src_port || "-"}</td>
        <td class="mono">${NS.esc(p.dst_ip)}:${p.dst_port || "-"}</td><td>${NS.esc(p.protocol)}</td>
        <td class="num">${p.size}</td><td>${NS.esc(p.flags)}</td>
        <td>${p.source === "demo" ? '<span class="badge sim">SIM</span>' : '<span class="badge normal">LIVE</span>'}</td></tr>`).join("")
        : '<tr><td colspan="7" class="empty">No packets yet.</td></tr>';
};

Mon.loadFlows = async function () {
    try {
        const flows = await NS.get("/api/monitoring/flows");
        Mon.el("flows").innerHTML = flows.length ? flows.map((f) => `<tr>
            <td class="mono small">${NS.esc(f.src_ip)}:${f.src_port} → ${NS.esc(f.dst_ip)}:${f.dst_port}<div class="muted">${NS.esc(f.protocol)} · ${f.duration}s</div></td>
            <td class="num">${NS.num(f.packets)}</td><td class="num">${NS.bytes(f.bytes)}</td></tr>`).join("")
            : '<tr><td colspan="3" class="empty">No active flows.</td></tr>';
    } catch (e) {
        return;
    }
};

Mon.loadRules = async function () {
    const rules = await NS.get("/api/monitoring/rules");
    Mon.el("rules").innerHTML = rules.map((r) => `<label class="check"><input type="checkbox" data-rule="${r.key}" ${r.enabled ? "checked" : ""}> ${NS.esc(r.name)}</label>`).join("");
    Mon.el("rules").querySelectorAll("input").forEach((box) => {
        box.onchange = async () => {
            const disabled = [...Mon.el("rules").querySelectorAll("input")].filter((b) => !b.checked).map((b) => b.dataset.rule);
            try {
                await NS.send("/api/settings", { disabled_rules: disabled.join(",") });
                NS.toast("Detection rules updated", "success");
            } catch (e) {
                box.checked = !box.checked;
                NS.fail(e);
            }
        };
    });
};

Mon.savePreference = async function (change) {
    try {
        const data = await NS.send("/api/settings", change);
        NS.settings = data.settings;
        NS.schedulePolling();
    } catch (e) {
        NS.fail(e);
    }
};

Mon.action = async function (url, body, success) {
    try {
        const snapshot = await NS.send(url, body);
        NS.applyStats(snapshot);
        if (success) NS.toast(success, "success");
    } catch (e) {
        NS.fail(e);
    }
};

Mon.init = async function () {
    Mon.el("mode").onchange = Mon.refreshMode;
    Mon.el("btn-start").onclick = () => Mon.action("/api/monitoring/start", { mode: Mon.el("mode").value, interface: Mon.el("interface").value }, "Monitoring started");
    Mon.el("btn-stop").onclick = () => Mon.action("/api/monitoring/stop", {}, "Monitoring stopped, session saved to history");
    Mon.el("btn-pause").onclick = () => Mon.action("/api/monitoring/pause", {}, "Monitoring paused");
    Mon.el("btn-resume").onclick = () => Mon.action("/api/monitoring/resume", {}, "Monitoring resumed");
    Mon.el("btn-clear").onclick = () => Mon.action("/api/monitoring/clear", {}, "Session cleared from the screen");

    if (!NS.settings) await NS.loadSettings().catch(NS.fail);
    const s = NS.settings || {};
    Mon.el("auto-refresh").checked = !!s.auto_refresh;
    Mon.el("alert-sound").checked = !!s.alert_sound;
    Mon.el("sound-min").value = s.sound_min_severity || "HIGH";
    Mon.el("auto-refresh").onchange = (e) => Mon.savePreference({ auto_refresh: e.target.checked });
    Mon.el("alert-sound").onchange = (e) => {
        Mon.savePreference({ alert_sound: e.target.checked });
        if (e.target.checked) NS.beep();
    };
    Mon.el("sound-min").onchange = (e) => Mon.savePreference({ sound_min_severity: e.target.value });

    NS.onStats(Mon.render);
    await Mon.loadInterfaces();
    Mon.loadRules().catch(NS.fail);
    if (NS.snapshot) {
        Mon.render(NS.snapshot);
        if (NS.snapshot.mode) Mon.el("mode").value = NS.snapshot.mode;
        Mon.refreshMode();
    }
    Mon.loadFlows();
    setInterval(Mon.loadFlows, 3000);
};

Mon.init();
