const SettingsPage = {
    groups: [
        { title: "Detection thresholds", fields: [
            ["rule_window", "Detection time window (seconds)", "number", "Rules look at this much recent traffic."],
            ["port_scan_ports", "Port scan: distinct ports", "number", "Distinct destination ports from one source inside the window."],
            ["syn_flood_syn", "SYN flood: SYN packets", "number", "SYN packets sent to one host inside the window."],
            ["syn_ack_ratio", "SYN flood: SYN to ACK ratio", "number", "Minimum ratio of SYN packets to ACK packets."],
            ["packet_rate_threshold", "Traffic flood: packets per second", "number", "Average packets per second from one source."],
            ["byte_rate_threshold", "Traffic flood: bytes per second", "number", "Average bytes per second from one source."],
            ["connection_attempts", "Repeated connections", "number", "New connections from one source to one host and port inside the window."],
            ["dns_rate_threshold", "DNS queries per window", "number", "DNS queries from one source inside the window."],
            ["volume_spike_factor", "Volume spike factor", "number", "Alert when traffic exceeds the learned baseline by this multiple."],
            ["suspicious_ports", "Suspicious ports", "text", "Comma separated list. Connection attempts to these ports raise an alert."],
        ] },
        { title: "Flow tracking", fields: [
            ["flow_timeout", "Flow idle timeout (seconds)", "number", "A flow with no packets for this long is closed."],
            ["active_timeout", "Flow maximum age (seconds)", "number", "Long flows are closed and evaluated after this long."],
            ["max_flows", "Maximum tracked flows", "number", "Oldest flows are evicted beyond this limit to bound memory."],
        ] },
        { title: "Alerting and scoring", fields: [
            ["alert_threshold", "Threat score threshold", "number", "Only detections scoring at least this are raised as alerts (0 to 100)."],
            ["alert_cooldown", "Alert cooldown (seconds)", "number", "Minimum time between repeated alerts for the same source and rule."],
            ["sev_medium", "MEDIUM starts at score", "number", ""],
            ["sev_high", "HIGH starts at score", "number", ""],
            ["sev_critical", "CRITICAL starts at score", "number", "Scores below the MEDIUM level are LOW."],
            ["alert_sound", "Play a sound for new alerts", "checkbox", ""],
            ["sound_min_severity", "Sound minimum severity", "select", ""],
        ] },
        { title: "Dashboard", fields: [
            ["auto_refresh", "Auto-refresh", "checkbox", "Poll the server when push updates are not connected."],
            ["refresh_interval", "Refresh interval (seconds)", "number", ""],
        ] },
        { title: "Capture and storage", fields: [
            ["capture_filter", "Capture filter (BPF)", "text", "Applied to live capture, for example: ip or tcp port 443. Metadata only, payloads are never read."],
            ["store_packets", "Store packet metadata", "checkbox", "Needed for Traffic Explorer and IP Intelligence."],
            ["max_stored_packets", "Maximum stored packet records", "number", "Oldest records are deleted beyond this limit."],
        ] },
        { title: "Machine learning", fields: [
            ["ml_live_enabled", "Score live flows with the active model", "checkbox", "The model is only used when its features are compatible with live flows. Pick the model on the ML Models page."],
        ] },
    ],
    names: {},
};

SettingsPage.el = (id) => document.getElementById(id);

SettingsPage.build = function (settings, rules) {
    const html = SettingsPage.groups.map((g) => `<div class="card"><div class="card-head"><h2>${g.title}</h2></div><div class="form-grid">
        ${g.fields.map(([key, label, type, help]) => {
            let control;
            if (type === "checkbox") control = `<label class="check"><input type="checkbox" id="s-${key}" ${settings[key] ? "checked" : ""}> ${label}</label>`;
            else if (type === "select") control = `<label for="s-${key}">${label}</label><select id="s-${key}">${rules[key][1].map((o) => `<option ${o === settings[key] ? "selected" : ""}>${o}</option>`).join("")}</select>`;
            else control = `<label for="s-${key}">${label}</label><input id="s-${key}" type="${type === "number" ? "number" : "text"}" ${type === "number" ? 'step="any"' : ""} value="${NS.esc(settings[key])}">`;
            return `<div>${control}<div class="field-help">${help}</div><div class="field-error" id="e-${key}"></div></div>`;
        }).join("")}</div></div>`).join("");
    const disabled = new Set(String(settings.disabled_rules || "").split(",").filter(Boolean));
    const ruleBoxes = Object.entries(SettingsPage.names).map(([key, name]) => `<label class="check"><input type="checkbox" data-rule="${key}" ${disabled.has(key) ? "" : "checked"}> ${NS.esc(name)}</label>`).join("");
    SettingsPage.el("groups").innerHTML = html.replace(/(<div class="card"><div class="card-head"><h2>Alerting and scoring)/, `<div class="card"><div class="card-head"><h2>Enabled detection rules</h2></div><div class="form-grid">${ruleBoxes}</div></div>$1`);
};

SettingsPage.collect = function () {
    const out = {};
    SettingsPage.groups.forEach((g) => g.fields.forEach(([key, , type]) => {
        const input = SettingsPage.el("s-" + key);
        out[key] = type === "checkbox" ? input.checked : input.value;
    }));
    out.disabled_rules = [...document.querySelectorAll("[data-rule]")].filter((b) => !b.checked).map((b) => b.dataset.rule).join(",");
    return out;
};

SettingsPage.clearErrors = function () {
    document.querySelectorAll(".field-error").forEach((e) => { e.textContent = ""; });
    document.querySelectorAll("input.invalid").forEach((e) => e.classList.remove("invalid"));
};

SettingsPage.load = async function () {
    try {
        const data = await NS.get("/api/settings");
        SettingsPage.names = data.rule_names;
        SettingsPage.build(data.settings, data.rules);
    } catch (e) {
        SettingsPage.el("groups").innerHTML = `<div class="card"><p class="empty">${NS.esc(e.message)}</p></div>`;
    }
};

SettingsPage.save = async function () {
    SettingsPage.clearErrors();
    try {
        const data = await NS.send("/api/settings", SettingsPage.collect());
        NS.settings = data.settings;
        NS.schedulePolling();
        NS.toast("Settings saved", "success");
    } catch (e) {
        if (e.fields) {
            Object.entries(e.fields).forEach(([key, message]) => {
                const box = SettingsPage.el("e-" + key);
                if (box) box.textContent = message;
                const input = SettingsPage.el("s-" + key);
                if (input) input.classList.add("invalid");
            });
            NS.toast("Some settings are invalid. Fix the highlighted fields.", "error");
        } else {
            NS.fail(e);
        }
    }
};

SettingsPage.reset = async function () {
    if (!confirm("Restore every setting to its default value?")) return;
    try {
        const data = await NS.send("/api/settings/reset");
        NS.settings = data.settings;
        NS.schedulePolling();
        await SettingsPage.load();
        NS.toast("Defaults restored", "success");
    } catch (e) {
        NS.fail(e);
    }
};

SettingsPage.el("save").onclick = SettingsPage.save;
SettingsPage.el("reset").onclick = SettingsPage.reset;
SettingsPage.load();
