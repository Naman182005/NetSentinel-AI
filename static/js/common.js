const NS = {
    settings: null,
    snapshot: null,
    statsListeners: [],
    alertListeners: [],
    socket: null,
    socketConnected: false,
    pollTimer: null,
    audio: null,
};

NS.query = function (params) {
    const search = new URLSearchParams();
    Object.entries(params || {}).forEach(([key, value]) => {
        if (value !== undefined && value !== null && value !== "") search.set(key, value);
    });
    const text = search.toString();
    return text ? "?" + text : "";
};

NS.request = async function (url, options) {
    let response;
    try {
        response = await fetch(url, options);
    } catch (e) {
        throw new Error("Could not reach the NetSentinel server");
    }
    let data = null;
    try {
        data = await response.json();
    } catch (e) {
        data = null;
    }
    if (!response.ok) {
        const error = new Error((data && data.error) || `Request failed (${response.status})`);
        error.fields = data && data.fields;
        throw error;
    }
    return data;
};

NS.get = (url, params) => NS.request(url + NS.query(params));

NS.send = (url, body, method) => NS.request(url, {
    method: method || "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
});

NS.esc = function (value) {
    return String(value === null || value === undefined ? "" : value).replace(/[&<>"']/g, (c) => (
        { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
    ));
};

NS.num = (n) => Number(n || 0).toLocaleString();

NS.bytes = function (n) {
    n = Number(n || 0);
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return (i === 0 ? n.toFixed(0) : n.toFixed(1)) + " " + units[i];
};

NS.time = function (ts) {
    if (!ts) return "-";
    const d = new Date(ts * 1000);
    return d.toLocaleDateString() + " " + d.toLocaleTimeString();
};

NS.clock = function (ts) {
    if (!ts) return "-";
    const d = new Date(ts * 1000);
    return d.toLocaleTimeString([], { hour12: false }) + "." + String(d.getMilliseconds()).padStart(3, "0");
};

NS.duration = function (seconds) {
    seconds = Math.floor(Number(seconds || 0));
    const h = Math.floor(seconds / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    const s = seconds % 60;
    return [h, m, s].map((v) => String(v).padStart(2, "0")).join(":");
};

NS.sev = (sev) => sev ? `<span class="badge ${NS.esc(sev)}">${NS.esc(sev)}</span>` : '<span class="muted">-</span>';
NS.status = (status) => `<span class="badge ${NS.esc(String(status).toLowerCase())}">${NS.esc(status)}</span>`;

NS.method = function (alert) {
    const base = NS.esc(alert.detection_method || "");
    return alert.simulated ? `${base} <span class="badge sim">DEMO SIMULATION</span>` : base;
};

NS.ipLink = (ip) => {
    if (!ip || !/^[0-9a-fA-F:.]+$/.test(ip)) return NS.esc(ip || "-");
    return `<a class="ip-link" href="/ip-intelligence?ip=${encodeURIComponent(ip)}">${NS.esc(ip)}</a>`;
};

NS.debounce = function (fn, wait) {
    let timer = null;
    return (...args) => {
        clearTimeout(timer);
        timer = setTimeout(() => fn(...args), wait || 300);
    };
};

NS.toast = function (message, kind) {
    const box = document.getElementById("toasts");
    const el = document.createElement("div");
    el.className = "toast " + (kind || "info");
    el.textContent = message;
    box.appendChild(el);
    setTimeout(() => el.remove(), kind === "error" ? 7000 : 4000);
};

NS.fail = (error) => NS.toast(error.message || "Something went wrong", "error");

NS.openModal = function (id) { document.getElementById(id).classList.add("open"); };
NS.closeModal = function (id) { document.getElementById(id).classList.remove("open"); };

NS.pager = function (el, state, total, onChange) {
    const pages = Math.max(Math.ceil(total / state.per_page), 1);
    const first = total ? (state.page - 1) * state.per_page + 1 : 0;
    const last = Math.min(state.page * state.per_page, total);
    el.innerHTML = `<span>${NS.num(first)}–${NS.num(last)} of ${NS.num(total)}</span>
        <span class="btn-row">
            <button class="btn small" data-go="prev" ${state.page <= 1 ? "disabled" : ""}>Previous</button>
            <span>Page ${state.page} of ${NS.num(pages)}</span>
            <button class="btn small" data-go="next" ${state.page >= pages ? "disabled" : ""}>Next</button>
        </span>`;
    el.querySelector('[data-go="prev"]').onclick = () => { state.page -= 1; onChange(); };
    el.querySelector('[data-go="next"]').onclick = () => { state.page += 1; onChange(); };
};

NS.fillSelect = function (select, options, placeholder) {
    const current = select.value;
    select.innerHTML = (placeholder !== undefined ? `<option value="">${NS.esc(placeholder)}</option>` : "") +
        options.map((o) => {
            const value = typeof o === "object" ? o.value : o;
            const label = typeof o === "object" ? o.label : o;
            return `<option value="${NS.esc(value)}">${NS.esc(label)}</option>`;
        }).join("");
    if ([...select.options].some((o) => o.value === current)) select.value = current;
};

NS.severityRank = (sev) => ({ LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 }[sev] || 0);

NS.beep = function () {
    try {
        NS.audio = NS.audio || new (window.AudioContext || window.webkitAudioContext)();
        const osc = NS.audio.createOscillator();
        const gain = NS.audio.createGain();
        osc.type = "sine";
        osc.frequency.value = 880;
        gain.gain.value = 0.06;
        osc.connect(gain);
        gain.connect(NS.audio.destination);
        osc.start();
        osc.stop(NS.audio.currentTime + 0.18);
    } catch (e) {
        return;
    }
};

NS.loadSettings = async function () {
    const data = await NS.get("/api/settings");
    NS.settings = data.settings;
    return data;
};

NS.onStats = (fn) => NS.statsListeners.push(fn);
NS.onAlert = (fn) => NS.alertListeners.push(fn);

NS.applyStats = function (snapshot) {
    NS.snapshot = snapshot;
    const mode = document.getElementById("mode-pill");
    const status = document.getElementById("status-pill");
    document.getElementById("mode-text").textContent = snapshot.mode_label;
    mode.className = "pill " + (snapshot.mode === "live" ? "live" : snapshot.mode === "demo" ? "demo" : "");
    document.getElementById("status-text").textContent = snapshot.status.charAt(0).toUpperCase() + snapshot.status.slice(1);
    status.className = "pill " + (snapshot.status === "stopped" ? "" : snapshot.status);
    document.getElementById("sim-banner").classList.toggle("show", !!snapshot.simulated);
    NS.statsListeners.forEach((fn) => {
        try { fn(snapshot); } catch (e) { console.error(e); }
    });
};

NS.handleAlert = function (alert) {
    NS.toast(`${alert.severity}: ${alert.category} from ${alert.src_ip}${alert.simulated ? " (demo simulation)" : ""}`, alert.severity === "CRITICAL" || alert.severity === "HIGH" ? "error" : "warn");
    const s = NS.settings;
    if (s && s.alert_sound && NS.severityRank(alert.severity) >= NS.severityRank(s.sound_min_severity)) NS.beep();
    NS.alertListeners.forEach((fn) => {
        try { fn(alert); } catch (e) { console.error(e); }
    });
};

NS.poll = async function () {
    if (NS.socketConnected) return;
    try {
        NS.applyStats(await NS.get("/api/monitoring/status"));
    } catch (e) {
        return;
    }
};

NS.schedulePolling = function () {
    clearInterval(NS.pollTimer);
    const s = NS.settings || { refresh_interval: 2, auto_refresh: true };
    if (!s.auto_refresh) return;
    NS.pollTimer = setInterval(NS.poll, Math.max(s.refresh_interval, 1) * 1000);
};

NS.start = async function () {
    document.getElementById("menu-toggle").onclick = () => document.body.classList.toggle("nav-open");
    document.querySelectorAll(".modal-backdrop").forEach((el) => {
        el.addEventListener("click", (e) => { if (e.target === el) el.classList.remove("open"); });
    });
    try { await NS.loadSettings(); } catch (e) { NS.settings = null; }
    const link = document.getElementById("link-pill");
    if (typeof io !== "undefined" && document.body.dataset.realtime === "1") {
        NS.socket = io();
        NS.socket.on("connect", () => { NS.socketConnected = true; link.textContent = "Push updates"; });
        NS.socket.on("disconnect", () => { NS.socketConnected = false; link.textContent = "Polling"; });
        NS.socket.on("stats", NS.applyStats);
        NS.socket.on("alert", NS.handleAlert);
    } else {
        link.textContent = "Polling";
    }
    NS.schedulePolling();
    try {
        NS.applyStats(await NS.get("/api/monitoring/status"));
    } catch (e) {
        NS.fail(e);
    }
    if (!NS.socket) {
        let lastSeen = Date.now() / 1000;
        setInterval(async () => {
            if (NS.socketConnected) return;
            try {
                const data = await NS.get("/api/alerts", { sort: "ts", order: "desc", per_page: 5 });
                data.items.filter((a) => a.ts > lastSeen).reverse().forEach(NS.handleAlert);
                lastSeen = Math.max(lastSeen, ...data.items.map((a) => a.ts));
            } catch (e) {
                return;
            }
        }, 4000);
    }
};
