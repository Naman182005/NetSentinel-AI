const ML = { profile: null, models: [], charts: {}, jobId: null, jobTimer: null, pendingDelete: null };

ML.el = (id) => document.getElementById(id);
ML.pct = (v) => (v === null || v === undefined ? "n/a" : (v * 100).toFixed(2) + "%");

ML.showTab = function (name) {
    ["train", "performance", "analyze"].forEach((tab) => {
        ML.el("tab-" + tab).style.display = tab === name ? "" : "none";
    });
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.tab === name));
    if (name === "performance") ML.loadModels();
    if (name === "analyze") ML.fillAnalysisSelects();
};

ML.loadDatasets = async function (selectName) {
    try {
        ML.datasets = await NS.get("/api/models/datasets");
    } catch (e) {
        NS.fail(e);
        return;
    }
    const options = ML.datasets.map((d) => ({ value: d.name, label: `${d.name} (${d.size_mb} MB)${d.synthetic ? " - synthetic" : ""}` }));
    NS.fillSelect(ML.el("dataset-select"), options, options.length ? "Select a dataset" : "No datasets yet");
    if (selectName) ML.el("dataset-select").value = selectName;
    ML.el("dataset-note").textContent = options.length ? "" : "Upload a CSV or create the synthetic demo dataset to begin.";
    ML.fillAnalysisSelects();
};

ML.upload = async function (file) {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".csv")) {
        NS.toast("Only .csv files can be uploaded", "error");
        return;
    }
    const form = new FormData();
    form.append("file", file);
    ML.el("upload-btn").disabled = true;
    ML.el("upload-btn").textContent = "Uploading...";
    try {
        const data = await NS.request("/api/models/datasets/upload", { method: "POST", body: form });
        NS.toast("Uploaded " + data.name, "info");
        await ML.loadDatasets(data.name);
        ML.loadProfile();
    } catch (e) {
        NS.fail(e);
    } finally {
        ML.el("upload-btn").disabled = false;
        ML.el("upload-btn").textContent = "Upload CSV";
        ML.el("upload-file").value = "";
    }
};

ML.createSynthetic = async function () {
    try {
        const data = await NS.send("/api/models/datasets/synthetic");
        NS.toast("Synthetic demo dataset created", "info");
        await ML.loadDatasets(data.name);
        ML.loadProfile();
    } catch (e) {
        NS.fail(e);
    }
};

ML.loadProfile = async function () {
    const name = ML.el("dataset-select").value;
    ML.el("profile-card").style.display = name ? "" : "none";
    if (!name) return;
    ML.el("profile-summary").innerHTML = '<span class="spinner"></span>';
    try {
        const p = await NS.get(`/api/models/datasets/${encodeURIComponent(name)}/profile`);
        ML.profile = p;
        ML.renderProfile(p);
    } catch (e) {
        ML.el("profile-card").style.display = "none";
        NS.fail(e);
    }
};

ML.renderProfile = function (p) {
    ML.el("profile-summary").textContent = `${p.format} · ${NS.num(p.total_rows)} rows · ${NS.num(p.column_count)} columns${p.sampled ? ` · profile based on ${NS.num(p.rows)} sampled rows` : ""}`;
    ML.el("synthetic-banner").style.display = p.synthetic ? "block" : "none";
    ML.el("preview-head").innerHTML = "<tr>" + p.preview_columns.map((c) => `<th>${NS.esc(c)}</th>`).join("") + "</tr>";
    ML.el("preview-body").innerHTML = p.preview.map((row) => "<tr>" + row.map((v) => `<td>${NS.esc(v === null ? "" : v)}</td>`).join("") + "</tr>").join("");
    NS.fillSelect(ML.el("label-select"), p.columns.map((c) => c.name));
    ML.el("label-select").value = p.label_guess;
    ML.renderLabelStats();
    ML.renderFeatures();
    ML.el("live-help").textContent = p.live_mappable.length
        ? `${p.live_mappable.length} columns map to live flow features. Required for models used on live traffic.`
        : "No columns map to live flow features, so models from this dataset cannot score live traffic.";
};

ML.renderLabelStats = function () {
    const label = ML.el("label-select").value;
    const counts = label === ML.profile.label_guess ? ML.profile.label_counts : {};
    const entries = Object.entries(counts);
    const total = entries.reduce((sum, [, v]) => sum + v, 0);
    ML.el("label-stats").innerHTML = entries.length
        ? entries.map(([k, v]) => `<div class="card stat"><div class="label">${NS.esc(k)}</div><div class="value">${NS.num(v)}</div><div class="sub">${total ? ((v / total) * 100).toFixed(1) : 0}% of profiled rows</div></div>`).join("")
        : '<p class="muted small">Class counts are shown for the detected label column when it has a manageable number of classes.</p>';
};

ML.renderFeatures = function () {
    const label = ML.el("label-select").value;
    ML.el("feature-rows").innerHTML = ML.profile.columns.map((c) => {
        const disabled = c.name === label;
        const checked = !disabled && !c.identifier;
        return `<tr><td><input type="checkbox" data-feature="${NS.esc(c.name)}" ${checked ? "checked" : ""} ${disabled ? "disabled" : ""}></td>
            <td class="mono">${NS.esc(c.name)}${disabled ? ' <span class="badge neutral">label</span>' : ""}${c.identifier ? ' <span class="badge neutral">identifier</span>' : ""}</td>
            <td>${NS.esc(c.dtype)}</td><td class="num">${NS.num(c.unique)}</td><td class="num">${NS.num(c.missing)}</td></tr>`;
    }).join("");
    ML.el("feature-rows").querySelectorAll("input").forEach((box) => { box.onchange = ML.updateFeatureCount; });
    ML.updateFeatureCount();
};

ML.selectedFeatures = () => [...ML.el("feature-rows").querySelectorAll("input:checked")].map((b) => b.dataset.feature);

ML.updateFeatureCount = function () {
    const live = ML.el("opt-live").checked;
    ML.el("feature-count").textContent = live ? "Live flow features are chosen automatically" : `${ML.selectedFeatures().length} selected`;
    ML.el("feature-rows").closest(".table-wrap").style.opacity = live ? 0.5 : 1;
};

ML.setAllFeatures = function (value) {
    ML.el("feature-rows").querySelectorAll("input:not(:disabled)").forEach((b) => { b.checked = value; });
    ML.updateFeatureCount();
};

ML.trainingRequest = function () {
    const algorithms = [...document.querySelectorAll('input[name="algo"]:checked')].map((b) => b.value);
    const live = ML.el("opt-live").checked;
    const features = ML.selectedFeatures();
    const label = ML.el("label-select").value;
    if (!algorithms.length) throw new Error("Select at least one algorithm");
    if (!label) throw new Error("Choose the label column");
    if (!live && !features.length) throw new Error("Select at least one feature");
    const testSize = parseFloat(ML.el("test-size").value);
    if (!(testSize >= 0.05 && testSize <= 0.5)) throw new Error("Test split must be between 0.05 and 0.5");
    const maxRows = parseInt(ML.el("max-rows").value, 10);
    if (!(maxRows >= 1000 && maxRows <= 2000000)) throw new Error("Row limit must be between 1,000 and 2,000,000");
    const kBest = ML.el("k-best").value.trim();
    if (kBest && !(parseInt(kBest, 10) >= 1 && parseInt(kBest, 10) <= 500)) throw new Error("Best K features must be between 1 and 500");
    return {
        dataset: ML.el("dataset-select").value,
        label,
        algorithms,
        features: live ? null : features,
        binary: ML.el("opt-binary").checked,
        live_schema: live,
        test_size: testSize,
        max_rows: maxRows,
        k_best: kBest ? parseInt(kBest, 10) : null,
        save: ML.el("opt-save").checked,
    };
};

ML.startTraining = async function () {
    let body;
    try {
        body = ML.trainingRequest();
    } catch (e) {
        NS.toast(e.message, "warn");
        return;
    }
    ML.el("train-btn").disabled = true;
    try {
        const data = await NS.send("/api/models/train", body);
        ML.jobId = data.job_id;
        ML.el("job-card").style.display = "";
        ML.el("job-results").innerHTML = "";
        ML.el("job-card").scrollIntoView({ behavior: "smooth" });
        clearInterval(ML.jobTimer);
        ML.jobTimer = setInterval(ML.pollJob, 1200);
        ML.pollJob();
    } catch (e) {
        ML.el("train-btn").disabled = false;
        NS.fail(e);
    }
};

ML.pollJob = async function () {
    try {
        const job = await NS.get("/api/models/train/" + ML.jobId);
        ML.el("job-log").textContent = job.messages.join("\n");
        ML.el("job-log").scrollTop = ML.el("job-log").scrollHeight;
        const done = job.status !== "running";
        ML.el("job-bar").style.width = done ? "100%" : Math.min(90, 8 + job.messages.length * 10) + "%";
        ML.el("job-badge").innerHTML = NS.status(job.status === "running" ? "Running" : job.status === "done" ? "Completed" : "Failed");
        if (done) {
            clearInterval(ML.jobTimer);
            ML.el("train-btn").disabled = false;
            if (job.status === "failed") {
                ML.el("job-results").innerHTML = `<div class="banner error show">${NS.esc(job.error)}</div>`;
            } else {
                ML.renderJobResults(job.results);
                NS.toast("Training finished", "info");
            }
        }
    } catch (e) {
        clearInterval(ML.jobTimer);
        ML.el("train-btn").disabled = false;
        NS.fail(e);
    }
};

ML.renderJobResults = function (results) {
    const note = results.length && results[0].imbalance_note ? `<div class="banner warn show">${NS.esc(results[0].imbalance_note)}</div>` : "";
    const synthetic = results.length && results[0].synthetic ? '<div class="banner info show" style="border-color:rgba(167,139,250,.5);color:#cdbcff">Trained on synthetic demo data. These scores are not evidence of performance on real attacks.</div>' : "";
    const split = results.length ? `Evaluated on ${NS.num(results[0].test_rows)} held-out test rows${results[0].stratified_split ? " (stratified split)" : " (plain split: a class was too small to stratify)"}.` : "";
    ML.el("job-results").innerHTML = `${synthetic}${note}<p class="small muted">${split}</p>
        <div class="table-wrap"><table><thead><tr><th>Algorithm</th><th class="num">Accuracy</th><th class="num">Macro F1</th><th class="num">Balanced acc.</th><th class="num">Attack detection</th><th class="num">False alarm rate</th><th class="num">Train time</th><th></th></tr></thead><tbody>
        ${results.map((r) => `<tr><td>${NS.esc(r.algorithm)}</td><td class="num">${ML.pct(r.metrics.accuracy)}</td><td class="num">${ML.pct(r.metrics.f1_macro)}</td><td class="num">${ML.pct(r.metrics.balanced_accuracy)}</td>
            <td class="num">${ML.pct(r.metrics.attack_detection_rate)}</td><td class="num">${ML.pct(r.metrics.false_positive_rate)}</td><td class="num">${r.metrics.training_seconds}s</td>
            <td>${r.saved ? '<span class="badge normal">Saved</span>' : `<button class="btn small" data-save="${NS.esc(r.model_id)}">Save model</button>`}</td></tr>`).join("")}
        </tbody></table></div>`;
    ML.el("job-results").querySelectorAll("[data-save]").forEach((btn) => {
        btn.onclick = async () => {
            btn.disabled = true;
            try {
                await NS.send(`/api/models/train/${ML.jobId}/save/${btn.dataset.save}`);
                btn.outerHTML = '<span class="badge normal">Saved</span>';
            } catch (e) {
                btn.disabled = false;
                NS.fail(e);
            }
        };
    });
};

ML.loadModels = async function () {
    try {
        ML.models = await NS.get("/api/models");
    } catch (e) {
        NS.fail(e);
        return;
    }
    ML.renderModels();
    ML.renderComparison();
};

ML.modelLabel = (m) => `${m.algorithm} · ${m.dataset_name}`;

ML.renderModels = function () {
    ML.el("models-hint").textContent = `${ML.models.length} saved model(s)`;
    ML.el("model-rows").innerHTML = ML.models.length ? ML.models.map((m) => `<tr class="clickable" data-id="${NS.esc(m.id)}">
        <td>${NS.esc(m.algorithm)}${m.synthetic ? ' <span class="badge sim">SYNTHETIC</span>' : ""}${m.active ? ' <span class="badge normal">ACTIVE</span>' : ""}</td>
        <td>${NS.esc(m.dataset_name)}</td><td>${NS.time(m.created_at)}</td>
        <td class="num">${ML.pct(m.metrics.accuracy)}</td><td class="num">${ML.pct(m.metrics.precision_macro)}</td><td class="num">${ML.pct(m.metrics.recall_macro)}</td>
        <td class="num">${ML.pct(m.metrics.f1_macro)}</td><td class="num">${ML.pct(m.metrics.balanced_accuracy)}</td>
        <td>${m.live_compatible ? '<span class="badge acknowledged">Compatible</span>' : '<span class="badge neutral">Dataset only</span>'}</td></tr>`).join("")
        : '<tr><td colspan="9" class="empty">No saved models yet. Train one from the Datasets &amp; Training tab.</td></tr>';
    ML.el("model-rows").querySelectorAll("tr[data-id]").forEach((tr) => { tr.onclick = () => ML.showDetail(tr.dataset.id); });
};

ML.renderComparison = function () {
    const grid = ML.el("compare-grid");
    if (ML.models.length < 2) {
        grid.style.display = "none";
        return;
    }
    grid.style.display = "";
    const recent = ML.models.slice(0, 8).reverse();
    const labels = recent.map((m) => `${m.algorithm}${m.synthetic ? " (synthetic)" : ""}`);
    ML.el("compare-hint").textContent = recent.some((m) => m.dataset_name !== recent[0].dataset_name) ? "Models trained on different datasets are not directly comparable" : recent[0].dataset_name;
    Object.values(ML.charts).forEach((c) => c && c.destroy());
    ML.charts.compare = Charts.groupedBar("compare-chart", labels, [
        { label: "Accuracy", values: recent.map((m) => m.metrics.accuracy) },
        { label: "Precision (macro)", values: recent.map((m) => m.metrics.precision_macro) },
        { label: "Recall (macro)", values: recent.map((m) => m.metrics.recall_macro) },
        { label: "F1 (macro)", values: recent.map((m) => m.metrics.f1_macro) },
    ]);
    ML.charts.time = Charts.bar("time-chart", "Seconds", Charts.palette[3]);
    Charts.set(ML.charts.time, labels, [recent.map((m) => m.metrics.training_seconds)]);
};

ML.confusionTable = function (matrix, classes) {
    const max = Math.max(1, ...matrix.flat());
    return `<div class="table-wrap" style="overflow:auto"><table><thead><tr><th>Actual \\ Predicted</th>${classes.map((c) => `<th class="num">${NS.esc(c)}</th>`).join("")}</tr></thead><tbody>
        ${matrix.map((row, i) => `<tr><th>${NS.esc(classes[i])}</th>${row.map((v, j) => `<td class="num" style="background:rgba(${i === j ? "34,197,94" : "239,68,68"},${(v / max * 0.55).toFixed(2)})">${NS.num(v)}</td>`).join("")}</tr>`).join("")}
        </tbody></table></div>`;
};

ML.showDetail = async function (id) {
    const card = ML.el("detail-card");
    card.style.display = "";
    card.innerHTML = '<div class="loading"><span class="spinner"></span></div>';
    let m;
    try {
        m = await NS.get("/api/models/" + encodeURIComponent(id));
    } catch (e) {
        card.style.display = "none";
        NS.fail(e);
        return;
    }
    const meta = m.metadata;
    const x = m.metrics;
    const active = ML.models.find((row) => row.id === id);
    const isActive = active && active.active;
    const report = x.classification_report || {};
    const reportRows = meta.classes.map((c) => report[c] ? `<tr><td>${NS.esc(c)}</td><td class="num">${ML.pct(report[c].precision)}</td><td class="num">${ML.pct(report[c].recall)}</td><td class="num">${ML.pct(report[c]["f1-score"])}</td><td class="num">${NS.num(report[c].support)}</td></tr>` : "").join("");
    card.innerHTML = `
        <div class="card-head"><h2>${NS.esc(m.algorithm)} <span class="muted small mono">${NS.esc(m.id)}</span></h2>
            <span class="btn-row">
                ${isActive ? '<button class="btn small" id="d-deactivate">Stop using for live traffic</button>' : `<button class="btn small primary" id="d-activate" ${m.live_compatible ? "" : "disabled"}>Use for live traffic</button>`}
                <button class="btn small danger" id="d-delete">Delete</button>
            </span></div>
        ${m.synthetic ? '<div class="banner info show" style="border-color:rgba(167,139,250,.5);color:#cdbcff">Trained on SYNTHETIC demo data. It is only applied to demo simulation traffic.</div>' : ""}
        ${m.live_compatible ? "" : `<p class="small muted">Not usable on live traffic: ${NS.esc(m.live_reason)}</p>`}
        ${meta.imbalance_note ? `<div class="banner warn show">${NS.esc(meta.imbalance_note)}</div>` : ""}
        <div class="grid stats">
            <div class="card stat"><div class="label">Accuracy</div><div class="value">${ML.pct(x.accuracy)}</div></div>
            <div class="card stat"><div class="label">Precision (macro)</div><div class="value">${ML.pct(x.precision_macro)}</div></div>
            <div class="card stat"><div class="label">Recall (macro)</div><div class="value">${ML.pct(x.recall_macro)}</div></div>
            <div class="card stat accent"><div class="label">F1 (macro)</div><div class="value">${ML.pct(x.f1_macro)}</div></div>
            <div class="card stat"><div class="label">Balanced accuracy</div><div class="value">${ML.pct(x.balanced_accuracy)}</div></div>
            <div class="card stat good"><div class="label">Attack detection rate</div><div class="value">${ML.pct(x.attack_detection_rate)}</div><div class="sub">attacks flagged as any attack</div></div>
            <div class="card stat warn"><div class="label">False alarm rate</div><div class="value">${ML.pct(x.false_positive_rate)}</div><div class="sub">benign flagged as attack</div></div>
        </div>
        <div class="grid two">
            <dl class="kv">
                <dt>Dataset</dt><dd>${NS.esc(m.dataset_name)} (${NS.esc(meta.data_format)})</dd>
                <dt>Trained</dt><dd>${NS.time(m.created_at)}</dd>
                <dt>Training duration</dt><dd>${meta.training_seconds}s</dd>
                <dt>Training samples</dt><dd>${NS.num(meta.train_rows)}${meta.train_rows_capped ? " (capped for speed)" : ""}</dd>
                <dt>Test samples</dt><dd>${NS.num(meta.test_rows)}${meta.stratified_split ? " (stratified)" : ""}</dd>
                <dt>Input features</dt><dd>${NS.num(meta.feature_count)} (${NS.num(meta.model_input_count)} after encoding${meta.k_best ? `, best ${meta.k_best} kept` : ""})</dd>
                <dt>Classes</dt><dd>${meta.classes.map(NS.esc).join(", ")}</dd>
                <dt>Label mode</dt><dd>${meta.binary ? "Benign vs attack" : "Multi-class"}${meta.live_schema ? ", live flow features" : ""}</dd>
                <dt>Cleaning</dt><dd>${NS.num((meta.cleaning && meta.cleaning.duplicates_removed) || 0)} duplicates removed, ${NS.num((meta.cleaning && meta.cleaning.missing_values) || 0)} missing and ${NS.num((meta.cleaning && meta.cleaning.infinite_values) || 0)} infinite values handled</dd>
            </dl>
            <div><h3>Top features</h3><div class="chart-box short"><canvas id="importance-chart"></canvas></div></div>
        </div>
        <h3 style="margin:18px 0 8px">Confusion matrix</h3>
        ${ML.confusionTable(x.confusion_matrix, meta.classes)}
        <h3 style="margin:18px 0 8px">Classification report</h3>
        <div class="table-wrap"><table><thead><tr><th>Class</th><th class="num">Precision</th><th class="num">Recall</th><th class="num">F1</th><th class="num">Support</th></tr></thead><tbody>${reportRows}</tbody></table></div>`;
    const importance = x.feature_importance || [];
    if (ML.charts.importance) ML.charts.importance.destroy();
    if (importance.length) {
        ML.charts.importance = Charts.bar("importance-chart", "Importance", Charts.palette[0], true);
        Charts.set(ML.charts.importance, importance.map((f) => f.feature), [importance.map((f) => f.importance)]);
    } else {
        ML.el("importance-chart").parentElement.innerHTML = '<div class="chart-missing">This algorithm does not expose feature importances.</div>';
    }
    const activate = ML.el("d-activate");
    if (activate) activate.onclick = () => ML.setActive(id, true);
    const deactivate = ML.el("d-deactivate");
    if (deactivate) deactivate.onclick = () => ML.setActive(id, false);
    ML.el("d-delete").onclick = () => {
        ML.pendingDelete = id;
        ML.el("confirm-text").textContent = `Delete ${m.algorithm} trained on ${m.dataset_name}? The model file and its metrics will be removed.`;
        NS.openModal("confirm-modal");
    };
    card.scrollIntoView({ behavior: "smooth" });
};

ML.setActive = async function (id, on) {
    try {
        if (on) await NS.send(`/api/models/${encodeURIComponent(id)}/activate`);
        else await NS.send("/api/models/deactivate");
        NS.toast(on ? "Model will score live traffic when a session runs" : "Live ML detection model cleared", "info");
        await ML.loadModels();
        ML.showDetail(id);
    } catch (e) {
        NS.fail(e);
    }
};

ML.confirmDelete = async function () {
    const id = ML.pendingDelete;
    NS.closeModal("confirm-modal");
    try {
        await NS.send("/api/models/" + encodeURIComponent(id), {}, "DELETE");
        ML.el("detail-card").style.display = "none";
        NS.toast("Model deleted", "info");
        ML.loadModels();
    } catch (e) {
        NS.fail(e);
    }
};

ML.fillAnalysisSelects = async function () {
    if (!ML.datasets) return;
    NS.fillSelect(ML.el("an-dataset"), ML.datasets.map((d) => ({ value: d.name, label: d.name + (d.synthetic ? " (synthetic)" : "") })));
    try {
        const models = await NS.get("/api/models");
        ML.models = models;
        NS.fillSelect(ML.el("an-model"), models.map((m) => ({ value: m.id, label: ML.modelLabel(m) + (m.synthetic ? " (synthetic)" : "") + " · " + NS.time(m.created_at) })));
        ML.el("an-hint").textContent = models.length ? "" : "Train and save a model first.";
    } catch (e) {
        NS.fail(e);
    }
};

ML.runAnalysis = async function () {
    const dataset = ML.el("an-dataset").value;
    const model = ML.el("an-model").value;
    const rows = parseInt(ML.el("an-rows").value, 10);
    if (!dataset || !model) { NS.toast("Choose a dataset and a trained model", "warn"); return; }
    if (!(rows >= 100 && rows <= 1000000)) { NS.toast("Row limit must be between 100 and 1,000,000", "warn"); return; }
    ML.el("an-run").disabled = true;
    ML.el("an-result").innerHTML = '<div class="card"><div class="loading"><span class="spinner"></span> Analyzing...</div></div>';
    try {
        ML.renderAnalysis(await NS.send("/api/models/analyze", { dataset, model_id: model, max_rows: rows }));
    } catch (e) {
        ML.el("an-result").innerHTML = `<div class="banner error show">${NS.esc(e.message)}</div>`;
    } finally {
        ML.el("an-run").disabled = false;
    }
};

ML.renderAnalysis = function (r) {
    const warnings = [];
    if (r.model_synthetic || r.dataset_synthetic) warnings.push("Synthetic data is involved in this analysis. Do not treat the result as a real-world detection rate.");
    if (r.overlaps_training_data) warnings.push("This is the dataset the model was trained on, so any scores below are optimistic. Use the held-out test metrics on the Model Performance tab instead.");
    const comparison = r.label_comparison;
    ML.el("an-result").innerHTML = `
        ${warnings.map((w) => `<div class="banner warn show">${NS.esc(w)}</div>`).join("")}
        <div class="grid stats">
            <div class="card stat"><div class="label">Rows analyzed</div><div class="value">${NS.num(r.rows_analyzed)}</div><div class="sub">${r.sampled ? "sampled from " + NS.num(r.rows_in_file) : "full file"}</div></div>
            <div class="card stat critical"><div class="label">Flagged as attack</div><div class="value">${NS.num(r.attack_rows)}</div><div class="sub">${ML.pct(r.attack_share)} of rows</div></div>
            <div class="card stat accent"><div class="label">Mean confidence</div><div class="value">${ML.pct(r.mean_confidence)}</div></div>
            <div class="card stat warn"><div class="label">Low confidence</div><div class="value">${NS.num(r.low_confidence_rows)}</div><div class="sub">rows under 60%</div></div>
        </div>
        <div class="grid two">
            <div class="card"><div class="card-head"><h2>Predicted classes</h2><span class="badge sim">${NS.esc(r.algorithm)}</span></div><div class="chart-box"><canvas id="an-chart"></canvas></div></div>
            <div class="card"><div class="card-head"><h2>Comparison with dataset labels</h2></div>${ML.comparisonHtml(comparison)}</div>
        </div>
        <div class="card"><div class="card-head"><h2>First predictions</h2></div>
            <div class="table-wrap" style="max-height:300px;overflow:auto"><table><thead><tr><th class="num">Row</th><th>Prediction</th><th class="num">Confidence</th></tr></thead><tbody>
            ${r.preview.map((p) => `<tr><td class="num">${p.row}</td><td>${NS.esc(p.prediction)}</td><td class="num">${ML.pct(p.confidence)}</td></tr>`).join("")}</tbody></table></div></div>`;
    if (ML.charts.analysis) ML.charts.analysis.destroy();
    ML.charts.analysis = Charts.doughnut("an-chart");
    if (ML.charts.analysis) {
        const entries = Object.entries(r.prediction_counts);
        ML.charts.analysis.data.labels = entries.map(([k]) => k);
        ML.charts.analysis.data.datasets[0].data = entries.map(([, v]) => v);
        ML.charts.analysis.update("none");
    }
};

ML.comparisonHtml = function (c) {
    if (!c) return '<p class="muted small">The dataset has no label column matching this model, so predictions cannot be compared with ground truth.</p>';
    if (!c.comparable_rows) return `<p class="muted small">${NS.esc(c.note)}</p>`;
    return `<dl class="kv">
        <dt>Rows compared</dt><dd>${NS.num(c.comparable_rows)}${c.skipped_rows ? ` (${NS.num(c.skipped_rows)} skipped: label unknown to the model)` : ""}</dd>
        <dt>Accuracy</dt><dd>${ML.pct(c.accuracy)}</dd><dt>Balanced accuracy</dt><dd>${ML.pct(c.balanced_accuracy)}</dd>
        <dt>Macro F1</dt><dd>${ML.pct(c.f1_macro)}</dd><dt>Attack detection</dt><dd>${ML.pct(c.attack_detection_rate)}</dd><dt>False alarm rate</dt><dd>${ML.pct(c.false_positive_rate)}</dd></dl>
        ${ML.confusionTable(c.confusion_matrix, c.classes)}`;
};

ML.init = function () {
    document.querySelectorAll(".tab").forEach((t) => { t.onclick = () => ML.showTab(t.dataset.tab); });
    ML.el("upload-btn").onclick = () => ML.el("upload-file").click();
    ML.el("upload-file").onchange = (e) => ML.upload(e.target.files[0]);
    ML.el("synthetic-btn").onclick = ML.createSynthetic;
    ML.el("dataset-select").onchange = ML.loadProfile;
    ML.el("label-select").onchange = () => { ML.renderLabelStats(); ML.renderFeatures(); };
    ML.el("features-all").onclick = () => ML.setAllFeatures(true);
    ML.el("features-none").onclick = () => ML.setAllFeatures(false);
    ML.el("opt-live").onchange = ML.updateFeatureCount;
    ML.el("train-btn").onclick = ML.startTraining;
    ML.el("an-run").onclick = ML.runAnalysis;
    ML.el("confirm-yes").onclick = ML.confirmDelete;
    ML.loadDatasets();
};

ML.init();
