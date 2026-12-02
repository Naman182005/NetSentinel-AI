const Charts = {
    palette: ["#38bdf8", "#a78bfa", "#22c55e", "#f97316", "#eab308", "#f472b6", "#2dd4bf", "#94a3b8"],
    severityColors: { CRITICAL: "#ef4444", HIGH: "#f97316", MEDIUM: "#eab308", LOW: "#22c55e" },
};

Charts.available = () => typeof Chart !== "undefined";

if (Charts.available()) {
    Chart.defaults.color = "#8696b4";
    Chart.defaults.borderColor = "rgba(34, 48, 79, 0.9)";
    Chart.defaults.font.family = '"Segoe UI", Inter, system-ui, sans-serif';
    Chart.defaults.font.size = 12;
    Chart.defaults.plugins.legend.labels.boxWidth = 10;
    Chart.defaults.animation.duration = 250;
}

Charts.make = function (id, config) {
    const canvas = document.getElementById(id);
    if (!canvas) return null;
    if (!Charts.available()) {
        canvas.parentElement.innerHTML = '<div class="chart-missing">Chart.js could not be loaded. The charts need access to the jsDelivr CDN, so check your internet connection and reload.</div>';
        return null;
    }
    return new Chart(canvas, config);
};

Charts.set = function (chart, labels, datasets) {
    if (!chart) return;
    chart.data.labels = labels;
    datasets.forEach((values, i) => {
        if (chart.data.datasets[i]) chart.data.datasets[i].data = values;
    });
    chart.update("none");
};

Charts.doughnut = (id) => Charts.make(id, {
    type: "doughnut",
    data: { labels: [], datasets: [{ data: [], backgroundColor: Charts.palette, borderColor: "#121c32", borderWidth: 2 }] },
    options: { maintainAspectRatio: false, cutout: "62%", plugins: { legend: { position: "right" } } },
});

Charts.bar = (id, label, color, horizontal) => Charts.make(id, {
    type: "bar",
    data: { labels: [], datasets: [{ label, data: [], backgroundColor: color || Charts.palette[0], borderRadius: 4, maxBarThickness: 28 }] },
    options: {
        maintainAspectRatio: false,
        indexAxis: horizontal ? "y" : "x",
        plugins: { legend: { display: false } },
        scales: { x: { grid: { display: !horizontal } }, y: { beginAtZero: true, grid: { display: !!horizontal } } },
    },
});

Charts.groupedBar = (id, labels, series) => Charts.make(id, {
    type: "bar",
    data: {
        labels,
        datasets: series.map((s, i) => ({ label: s.label, data: s.values, backgroundColor: Charts.palette[i], borderRadius: 3 })),
    },
    options: { maintainAspectRatio: false, scales: { y: { beginAtZero: true, max: 1 } } },
});
