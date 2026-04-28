// ── Dashboard ─────────────────────────────────────────────────────────────

let _dashCharts = {};

async function loadDashboard() {
    const wrap = document.getElementById("dashContent");
    wrap.innerHTML = `<div class="dash-loading"><span class="spinner"></span> Loading…</div>`;

    let data;
    try {
        const r = await fetch("/api/dashboard");
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        data = await r.json();
    } catch (err) {
        wrap.innerHTML = `<p style="color:var(--red);padding:24px">Failed to load dashboard: ${err.message}</p>`;
        return;
    }

    wrap.innerHTML = `
        <div class="dash-grid">
            <div class="dash-card dash-wide">
                <div class="dash-card-title">Article Volume (last 90 days)</div>
                <canvas id="chartVolume"></canvas>
            </div>
            <div class="dash-card">
                <div class="dash-card-title">Top Countries</div>
                <canvas id="chartCountries"></canvas>
            </div>
            <div class="dash-card">
                <div class="dash-card-title">Top Sectors</div>
                <canvas id="chartSectors"></canvas>
            </div>
            <div class="dash-card dash-wide">
                <div class="dash-card-title">Source Breakdown</div>
                <canvas id="chartSources"></canvas>
            </div>
            <div class="dash-card dash-wide">
                <div class="dash-card-title">APT / Group Activity Timeline (last 90 days, top 10)</div>
                <canvas id="chartApt"></canvas>
            </div>
            <div class="dash-card">
                <div class="dash-card-title">Top Threat Actors</div>
                <canvas id="chartGroups"></canvas>
            </div>
            <div class="dash-card dash-wide">
                <div class="dash-card-title">Sector ↔ Country Co-occurrence</div>
                <div id="cooccurWrap" class="cooccur-wrap"></div>
            </div>
            <div class="dash-card dash-wide" id="countryTimelineCard">
                <div class="dash-card-title">Country Article Timeline</div>
                <div class="ctimeline-controls">
                    <div class="ctimeline-pickers" id="cTimelinePickers"></div>
                    <div class="ctimeline-filters">
                        <label class="ctimeline-filter-label">Sector</label>
                        <select id="cTimelineSector" class="ctimeline-select" onchange="refreshCountryTimeline()">
                            <option value="">All sectors</option>
                        </select>
                        <label class="ctimeline-filter-label">Period</label>
                        <select id="cTimelineDays" class="ctimeline-select" onchange="refreshCountryTimeline()">
                            <option value="30">30 days</option>
                            <option value="90" selected>90 days</option>
                            <option value="180">180 days</option>
                            <option value="365">1 year</option>
                        </select>
                    </div>
                </div>
                <canvas id="chartCountryTimeline"></canvas>
            </div>
        </div>`;

    // Destroy old charts to avoid canvas reuse errors
    Object.values(_dashCharts).forEach(c => c.destroy());
    _dashCharts = {};

    _chartVolume(data.volume);
    _chartCountries(data.top_countries);
    _chartSectors(data.top_sectors);
    _chartSources(data.sources);
    _chartApt(data.apt_timeline);
    _chartGroups(data.top_groups);
    _renderCooccur(data.cooccurrence);
    _initCountryTimeline(data.top_countries);
}

// ── Helpers ───────────────────────────────────────────────────────────────

const COLORS = {
    country: "#4ade80",
    sector:  "#c084fc",
    group:   "#fb923c",
    blue:    "#58a6ff",
    red:     "#f85149",
    muted:   "#8b949e",
};

const PALETTE = [
    "#58a6ff","#4ade80","#fb923c","#c084fc","#f85149",
    "#34d399","#fbbf24","#a78bfa","#f472b6","#22d3ee",
    "#84cc16","#e879f9","#facc15","#38bdf8","#fb7185",
];

function _baseOpts(title) {
    return {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: { display: false },
            tooltip: { callbacks: {} },
        },
        scales: {},
    };
}

function _darkGrid() {
    return {
        color: "#30363d",
        borderColor: "#30363d",
    };
}

function _axisStyle() {
    return { color: "#8b949e", font: { size: 11, family: "Courier New, monospace" } };
}

// 1. Volume over time
function _chartVolume(rows) {
    if (!rows.length) return;
    const labels = rows.map(r => r.day);
    const values = rows.map(r => r.cnt);
    const ctx = document.getElementById("chartVolume").getContext("2d");
    _dashCharts.volume = new Chart(ctx, {
        type: "line",
        data: {
            labels,
            datasets: [{
                data: values,
                borderColor: COLORS.blue,
                backgroundColor: "rgba(88,166,255,0.12)",
                fill: true,
                tension: 0.3,
                pointRadius: 2,
                borderWidth: 2,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { ticks: _axisStyle(), grid: _darkGrid() },
                y: { ticks: { ..._axisStyle(), precision: 0 }, grid: _darkGrid(), beginAtZero: true },
            },
        },
    });
}

// 2. Top countries — horizontal bar
function _chartCountries(rows) {
    if (!rows.length) return;
    const top = rows.slice(0, 15);
    const ctx = document.getElementById("chartCountries").getContext("2d");
    _dashCharts.countries = new Chart(ctx, {
        type: "bar",
        data: {
            labels: top.map(r => r.name),
            datasets: [{
                data: top.map(r => r.count),
                backgroundColor: COLORS.country + "cc",
                borderColor: COLORS.country,
                borderWidth: 1,
                borderRadius: 3,
            }],
        },
        options: {
            indexAxis: "y",
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { ticks: { ..._axisStyle(), precision: 0 }, grid: _darkGrid(), beginAtZero: true },
                y: { ticks: _axisStyle(), grid: { display: false } },
            },
        },
    });
}

// 3. Top sectors — doughnut
function _chartSectors(rows) {
    if (!rows.length) return;
    const ctx = document.getElementById("chartSectors").getContext("2d");
    _dashCharts.sectors = new Chart(ctx, {
        type: "doughnut",
        data: {
            labels: rows.map(r => r.name),
            datasets: [{
                data: rows.map(r => r.count),
                backgroundColor: PALETTE.slice(0, rows.length).map(c => c + "cc"),
                borderColor: PALETTE.slice(0, rows.length),
                borderWidth: 1,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: true,
                    position: "right",
                    labels: { color: "#c9d1d9", font: { size: 11, family: "Courier New, monospace" }, boxWidth: 12 },
                },
            },
        },
    });
}

// 4. Source breakdown — stacked horizontal bar
function _chartSources(rows) {
    if (!rows.length) return;
    const labels = rows.map(r => r.label);
    const ctx = document.getElementById("chartSources").getContext("2d");
    _dashCharts.sources = new Chart(ctx, {
        type: "bar",
        data: {
            labels,
            datasets: [
                { label: "Enriched",   data: rows.map(r => r.enriched),   backgroundColor: COLORS.country + "cc", borderRadius: 3 },
                { label: "Discovered", data: rows.map(r => r.discovered), backgroundColor: "#fff700cc",           borderRadius: 3 },
                { label: "Error",      data: rows.map(r => r.error),      backgroundColor: COLORS.red   + "cc",  borderRadius: 3 },
            ],
        },
        options: {
            indexAxis: "y",
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: true,
                    labels: { color: "#c9d1d9", font: { size: 11, family: "Courier New, monospace" }, boxWidth: 12 },
                },
            },
            scales: {
                x: { stacked: true, ticks: { ..._axisStyle(), precision: 0 }, grid: _darkGrid(), beginAtZero: true },
                y: { stacked: true, ticks: _axisStyle(), grid: { display: false } },
            },
        },
    });
}

// 5. APT timeline — multi-line
function _chartApt(rows) {
    if (!rows.length) return;

    // Collect all days
    const daySet = new Set();
    rows.forEach(r => Object.keys(r.days).forEach(d => daySet.add(d)));
    const days = [...daySet].sort();

    const ctx = document.getElementById("chartApt").getContext("2d");
    _dashCharts.apt = new Chart(ctx, {
        type: "line",
        data: {
            labels: days,
            datasets: rows.map((r, i) => ({
                label: r.group,
                data: days.map(d => r.days[d] || 0),
                borderColor: PALETTE[i % PALETTE.length],
                backgroundColor: "transparent",
                tension: 0.3,
                pointRadius: 2,
                borderWidth: 2,
            })),
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: true,
                    labels: { color: "#c9d1d9", font: { size: 10, family: "Courier New, monospace" }, boxWidth: 12 },
                },
            },
            scales: {
                x: { ticks: _axisStyle(), grid: _darkGrid() },
                y: { ticks: { ..._axisStyle(), precision: 0 }, grid: _darkGrid(), beginAtZero: true },
            },
        },
    });
}

// 6. Top groups — horizontal bar
function _chartGroups(rows) {
    if (!rows.length) return;
    const top = rows.slice(0, 15);
    const ctx = document.getElementById("chartGroups").getContext("2d");
    _dashCharts.groups = new Chart(ctx, {
        type: "bar",
        data: {
            labels: top.map(r => r.name),
            datasets: [{
                data: top.map(r => r.count),
                backgroundColor: COLORS.group + "cc",
                borderColor: COLORS.group,
                borderWidth: 1,
                borderRadius: 3,
            }],
        },
        options: {
            indexAxis: "y",
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { ticks: { ..._axisStyle(), precision: 0 }, grid: _darkGrid(), beginAtZero: true },
                y: { ticks: _axisStyle(), grid: { display: false } },
            },
        },
    });
}

// 7. Co-occurrence — rendered as a mini heatmap table per sector
function _renderCooccur(data) {
    const wrap = document.getElementById("cooccurWrap");
    if (!data || !Object.keys(data).length) {
        wrap.innerHTML = `<p style="color:var(--muted);font-size:0.82rem">No co-occurrence data yet.</p>`;
        return;
    }

    const sectors = Object.keys(data).sort();
    let html = `<div class="cooccur-grid">`;
    for (const sector of sectors) {
        const entries = data[sector].slice(0, 8);
        if (!entries.length) continue;
        const max = entries[0].count;
        html += `<div class="cooccur-block">
            <div class="cooccur-sector">${sector}</div>
            ${entries.map(e => {
                const pct = Math.round((e.count / max) * 100);
                return `<div class="cooccur-row">
                    <span class="cooccur-country">${e.country}</span>
                    <div class="cooccur-bar-wrap">
                        <div class="cooccur-bar" style="width:${pct}%"></div>
                    </div>
                    <span class="cooccur-count">${e.count}</span>
                </div>`;
            }).join("")}
        </div>`;
    }
    html += `</div>`;
    wrap.innerHTML = html;
}

// ── Country Timeline ───────────────────────────────────────────────────────

const MAX_COUNTRIES = 5;
let _ctSelected = [];   // up to 5 country names

function _initCountryTimeline(topCountries) {
    // Pre-select top 3 countries that have data
    _ctSelected = topCountries.slice(0, 3).map(r => r.name);

    // Populate sector dropdown
    const secSel = document.getElementById("cTimelineSector");
    if (secSel && secSel.options.length === 1) {
        CAT_TAXONOMY.sectors.forEach(s => {
            const o = document.createElement("option");
            o.value = s; o.textContent = s;
            secSel.appendChild(o);
        });
    }

    _renderCountryPickers(topCountries.map(r => r.name));
    refreshCountryTimeline();
}

function _renderCountryPickers(allCountries) {
    const wrap = document.getElementById("cTimelinePickers");
    if (!wrap) return;
    // 5 slot pickers
    wrap.innerHTML = Array.from({ length: MAX_COUNTRIES }, (_, i) => {
        const val = _ctSelected[i] || "";
        const color = PALETTE[i % PALETTE.length];
        return `<div class="ctimeline-slot" style="--slot-color:${color}">
            <span class="ctimeline-slot-dot" style="background:${color}"></span>
            <select class="ctimeline-select ctimeline-country-sel" data-slot="${i}"
                    onchange="onCtCountryChange(this)">
                <option value="">— none —</option>
                ${CAT_TAXONOMY.countries.map(c =>
                    `<option value="${c}"${c === val ? " selected" : ""}>${c}</option>`
                ).join("")}
            </select>
        </div>`;
    }).join("");
}

function onCtCountryChange(el) {
    const slot = parseInt(el.dataset.slot);
    const val  = el.value;
    _ctSelected[slot] = val;
    refreshCountryTimeline();
}

async function refreshCountryTimeline() {
    const active = _ctSelected.filter(Boolean);
    const sector = document.getElementById("cTimelineSector")?.value || "";
    const days   = document.getElementById("cTimelineDays")?.value   || "90";

    const canvas = document.getElementById("chartCountryTimeline");
    if (!canvas) return;

    if (!active.length) {
        if (_dashCharts.countryTimeline) { _dashCharts.countryTimeline.destroy(); delete _dashCharts.countryTimeline; }
        canvas.style.display = "none";
        return;
    }
    canvas.style.display = "block";

    const params = new URLSearchParams({ countries: active.join(","), days });
    if (sector) params.set("sector", sector);

    let data;
    try {
        const r = await fetch(`/api/dashboard/country-timeline?${params}`);
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        data = await r.json();
    } catch { return; }

    if (_dashCharts.countryTimeline) { _dashCharts.countryTimeline.destroy(); }

    const slotIndex = c => _ctSelected.indexOf(c);
    _dashCharts.countryTimeline = new Chart(canvas.getContext("2d"), {
        type: "line",
        data: {
            labels: data.days,
            datasets: data.countries.map(c => {
                const color = PALETTE[slotIndex(c) % PALETTE.length];
                return {
                    label: c,
                    data: data.series[c],
                    borderColor: color,
                    backgroundColor: color + "18",
                    fill: false,
                    tension: 0.3,
                    pointRadius: 2,
                    borderWidth: 2,
                };
            }),
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: true,
                    labels: { color: "#c9d1d9", font: { size: 11, family: "Courier New, monospace" }, boxWidth: 12 },
                },
            },
            scales: {
                x: { ticks: _axisStyle(), grid: _darkGrid() },
                y: { ticks: { ..._axisStyle(), precision: 0 }, grid: _darkGrid(), beginAtZero: true },
            },
            onClick(event, elements) {
                if (!elements.length) return;
                const el = elements[0];
                const country = data.countries[el.datasetIndex];
                const day = data.days[el.index];
                if (country && day) navigateToFeedByCountryDay(country, day);
            },
            onHover(evt, elements) {
                evt.native.target.style.cursor = elements.length ? "pointer" : "default";
            },
        },
    });
}
