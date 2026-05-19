// ── State ────────────────────────────────────────────────────────────────
let currentPage = 1;
let currentQuery = "";
let activeCardId = null;
let currentCountryFilter = "";

// ── Init ─────────────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
    loadStats();
    loadSources();
    loadFeed(1);

    const searchInput = document.getElementById("searchInput");
    let _searchDebounce = null;
    searchInput.addEventListener("keydown", e => {
        if (e.key === "Enter") { clearTimeout(_searchDebounce); doSearch(); }
    });
    searchInput.addEventListener("input", () => {
        clearTimeout(_searchDebounce);
        _searchDebounce = setTimeout(doSearch, 400);
    });

    document.addEventListener("keydown", e => {
        if (e.key === "Escape") document.getElementById("addSourceOverlay").classList.remove("open");
    });
});

// ── Sources ───────────────────────────────────────────────────────────────
async function loadSources() {
    try {
        const r = await fetch("/api/sources");
        if (!r.ok) return;
        const sources = await r.json();
        const sel = document.getElementById("sourceFilter");
        for (const s of sources) {
            const opt = document.createElement("option");
            opt.value = s.id;
            opt.textContent = s.name || s.domain;
            sel.appendChild(opt);
        }
    } catch { }
}

// ── Stats ─────────────────────────────────────────────────────────────────
async function loadStats() {
    try {
        const r = await fetch("/api/stats");
        if (!r.ok) return;
        const d = await r.json();
        document.getElementById("statsBar").innerHTML =
            `Total: <b>${d.total.toLocaleString()}</b> &nbsp;|&nbsp; ` +
            `Enriched: <b style="color:var(--green)">${d.enriched.toLocaleString()}</b> &nbsp;|&nbsp; ` +
            `Discovered: <b style="color:var(--yellow)">${d.discovered.toLocaleString()}</b> &nbsp;|&nbsp; ` +
            `Errors: <b style="color:var(--red)">${d.error.toLocaleString()}</b> &nbsp;|&nbsp; ` +
            `Filtered: <b style="color:var(--muted)">${d.filtered.toLocaleString()}</b> &nbsp;|&nbsp; ` +
            `Outdated: <b style="color:var(--orange)">${(d.outdated ?? 0).toLocaleString()}</b> &nbsp;|&nbsp; ` +
            `Labeled: <b style="color:#c084fc">${(d.labeled ?? 0).toLocaleString()}</b>`;
    } catch { }
}

// ── Feed ─────────────────────────────────────────────────────────────────
async function loadFeed(page) {
    currentPage = page;
    const status   = document.getElementById("statusFilter").value;
    const sourceId = document.getElementById("sourceFilter").value;
    const dateFrom = document.getElementById("dateFrom").value;
    const dateTo   = document.getElementById("dateTo").value;
    const pageSize = document.getElementById("pageSizeSelect").value;

    const params = new URLSearchParams({ page, page_size: pageSize });
    if (status)   params.set("status", status);
    if (sourceId) params.set("source_id", sourceId);
    if (dateFrom) params.set("date_from", dateFrom);
    if (dateTo)   params.set("date_to", dateTo);
    if (currentQuery) params.set("q", currentQuery);
    if (currentCountryFilter) params.set("country", currentCountryFilter);

    _renderCountryFilterPill();

    const list = document.getElementById("articleList");
    list.innerHTML = `<div style="text-align:center;padding:40px"><span class="spinner"></span></div>`;

    try {
        const r = await fetch(`/api/articles?${params}`);
        if (!r.ok) throw new Error(r.statusText);
        const data = await r.json();

        const lbl = document.getElementById("feedLabel");
        lbl.textContent = `${data.total.toLocaleString()} result${data.total !== 1 ? "s" : ""}`;
        lbl.title = currentQuery ? `Searching: "${currentQuery}"` : "";
        lbl.style.fontStyle = currentQuery ? "italic" : "";

        if (data.articles.length === 0) {
            list.innerHTML = `<div class="empty-state">No articles found.</div>`;
            document.getElementById("pagination").innerHTML = "";
            return;
        }

        list.innerHTML = data.articles.map(a => renderCard(a)).join("");
        renderPagination(data.total, data.page, parseInt(pageSize));

        // Re-activate selected card if still present
        if (activeCardId) {
            const el = document.getElementById(`card-${activeCardId}`);
            if (el) el.classList.add("active");
        }
    } catch (err) {
        list.innerHTML = `<div class="empty-state" style="color:var(--red)">Failed to load: ${err.message}</div>`;
    }
}

function renderCard(a) {
    const title = a.title || (["outdated", "filtered"].includes(a.status) ? a.title : null ) || "(no title)";
    const source = a.source_name || a.source_domain || "Unknown";
    const dateStr = a.published_at
        ? new Date(a.published_at).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })
        : "—";

    const ind = a.indicators || {};
    const cat = a.categories || {};
    const allChips = [
        ...(cat.countries || []).map(v => `<span class="chip chip-country">${escHtml(v)}</span>`),
        ...(cat.sectors || []).map(v => `<span class="chip chip-sector">${escHtml(v)}</span>`),
        ...(cat.groups || []).map(v => `<span class="chip chip-group">${escHtml(v)}</span>`),
        ...(ind.cves || []).slice(0, 3).map(v => `<span class="chip chip-cve">${v}</span>`),
        ...(ind.ips || []).slice(0, 2).map(v => `<span class="chip chip-ip">${v}</span>`),
        ...(ind.hashes || []).slice(0, 1).map(v => `<span class="chip chip-hash">${v.slice(0, 12)}…</span>`),
        ...(ind.emails || []).slice(0, 1).map(v => `<span class="chip chip-email">${v}</span>`),
    ];
    const MAX_CHIPS = 15;
    const chips = allChips.length > MAX_CHIPS
        ? [...allChips.slice(0, MAX_CHIPS), `<span class="chip chip-more">+${allChips.length - MAX_CHIPS}</span>`]
        : allChips;

    return `
      <div class="article-card" id="card-${a.id}" onclick="selectArticle(${a.id})">
        <div class="card-body">
          <div class="card-header">
            <span class="status-dot dot-${a.status}"></span>
            <span class="card-title">${highlightTerms(title, currentQuery)}</span>
          </div>
          <div class="card-meta">
            <span>${escHtml(source)}</span>
            <span>${dateStr}</span>
          </div>
          ${a.summary ? `<div class="card-summary">${highlightTerms(stripHtml(a.summary), currentQuery)}</div>` : ""}
          ${chips.length ? `<div class="indicator-chips">${chips.join("")}</div>` : ""}
        </div>
        <button class="card-delete-btn" title="Delete article" onclick="event.stopPropagation(); deleteArticle(${a.id})">&times;</button>
      </div>`;
}

function renderPagination(total, page, pageSize) {
    const totalPages = Math.ceil(total / pageSize);
    if (totalPages <= 1) { document.getElementById("pagination").innerHTML = ""; return; }

    let html = "";
    if (page > 1) html += `<button class="btn btn-ghost" onclick="loadFeed(${page - 1})">&#8592; Prev</button>`;
    html += `<span>Page ${page} of ${totalPages}</span>`;
    if (page < totalPages) html += `<button class="btn btn-ghost" onclick="loadFeed(${page + 1})">Next &#8594;</button>`;

    document.getElementById("pagination").innerHTML = html;
}

// ── Refresh ───────────────────────────────────────────────────────────────
async function refreshFeed() {
    const btn = document.getElementById("refreshBtn");
    btn.disabled = true;
    btn.textContent = "↻ Refreshing…";
    await Promise.all([loadStats(), reloadSources(), loadFeed(currentPage)]);
    btn.disabled = false;
    btn.innerHTML = "&#8635; Refresh";
}

// ── Search ────────────────────────────────────────────────────────────────
function doSearch() {
    currentQuery = document.getElementById("searchInput").value.trim();
    loadFeed(1);
}

function clearSearch() {
    currentQuery = "";
    document.getElementById("searchInput").value = "";
    loadFeed(1);
}


function _renderCountryFilterPill() {
    let pill = document.getElementById("countryFilterPill");
    if (!currentCountryFilter) {
        if (pill) pill.remove();
        return;
    }
    if (!pill) {
        pill = document.createElement("span");
        pill.id = "countryFilterPill";
        pill.className = "country-filter-pill";
        document.querySelector(".feed-controls").appendChild(pill);
    }
    pill.innerHTML = `&#127758; ${currentCountryFilter} <button onclick="clearCountryFilter()" title="Clear country filter">&times;</button>`;
}

function clearCountryFilter() {
    currentCountryFilter = "";
    loadFeed(1);
}

function navigateToFeedByCountryDay(country, day) {
    currentCountryFilter = country;
    document.getElementById("dateFrom").value = day;
    document.getElementById("dateTo").value = day;
    document.getElementById("statusFilter").value = "enriched";
    switchTab("feed");
    loadFeed(1);
}

// ── Detail ────────────────────────────────────────────────────────────────
async function selectArticle(id) {
    // Highlight card
    if (activeCardId) {
        const prev = document.getElementById(`card-${activeCardId}`);
        if (prev) prev.classList.remove("active");
    }
    activeCardId = id;
    const card = document.getElementById(`card-${id}`);
    if (card) card.classList.add("active");

    const panel = document.getElementById("detailPanel");
    panel.innerHTML = `<div style="text-align:center;padding:60px"><span class="spinner"></span></div>`;

    try {
        const r = await fetch(`/api/articles/${id}`);
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const a = await r.json();
        panel.innerHTML = renderDetail(a);
    } catch (err) {
        panel.innerHTML = `<div class="empty-state" style="color:var(--red)">Failed to load article: ${err.message}</div>`;
    }
}

function renderDetail(a) {
    const title = a.title || (["outdated", "filtered"].includes(a.status) ? a.title : null) || "(no title)";
    const source = a.source_name || a.source_domain || "Unknown";
    const pubDate = a.published_at
        ? new Date(a.published_at).toLocaleString("en-GB")
            : "Unknown";
    const fetchDate = a.fetched_at
        ? new Date(a.fetched_at).toLocaleString("en-GB")
        : "—";
    const firstSeen = a.first_seen_at
        ? new Date(a.first_seen_at).toLocaleString("en-GB")
        : "—";

    const url = a.canonical_url || a.url;
    const ind = a.indicators || {};
    const discovered = Array.isArray(a.discovered_via) ? a.discovered_via.join(", ") : "—";

    // Indicators table
    const allInd = [
        ...(ind.cves || []).map(v => ({ type: "CVE", value: v })),
        ...(ind.ips || []).map(v => ({ type: "IP", value: v })),
        ...(ind.hashes || []).map(v => ({ type: "Hash", value: v })),
        ...(ind.emails || []).map(v => ({ type: "Email", value: v })),
    ];

    const indHtml = allInd.length
        ? `<table class="indicator-table">
           <thead><tr><th>Type</th><th>Value</th></tr></thead>
           <tbody>${allInd.map(i =>
            `<tr><td>${i.type}</td><td>${escHtml(i.value)}</td></tr>`
        ).join("")}</tbody>
         </table>`
        : `<p style="color:var(--muted);font-size:0.82rem">No indicators extracted.</p>`;

    const _SNIP_COLORS = { country: "#34d399", sector: "#818cf8", group: "#fb923c" };
    const snips = a.category_snippets || {};
    const snipEntries = [
        ...Object.entries(snips.countries || {}).map(([k, v]) => ({ label: k, snippet: v, type: "country" })),
        ...Object.entries(snips.sectors  || {}).map(([k, v]) => ({ label: k, snippet: v, type: "sector"  })),
        ...Object.entries(snips.groups   || {}).map(([k, v]) => ({ label: k, snippet: v, type: "group"   })),
    ];
    const bodyHtml = snipEntries.length
        ? `<div class="snippet-list">${snipEntries.map(e => {
            const color = _SNIP_COLORS[e.type] || "#fff";
            const highlighted = escHtml(e.snippet).replace(
                new RegExp(`(${escRegex(escHtml(e.label))})`, "gi"),
                `<mark class="snip-mark" style="color:${color}">$1</mark>`
            );
            return `<div class="snippet-entry">
                <span class="chip chip-${e.type} chip-xs">${escHtml(e.label)}</span>
                <span class="snippet-text">${highlighted}</span>
            </div>`;
          }).join("")}</div>`
        : a.categories_processed
            ? `<p style="color:var(--muted);font-size:0.82rem">No category evidence found in text.</p>`
            : `<p style="color:var(--muted);font-size:0.82rem">Pending categorization.</p>`;

    // Cited sources / outbound links
    const links = Array.isArray(a.outbound_links) ? a.outbound_links : [];
    const linksHtml = links.length
        ? `<div class="cited-links">${links.map(l =>
            `<div class="cited-link">
              <span class="cited-domain">${escHtml(l.domain)}</span>
              <a class="cited-anchor" href="${escHtml(l.url)}" target="_blank" rel="noopener" title="${escHtml(l.url)}">${escHtml(l.anchor || l.url)}</a>
            </div>`
          ).join("")}</div>`
        : `<p style="color:var(--muted);font-size:0.82rem">No outbound links extracted.</p>`;

    const cat = a.categories || {};
    const catChips = [
        ...(cat.countries || []).map(v => `<span class="chip chip-country">${escHtml(v)}</span>`),
        ...(cat.sectors || []).map(v => `<span class="chip chip-sector">${escHtml(v)}</span>`),
        ...(cat.groups || []).map(v => `<span class="chip chip-group">${escHtml(v)}</span>`),
    ];
    const reviewedNote = a.categories_reviewed
        ? `<span class="cat-reviewed-badge">&#10003; Reviewed</span>`
        : "";
    const catHtml = `
        <div class="cat-header">
            <div class="indicator-chips" id="catChipsDisplay">
                ${catChips.length
                    ? catChips.join("")
                    : a.categories_processed
                        ? `<span style="color:var(--muted);font-size:0.82rem">No categories matched.</span>`
                        : `<span style="color:var(--muted);font-size:0.82rem">Pending categorization.</span>`
                }
            </div>
            <div style="display:flex;align-items:center;gap:8px;margin-top:6px">
                ${reviewedNote}
                <button class="btn btn-ghost btn-xs" onclick="openCatEditor(${a.id})">&#9998; Edit</button>
            </div>
        </div>
        <div id="catEditor" style="display:none"></div>`;

    const canonicalNote = a._text_from_canonical
        ? `<p style="font-size:0.74rem;color:var(--muted);margin-top:4px">Text sourced from canonical article #${a.canonical_id}</p>`
        : "";

    return `
      <div class="detail-title">${escHtml(title)}</div>

      <div class="detail-meta">
        <span><b>Source:</b> ${escHtml(source)}</span>
        <span><b>Published:</b> ${pubDate}</span>
        <span><b>Fetched:</b> ${fetchDate}</span>
        <span><b>First seen:</b> ${firstSeen}</span>
        <span><b>Discovered via:</b> ${escHtml(discovered)}</span>
        <span><b>Status:</b> <span class="badge badge-${a.status}">${a.status}</span></span>
        <span><b>URL:</b> <a href="${escHtml(url)}" target="_blank" rel="noopener">${escHtml(url)}</a></span>
        ${a.canonical_url && a.canonical_url !== a.url
            ? `<span><b>Canonical:</b> <a href="${escHtml(a.canonical_url)}" target="_blank" rel="noopener">${escHtml(a.canonical_url)}</a></span>`
            : ""}
        ${a.error ? `<span style="color:var(--red)"><b>Error:</b> ${escHtml(a.error)}</span>` : ""}
      </div>

      ${a.summary ? `
      <div class="detail-section summary-section">
        <h3>Summary</h3>
        <p>${escHtml(stripHtml(a.summary))}</p>
      </div>` : ""}

      <div class="detail-section">
        <h3>Categories</h3>
        ${catHtml}
      </div>

      <div class="detail-section">
        <h3>Threat Indicators</h3>
        ${indHtml}
      </div>

      <div class="detail-section">
        <h3>Cited Sources</h3>
        ${linksHtml}
      </div>

      <div class="detail-section">
        <h3>Evidence Snippets</h3>
        ${bodyHtml}
        ${canonicalNote}
      </div>
    `;
}

// ── Category editor ───────────────────────────────────────────────────────

const CAT_TAXONOMY = {
    countries: ["Afghanistan","Argentina","Australia","Austria","Azerbaijan","Bangladesh","Belarus","Belgium","Brazil","Bulgaria","Canada","China","Colombia","Czech Republic","Denmark","Egypt","Ethiopia","Finland","France","Georgia","Germany","Greece","Hungary","India","Indonesia","Iran","Iraq","Israel","Italy","Japan","Kazakhstan","Kenya","Lebanon","Malaysia","Mexico","Morocco","Netherlands","New Zealand","Nigeria","North Korea","Norway","Pakistan","Philippines","Poland","Portugal","Romania","Russia","Saudi Arabia","Serbia","Singapore","South Africa","South Korea","Spain","Sweden","Switzerland","Syria","Taiwan","Thailand","Turkey","Ukraine","United Arab Emirates","United Kingdom","United States","Vietnam"],
    sectors: ["Chemical","Commercial Facilities","Communications","Critical Manufacturing","Dams","Defense Industrial Base","Emergency Services","Energy","Financial Services","Food and Agriculture","Government Facilities","Healthcare and Public Health","Information Technology","Nuclear Reactors, Materials, and Waste","Transportation Systems","Water and Wastewater Systems"],
    groups: ["8Base","APT1","APT10","APT15","APT28","APT29","APT3","APT31","APT32","APT33","APT34","APT35","APT36","APT37","APT38","APT39","APT40","APT41","Agrius","Akira","Andariel","Anonymous","BianLian","BlackCat","BlackMatter","Bluenoroff","CARBON SPIDER","Callisto","Cl0p","Conti","Cyber Av3ngers","FIN7","FIN8","Gamaredon","GhostSec","Hafnium","Hive","INDRIK SPIDER","IT Army of Ukraine","KillNet","Kimsuky","Lapsus$","Lazarus Group","LockBit","Medusa","Mustang Panda","MuddyWater","NoName057(16)","Play","Predatory Sparrow","REvil","Rhysida","Royal","Salt Typhoon","Sandworm","Scattered Spider","SideWinder","SiegedSec","Turla","Vice Society","Volt Typhoon","Qilin"],
};

let _catEditorState = { id: null, countries: new Set(), sectors: new Set(), groups: new Set() };

function openCatEditor(articleId) {
    const editor = document.getElementById("catEditor");
    if (!editor) return;

    // Read current selections from displayed chips
    const display = document.getElementById("catChipsDisplay");
    const currentCountries = new Set([...display.querySelectorAll(".chip-country")].map(el => el.textContent));
    const currentSectors   = new Set([...display.querySelectorAll(".chip-sector")].map(el => el.textContent));
    const currentGroups    = new Set([...display.querySelectorAll(".chip-group")].map(el => el.textContent));

    _catEditorState = { id: articleId, countries: currentCountries, sectors: currentSectors, groups: currentGroups };

    editor.innerHTML = renderCatEditor();
    editor.style.display = "block";
}

function renderCatEditor() {
    const s = _catEditorState;
    function section(label, dim, chipClass) {
        return `<div class="cat-editor-section">
            <div class="cat-editor-label">${label}</div>
            <div class="cat-editor-chips">
                ${CAT_TAXONOMY[dim].map(v => {
                    const sel = s[dim].has(v) ? " cat-chip-selected" : "";
                    return `<span class="cat-chip cat-chip-${dim}${sel}" onclick="toggleCatChip('${dim}','${escHtml(v)}')">${escHtml(v)}</span>`;
                }).join("")}
            </div>
        </div>`;
    }
    return `
        <div class="cat-editor">
            ${section("Countries", "countries", "cat-chip-countries")}
            ${section("Sectors", "sectors", "cat-chip-sectors")}
            ${section("APT / Groups", "groups", "cat-chip-groups")}
            <div class="cat-editor-actions">
                <button class="btn btn-ghost btn-xs" onclick="closeCatEditor()">Cancel</button>
                <button class="btn btn-ghost btn-xs" style="color:var(--red)" onclick="clearCatEditor()">Clear all</button>
                <button class="btn btn-xs" onclick="saveCatEditor()">Save &amp; mark reviewed</button>
            </div>
        </div>`;
}

function toggleCatChip(dim, value) {
    const s = _catEditorState;
    if (s[dim].has(value)) s[dim].delete(value); else s[dim].add(value);
    // re-render just the editor
    document.getElementById("catEditor").innerHTML = renderCatEditor();
}

function clearCatEditor() {
    _catEditorState.countries.clear();
    _catEditorState.sectors.clear();
    _catEditorState.groups.clear();
    document.getElementById("catEditor").innerHTML = renderCatEditor();
}

function closeCatEditor() {
    const editor = document.getElementById("catEditor");
    if (editor) editor.style.display = "none";
}

async function saveCatEditor() {
    const s = _catEditorState;
    const body = {
        countries: [...s.countries].sort(),
        sectors:   [...s.sectors].sort(),
        groups:    [...s.groups].sort(),
    };
    try {
        const r = await fetch(`/api/articles/${s.id}/categories`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
        });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        // Refresh detail panel
        await selectArticle(s.id);
        loadStats();
    } catch (err) {
        alert(`Failed to save: ${err.message}`);
    }
}

// ── Tab switching ─────────────────────────────────────────────────────────
function switchTab(tab) {
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".tab-view").forEach(v => v.classList.add("hidden"));
    document.getElementById(`tab-${tab}`).classList.add("active");
    document.getElementById(`view-${tab}`).classList.remove("hidden");
    if (tab === "sources") loadSourcesView();
    if (tab === "ops") initOpsTab();
    if (tab === "single") initSingleTab();
    if (tab === "dashboard") loadDashboard();
}

// ── Sources view ──────────────────────────────────────────────────────────
async function loadSourcesView() {
    const tbody = document.getElementById("sourcesBody");
    tbody.innerHTML = `<tr><td colspan="13" class="empty-state"><span class="spinner"></span></td></tr>`;

    try {
        const r = await fetch("/api/sources");
        if (!r.ok) throw new Error(r.statusText);
        const sources = await r.json();

        document.getElementById("sourcesCount").textContent =
            `${sources.length} source${sources.length !== 1 ? "s" : ""}`;

        if (!sources.length) {
            tbody.innerHTML = `<tr><td colspan="13" class="empty-state">No sources registered.</td></tr>`;
            return;
        }

        tbody.innerHTML = sources.map(s => {
            const name = escHtml(s.name || s.domain);
            const domain = escHtml(s.domain);
            const total = (s.article_count || 0).toLocaleString();
            const enriched = (s.enriched_count || 0).toLocaleString();
            const discovered = (s.discovered_count || 0).toLocaleString();
            const errors = s.error_count || 0;
            const filtered = (s.filtered_count || 0).toLocaleString();
            const outdated = (s.outdated_count || 0).toLocaleString();
            const endpoints = s.endpoint_count || 0;
            const endpointErrors = s.endpoint_error_count || 0;

            const latestArticle = s.latest_article_at
                ? new Date(s.latest_article_at).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })
                : "—";
            const lastSeen = s.last_seen_at
                ? new Date(s.last_seen_at).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })
                : "—";

            const errorCell = errors > 0
                ? `<span style="color:var(--red);font-weight:700">${errors.toLocaleString()}</span>`
                : `<span style="color:var(--muted)">0</span>`;

            const endpointCell = endpointErrors > 0
                ? `${endpoints} <span style="color:var(--red);font-size:0.72rem">(${endpointErrors} err)</span>`
                : `${endpoints}`;

            let feedHealth;
            if ((s.feed_count || 0) === 0) {
                feedHealth = `<span class="health-badge health-none" title="No feed endpoints registered">no feed</span>`;
            } else if (s.feed_last_error) {
                const checkedAgo = s.feed_last_checked_at
                    ? ` · checked ${_timeAgo(s.feed_last_checked_at)}`
                    : "";
                feedHealth = `<span class="health-badge health-err" title="${escHtml(s.feed_last_error)}${checkedAgo}">error</span>`;
            } else if (s.feed_last_success_at) {
                const ago = _timeAgo(s.feed_last_success_at);
                feedHealth = `<span class="health-badge health-ok" title="Last success: ${escHtml(s.feed_last_success_at)}">ok · ${ago}</span>`;
            } else if (s.feed_last_checked_at) {
                feedHealth = `<span class="health-badge health-none" title="Checked ${escHtml(s.feed_last_checked_at)}, no success yet">checked</span>`;
            } else {
                feedHealth = `<span class="health-badge health-none">pending</span>`;
            }

            const priority = s.priority ?? 5;
            const priorityCell = `<select class="priority-select" data-id="${s.id}" onchange="setSourcePriority(${s.id}, this.value)">
                ${[1,2,3,4,5,6,7,8,9,10].map(n =>
                    `<option value="${n}"${n === priority ? " selected" : ""}>${n}</option>`
                ).join("")}
            </select>`;

            const feedBadge = (s.feed_count || 0) > 0
                ? `<span class="src-type-badge src-type-rss">RSS</span>`
                : ``;

            return `<tr>
                <td>
                    <div class="src-name">${name} ${feedBadge}</div>
                    <div class="src-domain"><a href="${escHtml(s.base_url)}" target="_blank" rel="noopener">${domain}</a></div>
                </td>
                <td class="num">${priorityCell}</td>
                <td class="num">${total}</td>
                <td class="num" style="color:var(--green)">${enriched}</td>
                <td class="num" style="color:var(--yellow)">${discovered}</td>
                <td class="num">${errorCell}</td>
                <td class="num" style="color:var(--muted)">${filtered}</td>
                <td class="num" style="color:var(--orange)">${outdated}</td>
                <td class="num">${endpointCell}</td>
                <td class="date-cell">${latestArticle}</td>
                <td class="date-cell">${lastSeen}</td>
                <td>${feedHealth}</td>
                <td><button class="btn-remove" onclick="deleteSource(${s.id}, &quot;${escHtml(s.name || s.domain)}&quot;)" title="Remove source">&times;</button></td>
            </tr>`;
        }).join("");
    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="13" class="empty-state" style="color:var(--red)">Failed to load: ${err.message}</td></tr>`;
    }
    loadDiscoveredDomains();
}

async function loadDiscoveredDomains() {
    const box = document.getElementById("discoveredBody");
    if (!box) return;
    box.innerHTML = `<span class="spinner"></span>`;
    try {
        const r = await fetch("/api/sources/discovered?limit=100");
        if (!r.ok) throw new Error(r.statusText);
        const rows = await r.json();
        if (!rows.length) {
            box.innerHTML = `<span style="color:var(--muted);font-size:0.82rem">No discovered domains yet. Domains cited in enriched articles will appear here.</span>`;
            return;
        }
        box.innerHTML = rows.map(d => `
            <div class="discovered-row">
                <span class="discovered-domain">${escHtml(d.domain)}</span>
                <span class="discovered-count" title="Times cited">${d.citation_count} citation${d.citation_count !== 1 ? "s" : ""}</span>
                <a class="discovered-example" href="${escHtml(d.example_url)}" target="_blank" rel="noopener" title="${escHtml(d.example_url)}">${escHtml(d.example_anchor || d.example_url)}</a>
                <button class="btn btn-xs" onclick="addDiscoveredSource('${escHtml(d.domain)}', 'https://${escHtml(d.domain)}')">+ Add as Source</button>
            </div>`
        ).join("");
    } catch (err) {
        box.innerHTML = `<span style="color:var(--red);font-size:0.82rem">Failed to load: ${escHtml(err.message)}</span>`;
    }
}

async function addDiscoveredSource(domain, url) {
    try {
        const r = await fetch("/api/sources", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url, name: domain }),
        });
        const data = await r.json();
        if (!r.ok) { alert(data.detail || "Failed to add source."); return; }
        await Promise.all([reloadSources(), loadSourcesView()]);
    } catch (err) {
        alert("Network error: " + err.message);
    }
}

async function setSourcePriority(id, priority) {
    try {
        const r = await fetch(`/api/sources/${id}/priority?priority=${priority}`, { method: "PATCH" });
        if (!r.ok) { const d = await r.json(); alert(d.detail || "Failed to update priority."); }
    } catch (err) {
        alert("Network error: " + err.message);
    }
}

// ── Single Source tab ─────────────────────────────────────────────────────
let _singleLogIndex = 0;
let _singleAllLogs = [];
let _singleLogFilter = "all";
let _singlePollTimer = null;

async function initSingleTab() {
    const sel = document.getElementById("singleSourceSelect");
    try {
        const r = await fetch("/api/sources");
        const data = await r.json();
        const sources = Array.isArray(data) ? data : (data.sources || []);
        sel.innerHTML = `<option value="">— select a source —</option>` +
            sources.map(s => {
                const label = s.name || s.domain || s.base_url;
                return `<option value="${s.id}">${escHtml(label)}</option>`;
            }).join("");
    } catch (err) {
        sel.innerHTML = `<option value="">Failed to load sources</option>`;
    }
    document.getElementById("singleStartBtn").disabled = false;
    pollSingleStatus();
}

async function singleStart() {
    const sel = document.getElementById("singleSourceSelect");
    const sourceId = sel.value;
    if (!sourceId) { alert("Select a source first."); return; }
    try {
        const r = await fetch(`/api/pipeline/start?source_id=${sourceId}&force=true`, { method: "POST" });
        const d = await r.json();
        if (!r.ok) { alert(d.detail || "Cannot start pipeline."); return; }
        _singleLogIndex = 0;
        _singleAllLogs = [];
        document.getElementById("singleLog").innerHTML = "";
        scheduleSinglePoll();
        updateSingleUI({ status: "running" });
    } catch (err) { alert("Network error: " + err.message); }
}

async function singleStop() {
    try {
        const r = await fetch("/api/pipeline/stop", { method: "POST" });
        const d = await r.json();
        if (!r.ok) { alert(d.detail || "Cannot stop pipeline."); return; }
        updateSingleUI({ status: "stopping" });
    } catch (err) { alert("Network error: " + err.message); }
}

async function pollSingleStatus() {
    try {
        const [sr, lr] = await Promise.all([
            fetch("/api/pipeline/status"),
            fetch(`/api/pipeline/logs?since=${_singleLogIndex}`),
        ]);
        const status = await sr.json();
        const logData = await lr.json();
        appendSingleLogs(logData.logs);
        _singleLogIndex = logData.total;
        updateSingleUI(status);
        if (status.status === "running" || status.status === "stopping") {
            scheduleSinglePoll();
        } else {
            clearSinglePollTimer();
        }
    } catch { scheduleSinglePoll(); }
}

function scheduleSinglePoll() {
    clearSinglePollTimer();
    _singlePollTimer = setTimeout(pollSingleStatus, 2000);
}

function clearSinglePollTimer() {
    if (_singlePollTimer) { clearTimeout(_singlePollTimer); _singlePollTimer = null; }
}

function setSingleLogFilter(worker) {
    _singleLogFilter = worker;
    document.querySelectorAll("#singleLogFilterTabs .log-filter-btn").forEach(b => {
        b.classList.toggle("active", b.dataset.worker === worker);
    });
    _redrawSingleLog();
}

function _redrawSingleLog() {
    const box = document.getElementById("singleLog");
    box.innerHTML = "";
    const lines = _singleLogFilter === "all"
        ? _singleAllLogs
        : _singleAllLogs.filter(e => e.worker === _singleLogFilter);
    if (!lines.length) {
        box.innerHTML = `<div class="log-placeholder">No ${_singleLogFilter === "all" ? "" : _singleLogFilter + " "}log entries yet.</div>`;
        return;
    }
    for (const entry of lines) box.appendChild(_makeLogLine(entry));
    box.scrollTop = box.scrollHeight;
}

function appendSingleLogs(lines) {
    if (!lines.length) return;
    const box = document.getElementById("singleLog");
    const placeholder = box.querySelector(".log-placeholder");
    if (placeholder) placeholder.remove();
    const atBottom = box.scrollHeight - box.scrollTop <= box.clientHeight + 40;
    for (const entry of lines) {
        _singleAllLogs.push(entry);
        if (_singleLogFilter === "all" || entry.worker === _singleLogFilter) {
            box.appendChild(_makeLogLine(entry));
        }
    }
    if (atBottom) box.scrollTop = box.scrollHeight;
}

function clearSingleLog() {
    _singleLogIndex = 0;
    _singleAllLogs = [];
    document.getElementById("singleLog").innerHTML =
        `<div class="log-placeholder">Log cleared.</div>`;
}

function updateSingleUI(status) {
    const badge = document.getElementById("singleStatusBadge");
    const timing = document.getElementById("singleTiming");
    const startBtn = document.getElementById("singleStartBtn");
    const stopBtn = document.getElementById("singleStopBtn");
    if (!badge) return;
    const s = status.status;
    badge.textContent = s;
    badge.className = `pipeline-badge badge-${s}`;
    const running = s === "running" || s === "stopping";
    startBtn.disabled = running;
    stopBtn.disabled = !running || s === "stopping";
    if (status.started_at) {
        const start = new Date(status.started_at).toLocaleTimeString("en-GB", { hour12: false });
        if (status.finished_at) {
            const end = new Date(status.finished_at).toLocaleTimeString("en-GB", { hour12: false });
            const secs = Math.round((new Date(status.finished_at) - new Date(status.started_at)) / 1000);
            timing.textContent = `${start} → ${end} (${secs}s)`;
        } else {
            timing.textContent = `Running since ${start}`;
        }
    } else {
        timing.textContent = "";
    }
}

// ── Add Source Modal ──────────────────────────────────────────────────────
function openAddSource() {
    document.getElementById("addSourceUrl").value = "";
    document.getElementById("addSourceName").value = "";
    document.getElementById("addSourceMsg").textContent = "";
    document.getElementById("addSourceMsg").className = "modal-msg";
    document.getElementById("addSourceOverlay").classList.add("open");
    document.getElementById("addSourceUrl").focus();
}

function closeAddSource(e) {
    if (e && e.target !== document.getElementById("addSourceOverlay")) return;
    document.getElementById("addSourceOverlay").classList.remove("open");
}

async function submitAddSource() {
    const url = document.getElementById("addSourceUrl").value.trim();
    const name = document.getElementById("addSourceName").value.trim();
    const msg = document.getElementById("addSourceMsg");
    const btn = document.getElementById("addSourceSubmit");

    if (!url) {
        msg.textContent = "URL is required.";
        msg.className = "modal-msg msg-error";
        return;
    }

    btn.disabled = true;
    btn.textContent = "Adding…";
    msg.textContent = "";
    msg.className = "modal-msg";

    try {
        const r = await fetch("/api/sources", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url, name }),
        });
        const data = await r.json();
        if (!r.ok) {
            msg.textContent = data.detail || "Failed to add source.";
            msg.className = "modal-msg msg-error";
        } else {
            msg.textContent = data.already_existed
                ? `Source "${data.source.name}" is already registered.`
                : `Source "${data.source.name}" added as ${data.registered_as}.`;
            msg.className = data.already_existed ? "modal-msg msg-warn" : "modal-msg msg-ok";
            document.getElementById("addSourceUrl").value = "";
            document.getElementById("addSourceName").value = "";
            await reloadSources();
        }
    } catch (err) {
        msg.textContent = "Network error: " + err.message;
        msg.className = "modal-msg msg-error";
    } finally {
        btn.disabled = false;
        btn.textContent = "Add Source";
    }
}

async function deleteSource(id, name) {
    if (!confirm(`Remove source "${name}" and all its discovery endpoints?\n\nArticles already ingested will NOT be deleted.`)) return;
    try {
        const r = await fetch(`/api/sources/${id}`, { method: "DELETE" });
        if (!r.ok) {
            const d = await r.json().catch(() => ({}));
            alert(d.detail || "Failed to remove source.");
            return;
        }
        await reloadSources();
        await loadSourcesView();
    } catch (err) {
        alert("Network error: " + err.message);
    }
}

async function reloadSources() {
    try {
        const r = await fetch("/api/sources");
        if (!r.ok) return;
        const sources = await r.json();
        const sel = document.getElementById("sourceFilter");
        const current = sel.value;
        while (sel.options.length > 1) sel.remove(1);
        for (const s of sources) {
            const opt = document.createElement("option");
            opt.value = s.id;
            opt.textContent = s.name || s.domain;
            sel.appendChild(opt);
        }
        sel.value = current;
    } catch { }
}

// ── Ops tab ───────────────────────────────────────────────────────────────
let _opsPollTimer = null;
let _opsLogIndex = 0;
let _opsLogFilter = "all";      // all | gather | enrich | categorize | system
let _opsAllLogs = [];           // full unfiltered buffer for re-filtering

function initOpsTab() {
    pollOpsStatus();
}

async function opsStart(stage) {
    const params = new URLSearchParams();
    if (stage) params.set("stage", stage);
    try {
        const r = await fetch(`/api/pipeline/start?${params}`, { method: "POST" });
        const d = await r.json();
        if (!r.ok) { alert(d.detail || "Cannot start pipeline."); return; }
        _opsLogIndex = 0;
        _opsAllLogs = [];
        document.getElementById("opsLog").innerHTML = "";
        scheduleOpsPoll();
        updateOpsUI({ status: "running" });
    } catch (err) { alert("Network error: " + err.message); }
}

async function opsStop() {
    try {
        const r = await fetch("/api/pipeline/stop", { method: "POST" });
        const d = await r.json();
        if (!r.ok) { alert(d.detail || "Cannot stop pipeline."); return; }
        updateOpsUI({ status: "stopping" });
    } catch (err) { alert("Network error: " + err.message); }
}

async function pollOpsStatus() {
    try {
        const [sr, lr] = await Promise.all([
            fetch("/api/pipeline/status"),
            fetch(`/api/pipeline/logs?since=${_opsLogIndex}`),
        ]);
        const status = await sr.json();
        const logData = await lr.json();

        appendOpsLogs(logData.logs);
        _opsLogIndex = logData.total;

        updateOpsUI(status);

        if (status.status === "running" || status.status === "stopping") {
            scheduleOpsPoll();
        } else {
            clearOpsPollTimer();
            loadStats();
        }
    } catch { scheduleOpsPoll(); }
}

function scheduleOpsPoll() {
    clearOpsPollTimer();
    _opsPollTimer = setTimeout(pollOpsStatus, 2000);
}

function clearOpsPollTimer() {
    if (_opsPollTimer) { clearTimeout(_opsPollTimer); _opsPollTimer = null; }
}

function setLogFilter(worker) {
    _opsLogFilter = worker;
    document.querySelectorAll(".log-filter-btn").forEach(b => {
        b.classList.toggle("active", b.dataset.worker === worker);
    });
    _redrawOpsLog();
}

function _redrawOpsLog() {
    const box = document.getElementById("opsLog");
    box.innerHTML = "";
    const lines = _opsLogFilter === "all"
        ? _opsAllLogs
        : _opsAllLogs.filter(e => e.worker === _opsLogFilter);
    if (!lines.length) {
        box.innerHTML = `<div class="log-placeholder">No ${_opsLogFilter === "all" ? "" : _opsLogFilter + " "}log entries yet.</div>`;
        return;
    }
    for (const entry of lines) {
        box.appendChild(_makeLogLine(entry));
    }
    box.scrollTop = box.scrollHeight;
}

function _makeLogLine(entry) {
    const div = document.createElement("div");
    div.className = `log-line log-${entry.level.toLowerCase()} log-worker-${entry.worker || "system"}`;
    const ts = new Date(entry.ts).toLocaleTimeString("en-GB", { hour12: false });
    const workerTag = entry.thread && entry.thread !== "pipeline"
        ? `[${entry.thread}] `
        : "";
    div.textContent = `[${ts}] ${workerTag}${entry.msg}`;
    return div;
}

function appendOpsLogs(lines) {
    if (!lines.length) return;
    const box = document.getElementById("opsLog");
    const placeholder = box.querySelector(".log-placeholder");
    if (placeholder) placeholder.remove();

    const atBottom = box.scrollHeight - box.scrollTop <= box.clientHeight + 40;

    for (const entry of lines) {
        _opsAllLogs.push(entry);
        if (_opsLogFilter === "all" || entry.worker === _opsLogFilter) {
            box.appendChild(_makeLogLine(entry));
        }
    }

    if (atBottom) box.scrollTop = box.scrollHeight;
}

function clearOpsLog() {
    _opsLogIndex = 0;
    _opsAllLogs = [];
    document.getElementById("opsLog").innerHTML =
        `<div class="log-placeholder">Log cleared.</div>`;
}

async function deleteArticle(id) {
    try {
        const r = await fetch(`/api/articles/${id}`, { method: "DELETE" });
        if (!r.ok) {
            const d = await r.json().catch(() => ({}));
            alert(d.detail || "Failed to delete article.");
            return;
        }
        const card = document.getElementById(`card-${id}`);
        if (card) card.remove();
        if (activeCardId === id) {
            activeCardId = null;
            document.getElementById("detailPanel").innerHTML = "";
        }
        loadStats();
    } catch (err) {
        alert("Network error: " + err.message);
    }
}

async function purgeByStatus(status) {
    if (!confirm(`Permanently delete ALL ${status} articles?\n\nThis cannot be undone.`)) return;
    try {
        const r = await fetch(`/api/articles/purge-discards?status=${encodeURIComponent(status)}`, { method: "POST" });
        const d = await r.json();
        if (!r.ok) { alert(d.detail || "Purge failed."); return; }
        alert(`Purged ${d.deleted.toLocaleString()} ${status} article${d.deleted !== 1 ? "s" : ""}.`);
        loadStats();
    } catch (err) {
        alert("Network error: " + err.message);
    }
}

async function purgeDiscards() {
    if (!confirm("Permanently delete ALL filtered, error, and outdated articles?\n\nThis cannot be undone.")) return;
    const btn = document.getElementById("purgeDiscardsBtn");
    btn.disabled = true;
    btn.textContent = "Purging…";
    try {
        const r = await fetch("/api/articles/purge-discards", { method: "POST" });
        const d = await r.json();
        if (!r.ok) { alert(d.detail || "Purge failed."); return; }
        alert(`Purged ${d.deleted.toLocaleString()} article${d.deleted !== 1 ? "s" : ""}.`);
        loadStats();
    } catch (err) {
        alert("Network error: " + err.message);
    } finally {
        btn.disabled = false;
        btn.textContent = "🗑 Remove Junk";
    }
}

async function dbInit() {
    if (!confirm("Initialize the database?\n\nThis creates all required tables if they don't exist. Safe to run on an existing database — no data will be lost.")) return;
    const btn = document.getElementById("dbInitBtn");
    btn.disabled = true;
    btn.textContent = "Initializing…";
    try {
        const r = await fetch("/api/db/init", { method: "POST" });
        const d = await r.json();
        if (!r.ok) { alert(d.detail || "DB init failed."); return; }
        alert("Database initialized successfully. All tables are ready.");
    } catch (err) {
        alert("Network error: " + err.message);
    } finally {
        btn.disabled = false;
        btn.textContent = "▶ Init DB";
    }
}

function updateOpsUI(status) {
    const badge = document.getElementById("opsStatusBadge");
    const timing = document.getElementById("opsTiming");
    const startBtn = document.getElementById("opsStartBtn");
    const stopBtn = document.getElementById("opsStopBtn");

    const s = status.status;
    badge.textContent = s;
    badge.className = `pipeline-badge badge-${s}`;

    const running = s === "running" || s === "stopping";
    startBtn.disabled = running;
    stopBtn.disabled = !running || s === "stopping";

    if (status.started_at) {
        const start = new Date(status.started_at).toLocaleTimeString("en-GB", { hour12: false });
        if (status.finished_at) {
            const end = new Date(status.finished_at).toLocaleTimeString("en-GB", { hour12: false });
            const secs = Math.round((new Date(status.finished_at) - new Date(status.started_at)) / 1000);
            timing.textContent = `${start} → ${end} (${secs}s)`;
        } else {
            timing.textContent = `Running since ${start}`;
        }
    } else {
        timing.textContent = "";
    }

    if (status.error) {
        const entry = { ts: new Date().toISOString(), level: "ERROR", worker: "system", thread: "pipeline", msg: status.error };
        _opsAllLogs.push(entry);
        const box = document.getElementById("opsLog");
        if (_opsLogFilter === "all" || _opsLogFilter === "system") {
            box.appendChild(_makeLogLine(entry));
            box.scrollTop = box.scrollHeight;
        }
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────
function _timeAgo(isoStr) {
    if (!isoStr) return "never";
    const secs = Math.floor((Date.now() - new Date(isoStr).getTime()) / 1000);
    if (secs < 60) return `${secs}s ago`;
    if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
    if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
    return `${Math.floor(secs / 86400)}d ago`;
}

function escHtml(str) {
    if (!str) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
}

function escRegex(str) {
    return String(str).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function stripHtml(str) {
    if (!str) return "";
    const doc = new DOMParser().parseFromString(str, "text/html");
    let text = doc.body.textContent || "";
    text = text.replace(/\s*The post .+ appeared first on .+\.?\s*$/, "");
    text = text.replace(/\s+/g, " ").trim();
    return text;
}

function highlightTerms(text, query) {
    if (!query || !text) return escHtml(text);
    const terms = query.trim().split(/\s+/).filter(Boolean).map(escRegex);
    if (!terms.length) return escHtml(text);
    const re = new RegExp(`(${terms.join("|")})`, "gi");
    return escHtml(text).replace(re, "<mark>$1</mark>");
}