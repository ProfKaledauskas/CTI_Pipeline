import './HelpView.css'

function Section({ title, children }) {
  return (
    <section className="help-section">
      <h2 className="help-section-title">{title}</h2>
      {children}
    </section>
  )
}

function ColorRow({ dot, label, color, desc }) {
  return (
    <div className="help-color-row">
      <span className="help-dot" style={{ background: color }} />
      <span className="help-color-label">{label}</span>
      <span className="help-color-desc">{desc}</span>
    </div>
  )
}

function TagRow({ cls, label, desc }) {
  return (
    <div className="help-tag-row">
      <span className={`tag ${cls}`}>{label}</span>
      <span className="help-color-desc">{desc}</span>
    </div>
  )
}

function BadgeRow({ cls, label, desc }) {
  return (
    <div className="help-tag-row">
      <span className={`badge ${cls}`}>{label}</span>
      <span className="help-color-desc">{desc}</span>
    </div>
  )
}

export default function HelpView() {
  return (
    <div className="help-shell">
      <div className="help-content">
        <h1 className="help-title">Reference</h1>

        <Section title="Article Status Colors">
          <p className="help-p">Each article carries a status dot indicating where it is in the pipeline.</p>
          <div className="help-color-list">
            <ColorRow color="var(--green)"  label="Enriched"   desc="Article fetched, text extracted, indicators identified. Ready for analysis." />
            <ColorRow color="var(--yellow)" label="Discovered" desc="URL found in a feed or sitemap but not yet fetched or enriched." />
            <ColorRow color="var(--red)"    label="Error"      desc="Enrichment failed (fetch error, extraction failure, etc). Will not be retried automatically." />
            <ColorRow color="var(--text3)"  label="Filtered"   desc="Rejected by path rules, robots.txt, or the topic relevance gate (matched no intelligence topic)." />
            <ColorRow color="#92400e"        label="Outdated"   desc="Published before the pipeline minimum date (2025-01-01). Kept for deduplication but not shown by default." />
          </div>
        </Section>

        <Section title="Category Tags">
          <p className="help-p">Tags are auto-detected from article text using keyword patterns and the MITRE ATT&CK bundle.</p>
          <div className="help-tag-list">
            <TagRow cls="tag-country" label="Country"  desc="Nation mentioned as target, origin, or geopolitical context. Matched by name, demonym, capital, or known agency alias (e.g. FSB → Russia)." />
            <TagRow cls="tag-sector"  label="Sector"   desc="CISA critical infrastructure sector matched by keyword (e.g. 'hospital' → Healthcare, 'pipeline transportation' → Energy)." />
            <TagRow cls="tag-group"   label="APT Group" desc="Threat actor or ransomware group name matched from MITRE ATT&CK + curated fallback list. Alias-aware (e.g. 'Midnight Blizzard' → APT29)." />
            <TagRow cls="tag-cve"     label="CVE"       desc="CVE identifier extracted directly from article text (e.g. CVE-2024-1234)." />
            <TagRow cls="tag-ip"      label="IP"        desc="IPv4 / IPv6 address or CIDR block extracted from article text." />
            <TagRow cls="tag-hash"    label="Hash"      desc="MD5 / SHA1 / SHA256 file hash extracted from article text." />
            <TagRow cls="tag-email"   label="Email"     desc="Email address extracted from article text (threat actor infrastructure)." />
            <TagRow cls="tag-domain"  label="Domain"    desc="Malicious domain — kept only when the author defanged it (e.g. evil[.]com), to avoid citing benign sources." />
            <TagRow cls="tag-url"     label="URL"       desc="Malicious URL — also defang-gated like domains." />
            <TagRow cls="tag-ttp"     label="TTP"       desc="MITRE ATT&CK technique id referenced in the text (e.g. T1566)." />
            <TagRow cls="tag-registry" label="Registry" desc="Windows registry key/path used by malware for persistence or config." />
            <TagRow cls="tag-crypto"  label="Crypto"    desc="Cryptocurrency wallet address (Bitcoin, Ethereum, Monero, Zcash) — e.g. ransom addresses." />
          </div>
        </Section>

        <Section title="Indicator Confidence & Provenance">
          <p className="help-p">Every extracted indicator carries a <strong>confidence</strong> score (0–100) shown as a colored meter on the article detail pane. It reflects how the IOC was written (defanging, surrounding wording) and rises when the same IOC is corroborated across multiple sources.</p>
          <div className="help-color-list">
            <ColorRow color="var(--green)"  label="High (70–100)"  desc="Defanged and/or written in clear IOC context, or corroborated across sources." />
            <ColorRow color="var(--yellow)" label="Medium (40–69)" desc="Some IOC-context signal but not defanged or corroborated." />
            <ColorRow color="var(--text3)"  label="Low (0–39)"     desc="Weak signal — treat as a lead, verify before use." />
          </div>
          <p className="help-p" style={{ marginTop: 12 }}>Indicators are also labeled with where they came from and what enrichment is known:</p>
          <div className="help-tag-list">
            <BadgeRow cls="badge-kev"  label="KEV"       desc="Listed in the CISA Known Exploited Vulnerabilities catalog — actively exploited in the wild." />
            <BadgeRow cls="badge-epss" label="EPSS 92%"  desc="FIRST.org EPSS exploit-probability for a CVE over the next 30 days." />
            <BadgeRow cls="badge-cvss" label="CVSS 9.8"  desc="CVSS base severity score, when available." />
            <BadgeRow cls="badge-feed" label="FEED"      desc="Also arrived from a structured threat feed (CISA KEV, abuse.ch, Spamhaus…), not just article text." />
            <BadgeRow cls="badge-corr" label="×7"        desc="Corroboration — how many of our articles cite this exact indicator." />
            <BadgeRow cls="badge-defang" label="defanged" desc="The author had defanged this IOC (e.g. hxxp://, evil[.]com), a strong signal it is a real indicator." />
          </div>
        </Section>

        <Section title="CVEs Tab">
          <p className="help-p">The <strong>CVEs</strong> tab lists every enriched CVE, ranked by risk: <strong>KEV first, then EPSS probability</strong>. Each row shows its EPSS %, CVSS score, whether it also came from a feed, and how many of our articles mention it.</p>
          <p className="help-p">Click the <strong>article count</strong> to expand the exact articles that reference the CVE, each with its source, date, and extraction confidence. Use <strong>KEV only</strong> to focus on actively-exploited vulnerabilities, or the search box to jump to a CVE id. <strong>NVD ↗</strong> opens the official record.</p>
        </Section>

        <Section title="IOC Feeds Tab">
          <p className="help-p">The <strong>IOC Feeds</strong> tab surfaces the structured threat feeds ingested alongside articles — pre-typed, pre-labeled, high-confidence indicators. Pick a feed in the left rail (CISA KEV, ThreatFox, URLhaus, Spamhaus DROP, Feodo Tracker) or view all.</p>
          <p className="help-p">Feed IOCs that our own articles also cite are marked <strong>×N</strong>; clicking it lists those articles. This is the highest-signal data in the platform — an indicator confirmed by both a curated feed and independent reporting.</p>
        </Section>

        <Section title="Incidents Tab">
          <p className="help-p">The <strong>Incidents</strong> tab groups articles that describe the <strong>same event or campaign</strong>. Clustering uses union-find over shared strong indicators (file hashes, IPs, malicious domains/URLs, crypto wallets) plus shared actor + CVE, only linking articles within a two-week window.</p>
          <p className="help-p">Each incident shows its article count, how many independent sources covered it, the date span, top actors and CVEs, and the exact IOCs that hold it together. Periodic digests (weekly recaps, Patch Tuesday round-ups) and generic shared services (Telegram, GitHub, Steam) are excluded so they don't merge unrelated stories. Recomputed periodically by the pipeline.</p>
        </Section>

        <Section title="STIX Export">
          <p className="help-p">The <strong>⤓ Export STIX</strong> button on any article downloads a <strong>STIX 2.1</strong> bundle: a Report plus Indicators, Observables, Vulnerabilities, Attack-Patterns, Intrusion-Sets, and their relationships, with deterministic ids so OpenCTI de-duplicates on import. Per-IOC confidence is boosted by cross-source corroboration before export.</p>
          <p className="help-p help-note">The pipeline can also export continuously (all enriched articles) via <code>INTEL_STIX_EXPORT_MODE=file</code> or <code>=opencti</code>.</p>
        </Section>

        <Section title="Adding a Source">
          <ol className="help-ol">
            <li>Click <strong>+ Add Source</strong> in the sidebar.</li>
            <li>Paste a feed URL (RSS/Atom) or a site homepage URL.</li>
            <li>The pipeline will detect the feed and register it automatically on the next run.</li>
            <li>To force-fetch a specific source immediately, go to <strong>Pipeline → Single Source</strong>, select the source, and click Start.</li>
          </ol>
          <p className="help-p help-note">Sources are stored in <code>Resources/working_sources.txt</code> and in the database. Adding via UI writes to both.</p>
        </Section>

        <Section title="Pipeline Control">
          <div className="help-pipeline-grid">
            <div className="help-pipeline-card">
              <div className="help-pipeline-card-title">Full Run</div>
              <p>Fetches all due feeds, enriches discovered articles, runs categorization. Loops until stopped. Use for scheduled or manual full ingestion.</p>
            </div>
            <div className="help-pipeline-card">
              <div className="help-pipeline-card-title">Single Source</div>
              <p>Restricts the run to one source. Bypasses the feed interval gate so the source is always re-fetched. Useful for testing a new source or forcing a re-check.</p>
            </div>
          </div>
          <p className="help-p" style={{ marginTop: 12 }}>The pipeline has three internal stages that run concurrently:</p>
          <ol className="help-ol">
            <li><strong>Gather</strong> — polls feeds, upserts new article URLs into the DB as <em>discovered</em>.</li>
            <li><strong>Enrich</strong> — fetches each discovered article, extracts text/title/date, extracts IOCs, and classifies topics (dropping anything that matches no topic).</li>
            <li><strong>Categorize</strong> — runs country/sector/group matching on enriched articles and stores results.</li>
          </ol>
        </Section>

        <Section title="Topics & Relevance">
          <p className="help-p">This platform aggregates <strong>intelligence across domains</strong>, not just cyber. Every enriched article is classified into one or more <strong>topics</strong>. An article that matches <strong>no</strong> topic is treated as noise and marked <em>filtered</em> with reason <code>no intel relevance</code>. The topic classifier <em>is</em> the relevance gate — there is no separate cyber-only filter.</p>
          <div className="help-tag-list">
            <TagRow cls="tag-cyber"     label="Cyber"     desc="Cyberattacks, malware, breaches, vulnerabilities, threat actors. Reuses the vetted ~200-term security keyword list." />
            <TagRow cls="tag-political" label="Political"  desc="Elections, diplomacy, sanctions, government/policy, geopolitics, disinformation." />
            <TagRow cls="tag-terrorism" label="Terrorism"  desc="Terrorist attacks, extremism, radicalization, designated groups." />
            <TagRow cls="tag-military"  label="Military & Espionage" desc="Armed conflict, strikes, defense operations, plus spying, surveillance and intelligence ops." />
          </div>
          <p className="help-p" style={{ marginTop: 12 }}>Specialist security publishers (BleepingComputer, The Register, Krebs…) are still <strong>exempt</strong> — they always pass, labeled <span className="tag tag-cyber">Cyber</span>. Topics appear on every article card and in the detail pane, and you can filter the feed by topic. New topics are easy to add — one keyword list in <code>analysis/topics.py</code>.</p>
        </Section>

        <Section title="Evidence Snippets">
          <p className="help-p">On the article detail pane, <strong>Evidence</strong> shows the sentence that triggered each category match. The matched keyword is highlighted in the tag color. If a sector matched on a keyword that differs from the display name (e.g. "banking" → Financial Services) the actual matched word is highlighted, not the label.</p>
        </Section>

        <Section title="MITRE ATT&amp;CK Integration">
          <p className="help-p">The pipeline downloads the MITRE ATT&CK STIX bundle on startup (cached locally for <code>MITRE_BUNDLE_MAX_AGE_DAYS</code>). It extracts intrusion-set names and all known aliases. This is used for APT group detection only — CVEs and techniques are not imported.</p>
        </Section>
      </div>
    </div>
  )
}
