import './HelpView.css'

function Section({ title, children }) {
  return (
    <section className="help-section">
      <h2 className="help-section-title">{title}</h2>
      {children}
    </section>
  )
}

function ColorRow({ label, color, desc }) {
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

        <Section title="How Labeling Works">
          <p className="help-p">The pipeline splits the work between an <strong>AI model</strong> and <strong>deterministic extraction</strong>, so each does what it is best at.</p>
          <div className="help-tag-list">
            <TagRow cls="tag-cyber" label="AI" desc="Reads the whole article and makes the context judgments: topics (the relevance gate), the sector attacked/targeted, the countries central to the event, the threat actors discussed, and a confidence score for each. One model call per article." />
            <TagRow cls="tag-ip" label="Regex" desc="Extracts the exact indicators — CVEs, IPs, domains, URLs, hashes, emails, TTPs. The AI never sees or edits these, so indicator values stay deterministic and trustworthy for STIX export." />
          </div>
          <p className="help-p help-note">Actors named by the AI are canonicalized to MITRE names (e.g. "Midnight Blizzard" → APT29) so intrusion-set ids stay stable. The AI is the only labeler — the pipeline needs an <code>OPENROUTER_API_KEY</code> to enrich articles.</p>
        </Section>

        <Section title="Navigating the Platform">
          <p className="help-p">The <strong>top bar</strong> switches views. <strong>Dashboard</strong> is the landing view — charts across the corpus, with live pipeline totals at the foot.</p>
          <p className="help-p">In the <strong>Feed</strong>, articles are shown as a grid of boxes with filters down the left. Click any box to open it <strong>full-page</strong> — topics, categories with confidence, indicators, evidence, and connections — then use the <strong>← Back to feed</strong> arrow to return to the grid.</p>
        </Section>

        <Section title="Article Status Colors">
          <p className="help-p">Each article carries a status dot indicating where it is in the pipeline.</p>
          <div className="help-color-list">
            <ColorRow color="var(--green)"  label="Enriched"   desc="Article fetched, text extracted, indicators identified. Ready for analysis." />
            <ColorRow color="var(--yellow)" label="Discovered" desc="URL found in a feed but not yet fetched or enriched." />
            <ColorRow color="#818cf8"        label="Pending"    desc="Fetched and extracted, but the AI labeling call failed. Retried automatically by the periodic re-label pass." />
            <ColorRow color="var(--red)"    label="Error"      desc="Enrichment failed (fetch error, extraction failure, etc). Will not be retried automatically." />
            <ColorRow color="var(--text3)"  label="Filtered"   desc="Rejected by path rules or robots.txt, or judged by the AI to match no intelligence topic." />
            <ColorRow color="#92400e"        label="Outdated"   desc="Published before the pipeline minimum date (2025-01-01). Kept for deduplication but not shown by default." />
          </div>
        </Section>

        <Section title="Category Tags">
          <p className="help-p">Context tags (country, sector, APT group) are chosen by the AI from the whole article; indicator tags (CVE, IP, hash, domain, URL, email, TTP…) are extracted by regex.</p>
          <div className="help-tag-list">
            <TagRow cls="tag-country" label="Country"  desc="Country central to the event — victim, attacker, or main geopolitical subject. The AI ignores countries that appear only in site boilerplate, contact info, or author bios." />
            <TagRow cls="tag-sector"  label="Sector"   desc="CISA critical infrastructure sector actually attacked or targeted in the incident (not merely named in passing), judged from context by the AI." />
            <TagRow cls="tag-group"   label="APT Group" desc="Threat actor or ransomware group the article attributes or discusses, named by the AI and canonicalized to its MITRE name (e.g. 'Midnight Blizzard' → APT29)." />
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

        <Section title="Attribution Confidence">
          <p className="help-p">Separate from indicator confidence above, the AI reports how sure it is of its <strong>context labels</strong>. On the article detail pane, the <strong>Categories</strong> header shows an <strong>overall %</strong>, and each country / sector / group chip carries a small confidence number. High means the article states it plainly; low means it was hedged or inferred. These scores are exported as STIX <code>confidence</code> on the Report and its Intrusion-Set, Location, and Identity objects.</p>
          <p className="help-p help-note">Older articles labeled before AI relabeling, or ones the AI has not re-scored, simply omit the confidence numbers.</p>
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
            <li>Click <strong>+ Add Source</strong> in the top bar.</li>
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
              <p>Fetches all due feeds, enriches and AI-labels discovered articles, and runs the periodic jobs. Loops until stopped. Use for scheduled or manual full ingestion.</p>
            </div>
            <div className="help-pipeline-card">
              <div className="help-pipeline-card-title">Single Source</div>
              <p>Restricts the run to one source. Bypasses the feed interval gate so the source is always re-fetched. Useful for testing a new source or forcing a re-check.</p>
            </div>
          </div>
          <p className="help-p" style={{ marginTop: 12 }}>The pipeline has three internal stages that run concurrently:</p>
          <ol className="help-ol">
            <li><strong>Gather</strong> — polls feeds, upserts new article URLs into the DB as <em>discovered</em>.</li>
            <li><strong>Enrich</strong> — fetches each discovered article, extracts text/title/date, regex-extracts IOCs, and runs the AI labeler for topics, sectors, countries, actors and confidence (dropping anything the AI finds not intel-relevant as <em>filtered</em>).</li>
            <li><strong>Periodic jobs</strong> — structured IOC feeds, CVE enrichment (EPSS/CVSS), incident clustering, and the re-label pass that retries articles parked as <em>pending</em> after a failed AI call (no article is re-fetched to retry labeling).</li>
          </ol>
        </Section>

        <Section title="Topics & Relevance">
          <p className="help-p">This platform aggregates <strong>intelligence across domains</strong>, not just cyber. The AI reads each enriched article and assigns one or more <strong>topics</strong> from context. An article the AI judges to belong to <strong>no</strong> topic is treated as noise and marked <em>filtered</em> with reason <code>no intel relevance</code>. The topic judgment <em>is</em> the relevance gate — there is no separate cyber-only filter.</p>
          <div className="help-tag-list">
            <TagRow cls="tag-cyber"     label="Cyber"     desc="Cyberattacks, malware, breaches, vulnerabilities, threat actors." />
            <TagRow cls="tag-political" label="Political"  desc="Elections, diplomacy, sanctions, government/policy, geopolitics, disinformation." />
            <TagRow cls="tag-terrorism" label="Terrorism"  desc="Terrorist attacks, extremism, radicalization, designated groups." />
            <TagRow cls="tag-military"  label="Military & Espionage" desc="Armed conflict, strikes, defense operations, plus spying, surveillance and intelligence ops." />
          </div>
          <p className="help-p" style={{ marginTop: 12 }}>Topics appear on every article card and in the detail pane, and you can filter the feed by topic.</p>
        </Section>

        <Section title="Evidence Snippets">
          <p className="help-p">On the article detail pane, <strong>Evidence</strong> shows the sentence in the article that mentions each category label, with the matching phrase highlighted in the tag color — so you can see where an AI-assigned country, sector, or actor actually appears in the text.</p>
        </Section>

        <Section title="MITRE ATT&amp;CK Integration">
          <p className="help-p">The pipeline downloads the MITRE ATT&CK STIX bundle on startup (cached locally for <code>MITRE_BUNDLE_MAX_AGE_DAYS</code>) and extracts intrusion-set names and all known aliases. This alias index <strong>canonicalizes the actor names the AI returns</strong> (e.g. "Cozy Bear" → APT29) so STIX intrusion-set ids stay stable, and helps locate the evidence snippet for each actor.</p>
        </Section>
      </div>
    </div>
  )
}
