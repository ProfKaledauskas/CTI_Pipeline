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
            <ColorRow color="var(--text3)"  label="Filtered"   desc="Rejected by path rules, robots.txt, or the cyber-relevance gate. Not a security article." />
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
            <TagRow cls="tag-ip"      label="IP"        desc="IPv4 address extracted from article text." />
            <TagRow cls="tag-hash"    label="Hash"      desc="MD5 / SHA1 / SHA256 file hash extracted from article text." />
            <TagRow cls="tag-email"   label="Email"     desc="Email address extracted from article text (threat actor infrastructure)." />
          </div>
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
            <li><strong>Enrich</strong> — fetches each discovered article, extracts text/title/date, runs filters and the cyber-relevance gate, extracts IOCs.</li>
            <li><strong>Categorize</strong> — runs country/sector/group matching on enriched articles and stores results.</li>
          </ol>
        </Section>

        <Section title="Cyber Relevance Gate">
          <p className="help-p">Articles from non-specialist sources (Reuters, CNN, Politico…) are passed through a keyword gate after enrichment. If the full article text contains none of ~100 cyber-security terms (ransomware, CVE, breach, APT, phishing, etc.) it is marked <em>filtered</em> with reason <code>no cyber relevance</code>.</p>
          <p className="help-p">Specialist security publishers (BleepingComputer, The Register, Krebs, etc.) are <strong>exempt</strong> — every article passes regardless of content.</p>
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
