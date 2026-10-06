"""AI labeling — the context-dependent judgments, in one call.

Enrichment calls :func:`label_article` for every article. One OpenRouter
chat-completion returns a small JSON object:

    {"topics": [...], "sectors": [...], "countries": [...], "actors": [...],
     "confidence": {"overall": 0.0-1.0, "actors": {...}, "sectors": {...},
                    "countries": {...}}}

* ``topics``     — subset of the four topic keys; **empty means not
  intel-relevant** (the relevance gate).
* ``sectors``    — subset of the 16 CISA critical-infrastructure sector names.
* ``countries``  — canonical short country names.
* ``actors``     — threat actors discussed, canonicalized to MITRE names.
* ``confidence`` — the model's certainty in its own labels (overall + per
  actor/sector/country), fed to STIX confidence on export.

Division of labour: the AI owns only the context-dependent judgments above.
**IOCs, hashes, CVEs and TTPs are never sent to or touched by the model** —
they are regex-extracted (iocsearcher) and defang-gated so their exact values
stay deterministic and trustworthy for STIX. The AI cannot add, drop, or
mutate an indicator.

The model is OpenRouter's ``vendor/model`` slug (OpenAI-compatible endpoint),
so the same code runs a cheap classifier (gpt-4o-mini, gemini flash-lite) or a
frontier model without changes.
"""

import json
import logging
import time

from curl_cffi import requests as cffi_requests

from .. import config
from .taxonomy import (
    COUNTRY_TERMS,
    SECTOR_KEYWORDS,
    TOPIC_KEYS,
    canonicalize_actors,
)

logger = logging.getLogger(__name__)

_MAX_OUTPUT_TOKENS = 1200  # labels + confidence maps + a short summary
_DEFAULT_CONFIDENCE = 0.6  # neutral fallback when the model omits a score

# Canonical label sets the model output is snapped to.
_SECTOR_NAMES: dict[str, str] = {s.lower(): s for s in SECTOR_KEYWORDS}
_COUNTRY_NAMES: dict[str, str] = {c.lower(): c for c in COUNTRY_TERMS}

# Common country spellings/abbreviations mapped onto our canonical names so the
# taxonomy stays consistent instead of drifting ("US" vs "United States").
_COUNTRY_ALIASES: dict[str, str] = {
    "us": "United States",
    "u.s.": "United States",
    "usa": "United States",
    "u.s.a.": "United States",
    "america": "United States",
    "united states of america": "United States",
    "uk": "United Kingdom",
    "u.k.": "United Kingdom",
    "great britain": "United Kingdom",
    "britain": "United Kingdom",
    "england": "United Kingdom",
    "south korea": "South Korea",
    "republic of korea": "South Korea",
    "north korea": "North Korea",
    "dprk": "North Korea",
    "prc": "China",
    "uae": "United Arab Emirates",
    "czechia": "Czech Republic",
    "türkiye": "Turkey",
    "turkiye": "Turkey",
}

_SYSTEM_PROMPT = (
    "You are an intelligence triage analyst. Read the whole article and judge "
    "it from context. Return STRICT JSON only (no prose, no code fences) with "
    "exactly these keys:\n"
    '  "topics":     intelligence domains the article belongs to.\n'
    '  "sectors":    critical-infrastructure sectors attacked or targeted.\n'
    '  "countries":  countries central to the event.\n'
    '  "actors":     named threat actors / groups responsible or involved.\n'
    '  "summary":    a short neutral factual summary of the article.\n'
    '  "confidence": your certainty in the labels (object, see below).\n\n'
    "Rules:\n"
    "- topics: a subset of cyber, political, terrorism, military. EMPTY when "
    "the article is not intelligence-relevant (product reviews, sports, arts, "
    "music, entertainment, celebrity, lifestyle, how-to, marketing, general "
    "business).\n"
    "  * cyber = cyberattacks, malware, breaches, vulnerabilities, threat "
    "actors.\n"
    "  * political = elections, diplomacy, sanctions, government/policy, "
    "geopolitics, disinformation.\n"
    "  * terrorism = terrorism, violent extremism, radicalization, "
    "designated groups.\n"
    "  * military = armed conflict, defense operations, espionage or "
    "intelligence operations.\n"
    "- sectors: ONLY the sector(s) actually ATTACKED or TARGETED in the "
    "incident, chosen verbatim from the SECTOR LIST below. Not sectors "
    "merely named in passing.\n"
    "- countries: the victim, attacker, or main geopolitical subject. "
    "IGNORE countries that appear only in site boilerplate, contact info, "
    "author bios, legal/cookie notices, or 'related articles'.\n"
    "- actors: name the threat actors / APT groups / ransomware crews the "
    "article actually attributes or discusses. Use the name as written. Do "
    "NOT infer an actor from an incidental product or brand mention (for "
    "example, 'Google Play' is NOT the 'Play' ransomware group). EMPTY if "
    "none.\n"
    "- summary: 1-2 plain factual sentences — what happened, who is involved, "
    "and the impact. Write it from the article body even when topics is empty. "
    "No marketing or opinion; do not start with 'This article'.\n"
    "- confidence: how sure you are, each a number from 0.0 to 1.0. Shape: "
    '{"overall": <whole-article label certainty>, "actors": {<actor>: '
    "<score>}, \"sectors\": {<sector>: <score>}, \"countries\": {<country>: "
    "<score>}}. Use the same names you put in the arrays. Score high only "
    "when the article states it plainly; score low for hedged or inferred "
    "labels.\n"
    "- Assign a label only on real evidence, not a passing mention. Prefer "
    "fewer, well-supported labels."
)


class AiLabelError(RuntimeError):
    """Raised when labeling fails after exhausting retries."""


def _system_prompt() -> str:
    return _SYSTEM_PROMPT + "\n\nSECTOR LIST: " + "; ".join(SECTOR_KEYWORDS)


def _build_user_content(
    title: str | None, summary: str | None, text: str | None
) -> str:
    body = (text or "")[: config.AI_LABEL_MAX_CHARS]
    parts = [
        f"TITLE: {title or ''}".strip(),
        f"SUMMARY: {summary or ''}".strip(),
        "ARTICLE:",
        body,
    ]
    return "\n".join(parts)


def _request(messages: list[dict], model: str) -> tuple[dict, dict, str]:
    """One OpenRouter call with retry/backoff, including parsing. Returns
    (parsed_labels, usage, model_name). A 200 whose body is truncated or
    malformed JSON is treated as transient and retried — cheap models emit one
    occasionally. Raises AiLabelError when all attempts fail."""
    url = f"{config.OPENROUTER_BASE_URL.rstrip('/')}/chat/completions"
    headers = {
        "Authorization": f"Bearer {config.OPENROUTER_API_KEY}",
        "Content-Type": "application/json",
        "X-Title": "CTI Pipeline labeler",
    }
    payload = {
        "model": model,
        "messages": messages,
        "temperature": 0,
        "max_tokens": _MAX_OUTPUT_TOKENS,
        "response_format": {"type": "json_object"},
    }

    last_err: Exception | None = None
    for attempt in range(1, config.AI_LABEL_MAX_RETRIES + 1):
        try:
            resp = cffi_requests.post(
                url,
                headers=headers,
                json=payload,
                timeout=config.AI_LABEL_TIMEOUT,
            )
            if resp.status_code == 200:
                data = resp.json()
                content = data["choices"][0]["message"]["content"]
                parsed = _parse_content(content)
                return (
                    parsed,
                    data.get("usage", {}),
                    data.get("model", model),
                )
            # 429 / 5xx are transient; 4xx (bad model, auth) are not.
            transient = resp.status_code == 429 or resp.status_code >= 500
            last_err = AiLabelError(
                f"OpenRouter HTTP {resp.status_code}: {resp.text[:300]}"
            )
            if not transient:
                raise last_err
        except AiLabelError:
            raise
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            # Malformed/truncated JSON or unexpected shape — retry.
            last_err = exc
        except Exception as exc:  # network / timeout
            last_err = exc

        if attempt < config.AI_LABEL_MAX_RETRIES:
            time.sleep(config.AI_LABEL_BACKOFF * attempt)

    raise AiLabelError(f"labeling failed after retries: {last_err}")


def _parse_content(raw: str) -> dict:
    """Parse the model's message content into a dict, tolerating stray code
    fences some models still emit despite JSON mode."""
    s = raw.strip()
    if s.startswith("```"):
        s = s.strip("`")
        if s.lower().startswith("json"):
            s = s[4:]
    start, end = s.find("{"), s.rfind("}")
    if start != -1 and end != -1:
        s = s[start : end + 1]
    return json.loads(s)


def _as_list(v) -> list[str]:
    if isinstance(v, str):
        return [v]
    if isinstance(v, list):
        return [x for x in v if isinstance(x, str)]
    return []


def _clamp01(v, default: float) -> float:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return default
    return max(0.0, min(1.0, f))


def _snap_country(name: str) -> str | None:
    key = name.lower().strip()
    canon = _COUNTRY_ALIASES.get(key) or _COUNTRY_NAMES.get(key)
    if not canon:
        canon = name.strip().title() if key else None
    return canon


def _conf_map(
    raw, snap, labels: list[str], overall: float
) -> dict[str, float]:
    """Build {canonical_label: score} for the final labels. The model keys its
    scores by raw names, so each is snapped to canonical and matched; a label
    the model gave no score for falls back to ``overall``."""
    scored: dict[str, float] = {}
    if isinstance(raw, dict):
        for name, val in raw.items():
            if not isinstance(name, str):
                continue
            canon = snap(name)
            if canon:
                scored[canon] = _clamp01(val, overall)
    return {label: scored.get(label, overall) for label in labels}


def _normalize(parsed: dict) -> dict:
    """Snap the model's raw output onto the known label vocabularies and
    normalize its confidence scores."""
    topics = [
        t for t in (x.lower().strip() for x in _as_list(parsed.get("topics")))
        if t in TOPIC_KEYS
    ]
    # De-dup, preserve TOPIC_KEYS display order.
    topics = [k for k in TOPIC_KEYS if k in topics]

    sectors: list[str] = []
    for s in _as_list(parsed.get("sectors")):
        canon = _SECTOR_NAMES.get(s.lower().strip())
        if canon and canon not in sectors:
            sectors.append(canon)
    sectors.sort()

    countries: list[str] = []
    for c in _as_list(parsed.get("countries")):
        canon = _snap_country(c)
        if canon and canon not in countries:
            countries.append(canon)
    countries.sort()

    actors = canonicalize_actors(_as_list(parsed.get("actors")))

    conf = parsed.get("confidence")
    conf = conf if isinstance(conf, dict) else {}
    overall = _clamp01(conf.get("overall"), _DEFAULT_CONFIDENCE)
    confidence = {
        "overall": overall,
        "actors": _conf_map(
            conf.get("actors"),
            lambda n: (canonicalize_actors([n]) or [None])[0],
            actors, overall,
        ),
        "sectors": _conf_map(
            conf.get("sectors"),
            lambda n: _SECTOR_NAMES.get(n.lower().strip()),
            sectors, overall,
        ),
        "countries": _conf_map(
            conf.get("countries"), _snap_country, countries, overall
        ),
    }

    raw_summary = parsed.get("summary")
    summary = raw_summary.strip()[:600] if isinstance(raw_summary, str) else ""

    return {
        "topics": topics,
        "sectors": sectors,
        "countries": countries,
        "actors": actors,
        "summary": summary,
        "confidence": confidence,
    }


def label_article(
    title: str | None,
    summary: str | None,
    text: str | None,
    *,
    model: str | None = None,
) -> dict:
    """Classify an article with one OpenRouter call.

    Returns ``{"topics", "sectors", "countries", "actors", "summary",
    "confidence", "usage", "model"}``. Empty ``topics`` means *not
    intel-relevant* (the
    caller filters it). Raises :class:`AiLabelError` on unrecoverable failure
    so the caller can park the article as ``pending`` for a later retry.

    No indicators are sent to the model; IOC extraction stays entirely in
    ``indicators.py`` so indicator values remain deterministic for STIX.
    """
    if not config.OPENROUTER_API_KEY:
        raise AiLabelError("OPENROUTER_API_KEY is not set")

    model = model or config.AI_LABEL_MODEL
    messages = [
        {"role": "system", "content": _system_prompt()},
        {"role": "user", "content": _build_user_content(title, summary, text)},
    ]

    parsed, usage, model_name = _request(messages, model)
    result = _normalize(parsed)
    result["usage"] = usage
    result["model"] = model_name
    return result


def ai_categories(labels: dict) -> dict:
    """The ``articles.categories_json`` shape for a :func:`label_article`
    result (actors are stored under ``groups``)."""
    return {
        "countries": labels["countries"],
        "sectors": labels["sectors"],
        "groups": labels["actors"],
        "confidence": labels["confidence"],
    }


_INCIDENT_SYSTEM_PROMPT = (
    "You are a threat-intelligence editor. You are given several news articles "
    "that all cover the SAME incident or campaign. Write ONE neutral, factual "
    "summary of the incident as a whole in 1-3 sentences: what happened, who "
    "or what is affected, and the threat actor if named. Do not refer to 'the "
    "articles' or 'reports'. Return STRICT JSON only (no prose, no code "
    'fences): {"summary": "..."}.'
)


def summarize_incident(members, *, model: str | None = None) -> str:
    """Best-effort one-paragraph description of an incident from its member
    articles. ``members`` is an iterable of dicts with ``title`` and
    ``summary``. Returns ``""`` on any failure — incident summaries are a
    nice-to-have, never blocking the clustering job.
    """
    if not config.OPENROUTER_API_KEY:
        return ""
    model = model or config.AI_LABEL_MODEL

    lines: list[str] = []
    for m in list(members)[:8]:
        title = (m.get("title") or "").strip()
        summ = (m.get("summary") or "").strip()[:300]
        if title or summ:
            lines.append(f"- {title}\n  {summ}".rstrip())
    if not lines:
        return ""

    messages = [
        {"role": "system", "content": _INCIDENT_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": "ARTICLES ABOUT ONE INCIDENT:\n" + "\n".join(lines),
        },
    ]
    try:
        parsed, _usage, _model = _request(messages, model)
    except AiLabelError:
        return ""
    raw = parsed.get("summary")
    return raw.strip()[:600] if isinstance(raw, str) else ""
