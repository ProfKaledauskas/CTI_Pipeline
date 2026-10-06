#!/usr/bin/env python3
"""Benchmark AI labeling models against the current keyword labels.

Samples already-enriched articles (which carry regex topics, categories and
actors as a rough baseline), runs one or more OpenRouter models over them, and
reports per-model agreement, the actor false positives the AI drops, and
*measured* token cost. Agreement with keyword labels is a divergence signal,
not accuracy — read the printed examples to judge which model labels better.

Usage:
    OPENROUTER_API_KEY=... \\
    PYTHONPATH=src .venv/bin/python scripts/benchmark_ai_labels.py \\
        --n 100 --models openai/gpt-4o-mini,google/gemini-2.5-flash-lite

    # under Docker (key + DB come from .env / compose):
    docker compose exec web python scripts/benchmark_ai_labels.py --n 100

Needs: DB up, OPENROUTER_API_KEY set.
"""

import argparse
import json
import random
import sys

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from intel_pipeline import config
from intel_pipeline.analysis.ai_labeler import AiLabelError, label_article

# Approximate OpenRouter prices (USD per 1M tokens) for a cost estimate only.
PRICES: dict[str, tuple[float, float]] = {
    "openai/gpt-4o-mini": (0.15, 0.60),
    "google/gemini-2.5-flash-lite": (0.10, 0.40),
    "google/gemini-2.5-flash": (0.30, 2.50),
    "anthropic/claude-haiku-4.5": (1.0, 5.0),
    "anthropic/claude-3.5-haiku": (0.80, 4.0),
    "anthropic/claude-sonnet-4.5": (3.0, 15.0),
}


def _jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b) if (a | b) else 1.0


def _sample(pool, n: int, seed: int) -> list[dict]:
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, title, summary, article_text, topics_json,
                   categories_json
            FROM articles
            WHERE status = 'enriched' AND article_text IS NOT NULL
              AND topics_json IS NOT NULL
            """
        )
        rows = cur.fetchall()
    random.Random(seed).shuffle(rows)
    return rows[:n]


def _truth(row: dict) -> dict:
    topics = set(json.loads(row.get("topics_json") or "[]"))
    cats = json.loads(row.get("categories_json") or "{}") or {}
    return {
        "topics": topics,
        "sectors": set(cats.get("sectors") or []),
        "countries": set(cats.get("countries") or []),
        "groups": set(cats.get("groups") or []),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=100, help="articles to sample")
    ap.add_argument(
        "--models",
        default="openai/gpt-4o-mini,google/gemini-2.5-flash-lite",
        help="comma-separated OpenRouter model slugs",
    )
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument(
        "--show", type=int, default=8, help="examples to print per category"
    )
    args = ap.parse_args()

    if not config.OPENROUTER_API_KEY:
        print("OPENROUTER_API_KEY not set", file=sys.stderr)
        return 2

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    pool = ConnectionPool(
        config.DATABASE_DSN, min_size=1, max_size=2,
        kwargs={"row_factory": dict_row}, open=True,
    )
    sample = _sample(pool, args.n, args.seed)
    print(f"Sampled {len(sample)} enriched articles.\n")

    for model in models:
        t_scores, s_scores, c_scores, a_scores = [], [], [], []
        topic_exact = rel_agree = 0
        in_tok = out_tok = 0
        conf_sum = 0.0
        fails = 0
        actor_fp: list[str] = []   # keyword actors AI dropped (likely FP)
        topic_ex: list[str] = []

        for row in sample:
            truth = _truth(row)
            try:
                got = label_article(
                    row.get("title"), row.get("summary"),
                    row.get("article_text"), model=model,
                )
            except AiLabelError as exc:
                fails += 1
                print(f"  [fail id={row['id']}] {exc}", file=sys.stderr)
                continue

            g_top = set(got["topics"])
            g_sec = set(got["sectors"])
            g_cou = set(got["countries"])
            g_act = set(got["actors"])
            t_scores.append(_jaccard(truth["topics"], g_top))
            s_scores.append(_jaccard(truth["sectors"], g_sec))
            c_scores.append(_jaccard(truth["countries"], g_cou))
            a_scores.append(_jaccard(truth["groups"], g_act))
            topic_exact += int(truth["topics"] == g_top)
            rel_agree += int(bool(g_top))
            conf_sum += float(got["confidence"]["overall"])
            u = got.get("usage") or {}
            in_tok += int(u.get("prompt_tokens") or 0)
            out_tok += int(u.get("completion_tokens") or 0)

            if len(topic_ex) < args.show and truth["topics"] != g_top:
                topic_ex.append(
                    f"    id={row['id']} kw={sorted(truth['topics'])}"
                    f" -> ai={sorted(g_top)}"
                )
            for a in sorted(truth["groups"] - g_act):
                if len(actor_fp) < args.show:
                    actor_fp.append(f"    id={row['id']} dropped actor '{a}'")

        done = len(sample) - fails
        if not done:
            print(f"### {model}: all calls failed\n")
            continue

        def avg(xs):
            return sum(xs) / len(xs) if xs else 0.0

        price = PRICES.get(model)
        cost_line = "n/a (unknown model price)"
        if price:
            per = (in_tok / 1e6) * price[0] + (out_tok / 1e6) * price[1]
            per_article = per / done
            cost_line = (
                f"${per:.4f} for {done} | ${per_article*1000:.2f}/1k "
                f"articles | backfill 9k ~${per_article*9000:.2f}"
            )

        print(f"### {model}")
        print(f"  labeled            : {done}/{len(sample)} (fails {fails})")
        print(f"  topic exact-match  : {topic_exact/done:.0%}")
        print(f"  topic Jaccard      : {avg(t_scores):.2f}")
        print(f"  sector Jaccard     : {avg(s_scores):.2f}")
        print(f"  country Jaccard    : {avg(c_scores):.2f}")
        print(f"  actor Jaccard      : {avg(a_scores):.2f} "
              f"(vs keyword groups; low = AI diverges/drops FPs)")
        print(f"  relevance agree    : {rel_agree/done:.0%}")
        print(f"  avg overall conf   : {conf_sum/done:.2f}")
        print(f"  tokens in/out      : {in_tok}/{out_tok}")
        print(f"  measured cost      : {cost_line}")
        if topic_ex:
            print("  topic disagreements:")
            print("\n".join(topic_ex))
        if actor_fp:
            print("  keyword actors AI dropped (check for 'Google Play' FPs):")
            print("\n".join(actor_fp))
        print()

    pool.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
