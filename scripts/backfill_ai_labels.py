#!/usr/bin/env python3
"""Re-label already-enriched articles with the AI labeler.

Walks enriched articles that have stored text (id order), calls OpenRouter, and
overwrites topics + sectors + countries + actors + confidence via
``apply_ai_labels``. Relevance is re-evaluated both ways: an article the AI now
finds topic-less is demoted to ``filtered``. Indicators are NOT touched — IOC
values stay regex-owned. AI calls run in parallel per batch; DB writes are
serial. Resumable via a checkpoint file.

Filtered articles that DO have stored text (AI-demoted earlier) are re-checked
too and promoted back to ``enriched`` if the AI now finds them relevant.
Filtered articles with no text (dropped before enrichment: robots.txt, the old
cyber gate) are not touched here — resurrecting them needs a re-fetch by the
pipeline, which is a separate path.

Usage:
    OPENROUTER_API_KEY=... \\
    PYTHONPATH=src .venv/bin/python scripts/backfill_ai_labels.py \\
        --model google/gemini-2.5-flash-lite --resume

    # preview 20 without writing:
    ... scripts/backfill_ai_labels.py --limit 20 --dry-run

    # under Docker (key + DB come from .env / compose):
    docker compose exec web python scripts/backfill_ai_labels.py --resume

Needs: DB up, OPENROUTER_API_KEY set.
"""

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from intel_pipeline import config
from intel_pipeline.analysis.ai_labeler import AiLabelError, label_article
from intel_pipeline.db import apply_ai_labels

CHECKPOINT = Path(__file__).with_name(".backfill_ai_labels.checkpoint")


def _label_row(row: dict, model: str) -> tuple:
    """Pure (no-DB) label call, safe to run in a worker thread. Returns
    (row, result_or_None, error_or_None)."""
    try:
        got = label_article(
            row.get("title"), row.get("summary"), row.get("article_text"),
            model=model,
        )
        return (row, got, None)
    except AiLabelError as exc:
        return (row, None, exc)


def _fetch_batch(pool, start_id: int, batch: int) -> list[dict]:
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, title, summary, article_text
            FROM articles
            WHERE status IN ('enriched', 'filtered')
              AND article_text IS NOT NULL
              AND id > %s
            ORDER BY id
            LIMIT %s
            """,
            (start_id, batch),
        )
        return cur.fetchall()


def _count_remaining(pool, start_id: int) -> int:
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT COUNT(*) AS n FROM articles
            WHERE status IN ('enriched', 'filtered')
              AND article_text IS NOT NULL
              AND id > %s
            """,
            (start_id,),
        )
        return cur.fetchone()["n"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=config.AI_LABEL_MODEL)
    ap.add_argument("--limit", type=int, default=0, help="0 = all")
    ap.add_argument("--batch", type=int, default=60)
    ap.add_argument("--workers", type=int, default=8,
                    help="parallel AI calls per batch (DB writes stay serial)")
    ap.add_argument("--sleep", type=float, default=0.0,
                    help="seconds between batches (rate-limit)")
    ap.add_argument("--start-id", type=int, default=0)
    ap.add_argument("--resume", action="store_true",
                    help="continue from the checkpoint file")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    if not config.OPENROUTER_API_KEY:
        print("OPENROUTER_API_KEY not set", file=sys.stderr)
        return 2

    start_id = args.start_id
    if args.resume and CHECKPOINT.exists():
        start_id = int(CHECKPOINT.read_text().strip() or 0)
        print(f"Resuming from id > {start_id}")

    pool = ConnectionPool(
        config.DATABASE_DSN, min_size=1, max_size=2,
        kwargs={"row_factory": dict_row}, open=True,
    )
    total = _count_remaining(pool, start_id)
    target = min(total, args.limit) if args.limit else total
    print(f"Re-labeling ~{target} articles with {args.model} "
          f"(dry-run={args.dry_run})\n")

    done = demoted = failed = 0
    stop = False
    try:
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            while not stop:
                rows = _fetch_batch(pool, start_id, args.batch)
                if not rows:
                    break
                # AI calls run in parallel (network-bound, no DB); results come
                # back in row order so the id checkpoint stays monotonic.
                results = list(
                    ex.map(lambda r: _label_row(r, args.model), rows)
                )
                for row, got, err in results:
                    if args.limit and done >= args.limit:
                        stop = True
                        break
                    if err is not None:
                        failed += 1
                        print(f"  [fail id={row['id']}] {err}",
                              file=sys.stderr)
                        start_id = row["id"]
                        continue

                    topics = got["topics"]
                    cats = {
                        "countries": got["countries"],
                        "sectors": got["sectors"],
                        "groups": got["actors"],
                        "confidence": got["confidence"],
                    }
                    if not topics:
                        demoted += 1

                    if args.dry_run:
                        print(f"  id={row['id']} topics={topics} "
                              f"sectors={cats['sectors']} "
                              f"actors={cats['groups']} "
                              f"conf={got['confidence']['overall']}"
                              + ("  <demote>" if not topics else ""))
                    else:
                        with pool.connection() as conn:
                            apply_ai_labels(
                                conn,
                                article_id=row["id"],
                                topics_json=json.dumps(topics),
                                categories_json=json.dumps(cats),
                                relevant=bool(topics),
                                ai_summary=got.get("summary") or None,
                            )

                    done += 1
                    start_id = row["id"]

                if not args.dry_run:
                    CHECKPOINT.write_text(str(start_id))
                print(f"  ...{done}/{target} (last id={start_id}, "
                      f"demoted={demoted}, failed={failed})")
                if args.sleep:
                    time.sleep(args.sleep)
    except KeyboardInterrupt:
        print("\nInterrupted — checkpoint saved; re-run with --resume.")

    print(f"\nDone. processed={done} demoted_to_filtered={demoted} "
          f"failed={failed} last_id={start_id}")
    pool.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
