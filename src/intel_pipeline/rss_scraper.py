import json
import time
import feedparser
from pathlib import Path
from urllib.parse import urlparse
from curl_cffi import requests


def load_feeds(file_path):
    feeds = []
    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            # Ignore empty lines and comments
            if line and not line.startswith("#"):
                feeds.append(line)
    return feeds


def parse_rss(feed_content, source_url, keyword=None):
    feed = feedparser.parse(feed_content)
    domain = urlparse(source_url).netloc.replace("www.", "")

    for entry in feed.entries:
        title = entry.get("title", "")
        desc = entry.get("summary", entry.get("description", ""))
        link = entry.get("link", "")
        published = entry.get("published", "")

        if keyword:
            keyword_lower = keyword.lower()
            title_match = title and keyword_lower in title.lower()
            desc_match = desc and keyword_lower in desc.lower()

            if not (title_match or desc_match):
                continue

        yield {
            "Title": title,
            "Description": desc,
            "Link": link,
            "Date": published,
            "Source": domain,
        }


def main():
    target_keyword = "Virus"
    scraped_data = []

    feed_file = Path("Resources/rss_urls.txt")
    if not feed_file.exists():
        print(f"[-] Feed list not found: {feed_file}")
        return

    rss_feeds = load_feeds(feed_file)
    print(f"[*] Loaded {len(rss_feeds)} feeds from {feed_file}")

    for feed_url in rss_feeds:
        print(f"[*] Fetching feed: {feed_url}")
        print(target_keyword)


        try:
            # bypass downloading
            response = requests.get(
                feed_url, impersonate="chrome", timeout=15
            )
            
            for item in parse_rss(response.content, feed_url, target_keyword):
                print(f"  [+] Match found: {item['Title']}")
                scraped_data.append(item)

        except Exception as e:
            print(f"  [-] Error fetching {feed_url}: {e}")

        time.sleep(2)

    with open("rss_output.json", "w", encoding="utf-8") as f:
        json.dump(scraped_data, f, indent=2, ensure_ascii=False)

    print(f"\n[*] Successfully saved {len(scraped_data)} items.")

if __name__ == "__main__":
    main()