import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from pathlib import Path


def find_rss_feeds(url):
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/115.0.0.0 Safari/537.36"
        )
    }

    try:
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()

        soup = BeautifulSoup(response.content, "html.parser")
        feeds = set()
        feed_types = ["application/rss+xml", "application/atom+xml"]

        for link in soup.find_all("link", type=lambda t: t in feed_types):
            href = link.get("href")
            if href:
                feeds.add(urljoin(url, href))

        return list(feeds)

    except requests.RequestException as e:
        return [f"Error connecting: {e}"]


def main():
    # Looks for 'urls.txt' in the same directory as this Python script
    target_file = Path(__file__).parent / "urls.txt"

    if not target_file.exists():
        print(f"[-] Error: '{target_file.name}' not found in the directory.")
        return

    with open(target_file, "r", encoding="utf-8") as f:
        urls = [line.strip() for line in f if line.strip()]

    for url in urls:
        print(f"\n[*] Checking: {url}")
        feeds = find_rss_feeds(url)

        if not feeds:
            print("  [-] No feeds found.")
            continue

        for feed in feeds:
            if feed.startswith("Error"):
                print(f"  [!] {feed}")
            else:
                print(f"  [+] Found Feed: {feed}")


if __name__ == "__main__":
    main()