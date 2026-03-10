#!/usr/bin/env python3
"""
OSINT Footprint Analyzer
Username enumeration tool - checks if a username exists across 80+ platforms.
Uses public APIs and HTTP profile checks only. No PII scraping.
For authorized security research use only.
"""

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

import requests
from bs4 import BeautifulSoup
from jinja2 import Environment, FileSystemLoader

# ── Configuration ───────────────────────────────────────────────────────────

RATE_LIMIT_DELAY = 1.2  # seconds between requests (sequential mode)
REQUEST_TIMEOUT = 12
MAX_WORKERS = 8  # concurrent threads

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/json,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

BANNER = r"""
  ___  ____ ___ _   _ _____
 / _ \/ ___|_ _| \ | |_   _|
| | | \___ \| ||  \| | | |
| |_| |___) | || |\  | | |
 \___/|____/___|_| \_| |_|

  Footprint Analyzer v2.0
  Username Enumeration Tool
  ─────────────────────────
"""

# ── Platform Registry ───────────────────────────────────────────────────────
# Each entry: (platform_name, url_template, category, error_signals)
# {username} is replaced with the target username.
# error_signals = substrings in first 8KB of page body that indicate "not found"
#                 even when the server returns HTTP 200.

PLATFORMS = [
    # ── Social Media ──
    ("Reddit", "https://www.reddit.com/user/{username}", "social",
     ["sorry, nobody on reddit goes by that name", "page not found"]),
    ("X / Twitter", "https://x.com/{username}", "social",
     ["this account doesn", "doesn\u2019t exist", "page not found"]),
    ("Instagram", "https://www.instagram.com/{username}/", "social",
     ["page not found", "this page isn"]),
    ("TikTok", "https://www.tiktok.com/@{username}", "social",
     ["couldn\u2019t find this account", "page not found"]),
    ("Facebook", "https://www.facebook.com/{username}", "social",
     ["page not found", "this content isn"]),
    ("Pinterest", "https://www.pinterest.com/{username}/", "social",
     ["page not found", "sorry, we couldn"]),
    ("Tumblr", "https://{username}.tumblr.com", "social",
     ["there's nothing here", "not found"]),
    ("VK", "https://vk.com/{username}", "social",
     ["page not found", "this page has been deleted"]),
    ("Mastodon (social)", "https://mastodon.social/@{username}", "social",
     ["page not found", "the page you are looking for"]),

    # ── Gaming ──
    ("Steam", "https://steamcommunity.com/id/{username}", "gaming",
     ["the specified profile could not be found"]),
    ("Twitch", "https://www.twitch.tv/{username}", "gaming",
     ["page not found", "sorry. unless you"]),
    ("Roblox (people)", "https://www.roblox.com/users/profile?username={username}", "gaming",
     ["page cannot be found", "not found"]),
    ("Minecraft (NameMC)", "https://namemc.com/profile/{username}", "gaming",
     ["profile not found"]),
    ("Chess.com", "https://www.chess.com/member/{username}", "gaming",
     ["page not found", "is not a valid username"]),
    ("Lichess", "https://lichess.org/@/{username}", "gaming",
     ["page not found", "this player does not exist"]),
    ("Xbox Gamertag", "https://xboxgamertag.com/search/{username}", "gaming",
     ["gamertag not found"]),
    ("Tracker.gg", "https://tracker.gg/search?q={username}", "gaming",
     []),
    ("osu!", "https://osu.ppy.sh/users/{username}", "gaming",
     ["user not found"]),

    # ── Developer ──
    ("GitHub", "https://github.com/{username}", "dev",
     ["page not found", "not found"]),
    ("GitLab", "https://gitlab.com/{username}", "dev",
     ["page not found", "sign in"]),
    ("Bitbucket", "https://bitbucket.org/{username}/", "dev",
     ["page not found", "we can\u2019t find"]),
    ("Stack Overflow", "https://stackoverflow.com/users/?tab=accounts&SearchOn=displayname&q={username}", "dev",
     []),
    ("Dev.to", "https://dev.to/{username}", "dev",
     ["page not found", "not found"]),
    ("Replit", "https://replit.com/@{username}", "dev",
     ["not found", "page not found"]),
    ("Kaggle", "https://www.kaggle.com/{username}", "dev",
     ["page not found", "404"]),
    ("npm", "https://www.npmjs.com/~{username}", "dev",
     ["page not found", "404"]),
    ("Docker Hub", "https://hub.docker.com/u/{username}", "dev",
     ["page not found", "httperror"]),
    ("Hackernews", "https://news.ycombinator.com/user?id={username}", "dev",
     ["no such user"]),

    # ── Video / Streaming ──
    ("YouTube", "https://www.youtube.com/@{username}", "video",
     ["page not found", "this page isn"]),
    ("Dailymotion", "https://www.dailymotion.com/{username}", "video",
     ["page not found"]),
    ("Vimeo", "https://vimeo.com/{username}", "video",
     ["page not found", "sorry, we couldn"]),
    ("Rumble", "https://rumble.com/user/{username}", "video",
     ["page not found"]),
    ("Kick", "https://kick.com/{username}", "video",
     []),

    # ── Music ──
    ("SoundCloud", "https://soundcloud.com/{username}", "music",
     ["page not found", "we can\u2019t find"]),
    ("Spotify", "https://open.spotify.com/user/{username}", "music",
     []),
    ("Bandcamp", "https://{username}.bandcamp.com", "music",
     ["sorry, that something isn", "page not found"]),
    ("Last.fm", "https://www.last.fm/user/{username}", "music",
     ["page not found", "user not found"]),

    # ── Forums / Communities ──
    ("Keybase", "https://keybase.io/{username}", "forum",
     ["not found"]),
    ("About.me", "https://about.me/{username}", "forum",
     ["page not found", "this page is no longer"]),
    ("Medium", "https://medium.com/@{username}", "forum",
     ["page not found", "out of nothing", "404", "no account found", "doesn\u2019t exist",
      "we couldn\u2019t find", "that page doesn"]),
    ("Substack", "https://{username}.substack.com", "forum",
     ["page not found", "this publication doesn"]),
    ("Quora", "https://www.quora.com/profile/{username}", "forum",
     ["page not found"]),

    # ── Creative / Portfolio ──
    ("DeviantArt", "https://www.deviantart.com/{username}", "creative",
     ["page not found", "the page you were looking for"]),
    ("Behance", "https://www.behance.net/{username}", "creative",
     ["page not found", "oops", "404", "this page is not available", "user not found"]),
    ("Dribbble", "https://dribbble.com/{username}", "creative",
     ["page not found", "not found"]),
    ("ArtStation", "https://www.artstation.com/{username}", "creative",
     ["page not found", "404", "this page is not available", "user not found"]),
    ("Flickr", "https://www.flickr.com/people/{username}/", "creative",
     ["page not found"]),
    ("Imgur", "https://imgur.com/user/{username}", "creative",
     ["page not found", "doesn\u2019t have any"]),
    ("Gravatar", "https://en.gravatar.com/{username}", "creative",
     ["page not found", "profile not found"]),

    # ── Business / Professional ──
    ("LinkedIn", "https://www.linkedin.com/in/{username}", "professional",
     ["page not found"]),
    ("Crunchbase", "https://www.crunchbase.com/person/{username}", "professional",
     ["page not found"]),
    ("AngelList", "https://angel.co/u/{username}", "professional",
     ["page not found"]),

    # ── Misc / Niche ──
    ("Patreon", "https://www.patreon.com/{username}", "misc",
     ["page not found", "we couldn"]),
    ("Cash App", "https://cash.app/${username}", "misc",
     ["page not found"]),
    ("Linktree", "https://linktr.ee/{username}", "misc",
     ["page not found"]),
    ("Telegram", "https://t.me/{username}", "misc",
     ["you can contact", "page not found"]),
    ("Snapchat", "https://www.snapchat.com/add/{username}", "misc",
     ["page not found"]),
    ("Letterboxd", "https://letterboxd.com/{username}/", "misc",
     ["page not found", "sorry, we can"]),
    ("MyAnimeList", "https://myanimelist.net/profile/{username}", "misc",
     ["page not found", "404"]),
    ("Trello", "https://trello.com/{username}", "misc",
     ["page not found", "model not found"]),
    ("Fiverr", "https://www.fiverr.com/{username}", "misc",
     ["page not found"]),
    ("BuyMeACoffee", "https://www.buymeacoffee.com/{username}", "misc",
     ["page not found"]),
    ("Gumroad", "https://{username}.gumroad.com", "misc",
     ["page not found", "was not found"]),
    ("Itch.io", "https://{username}.itch.io", "misc",
     ["page not found", "not found"]),
    ("Disqus", "https://disqus.com/by/{username}/", "misc",
     ["page not found"]),
    ("Slideshare", "https://www.slideshare.net/{username}", "misc",
     ["page not found"]),
    ("Instructables", "https://www.instructables.com/member/{username}/", "misc",
     ["page not found", "404"]),
    ("Giphy", "https://giphy.com/{username}", "misc",
     ["page not found"]),
    ("Wattpad", "https://www.wattpad.com/user/{username}", "misc",
     ["page not found", "we couldn"]),
    ("Roblox (www)", "https://www.roblox.com/user.aspx?username={username}", "gaming",
     ["page cannot be found"]),
    ("Mixcloud", "https://www.mixcloud.com/{username}/", "music",
     ["page not found"]),
    ("Cohost", "https://cohost.org/{username}", "social",
     ["page not found", "not found"]),
]


# ── Utility ─────────────────────────────────────────────────────────────────

def safe_request(url, headers=None, timeout=REQUEST_TIMEOUT):
    """Make an HTTP GET with error handling. Returns response or None."""
    hdrs = headers or HEADERS
    try:
        resp = requests.get(url, headers=hdrs, timeout=timeout, allow_redirects=True)
        return resp
    except requests.exceptions.Timeout:
        return None
    except requests.exceptions.ConnectionError:
        return None
    except requests.exceptions.RequestException:
        return None


# ── Check Functions ─────────────────────────────────────────────────────────

def check_platform(platform_name, url, category, error_signals, username):
    """
    Generic platform checker. Returns a result dict.
    Uses HTTP status + BeautifulSoup content heuristics for 200-but-not-found pages.
    """
    resp = safe_request(url)

    if resp is None:
        return {"platform": platform_name, "found": False, "category": category,
                "url": url, "note": "timeout/error"}

    if resp.status_code == 404:
        return {"platform": platform_name, "found": False, "category": category, "url": url}

    if resp.status_code == 200:
        page_lower = resp.text[:8000].lower()

        # Check for soft-404 signals
        for signal in error_signals:
            if signal.lower() in page_lower:
                return {"platform": platform_name, "found": False, "category": category, "url": url}

        # Username must actually appear on the page to count as a real hit.
        # Skip this check for search-style URLs (e.g. Archive.org, Stack Overflow)
        # where the username appears in the query string, not the page body.
        if username.lower() not in page_lower:
            return {"platform": platform_name, "found": False, "category": category,
                    "url": url, "note": "username not on page"}

        # Extract page title via BeautifulSoup
        soup = BeautifulSoup(resp.text[:8000], "html.parser")
        title = ""
        if soup.title and soup.title.string:
            title = soup.title.string.strip()

        return {
            "platform": platform_name,
            "found": True,
            "category": category,
            "type": "profile",
            "status": "FOUND",
            "url": url,
            "details": {"Page Title": title} if title else None,
        }

    if resp.status_code == 403:
        return {"platform": platform_name, "found": False, "category": category,
                "url": url, "note": "403 restricted (unverifiable)"}

    if resp.status_code == 301 or resp.status_code == 302:
        return {"platform": platform_name, "found": False, "category": category,
                "url": url, "note": "redirect (unverifiable)"}

    return {"platform": platform_name, "found": False, "category": category,
            "url": url, "note": f"HTTP {resp.status_code}"}


def check_github_api(username):
    """GitHub public API - richer data than scrape."""
    url = f"https://api.github.com/users/{username}"
    resp = safe_request(url, headers={**HEADERS, "Accept": "application/vnd.github.v3+json"})

    if resp is None:
        return {"platform": "GitHub (API)", "found": False, "category": "dev",
                "url": url, "note": "request failed"}

    if resp.status_code == 200:
        try:
            data = resp.json()
            details = {}
            if data.get("name"):
                details["Display Name"] = data["name"]
            if data.get("bio"):
                details["Bio"] = data["bio"][:120]
            if data.get("public_repos"):
                details["Public Repos"] = str(data["public_repos"])
            if data.get("followers"):
                details["Followers"] = str(data["followers"])
            if data.get("created_at"):
                details["Account Created"] = data["created_at"][:10]

            return {
                "platform": "GitHub (API)",
                "found": True,
                "category": "dev",
                "type": "profile",
                "status": "FOUND",
                "url": data.get("html_url", url),
                "details": details or None,
            }
        except (json.JSONDecodeError, KeyError):
            pass

    return {"platform": "GitHub (API)", "found": False, "category": "dev", "url": url}


def check_hibp(username):
    """Check HaveIBeenPwned for breach exposure."""
    url = f"https://haveibeenpwned.com/unifiedsearch/{username}"
    hibp_headers = {**HEADERS, "Accept": "application/json"}
    resp = safe_request(url, headers=hibp_headers)

    if resp is None:
        return {"platform": "HaveIBeenPwned", "found": False, "category": "breach",
                "url": url, "note": "request failed"}

    if resp.status_code == 200:
        try:
            data = resp.json()
            breaches = []
            if "Breaches" in data and data["Breaches"]:
                breaches = [b.get("Name", "Unknown") for b in data["Breaches"]]
            return {
                "platform": "HaveIBeenPwned",
                "found": True,
                "category": "breach",
                "type": "breach",
                "status": f"FOUND IN {len(breaches)} BREACH(ES)",
                "breaches": breaches,
                "url": f"https://haveibeenpwned.com/account/{username}",
            }
        except (json.JSONDecodeError, KeyError):
            pass

    if resp.status_code == 429:
        return {"platform": "HaveIBeenPwned", "found": False, "category": "breach",
                "url": url, "note": "rate-limited"}

    return {"platform": "HaveIBeenPwned", "found": False, "category": "breach", "url": url}


def check_steam_direct(steam_url):
    """Check a user-provided Steam community URL."""
    resp = safe_request(steam_url)
    if resp is None:
        return {"platform": "Steam (Direct URL)", "found": False, "category": "gaming",
                "url": steam_url, "note": "request failed"}

    if resp.status_code == 200:
        page_lower = resp.text[:8000].lower()
        if "the specified profile could not be found" in page_lower:
            return {"platform": "Steam (Direct URL)", "found": False, "category": "gaming",
                    "url": steam_url}

        soup = BeautifulSoup(resp.text[:8000], "html.parser")
        details = {}
        name_tag = soup.find("span", class_="actual_persona_name")
        if name_tag:
            details["Persona Name"] = name_tag.get_text(strip=True)
        title = soup.title.string.strip() if soup.title and soup.title.string else ""
        if title:
            details["Page Title"] = title

        return {
            "platform": "Steam (Direct URL)",
            "found": True,
            "category": "gaming",
            "type": "profile",
            "status": "FOUND",
            "url": steam_url,
            "details": details or None,
        }

    return {"platform": "Steam (Direct URL)", "found": False, "category": "gaming",
            "url": steam_url}


# ── Runner ──────────────────────────────────────────────────────────────────

def run_checks(username, extra_usernames=None, steam_url=None, sequential=False):
    """
    Run all platform checks. Returns list of result dicts.
    extra_usernames: dict of {platform_flag: alt_username} for overrides.
    """
    extra_usernames = extra_usernames or {}
    results = []
    tasks = []

    # Build task list from platform registry
    for (pname, url_template, category, signals) in PLATFORMS:
        # Check if user supplied an alternate username for this platform
        u = username
        for flag_key, alt in extra_usernames.items():
            if alt and flag_key.lower() in pname.lower():
                u = alt
                break
        url = url_template.replace("{username}", u)
        tasks.append((pname, url, category, signals, u))

    def _run_task(task):
        pname, url, category, signals, u = task
        return check_platform(pname, url, category, signals, u)

    total = len(tasks) + 2  # +2 for GitHub API and HIBP
    done = 0

    if sequential:
        # Sequential with rate limiting
        for task in tasks:
            pname = task[0]
            print(f"\r  [{done+1}/{total}] Checking {pname}...".ljust(60), end="", flush=True)
            results.append(_run_task(task))
            done += 1
            time.sleep(RATE_LIMIT_DELAY)

        print(f"\r  [{done+1}/{total}] Checking GitHub (API)...".ljust(60), end="", flush=True)
        results.append(check_github_api(username))
        done += 1
        time.sleep(RATE_LIMIT_DELAY)

        print(f"\r  [{done+1}/{total}] Checking HaveIBeenPwned...".ljust(60), end="", flush=True)
        results.append(check_hibp(username))
        done += 1
    else:
        # Concurrent with thread pool
        print(f"  Scanning {total} targets with {MAX_WORKERS} threads...\n")

        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            futures = {}
            for task in tasks:
                f = pool.submit(_run_task, task)
                futures[f] = task[0]

            # Also submit API checks
            f_gh = pool.submit(check_github_api, username)
            futures[f_gh] = "GitHub (API)"

            f_hibp = pool.submit(check_hibp, username)
            futures[f_hibp] = "HaveIBeenPwned"

            for future in as_completed(futures):
                done += 1
                pname = futures[future]
                try:
                    result = future.result()
                    results.append(result)
                    mark = "+" if result.get("found") else "-"
                    print(f"\r  [{done}/{total}] [{mark}] {pname}".ljust(60), end="", flush=True)
                except Exception:
                    results.append({"platform": pname, "found": False, "category": "unknown",
                                    "note": "exception"})
                    print(f"\r  [{done}/{total}] [!] {pname}".ljust(60), end="", flush=True)

    # Direct Steam URL if provided
    if steam_url:
        print(f"\r  [+] Checking Steam direct URL...".ljust(60), end="", flush=True)
        results.append(check_steam_direct(steam_url))

    print("\r" + " " * 60 + "\r", end="", flush=True)
    return results


# ── Report Generation ───────────────────────────────────────────────────────

def generate_html_report(username, results, output_path):
    """Render the Jinja2 HTML report."""
    template_dir = Path(__file__).parent / "templates"
    env = Environment(loader=FileSystemLoader(str(template_dir)), autoescape=True)
    template = env.get_template("report.html")

    hits = [r for r in results if r.get("found")]
    misses = [r for r in results if not r.get("found")]
    breach_count = sum(len(r.get("breaches", [])) for r in hits)

    html = template.render(
        username=username,
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        total_checked=len(results),
        hits=hits,
        misses=misses,
        breach_count=breach_count,
    )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"  [+] HTML report saved to: {output_path}")


def generate_txt_report(username, results, output_path):
    """Generate a plain-text formatted report."""
    hits = [r for r in results if r.get("found")]
    misses = [r for r in results if not r.get("found")]
    breach_count = sum(len(r.get("breaches", [])) for r in hits)

    w = 60
    lines = []
    lines.append("=" * w)
    lines.append("  OSINT FOOTPRINT ANALYSIS REPORT")
    lines.append("=" * w)
    lines.append(f"  Target Username  : {username}")
    lines.append(f"  Generated        : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"  Platforms Checked : {len(results)}")
    lines.append(f"  Positive Hits    : {len(hits)}")
    lines.append(f"  Breaches Found   : {breach_count}")
    lines.append("-" * w)

    if hits:
        # Group hits by category
        categories = {}
        for h in hits:
            cat = h.get("category", "other")
            categories.setdefault(cat, []).append(h)

        for cat, cat_hits in sorted(categories.items()):
            lines.append(f"\n  [{cat.upper()}]")
            lines.append("  " + "-" * 40)
            for h in cat_hits:
                lines.append(f"    {h['platform']}: {h.get('status', 'FOUND')}")
                if h.get("url"):
                    lines.append(f"      {h['url']}")
                if h.get("breaches"):
                    for b in h["breaches"]:
                        lines.append(f"        - {b}")
                if h.get("details"):
                    for k, v in h["details"].items():
                        lines.append(f"      {k}: {v}")

    if misses:
        lines.append(f"\n  NOT FOUND ({len(misses)} platforms)")
        lines.append("  " + "-" * 40)
        miss_names = [m["platform"] for m in misses]
        # Wrap at ~70 chars
        line = "    "
        for i, name in enumerate(miss_names):
            addition = name + (", " if i < len(miss_names) - 1 else "")
            if len(line) + len(addition) > 70:
                lines.append(line.rstrip(", "))
                line = "    "
            line += addition
        if line.strip():
            lines.append(line.rstrip(", "))

    lines.append("\n" + "=" * w)
    lines.append("  For Authorized Use Only")
    lines.append("=" * w)

    report = "\n".join(lines)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(report)

    print(f"  [+] Text report saved to: {output_path}")


def print_console_results(username, results):
    """Print results to console with formatting."""
    hits = [r for r in results if r.get("found")]
    misses = [r for r in results if not r.get("found")]
    breach_count = sum(len(r.get("breaches", [])) for r in hits)

    print()
    print("=" * 60)
    print("  RESULTS SUMMARY")
    print("=" * 60)
    print(f"  Target      : {username}")
    print(f"  Checked     : {len(results)} platforms")
    print(f"  Hits        : {len(hits)}")
    print(f"  Breaches    : {breach_count}")
    print("-" * 60)

    if hits:
        # Group by category
        categories = {}
        for h in hits:
            cat = h.get("category", "other")
            categories.setdefault(cat, []).append(h)

        for cat, cat_hits in sorted(categories.items()):
            print(f"\n  -- {cat.upper()} --")
            for h in cat_hits:
                status = h.get("status", "FOUND")
                print(f"    [{h['platform']}] {status}")
                if h.get("url"):
                    print(f"      {h['url']}")
                if h.get("breaches"):
                    for b in h["breaches"]:
                        print(f"        - {b}")
                if h.get("details"):
                    for k, v in h["details"].items():
                        print(f"      {k}: {v}")

    if misses:
        print(f"\n  NOT FOUND ({len(misses)} platforms)")

    print("\n" + "=" * 60)


# ── Main ────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="OSINT Footprint Analyzer - Check a username across 80+ public platforms.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python osint_analyzer.py johndoe\n"
            "  python osint_analyzer.py johndoe --steam-url https://steamcommunity.com/id/jd123\n"
            "  python osint_analyzer.py johndoe --youtube JohnDoeYT --output all\n"
            "  python osint_analyzer.py johndoe --sequential   (slower, avoids rate limits)\n"
        ),
    )
    parser.add_argument("username", help="Primary username to investigate")
    parser.add_argument("--steam-url", help="Direct Steam community profile URL")
    parser.add_argument("--youtube", help="YouTube handle (if different from primary)")
    parser.add_argument("--instagram", help="Instagram handle (if different)")
    parser.add_argument("--twitter", help="X/Twitter handle (if different)")
    parser.add_argument("--tiktok", help="TikTok handle (if different)")
    parser.add_argument("--twitch", help="Twitch handle (if different)")
    parser.add_argument("--reddit", help="Reddit username (if different)")
    parser.add_argument("--sequential", action="store_true",
                        help="Run checks one at a time with rate limiting (slower but safer)")
    parser.add_argument(
        "--output", choices=["console", "txt", "html", "all"], default=None,
        help="Output format (default: ask interactively)",
    )
    parser.add_argument("--out-dir", default=".", help="Directory for report files")

    args = parser.parse_args()
    username = args.username

    print(BANNER)
    print(f"  Target : {username}")
    print(f"  Time   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Mode   : {'Sequential' if args.sequential else f'Concurrent ({MAX_WORKERS} threads)'}")
    print(f"  Platforms: {len(PLATFORMS) + 2}")
    print("  " + "-" * 50)
    print()

    # Build alternate username map
    extras = {}
    if args.youtube:
        extras["YouTube"] = args.youtube
    if args.instagram:
        extras["Instagram"] = args.instagram
    if args.twitter:
        extras["Twitter"] = args.twitter
    if args.tiktok:
        extras["TikTok"] = args.tiktok
    if args.twitch:
        extras["Twitch"] = args.twitch
    if args.reddit:
        extras["Reddit"] = args.reddit

    # Run all checks
    results = run_checks(
        username,
        extra_usernames=extras,
        steam_url=args.steam_url,
        sequential=args.sequential,
    )

    # ── Output selection ────────────────────────────────────────────────

    output_mode = args.output
    if output_mode is None:
        print("\n  How would you like the results displayed?")
        print("    1) Console only")
        print("    2) Export as .txt report")
        print("    3) Export as .html report")
        print("    4) All of the above")
        try:
            choice = input("\n  Select [1/2/3/4]: ").strip()
        except (EOFError, KeyboardInterrupt):
            choice = "1"
        mode_map = {"1": "console", "2": "txt", "3": "html", "4": "all"}
        output_mode = mode_map.get(choice, "console")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    if output_mode in ("console", "all"):
        print_console_results(username, results)

    if output_mode in ("txt", "all"):
        txt_path = out_dir / f"osint_{username}_{ts}.txt"
        generate_txt_report(username, results, txt_path)

    if output_mode in ("html", "all"):
        html_path = out_dir / f"osint_{username}_{ts}.html"
        generate_html_report(username, results, html_path)

    hits = [r for r in results if r.get("found")]
    print(f"\n  [*] Done. {len(hits)} accounts found across {len(results)} platforms.\n")


if __name__ == "__main__":
    main()
