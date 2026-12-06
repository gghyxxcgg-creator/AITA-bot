#!/usr/bin/env python3
"""Evidence-first scam URL triage. Does not visit leads or submit reports."""
import argparse, csv, datetime as dt, hashlib, json, re
from pathlib import Path
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode
import requests

BASE = Path(__file__).resolve().parent
DATA, REPORTS = BASE / "data", BASE / "reports"
STATE = DATA / "state.json"
FEEDS = {
    "openphish": "https://openphish.com/feed.txt",
    "urlhaus": "https://urlhaus.abuse.ch/downloads/csv_recent/",
}
UA = "AntiScamGuard/1.1 (defensive abuse triage)"
SUSPICIOUS = ("verify-wallet", "connect-wallet", "seed-phrase", "airdrop",
              "claim-reward", "free-gift", "giveaway", "guaranteed-profit",
              "investment", "login", "secure-account", "password-reset",
              "gift-card", "crypto-bonus", "claim-now", "account-suspended")

def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()

def load_state():
    try:
        return json.loads(STATE.read_text(encoding="utf-8"))
    except Exception:
        return {"seen": {}, "reports": {}}

def save_state(state):
    DATA.mkdir(exist_ok=True)
    STATE.write_text(json.dumps(state, indent=2), encoding="utf-8")

def normalize(raw):
    raw = raw.strip().strip("()[]{}<>,.;'\\"")
    p = urlparse(raw if not raw.startswith("//") else "https:" + raw)
    if p.scheme.lower() not in ("http", "https") or not p.hostname or p.username or p.password:
        return None
    try:
        host = p.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        port = p.port
    except (ValueError, UnicodeError):
        return None
    netloc = host + (f":{port}" if port and not (port == 80 and p.scheme == "http") and not (port == 443 and p.scheme == "https") else "")
    query = urlencode([(k,v) for k,v in parse_qsl(p.query, keep_blank_values=True)
                       if not k.lower().startswith(("utm_", "fbclid", "gclid"))])
    return urlunparse((p.scheme.lower(), netloc, p.path or "/", "", query, ""))

def domain(url):
    return (urlparse(url).hostname or "").lower()

def score(url, source, description=""):
    host = domain(url)
    parsed = urlparse(url)
    points, reasons = 0, []
    if source == "urlhaus":
        points += 95; reasons.append("Listed in URLhaus malware URL feed")
    elif source == "openphish":
        points += 95; reasons.append("Listed in OpenPhish phishing feed")
    if parsed.scheme == "http":
        points += 5; reasons.append("Uses unencrypted HTTP")
    if len(host) > 35:
        points += 5; reasons.append("Unusually long hostname")
    if host.count("-") >= 3:
        points += 5; reasons.append("Hostname contains several hyphens")
    hits = [term for term in SUSPICIOUS if term in (host + parsed.path + description).lower()]
    if hits:
        points += min(20, 5 * len(hits)); reasons.append("Suspicious wording: " + ", ".join(hits))
    if source.startswith("user_submitted"):
        reasons.append("User-submitted lead; source alone is not proof")
    return min(points, 100), reasons

def record(state, raw, source, source_url="", note="", extra=None):
    url = normalize(raw)
    if not url:
        raise ValueError(f"Invalid http(s) URL: {raw}")
    points, reasons = score(url, source)
    old = state["seen"].get(url, {})
    metadata = dict(old.get("metadata", {}))
    metadata.update({"raw": raw, "source": source, "source_url": source_url,
                     "user_note": note, "submitted_at": now()})
    if extra:
        metadata.update(extra)
    state["seen"][url] = {
        "id": hashlib.sha256(url.encode()).hexdigest()[:12], "url": url,
        "domain": domain(url), "source": source, "source_url": source_url,
        "score": max(points, old.get("score", 0)), "reasons": list(dict.fromkeys(old.get("reasons", []) + reasons)),
        "collected_at": now(), "metadata": metadata, "status": "needs_review"
    }

def add_link(url, destination=None, note=""):
    state = load_state()
    is_tiktok = "tiktok.com" in domain(normalize(url) or "")
    source = "user_submitted_tiktok" if is_tiktok else "user_submitted_url"
    record(state, url, source, source_url=url if is_tiktok else "", note=note)
    if destination:
        record(state, destination, "user_supplied_destination", source_url=url, note=note)
    save_state(state)
    print("Lead added to investigation queue. No URL was opened and no report was submitted.")
    print("Next: python anti_scam_guard.py review")

def read_manual():
    items = []
    for filename in ("tiktok_links.txt", "extra_urls.txt", "submitted_links.txt"):
        path = DATA / filename
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                is_tt = "tiktok.com" in line.lower()
                items.append((line, "user_submitted_tiktok" if is_tt else "user_submitted_url",
                              line if is_tt else ""))
    return items

def scan():
    state, errors, found = load_state(), [], read_manual()
    for source, url in FEEDS.items():
        try:
            response = requests.get(url, timeout=20, headers={"User-Agent": UA})
            response.raise_for_status()
            if source == "openphish":
                found.extend((line.strip(), source, "") for line in response.text.splitlines()
                             if line.strip().startswith(("http://", "https://")))
            else:
                for row in csv.reader(response.text.splitlines()):
                    if len(row) >= 3 and row[2].startswith(("http://", "https://")) and not row[0].startswith("#"):
                        found.append((row[2], source, ""))
        except Exception as exc:
            errors.append(f"{source}: {type(exc).__name__}: {exc}")
    before = len(state["seen"])
    for url, source, source_url in found:
        try:
            record(state, url, source, source_url=source_url)
        except ValueError:
            pass
    state["last_scan"], state["last_errors"] = now(), errors
    save_state(state)
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "latest_scan.json").write_text(json.dumps({
        "scanned_at": state["last_scan"], "source_records": len(found),
        "new_urls": len(state["seen"]) - before, "feed_errors": errors,
        "candidates": sorted(state["seen"].values(), key=lambda x: x["score"], reverse=True)
    }, indent=2), encoding="utf-8")
    print(f"Processed {len(found)} source records; {len(state['seen']) - before} new URLs.")
    for error in errors:
        print("Source error:", error)

def make_report(item):
    REPORTS.mkdir(exist_ok=True)
    host = item["domain"]
    safe = re.sub(r"[^a-zA-Z0-9.-]", "_", host)
    payload = {
        "created_at": now(), "reporting_status": "DRAFT ONLY — NOT SUBMITTED",
        "abuse_type": "Suspected phishing or malware (select only the verified category)",
        "domain": host, "url": item["url"], "source": item["source"],
        "source_url": item.get("source_url", ""), "score": item["score"],
        "reasons": item["reasons"], "metadata": item.get("metadata", {}),
        "reviewer_confirmation": "Independently verify the page and evidence before submission."
    }
    stem = f"cloudflare_draft_{safe}_{item['id']}"
    (REPORTS / (stem + ".json")).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    (REPORTS / (stem + ".md")).write_text(
        f"# Cloudflare abuse report — DRAFT ONLY\n\n**Not submitted. Human verification required.**\n\n"
        f"- Domain: `{host}`\n- Exact URL: {item['url']}\n- Discovery source: {item['source']}\n"
        f"- TikTok/source link: {item.get('source_url') or 'Not available'}\n"
        f"- Internal score: {item['score']}/100 (not proof)\n- Indicators: {'; '.join(item['reasons'])}\n\n"
        "## Suggested description\n\n"
        f"I am reporting {item['url']} for suspected abuse. It was identified via {item['source']}. "
        f"Recorded indicators: {'; '.join(item['reasons'])}. Please independently review the supplied evidence "
        "and determine whether it violates your policies. This automated score is not a finding of wrongdoing.\n\n"
        "## Before submitting\n\n1. Verify the exact page in an isolated, updated browser. Do not enter credentials, "
        "connect a wallet, download files, or pay.\n2. Capture evidence yourself.\n"
        "3. Confirm Cloudflare is the appropriate abuse contact; DNS/CDN use does not prove it hosts the content.\n"
        "4. Submit only when evidence supports the category.\n\n"
        "Cloudflare abuse form: https://abuse.cloudflare.com/\n", encoding="utf-8")
    print("Draft created:", REPORTS / (stem + ".md"))

def review():
    state = load_state()
    queue = sorted((x for x in state["seen"].values() if x.get("status") == "needs_review"),
                   key=lambda x: x["score"], reverse=True)
    for item in queue:
        print(f"\n{item['id']} | score {item['score']}/100 | {item['source']}\n{item['url']}")
        print("Source link:", item.get("source_url") or "(none)")
        print("Indicators:", "; ".join(item["reasons"]))
        choice = input("[a] create report draft / [s] skip / [q] quit: ").strip().lower()
        if choice == "q":
            break
        if choice == "a":
            make_report(item); item["status"] = "draft_ready"
        elif choice == "s":
            item["status"] = "skipped"
        state["seen"][item["url"]] = item
        save_state(state)
    if not queue:
        print("No leads waiting. Add a link or run a feed scan.")

def status():
    state = load_state()
    counts = {}
    for item in state["seen"].values():
        key = item.get("status", "unknown"); counts[key] = counts.get(key, 0) + 1
    print(json.dumps({"last_scan": state.get("last_scan"), "counts": counts,
                      "last_errors": state.get("last_errors", [])}, indent=2))

def main():
    parser = argparse.ArgumentParser(description="Evidence-first URL triage; reporting is always manual.")
    parser.add_argument("command", choices=("scan", "review", "status", "add"))
    parser.add_argument("url", nargs="?", help="TikTok post/profile or suspicious destination URL")
    parser.add_argument("--destination", help="Website promoted by the TikTok link")
    parser.add_argument("--note", default="", help="Context or evidence notes")
    args = parser.parse_args()
    if args.command == "add":
        if not args.url:
            parser.error("add requires a URL")
        add_link(args.url, args.destination, args.note)
    else:
        {"scan": scan, "review": review, "status": status}[args.command]()

if __name__ == "__main__":
    main()
