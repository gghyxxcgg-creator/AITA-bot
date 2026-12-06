#!/usr/bin/env python3
"""Autonomous, evidence-first scam URL triage. Never visits leads or submits abuse reports."""
import argparse
import datetime as dt
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import requests

BASE = Path(__file__).resolve().parent
DATA, REPORTS = BASE / "data", BASE / "reports"
STATE = DATA / "state.json"
FEEDS = {
    "openphish": "https://openphish.com/feed.txt",
}
URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
UA = "AntiScamGuard/2.0 (defensive abuse triage)"
SUSPICIOUS = (
    "verify-wallet", "connect-wallet", "seed-phrase", "airdrop",
    "claim-reward", "free-gift", "giveaway", "guaranteed-profit",
    "investment", "login", "secure-account", "password-reset",
    "gift-card", "crypto-bonus", "claim-now", "account-suspended",
    "cashapp", "cash-app", "free-money", "christmas-quiz",
)


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def load_state():
    try:
        state = json.loads(STATE.read_text(encoding="utf-8"))
        state.setdefault("seen", {})
        state.setdefault("reports", {})
        return state
    except (OSError, json.JSONDecodeError):
        return {"seen": {}, "reports": {}}


def save_state(state):
    DATA.mkdir(exist_ok=True)
    STATE.write_text(json.dumps(state, indent=2), encoding="utf-8")


def normalize(raw):
    raw = raw.strip().strip("()[]{}<>,.;'\\\"")
    parsed = urlparse(raw if not raw.startswith("//") else "https:" + raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        return None
    try:
        host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        port = parsed.port
    except (ValueError, UnicodeError):
        return None
    netloc = host + (f":{port}" if port and not (port == 80 and parsed.scheme == "http") and not (port == 443 and parsed.scheme == "https") else "")
    query = urlencode([
        (key, value) for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        if not key.lower().startswith(("utm_", "fbclid", "gclid"))
    ])
    return urlunparse((parsed.scheme.lower(), netloc, parsed.path or "/", "", query, ""))


def domain(url):
    return (urlparse(url).hostname or "").lower()


def score(url, source, description=""):
    host, parsed = domain(url), urlparse(url)
    points, reasons = 0, []
    if source == "urlhaus":
        points += 95
        reasons.append("Exact URL listed in URLhaus recent malware feed")
    elif source == "openphish":
        points += 95
        reasons.append("Exact URL listed in OpenPhish phishing feed")
    if parsed.scheme == "http":
        points += 5
        reasons.append("Uses unencrypted HTTP")
    if len(host) > 35:
        points += 5
        reasons.append("Unusually long hostname")
    if host.count("-") >= 3:
        points += 5
        reasons.append("Hostname contains several hyphens")
    hits = [term for term in SUSPICIOUS if term in (host + parsed.path + description).lower()]
    if hits:
        points += min(20, 5 * len(hits))
        reasons.append("Suspicious wording: " + ", ".join(hits))
    if source.startswith("user_submitted"):
        reasons.append("User-submitted lead; source alone is not proof")
    return min(points, 100), reasons


def record(state, raw, source, source_url="", note="", extra=None):
    url = normalize(raw)
    if not url:
        raise ValueError(f"Invalid http(s) URL: {raw}")
    points, reasons = score(url, source, note)
    old = state["seen"].get(url, {})
    metadata = dict(old.get("metadata", {}))
    metadata.update({
        "raw": raw, "source": source, "source_url": source_url,
        "user_note": note, "submitted_at": now(),
    })
    if extra:
        metadata.update(extra)
    state["seen"][url] = {
        "id": hashlib.sha256(url.encode()).hexdigest()[:12],
        "url": url, "domain": domain(url), "source": source,
        "source_url": source_url, "score": max(points, old.get("score", 0)),
        "reasons": list(dict.fromkeys(old.get("reasons", []) + reasons)),
        "collected_at": now(), "metadata": metadata,
        "status": old.get("status", "needs_review"),
    }


def add_link(url, destination=None, note=""):
    state = load_state()
    is_tiktok = "tiktok.com" in domain(normalize(url) or "")
    source = "user_submitted_tiktok" if is_tiktok else "user_submitted_url"
    record(state, url, source, source_url=url if is_tiktok else "", note=note)
    if destination:
        record(state, destination, "user_supplied_destination", source_url=url, note=note)
    save_state(state)
    print("Lead saved. The autonomous scheduled scan will check it against public threat feeds.")
    print("No suspicious page was opened and no abuse report was submitted.")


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


def make_report(item, automatic=False):
    REPORTS.mkdir(exist_ok=True)
    host = item["domain"]
    safe = re.sub(r"[^a-zA-Z0-9.-]", "_", host)
    feed_confirmed = item["source"] in ("openphish", "urlhaus")
    payload = {
        "created_at": now(),
        "reporting_status": "DRAFT ONLY — NOT SUBMITTED",
        "automation": "Automatically generated from an exact public threat-feed match" if automatic else "Manually requested draft",
        "abuse_type": "Phishing (OpenPhish listing)" if item["source"] == "openphish" else (
            "Malware (URLhaus listing)" if item["source"] == "urlhaus" else "Unverified suspected abuse"),
        "domain": host, "url": item["url"], "source": item["source"],
        "source_url": item.get("source_url", ""), "score": item["score"],
        "reasons": item["reasons"], "metadata": item.get("metadata", {}),
        "evidence_level": "Public threat-feed match" if feed_confirmed else "Unverified lead",
        "reviewer_confirmation": "Check exact URL, evidence, and correct abuse recipient before external submission.",
    }
    stem = f"abuse_draft_{safe}_{item['id']}"
    (REPORTS / (stem + ".json")).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    (REPORTS / (stem + ".md")).write_text(
        f"# Abuse report — DRAFT ONLY\\n\\n**Not submitted. This file is an evidence summary, not a finding by this project.**\\n\\n"
        f"- Domain: `{host}`\\n- Exact URL: {item['url']}\\n- Discovery source: {item['source']}\\n"
        f"- Internal priority score: {item['score']}/100 (not proof)\\n"
        f"- Evidence: {'; '.join(item['reasons'])}\\n\\n"
        "## Suggested description\\n\\n"
        f"The exact URL above was identified in the {item['source']} public threat feed. "
        "Please independently review the URL and determine whether it violates your abuse policies. "
        "This project does not claim to have verified page contents or observed victim impact.\\n\\n"
        "## Submission safeguards\\n\\n"
        "- Confirm the exact URL and the feed listing are still current.\\n"
        "- Send the report to the provider that actually hosts or controls the content.\\n"
        "- Do not infer hosting responsibility from DNS or CDN use alone.\\n"
        "- Do not describe credentials, payments, malware execution, or victim losses unless separately evidenced.\\n\\n"
        "Identify the actual content host or responsible platform before choosing a reporting channel.\\n",
        encoding="utf-8",
    )
    return str(REPORTS / (stem + ".md"))


def scan():
    state, errors, found = load_state(), [], read_manual()
    try:
        response = requests.get(FEEDS["openphish"], timeout=25, headers={"User-Agent": UA})
        response.raise_for_status()
        found.extend((line.strip(), "openphish", "") for line in response.text.splitlines()
                     if line.strip().startswith(("http://", "https://")))
    except requests.RequestException as exc:
        errors.append(f"openphish: {type(exc).__name__}: {exc}")

    import os
    auth_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if auth_key:
        try:
            response = requests.get(
                URLHAUS_API, timeout=25,
                headers={"User-Agent": UA, "Auth-Key": auth_key},
            )
            response.raise_for_status()
            payload = response.json()
            if payload.get("query_status") == "ok":
                found.extend((entry.get("url", ""), "urlhaus", "")
                             for entry in payload.get("urls", []) if entry.get("url"))
            elif payload.get("query_status") != "no_results":
                errors.append(f"urlhaus: API status {payload.get('query_status', 'unknown')}")
        except (requests.RequestException, ValueError) as exc:
            errors.append(f"urlhaus: {type(exc).__name__}: {exc}")
    else:
        errors.append("urlhaus: skipped; configure the URLHAUS_AUTH_KEY repository secret")

    before = len(state["seen"])
    matched, by_domain = 0, {}
    for url, source, source_url in found:
        try:
            record(state, url, source, source_url=source_url)
            item = state["seen"][normalize(url)]
            if source in ("openphish", "urlhaus"):
                matched += 1
                item["status"] = "feed_confirmed"
                by_domain.setdefault(item["domain"], []).append({
                    "url": item["url"], "source": source, "id": item["id"],
                    "reasons": item["reasons"],
                })
        except (ValueError, TypeError):
            continue

    state["last_scan"] = now()
    state["last_errors"] = errors
    state["last_feed_records"] = len(found)
    state["last_feed_matches"] = matched
    state["last_auto_drafts"] = 0
    save_state(state)

    REPORTS.mkdir(exist_ok=True)
    digest = {
        "created_at": state["last_scan"],
        "notice": "Threat-feed intelligence digest; not an abuse complaint and not proof of current page behavior.",
        "matched_urls": matched,
        "domains": [{"domain": host, "matches": matches} for host, matches in sorted(by_domain.items())],
    }
    (REPORTS / "feed_match_digest.json").write_text(json.dumps(digest, indent=2), encoding="utf-8")
    summary = {
        "scanned_at": state["last_scan"],
        "source_records": len(found),
        "new_urls": len(state["seen"]) - before,
        "feed_matches": matched,
        "matched_domains": len(by_domain),
        "new_report_drafts": 0,
        "feed_errors": errors,
        "candidates": sorted(state["seen"].values(), key=lambda x: x["score"], reverse=True),
    }
    (REPORTS / "latest_scan.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Processed {len(found)} records; {len(state['seen']) - before} new URLs.")
    print(f"Exact threat-feed matches: {matched} across {len(by_domain)} domains.")
    print("No individual abuse reports were generated automatically.")
    for error in errors:
        print("Source notice:", error)

def review():
    state = load_state()
    queue = sorted((x for x in state["seen"].values() if x.get("status") == "needs_review"),
                   key=lambda x: x["score"], reverse=True)
    for item in queue:
        print(f"\\n{item['id']} | score {item['score']}/100 | {item['source']}\\n{item['url']}")
        print("Indicators:", "; ".join(item["reasons"]))
        choice = input("[a] create draft / [s] skip / [q] quit: ").strip().lower()
        if choice == "q":
            break
        if choice == "a":
            make_report(item)
            item["status"] = "draft_ready"
        elif choice == "s":
            item["status"] = "skipped"
        state["seen"][item["url"]] = item
        save_state(state)
    if not queue:
        print("No unverified leads waiting. Scheduled scans run automatically in GitHub Actions.")


def status():
    state = load_state()
    counts = {}
    for item in state["seen"].values():
        key = item.get("status", "unknown")
        counts[key] = counts.get(key, 0) + 1
    print(json.dumps({
        "last_scan": state.get("last_scan"),
        "last_feed_matches": state.get("last_feed_matches", 0),
        "last_auto_drafts": state.get("last_auto_drafts", 0),
        "counts": counts, "last_errors": state.get("last_errors", []),
    }, indent=2))


def main():
    parser = argparse.ArgumentParser(description="Autonomous threat-feed triage; external reporting is not automated.")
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
