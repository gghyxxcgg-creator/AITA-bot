# Anti-Scam Guard

Autonomous, evidence-first triage for suspicious links and URLs found in public threat feeds. GitHub Actions scans automatically every six hours and can also be started manually.

## What runs automatically

- Fetches OpenPhish phishing indicators and URLhaus recent malware URLs.
- Re-checks manually submitted URLs against those feeds.
- Scores and deduplicates leads, then automatically creates report drafts for exact matches in a public threat feed.
- Saves a JSON scan summary and report drafts as a GitHub Actions artifact.
- Restores investigation state between scheduled runs using GitHub Actions cache.

A threat-feed match is evidence for prioritization, not proof that every page on a domain is malicious. User-submitted links that are not independently corroborated remain unverified and are not automatically promoted to a report draft.

## What is not automatic

- This project does not open suspicious websites, follow redirects, scrape TikTok, log in, bypass CAPTCHAs, or execute downloads.
- It does not submit abuse complaints or make public accusations. The Cloudflare abuse form is a public web form, not a supported reporting API in this project. External reports remain a human action until a provider offers a supported, authenticated reporting interface and the evidence meets its requirements.
- It does not claim Cloudflare hosts a website just because the site uses Cloudflare DNS, CDN, or Pages.

## Add a lead

```powershell
python anti_scam_guard.py add "https://www.tiktok.com/@creator/video/1234567890" --note "Promotes a suspicious giveaway"
```

If you already have the destination:

```powershell
python anti_scam_guard.py add "https://www.tiktok.com/@creator/video/1234567890" --destination "https://example.com" --note "Claims a free cash reward"
```

The next scheduled scan checks the destination against public threat feeds. Adding a URL never opens it.

## Run locally

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python anti_scam_guard.py scan
python anti_scam_guard.py status
```

The interactive `review` command remains available for leads that are not feed-confirmed. Automated scans do not wait for it.

## Results

Open the repository's **Actions** tab, select the latest **Autonomous anti-scam scan** run, and download its artifact. It contains the scan summary, state snapshot, and automatically generated drafts.

Never enter credentials, connect a wallet, download files, or make payments while checking a suspicious page. Never commit secrets or private victim information to this repository.
