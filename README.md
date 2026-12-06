# Anti-Scam Guard

Evidence-first triage for suspicious URLs found in public threat feeds and TikTok links you supply. It scores leads, stores a local review queue, and creates Cloudflare abuse-report drafts.

**Human approval is required. Nothing is automatically reported.** A score is a prioritization aid, not proof. TikTok automated discovery requires approved Research API access; otherwise paste links into `data/tiktok_links.txt`.

## Quick start (Windows)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python anti_scam_guard.py scan
python anti_scam_guard.py status
python anti_scam_guard.py review
```

In review, `a` creates a report draft, `s` skips, and `q` exits. Drafts are saved in `reports/`; inspect the evidence and submit manually at https://abuse.cloudflare.com/.

## Sources and limits

- OpenPhish public feed and URLhaus recent CSV feed.
- TikTok links manually supplied by you. The optional Research API works only with TikTok-approved research access.
- The scanner does not open suspicious websites, scrape TikTok pages, log in, bypass CAPTCHAs, or submit abuse reports.
- Cloudflare DNS/CDN usage does not prove Cloudflare hosts a site, and reports do not guarantee takedown.

See `.env.example` for optional configuration. Never commit `.env` or API secrets.
