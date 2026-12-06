# Anti-Scam Guard

Evidence-first triage for suspicious links promoted on TikTok and URLs found in public threat feeds. It records leads, prioritizes them for review, and prepares Cloudflare abuse-report drafts.

**Human approval is required. Nothing is automatically reported.** A score is a prioritization aid, not proof.

## Add a link you found

```powershell
python anti_scam_guard.py add "https://www.tiktok.com/@creator/video/1234567890" --note "Promotes a suspicious giveaway"
```

If you already know the destination website, include it too:

```powershell
python anti_scam_guard.py add "https://www.tiktok.com/@creator/video/1234567890" --destination "https://example.com" --note "Claims a free cash reward"
```

You can also add a suspicious destination directly. This command records the lead locally; it does **not** open the URL. In this chat, you can also send me the TikTok or website link and I can help investigate it and add the relevant evidence to the project queue.

## Windows setup

```powershell
py -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
python anti_scam_guard.py scan
python anti_scam_guard.py status
python anti_scam_guard.py review
```

In review, `a` creates a report draft, `s` skips, and `q` exits. Drafts are saved in `reports/`; inspect the evidence and submit manually at https://abuse.cloudflare.com/.

## Sources and limits

- OpenPhish public phishing feed and URLhaus recent malware URL feed.
- TikTok links and other leads supplied manually by you.
- The scanner does not open suspicious websites, scrape TikTok pages, log in, bypass CAPTCHAs, or submit abuse reports.
- A TikTok promotion is not proof of a scam. Verify the destination and evidence independently.
- Cloudflare DNS/CDN usage does not prove Cloudflare hosts a site, and reports do not guarantee takedown.

Never enter credentials, connect a wallet, download files, or make payments while checking a suspicious page. Never commit secrets or private evidence to this public repository.
