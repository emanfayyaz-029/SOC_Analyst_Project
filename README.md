# 🛡️ AI-Powered SOC Analyst Tool (Gemini Edition)

A Streamlit app that triages security logs with the **Google Gemini API**, protects sensitive
data with reversible masking, enriches findings with threat intelligence, sends alerts,
stores every investigation in SQLite, records analyst feedback, tracks token cost, and
supports Admin / Junior Analyst logins - all in a modern, web-based dashboard.

All your original features are preserved: single-log analysis, batch analysis (TXT / labeled
CSV), confusion matrix + metrics, and Markdown / HTML / PDF reports.

## What's in this folder

| File | Purpose |
|---|---|
| `SOC_app.py` | The complete application (single file, as the assignment requires) |
| `requirements.txt` | Python packages needed to run the app |
| `requirements-dev.txt` | Adds `pytest` for the automated tests |
| `.streamlit/config.toml` | Light theme and colours for the redesigned UI (keep this folder next to `SOC_app.py`) |
| `.env.example` | Template for your secrets – copy to `.env` |
| `sample_logs/` | `sample_labeled_logs.csv` (14 labeled logs) and `sample_logs.txt` for testing |
| `tests/test_soc_app.py` | 78 automated tests (no API keys needed) |
| `Assignment_Report.docx` | The one-page report to submit |
| `soc_history.db` | *Created automatically on first run* – your saved investigations |

---

## 0. The interface at a glance

The app is a **web app**: you start it from a terminal and it opens in your browser
(`http://localhost:8501`).

* **Login page** - split-screen brand panel and sign-in card (authentication unchanged).
* **Sidebar** - your name and role badge, **navigation** (Dashboard, Single Log Analysis,
  Batch Analysis, Evaluation & Report, History) and collapsible **Settings** (model & API,
  privacy & masking, alerts, threat intelligence, your permissions).
* **KPI cards** on every page: Total Investigations, **Total Analyst Corrections**, tokens and
  estimated cost (this session and all time).
* **Dashboard** - findings charts, API usage & cost, recent investigations and system status.

## 1. Install and run (Windows PowerShell)

Requires **Python 3.10 or newer** (check with `py --version`; install from python.org and tick
"Add python.exe to PATH" if missing).

In **VS Code**: *File → Open Folder…* → choose the extracted `SOC_Analyst_Project` folder, then
*Terminal → New Terminal* (it opens in the project folder). Or open PowerShell yourself.
Run these commands one at a time:

```powershell
# 1) Go to the project folder (change the path to where you extracted the ZIP)
cd C:\Users\YourName\Downloads\SOC_Analyst_Project

# 2) Create and activate a virtual environment
py -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3) Install the packages
python -m pip install --upgrade pip
pip install -r requirements.txt

# 4) Create your private settings file from the template, then edit it
Copy-Item .env.example .env
notepad .env

# 5) Start the app (it opens in your browser at http://localhost:8501)
streamlit run SOC_app.py
```

**If step 2 says "running scripts is disabled on this system":**

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

(This only affects the current PowerShell window.)

**Next time**, you only need:

```powershell
cd C:\Users\YourName\Downloads\SOC_Analyst_Project
.\.venv\Scripts\Activate.ps1
streamlit run SOC_app.py
```

Stop the app with `Ctrl + C` in PowerShell.

---

## 2. Gemini API setup (required)

1. Go to **https://aistudio.google.com/apikey** and sign in with a Google account.
2. Click **Create API key** and copy it.
3. In your `.env` file set:
   ```
   GEMINI_API_KEY=paste_your_key_here
   ```
4. Save the file and (re)start the app. The sidebar shows **"Gemini API key loaded ✅"**.

Notes:
* The key lives **only** in `.env` (which is git-ignored). It is never written in the code.
* Free-tier keys have low per-minute request limits. The app automatically waits and retries
  on "429 rate limit" errors; if a big batch is slow, raise the sidebar slider
  **"Pause between batch calls"** (e.g. 6 seconds).
* Default model is **`gemini-3.8-flash`**. Change it in the sidebar (*Settings → Model & API*) or
  with `GEMINI_MODEL` in `.env`.
  If Google retires a model name, pick another one in the sidebar. For a model not in the
  built-in price table, set `GEMINI_INPUT_PRICE_PER_M` / `GEMINI_OUTPUT_PRICE_PER_M`.

### Optional services (each feature works without them, it just reports "not configured")

| Feature | `.env` setting | Where to get it |
|---|---|---|
| Threat intel – AbuseIPDB | `ABUSEIPDB_API_KEY` | https://www.abuseipdb.com/account/api (free) |
| Threat intel – VirusTotal | `VIRUSTOTAL_API_KEY` | https://www.virustotal.com/gui/my-apikey (free) |
| Alerts – Discord | `DISCORD_WEBHOOK_URL` | Server Settings → Integrations → Webhooks → New Webhook → Copy URL |
| Alerts – Slack | `SLACK_WEBHOOK_URL` | https://api.slack.com/messaging/webhooks |
| Alerts – E-mail | `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `ALERT_EMAIL_TO` (and optional `ALERT_EMAIL_FROM`) | Gmail: `smtp.gmail.com`, port `587`, and a Google **App Password** (needs 2-Step Verification) |

---

## 3. Demo logins (Bonus: Role-Based Access Control)

| Username | Password | Role |
|---|---|---|
| `admin` | `Admin@12345` | **Admin** |
| `analyst` | `Analyst@12345` | **Junior Analyst** |

These are demo accounts created the first time `soc_history.db` is made. You can choose other
passwords **before first run** with `DEMO_ADMIN_PASSWORD` / `DEMO_ANALYST_PASSWORD` in `.env`.
Passwords are stored as salted PBKDF2-SHA256 hashes, and 5 wrong attempts lock the login for
60 seconds. To reset everything, stop the app and delete `soc_history.db`.

| Permission | Admin | Junior Analyst |
|---|:--:|:--:|
| View dashboard & investigation results | ✅ | ✅ |
| Analyze logs, view History | ✅ | ✅ |
| Mark false positives | ✅ | ✅ |
| Download CSV / Markdown / HTML reports | ✅ | ✅ |
| **Download PDF reports** | ✅ | ⛔ |
| **Delete investigation history** | ✅ | ⛔ |

Restrictions are enforced **in the code that performs the action** (not only by hiding buttons),
so a Junior Analyst cannot build a PDF or delete rows even if a button were exposed.

---

## 4. How each assignment feature works

| # | Feature | Where to see it |
|---|---|---|
| 1 | **Data masking (mandatory)** – usernames, IPs and e-mails become `USER_01`, `IP_01`, `EMAIL_01` before the log goes to Gemini; the answer is restored before display | Open **"🔒 Privacy check"** under any result: it shows exactly what Gemini received and the local mapping. Sidebar → *Extra values to always mask* adds custom terms |
| 2 | **Real-time alerts** – High/Critical findings go to Discord / Slack / e-mail | Sidebar → **Alert on High / Critical findings** toggle, channel picker, **Send test alert** button |
| 3 | **Threat intelligence** – attacker IPs (public only) from the original log are checked in AbuseIPDB or VirusTotal | Shown under each attack result with the **Abuse Confidence Score**; sidebar → *Threat intelligence* |
| 4 | **SQLite history** – every analysis is saved to `soc_history.db` | **🗂️ History** page (search, filter, paging, CSV export). Data survives restarts |
| 5 | **False-positive feedback** – **🚩 Mark as False Positive** beside each log | Single result, every batch row, and History. Dashboard shows **Total Analyst Corrections** |
| 6 | **Cost & token tracker** – tokens from Gemini's `usage_metadata` (thinking tokens count as output), cost from the model's price per 1M tokens | KPI cards (session + all-time), Dashboard *API usage & cost* card, per-result caption, per-batch totals, and the report |
| ★ | **RBAC login** | Login screen, sidebar "My permissions" |

**How cost is estimated (Feature 6):**
* `cost = input_tokens / 1,000,000 x input price + output_tokens / 1,000,000 x output price`.
* Built-in prices (USD per 1M tokens): `gemini-3.8-flash` **$0.75 in / $3.75 out** (introductory,
  through 31 Dec 2026; the app switches automatically to **$1.50 / $7.50 from 1 Jan 2027**),
  `gemini-2.5-flash-lite` $0.10 / $0.40, `gemini-2.5-flash` $0.30 / $2.50, `gemini-2.5-pro` $1.25 / $10.
  These come from public price pages; confirm at https://ai.google.dev/gemini-api/docs/pricing.
* If a model has **no known price** the app shows **`n/a`** (never a misleading `$0`) until you set
  `GEMINI_INPUT_PRICE_PER_M` / `GEMINI_OUTPUT_PRICE_PER_M` in `.env`. Older history rows that were
  saved with `$0` are re-priced in the all-time total once the price is known.

**Privacy notes (read before the demo):**
* Masking is always on. Masking is pattern-based; unusual log formats may need the
  *Extra values to always mask* box.
* Because the AI sees `IP_01` rather than a real address it cannot judge geography or whether
  an address is internal. That is the privacy trade-off; threat intel compensates using the real
  IP locally.
* Threat-intel lookups send **only public IPs** of logs the AI flagged as attacks to the provider
  you selected. Private addresses (10.x, 192.168.x, …) are never sent.
* Alerts contain real values by default (they go to your own channel). Tick
  *Mask usernames/IPs inside alerts* to keep them out of chat tools.
* Cost figures are **estimates at paid list prices**; a free-tier key is not actually billed.

---

## 5. Testing instructions

### A. Automated tests (no API keys, no internet needed)

```powershell
pip install -r requirements-dev.txt
python -m pytest -q
```

Expected: `78 passed`. The tests mock Gemini, AbuseIPDB, VirusTotal, Discord, Slack and SMTP and
also drive the real Streamlit UI headlessly (login, navigation, analysis, false positives, RBAC,
history, cost display).

### B. Manual checklist (needs your Gemini key; others optional)

1. **Login** as `analyst` / `Analyst@12345`. Confirm you see the 5 sidebar pages and the KPI cards.
2. **Feature 1 + 6 + 4:** *Single Log Analysis* page → **Analyze Log** (sample is pre-filled). Confirm:
   the result shows `admin` and `185.73.21.44` (restored); the caption shows tokens and cost;
   *🔒 Privacy check* shows `USER_01` / `IP_01`; *Total Investigations* became 1 and the cost is a real number (not `n/a` / `$0`).
3. **Feature 5:** click **🚩 Mark as False Positive** → *Total Analyst Corrections* becomes 1;
   **↩ Undo** returns it to 0.
4. **Batch:** *Batch Analysis* page → upload `sample_logs/sample_labeled_logs.csv` → **Analyze Batch**.
   Check batch tokens/cost, a 🚩 button beside each log, then open the *Evaluation & Report* page for the
   confusion matrix. As Junior you will see **"PDF reports are restricted to the Admin role"**.
5. **RBAC:** the *History* page as Junior has no "Danger zone". Log out, log in as `admin` / `Admin@12345`:
   the PDF button appears in the report tab and the Danger zone is available.
6. **Persistence:** stop the app (`Ctrl+C`), start it again, log in → History still lists everything.
7. **Feature 2 (needs a webhook):** add `DISCORD_WEBHOOK_URL` to `.env`, restart, turn on the
   sidebar toggle, click **Send test alert**, then analyze the sample log (High/Critical) and check
   your channel. Turn the toggle off and confirm nothing is sent.
8. **Feature 3 (needs a key):** add `ABUSEIPDB_API_KEY`, restart, analyze the sample log, and look
   for the **Abuse Confidence Score** panel.

> **Honest scope note:** the automated tests verify all logic with mocks. Live calls to Gemini,
> AbuseIPDB, VirusTotal, Discord, Slack and SMTP need *your* keys and were not exercised
> against the real services in development – use checklist items 2, 7 and 8 to confirm them.

---

## 6. Troubleshooting

| Symptom | Fix |
|---|---|
| `GEMINI_API_KEY not found` banner | Make sure `.env` (not `.env.example`) exists next to `SOC_app.py` and contains your key; restart |
| Error `429` / `RESOURCE_EXHAUSTED` | Free-tier rate limit. Wait, increase "Pause between batch calls", or use `gemini-2.5-flash-lite` |
| Error `404` / "model not found" | Google retired that model name – choose another in *Settings → Model & API* or set `GEMINI_MODEL` |
| Cost shows `n/a` | The selected model has no built-in price – set `GEMINI_INPUT_PRICE_PER_M` and `GEMINI_OUTPUT_PRICE_PER_M` in `.env` |
| UI looks unstyled / dark | Run `streamlit run SOC_app.py` from inside the project folder so `.streamlit/config.toml` is found |
| `streamlit` not recognized | Activate the venv: `.\.venv\Scripts\Activate.ps1` |
| Forgot password / want clean slate | Stop the app and delete `soc_history.db` |
| Alerts say `FAILED` | Check the webhook URL (must start with `https://`) or SMTP settings; use **Send test alert** |

*Human-in-the-loop is recommended: AI findings are advisory and must be validated by an analyst.*
