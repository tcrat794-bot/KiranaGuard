<p align="center">
  <img src="https://www.buildathon.studio1hq.com/brand-kit/readme-banner.jpg" alt="Buildathon 2026 by Studio1" width="100%" />
</p>

<h1 align="center">KiranaGuard</h1>

<p align="center">Counter credit &amp; supplier memory guard for local kirana and family retail shops.</p>

<p align="center">
  <img src="https://img.shields.io/badge/Buildathon-2026-2f8cff?style=flat-square" alt="Buildathon 2026" />
  <img src="https://img.shields.io/badge/Problem%20statement-PS--06-f26a1b?style=flat-square" alt="Problem statement PS-06" />
  <img src="https://img.shields.io/badge/Memory-Geniffy-17b26a?style=flat-square" alt="Built with Geniffy" />
</p>

<p align="center">
  <a href="#demo">Demo</a> ·
  <a href="#the-problem">Problem</a> ·
  <a href="#how-geniffy-is-used">Geniffy</a> ·
  <a href="#run-it-locally">Run it</a> ·
  <a href="#team">Team</a>
</p>

---

## Demo

| | |
| --- | --- |
| Live link | [https://kirana-guard.vercel.app](https://kirana-guard.vercel.app) |
| Slides (PDF) | [docs/slides.pdf](docs/slides.pdf) |
| Problem statement | PS-06 · Open Innovation ([all statements](https://www.buildathon.studio1hq.com/problem-statements)) |

## The problem

Local *kirana* and family shop owners keep informal credit (*udhaar*) history, customer brand preferences, and supplier delivery quirks in their heads or scattered notebooks. When a family member or helper covers the counter, that institutional memory disappears—leading to blind credit approvals for repeat late payers and repeat reorders from short-weighting vendors.

## What we built

**KiranaGuard** is an adaptive counter-ops guard (not a chatbot) built for local retail shops of all kinds:
1. **Dynamic AI Credit Limit (Udhaar Gatekeeper):** Recalls customer repayment history and preferences from Geniffy and calculates a live, tailored **AI Credit Limit** on screen (with Requested Purchase, Limit Ratio, and Purchase Factor) based on the specific items purchased, shop domain, and payment severity—powered by Gemini AI Brain (`GEMINI_API_KEY`) with Smart Shop AI Rules fallback.
2. **Supplier PO Guard:** Recalls past delivery issues (short-weights, spoilage, shade mismatches, day-of-week quirks) before drafting a purchase order.
3. **Adaptive Shop UI (`shopname_keyword`):** Automatically tailors labels, terminology, and Geniffy memory cues for any shop type (`grocery`, `tailor`, `paint`, `jwellery`, `cafe`, `furniture`, `boutique`, `wholesaler`, `stationery`, `xerox`, or any brand name).
4. **Trilingual Counter Experience (`English`, `বাংলা`, `हिन्दी`):** Full language selection on Sign Up and live header switching across UI labels, credit/supplier decisions, and AI counter tips.
5. **What Do You Remember? (Transparent Memory):** Lets staff inspect Geniffy's synthesized `context()`, **Correct** outdated notes in place, **Delete** individual settled entries, or **Forget Me** to wipe the shop's space.
6. **Multi-Device Auth & Owner Access Control:** Simultaneous sign-in across devices using Gmail or a **unique username**, owner-controlled staff permissions, Terms & Conditions, and server-side SQLite + Excel registry sync.

## How Geniffy is used

| Step | What happens | Code |
| --- | --- | --- |
| Save | Stores real repayment outcomes, customer brand preferences, and supplier delivery logs via `memories.add()` | [src/memory/memory.py](src/memory/memory.py) |
| Return | Another staff member or later session signs into the same shop space (`user_<shop_id>`) via HTTP-only cookie | [src/server/app.py](src/server/app.py) |
| Retrieve | Calls `briefing(cue=...)` before every credit or supplier check, and `context()` + `memories.list()` for inspection | [src/memory/memory.py](src/memory/memory.py) |
| Continue | Dynamically adjusts the customer's AI Credit Limit by purchase & history, surfaces preferences, and warns on risky supplier deliveries (toggle **Smart Memory** ON vs. OFF in the UI to prove it) | [src/server/app.py](src/server/app.py) |

- **Spaces:** One isolated Geniffy space per shop (`client.space(f"user_{shop_id}")`)
- **Data:** Test or consented data only, each shop's memory kept separate, with single-item **Correct** / **Delete** and full **"Forget me"** (`client.forget_space(...)`) support

## Impact

- **Zero handover amnesia:** Any relative or staff member covering the counter gets the owner's full customer and vendor memory in `<100ms` via `briefing()`.
- **Prevents repeat losses:** Dynamically adapts credit limits to each purchase and customer history and flags risky supplier deliveries before money or stock leaves the shop.

## How it works

![Architecture](docs/architecture.png)

The browser UI ([src/app/index.html](src/app/index.html)) sends counter checks and outcome logs to the FastAPI backend ([src/server/app.py](src/server/app.py)). All Geniffy calls live strictly on the server in [src/memory/memory.py](src/memory/memory.py), keeping `GENIFFY_API_KEY` out of the browser and isolating every shop into its own Geniffy space.

## Project structure

```
.
├── README.md            # this file
├── .env.example         # every key the app needs, no values
├── .gitignore           # ignores .env, data/, certs/
├── requirements.txt     # Python dependencies
├── run.py               # multi-device HTTPS launcher (0.0.0.0:8000)
├── docs/
│   ├── slides.pdf       # the Buildathon presentation template, filled in
│   └── architecture.png # diagram of how KiranaGuard + Geniffy work
├── src/
│   ├── memory/          # the only code that talks to Geniffy
│   │   └── memory.py
│   ├── app/             # counter-ops browser UI + static assets
│   │   ├── index.html
│   │   └── static/
│   └── server/          # FastAPI routes, auth, and credit/supplier guard logic
│       ├── app.py
│       └── auth.py
└── tests/
    └── test_memory.py   # offline unit/auth tests + live Geniffy round-trip test
```

## Run it locally

```bash
git clone https://github.com/tcrat794-bot/KiranaGuard.git
cd KiranaGuard
cp .env.example .env    # add your GENIFFY_API_KEY
python -m venv .venv
.venv\Scripts\activate  # on macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python run.py           # starts HTTPS on https://127.0.0.1:8000 and LAN IP
```

Open `https://127.0.0.1:8000` in your browser (or the printed `LAN URL` on your phone/other device). Never commit `.env` — keep `GENIFFY_API_KEY` in server code only.

To run tests:

```bash
pytest -v
```

## Tech stack

| Layer | Choice |
| --- | --- |
| Frontend | HTML, Tailwind CSS (CDN), Vanilla JS ([src/app/index.html](src/app/index.html)) |
| Backend | Python, FastAPI, Uvicorn ([src/server/app.py](src/server/app.py)) |
| Decision logic | Deterministic `<memory>`-aware credit & supplier guardrails |
| Memory | Geniffy ([src/memory/memory.py](src/memory/memory.py)) |

## Team

| Name | Role | GitHub |
| --- | --- | --- |
| Sayan Kundu | Solo Builder · Full-Stack & AI | [@tcrat794-bot](https://github.com/tcrat794-bot) |

## Submission checklist

- [x] The demo shows save, return, retrieve and continue
- [x] Geniffy is used in the core flow, with links to the files above
- [x] The slides (PDF) are linked at [docs/slides.pdf](docs/slides.pdf) *(add your 3-minute video link above once recorded)*
- [x] `.env.example` is included and no keys are committed
- [ ] The developer feedback form is submitted

---

<p align="center">Built at <a href="https://www.buildathon.studio1hq.com">Buildathon 2026</a> by Studio1 · Memory by <a href="https://geniffy.com">Geniffy</a></p>
