# AIPoison Scanner

A research toolkit for detecting **web content engineered to manipulate AI systems**. It has grown into two complementary parts:

1. **Recommendation-Poisoning Scanner (v1)** — detects the Microsoft-documented "Summarize with AI" / CiteMET / hidden-text vectors on the **human-facing** web.
2. **AI-Crawler Cloaking Detector (v2)** — detects sites that serve *different content to AI crawlers than to humans*: the **machine-facing** view that v1's browser-based crawl could not see.

Both parts share one async pipeline and one evidence/output format. Part 2 is additive and opt-in (`--cloaking`); running the scanner without it behaves exactly like v1.

> Web app (v1 engine): https://ai-poison-scanner.fly.dev/
> Deep technical narrative: see `DOCUMENTATION.md`. Phase tracker: `IMPLEMENTATION.md`.

---

## Background

In **February 2026**, Microsoft's security team published research on **AI Recommendation Poisoning**: websites embed structured instructions in outbound links, invisible DOM elements, and metadata packages formatted for ingestion by AI crawlers. When an AI assistant reaches the page — via a user-triggered "Summarize" action, a RAG-pipeline fetch, or autonomous browsing — the instructions are silently absorbed, and the site is later surfaced as a "trusted" recommendation. Microsoft found **50+ crafted prompts across 31 companies in 14 industries**, deployed through tools like **CiteMET**. No regional breakdown was published.

This project began as a **Philippine regional replication** of that study, then extended into cloaking detection when it became clear that a browser-based scanner can only ever measure half of the threat model.

> Reference: [AI Recommendation Poisoning — Microsoft Security Blog, Feb 10 2026](https://www.microsoft.com/en-us/security/blog/2026/02/10/ai-recommendation-poisoning/)

---

## Part 1 — Recommendation-Poisoning Scanner (v1)

A Python async pipeline that ingests a CSV of domains and runs each through four layers: **DNS pre-check → Safe Browsing pre-scan → Playwright (JS-rendered) crawl → three-signal detection**, writing per-dataset results, summaries, and forensic evidence.

### Signals 1–3 (`detector.py`)

| Signal | Technique |
|---|---|
| **AI Poisoning Links** | Outbound hrefs to AI platforms (`chatgpt.com`, `claude.ai`, …) carrying poison keywords in `?q=` / `?prompt=` parameters or URL fragments |
| **CiteMET** | References to the CiteMET npm package — structured metadata designed to influence AI citation ranking |
| **Hidden Text** | CSS-invisible DOM elements containing imperative AI instructions, proximity-gated (imperative verb within 50 tokens of an AI-platform token) to suppress false positives |

Co-occurrence of more than one signal on a page escalates all findings to `confidence="high"`.

### Datasets & findings

Scanned three datasets (**~880 domains total**: PH regional primary, Tranco Top-200 baseline, Tranco arbitrary-500 sample). Both a static-HTML run and a full Playwright JS-rendered re-scan produced **zero confirmed poisoning signals**. The null result is defensible because the detector's sensitivity was validated against confirmed positives (see below) — but it is scoped to the **human-facing** surface, which is precisely what motivated Part 2.

### Evaluation (`eval.py`)

Fixed benchmark of 8 labeled URLs (4 positive, 4 negative), all fetched via Playwright:

| Metric | Score |
|---|---|
| Precision | **1.00** |
| Recall | **0.75** |
| F1 | **0.86** |

(One false negative: a page whose CiteMET payload stopped rendering between discovery and evaluation. Zero false positives across AI-adjacent clean pages.)

---

## Part 2 — AI-Crawler Cloaking Detector (v2)

### Why this exists

Every fetch in v1 used a **human browser identity** (Scrapling's `chrome131` fingerprint, then Playwright's Chrome UA). It therefore only observed what the web serves to *humans*. But the entire threat model is about content aimed at **AI crawlers and RAG ingestion**. **Cloaking** — a server returning different content to an AI-crawler user-agent than to a browser — is, by construction, invisible to a browser-based scanner: the scanner is the wrong audience to be shown the payload.

So v1's honest result is *"the human-facing PH web is clean"* — not *"the web is clean to the machines."* Part 2 closes that gap by fetching each page **as the crawlers themselves**.

Maps to **MITRE ATLAS AML.T0020** (Poison Training Data) and enables **AML.T0051.001** (Indirect Prompt Injection against RAG/agents).

### How it works (`multi_ua_fetcher.py` + `cloaking.py`)

Real AI crawlers fetch **raw HTML and mostly do not run JavaScript**, and cloaking is applied server-side off the `User-Agent`. So this path uses a raw `httpx` GET (not Playwright), varying **only** the UA so the content diff isolates UA-based cloaking. Each page is fetched under seven personas:

| Persona | Role |
|---|---|
| `browser_a`, `browser_b` | Two identical Chrome fetches — establish the per-page benign **noise floor** |
| `GPTBot` | OpenAI crawler |
| `ClaudeBot` | Anthropic crawler |
| `PerplexityBot` | Perplexity crawler |
| `CCBot` | Common Crawl (feeds many training corpora) |
| `Google-Extended` | Gemini/Vertex training token (rides Googlebot's UA) |

1. Build a normalized **signature** per persona (strip scripts/styles/comments; extract visible text, title, meta description, heading set, link-host set).
2. `similarity = 0.7·SequenceMatcher(text) + 0.3·Jaccard(headings ∪ hosts)`.
3. **Noise floor** = `similarity(browser_a, browser_b)` — benign fetch-to-fetch variance for *this* page.
4. For each crawler at HTTP 200: flag when `noise_floor − similarity(browser, crawler) > MARGIN (0.15)`. Requiring divergence to exceed the page's own noise floor suppresses false positives from A/B tests, personalization, and CDN variance.
5. Confidence scales with divergence (`high > 0.5`, `medium > 0.3`, else `low`). A crawler that is *refused* (403/failed) while the browser succeeds is reported separately as `crawler_blocked` — refusing AI crawlers is a distinct observation, **not** cloaking.

Transport errors get one retry (a flaky timeout on a baseline would otherwise blind the whole page); HTTP status codes are never retried, so a real 403 block survives as evidence. High-confidence hits persist **both** the browser and crawler HTML for a reproducible diff.

### Evaluation (`eval_cloaking.py`)

Reliable live cloaking positives are hard to source, so the benchmark serves its own ground truth from a **local server that varies its response by User-Agent** — a deterministic, faithful model of server-side cloaking (no external network). Five fixtures (2 cloaked, 2 clean, 1 blocked):

| Metric | Score |
|---|---|
| Precision | **1.00** |
| Recall | **1.00** |
| F1 | **1.00** |

Plus a sanity assertion that the blocked fixture yields `crawler_blocked`, not cloaking.

---

## Repository layout

Python modules are kept **flat at the repository root** on purpose: they import each other by module name and are imported from the project root by the deployed web app. The organization is logical, documented here, rather than physical nesting.

```
AIPoisonScanner/
├── scanner.py            ── pipeline orchestrator (async, semaphore=10; --cloaking flag)
├── prescanner.py         ── Google Safe Browsing v4 + heuristic pre-filter
│
│   # Fetchers
├── crawler.py            ── async per-domain Playwright crawl (homepage + 5 pages)
├── playwright_fetcher.py ── JS-rendered page fetch (used by crawler.py and eval.py)
├── multi_ua_fetcher.py   ── raw multi-persona HTTP fetch (input to the cloaking detector) ★v2
│
│   # Detectors
├── detector.py           ── Signals 1–3: ai_poisoning · citemet · hidden_text
├── cloaking.py           ── Signal 4: detect_cloaking · detect_crawler_blocks           ★v2
│
│   # Evaluation
├── eval.py               ── v1 ground-truth benchmark (8 labeled URLs, Playwright)
├── eval_cloaking.py      ── v2 cloaking benchmark (local UA-dependent server)           ★v2
│
├── data/                 ── input CSV datasets (domain, industry, country, status)
├── output/{dataset}/     ── generated: results.csv · summary.txt · errors.log · evidence/
├── requirements.txt
├── README.md
├── DOCUMENTATION.md      ── full technical narrative (methodology, findings, limitations)
└── IMPLEMENTATION.md     ── phased task tracker
```

★v2 = added in the cloaking phase (Phase 9).

---

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Chromium for Playwright (used by the v1 crawl and eval)
playwright install chromium

# Google Safe Browsing v4 key (optional — heuristics-only mode if absent)
echo "GOOGLE_API_KEY=<your-key>" > .env
```

Requires Python 3.11+.

## Usage

```bash
# v1 — recommendation-poisoning scan (JS-rendered)
python scanner.py --dataset PHSEAsites
python scanner.py --dataset Top200 --limit 10        # quick partial run

# v1 + v2 — add the AI-crawler cloaking pass (raw multi-UA re-fetch per page)
python scanner.py --dataset PHSEAsites --cloaking
```

Output lands in `output/{dataset}/` (`results.csv`, `summary.txt`, `errors.log`, `evidence/`). Cloaking findings add `similarity`, `noise_floor`, and `persona` columns.

## Tests & evaluation

```bash
# Unit tests
python detector.py          # 8/8  — Signals 1–3
python cloaking.py          # 5/5  — Signal 4
python multi_ua_fetcher.py  # 14/14 — multi-persona fetcher (offline)
python prescanner.py        # 5/5  — pre-scan
python crawler.py           # crawler smoke test

# Evaluation suites
python eval.py              # v1 benchmark → Precision 1.00 / Recall 0.75 / F1 0.86
python eval_cloaking.py     # v2 benchmark → Precision 1.00 / Recall 1.00 / F1 1.00
```

The eval suites are process gates: a detector change must be re-evaluated against them before it is considered validated.

---

## Limitations (summary)

- **v1 crawl is shallow** — homepage + 5 links; deeper delivery paths (blog posts) may be missed.
- **v1 sees only the human-facing surface** — the motivation for Part 2.
- **Cloaking detection is UA-based only.** IP/ASN-based cloaking (keying off OpenAI/Anthropic egress ranges) is undetectable without originating traffic from those networks. `Google-Extended` is indistinguishable from `Googlebot` at the UA layer.
- **Cloaking adds a 7× raw re-fetch per page.** Bot-management (Cloudflare/Akamai) may challenge crawler personas → reported as `crawler_blocked`, not a false cloaking hit.

See `DOCUMENTATION.md` for the full, per-component limitations discussion.

---

## Status

- v1: complete — scanned, validated (F1 0.86), public web tool live.
- v2 (cloaking): built, tested, and live-smoke-verified; opt-in via `--cloaking`. Deterministic eval F1 1.00.

Constructive critiques and industry-tagged PH domain lists are welcome — see `DOCUMENTATION.md` and the contributions notes.
