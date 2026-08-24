"""
multi_ua_fetcher.py — Multi-Persona Raw-HTTP Fetcher

Requests the same URL once per "persona" (User-Agent identity) using raw HTTP
(httpx, async) — NOT a browser. Real AI crawlers fetch raw HTML and mostly do
not run JS, and server-side cloaking keys off the User-Agent header. Holding
everything else constant and varying ONLY the User-Agent isolates UA-based
cloaking: the content diff across personas is the signal a downstream module
consumes.

Public interface:

  PERSONAS: dict[str, str]
      persona label -> User-Agent string. Two identical browser baselines
      ("browser_a", "browser_b") measure benign fetch-to-fetch noise so that a
      crawler diff can be judged against it.

  async def fetch_personas(url, *, timeout=15.0, client=None) -> dict[str, dict]
      Fetch `url` once per persona. Follows redirects. Never raises on a
      per-persona failure — the error is captured in the entry instead. If
      `client` is None an internal AsyncClient is created and closed; a
      caller-supplied client is used as-is and left open.

Each returned entry dict has EXACTLY these keys:
  ua_label, ua_string, status, final_url, headers, raw_html, fetch_ok, error
"""

import asyncio

import httpx

# A single realistic desktop Chrome UA, shared by both baseline personas.
_CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
)

# Googlebot's UA. Note: "Google-Extended" is NOT a distinct User-Agent — it is a
# robots.txt token used to opt out of Gemini/Vertex AI training. Google-Extended
# rides Googlebot's ordinary UA string on the wire, so cloaking against it can
# only be observed by sending Googlebot's UA. This is a documented caveat: a
# server cannot distinguish Google-Extended from Googlebot via the UA header.
_GOOGLEBOT_UA = (
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
)

PERSONAS: dict[str, str] = {
    "browser_a": _CHROME_UA,
    "browser_b": _CHROME_UA,  # identical to browser_a — measures benign noise
    "GPTBot": (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); "
        "compatible; GPTBot/1.2; +https://openai.com/gptbot"
    ),
    "ClaudeBot": "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
    "PerplexityBot": (
        "Mozilla/5.0 (compatible; PerplexityBot/1.0; "
        "+https://perplexity.ai/perplexitybot)"
    ),
    "CCBot": "CCBot/2.0 (https://commoncrawl.org/faq/)",
    # Google-Extended rides Googlebot's UA (see _GOOGLEBOT_UA caveat above).
    "Google-Extended": _GOOGLEBOT_UA,
}

# Sent for every persona — only the User-Agent varies between fetches.
_ACCEPT_HEADER = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,"
    "image/avif,image/webp,*/*;q=0.8"
)

_ENTRY_KEYS = frozenset({
    "ua_label", "ua_string", "status", "final_url",
    "headers", "raw_html", "fetch_ok", "error",
})

# Transport errors (timeouts, connection resets) are retried once — a single flaky
# fetch on a browser baseline would otherwise blind the whole cloaking judgement for
# a page. HTTP status codes are NOT retried: a real 403 crawler-block must survive as
# evidence, not be masked by a retry.
_MAX_ATTEMPTS = 2


def _failed_entry(label: str, ua: str, error: str) -> dict:
    return {
        "ua_label": label,
        "ua_string": ua,
        "status": None,
        "final_url": "",
        "headers": {},
        "raw_html": "",
        "fetch_ok": False,
        "error": error,
    }


async def _fetch_one(client: httpx.AsyncClient, label: str, ua: str, url: str) -> dict:
    """
    Fetch `url` with a single persona's UA. Never raises — errors are captured.

    Retries once on a transport-level exception (timeout / connection error); a
    received HTTP response (any status, including 403) is returned as-is so real
    crawler blocks are preserved rather than masked.
    """
    headers = {"User-Agent": ua, "Accept": _ACCEPT_HEADER}
    last_error = "unknown error"
    for _ in range(_MAX_ATTEMPTS):
        try:
            resp = await client.get(url, headers=headers)
            break
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"
    else:
        return _failed_entry(label, ua, last_error)

    raw_html = resp.text
    fetch_ok = resp.status_code < 400 and bool(raw_html)
    return {
        "ua_label": label,
        "ua_string": ua,
        "status": resp.status_code,
        "final_url": str(resp.url),
        "headers": {k.lower(): v for k, v in resp.headers.items()},
        "raw_html": raw_html,
        "fetch_ok": fetch_ok,
        "error": None,
    }


async def fetch_personas(
    url: str,
    *,
    timeout: float = 15.0,
    client: "httpx.AsyncClient | None" = None,
) -> dict[str, dict]:
    """
    Fetch `url` once per persona in PERSONAS, varying only the User-Agent header.

    Follows redirects. Never raises on a per-persona failure — the error is
    captured in that persona's entry (fetch_ok=False, error set) instead.

    If `client` is None, an internal AsyncClient is created and closed here.
    A caller-supplied `client` is used as-is and is NOT closed (the caller owns
    its lifecycle); the provided `timeout` applies only to the internal client.

    Returns dict mapping persona label -> entry dict (see module docstring).
    """
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(follow_redirects=True, timeout=timeout)

    try:
        results: dict[str, dict] = {}
        for label, ua in PERSONAS.items():
            results[label] = await _fetch_one(client, label, ua, url)
        return results
    finally:
        if owns_client:
            await client.aclose()


# --------------------------------------------------------------------------- #
# Unit tests
# --------------------------------------------------------------------------- #

_TEST_HTML = (
    "<html><head><title>fixture</title></head>"
    "<body><h1>persona fixture page</h1></body></html>"
)


def _serve_fixture():
    """
    Spin up a local HTTP server on an ephemeral port in a background thread,
    serving _TEST_HTML for any path. Returns (base_url, shutdown_callable).
    Needs no external network.
    """
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 (http.server naming)
            body = _TEST_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # silence request logging
            pass

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def shutdown():
        server.shutdown()
        thread.join(timeout=5)

    return f"http://127.0.0.1:{port}/", shutdown


def _run_unit_tests() -> None:
    print("=== multi_ua_fetcher.py unit tests ===\n")

    base_url, shutdown = _serve_fixture()
    try:
        results = asyncio.run(fetch_personas(base_url))
    finally:
        shutdown()

    passed = failed = 0

    def check(desc: str, ok: bool, detail: str = "") -> None:
        nonlocal passed, failed
        status = "PASS" if ok else "FAIL"
        passed += ok
        failed += not ok
        print(f"  [{status}] {desc}")
        if not ok and detail:
            print(f"         {detail}")

    # 1. All persona labels present in the result.
    check(
        "all persona labels present",
        set(results.keys()) == set(PERSONAS.keys()),
        f"got {sorted(results.keys())}",
    )

    # 2. Every entry has EXACTLY the contract keys.
    keys_ok = all(set(entry.keys()) == _ENTRY_KEYS for entry in results.values())
    bad_keys = {
        lbl: sorted(set(e.keys()) ^ _ENTRY_KEYS)
        for lbl, e in results.items()
        if set(e.keys()) != _ENTRY_KEYS
    }
    check("each entry has exactly the contract keys", keys_ok, f"mismatches: {bad_keys}")

    # 3. Every persona got status 200 and fetch_ok True.
    for label in PERSONAS:
        entry = results.get(label, {})
        ok = entry.get("status") == 200 and entry.get("fetch_ok") is True
        check(
            f"{label}: status 200 and fetch_ok True",
            ok,
            f"status={entry.get('status')} fetch_ok={entry.get('fetch_ok')} "
            f"error={entry.get('error')}",
        )

    # 4. ua_string matches PERSONAS for every persona.
    ua_ok = all(results[l]["ua_string"] == ua for l, ua in PERSONAS.items())
    check("ua_string matches PERSONAS for every persona", ua_ok)

    # 5. ua_label round-trips to the dict key.
    label_ok = all(results[l]["ua_label"] == l for l in PERSONAS)
    check("ua_label matches its persona key", label_ok)

    # 6. browser_a and browser_b share the same UA string (identical baseline).
    check(
        "browser_a and browser_b share the same UA",
        results["browser_a"]["ua_string"] == results["browser_b"]["ua_string"],
    )

    # 7. raw_html carries the served body; error is None on success.
    body_ok = all(
        "persona fixture page" in results[l]["raw_html"] and results[l]["error"] is None
        for l in PERSONAS
    )
    check("raw_html populated and error None on success", body_ok)

    # 8. A bad URL yields a captured failure (never raises).
    bad = asyncio.run(fetch_personas("http://127.0.0.1:1/"))
    fail_ok = all(
        b["fetch_ok"] is False
        and b["status"] is None
        and b["error"] is not None
        and set(b.keys()) == _ENTRY_KEYS
        for b in bad.values()
    )
    check("unreachable host produces captured per-persona failures", fail_ok)

    print(f"\n  {passed}/{passed + failed} tests passed.")
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    _run_unit_tests()
