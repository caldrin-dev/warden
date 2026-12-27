"""Check the live refresh of the grants and pending pages (warden.js) in
Playwright's Chromium headless shell.

Usage: scripts/playwright-run.sh scripts/check-grants-live.py <out-dir>
  The wrapper reads the Playwright version from scripts/playwright-pin.env (the
  one place to edit it); this file is not executable.
  Renders the page fixtures into <out-dir>/warden-live-check/ (the only
  directory the script ever deletes), serves them on 127.0.0.1 with a mocked
  GET /grants/live, and loads the "grants-live" fixture once per scenario:

  - a 401 or 403 answer stops polling after the first request;
  - a grant missing from the answer loses its card, and polling goes on;
  - when two cards end in one poll, focus on the first one's Revoke button
    moves to the Revoke button of the card that stays;
  - a server clock that goes wrong or is set right changes both pages to match;
  - a grant with no card makes the page reload exactly once, even when the
    answer keeps listing it (no reload loop);
  - a relay session's idle time follows the answer, and a certificate grant
    keeps what it says about its certificate;
  - a poll that changes only the idle time updates that text in place.

  And the "grants-operations" fixture: an approved call follows the answer, loses its card
  when it is over, brings a reload when it is new, and is revoked by its own route.

  Also check that a phone shows what an operation targets without scrolling, and all of the
  call or a line saying that it goes on, and check Duo layouts and the receipt after a
  simulated approval or denial, and that approving part of a GitHub token request sends what
  the page keeps.

  And the "pending" and "pending-empty" fixtures, with a mocked GET /pending/live
  and GET /pending:

  - a 401 or 403 answer stops polling after the first request;
  - a request missing from the answer is marked in place, and polling goes on;
  - no live update moves a card: new ones go at the end;
  - a failing or stopped poll shows that the list is not updating;
  - a new request appears without a reload, also from the empty state;
  - the last card going leaves the empty state, which polls on;
  - the time left on a card follows the answer;
  - polling never posts anything;
  - what a denial said stays on screen when the last card goes;
  - the list recovers without a reload after its ended cards went while hidden and a
    refresh had failed, having said it was not updating;
  - the overlaid message takes the tap on it and clears, and a plain one fades;
  - an unchanged note about updating is not written again;
  - a request that ends says why over its buttons, moves nothing, and stays until the page
    is hidden, also the last one;
  - one of a set that came while the page was open can be opened alone.

  And open approval pages, which ask GET /pending/live about their request: one that ends
  says why in place of the buttons and changes nothing else, also under a passkey prompt,
  which it takes back; an answer of the owner that is on its way comes first.

The browser runs on virtual time (CDP Emulation.setVirtualTimePolicy), so 30 s
of polling take about a second. It is launched once and every scenario gets a
fresh page. Needs: cargo, uv, and the headless shell (installed with:
scripts/playwright-run.sh install). Never an
installed Chrome.
"""

import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import Error, TimeoutError as PlaywrightTimeout, sync_playwright

ROOT = Path(__file__).resolve().parent.parent
INSTALL_HINT = "scripts/playwright-run.sh install"
# Real-time limit for one page; a page that keeps reloading never uses up its budget.
LOAD_TIMEOUT_MS = 60_000
PAGE = "/grants-live.html"
# Grant ids of the "grants-live" fixture (crates/broker/src/approval/pages.rs).
RELAY, API, CERT = (f"{n:032x}" for n in (5, 4, 2))
NEW = f"{9:032x}"
PENDING_PAGE = "/pending.html"
PENDING_EMPTY_PAGE = "/pending-empty.html"
# Request ids of the "pending" fixture.
PENDING_WRONG_PAGE = "/pending-clock-wrong.html"
PENDING_IDS = [f"{n:032x}" for n in (2, 5, 8, 9)]
NEW_REQUEST = f"{10:032x}"
# How the mocked answers say that a request ended.
ENDED_TITLE = "Caller timeout"
ENDED_SAYS = (f"{ENDED_TITLE}. The command stopped waiting, or lost contact with warden, before you "
              "answered.")
FOCUS_PAGE = "/focus.html"
DENY_PAGE = "/deny.html"
DENIED_SAYS = "Denied. But the audit log could not be written"
OVERLAY_PAGE = "/overlay.html"
# Test harness only: denies a card, reports what is under the overlaid message and
# whether a tap on it clears it and rests the other buttons, and what later fades.
OVERLAY_HARNESS = """<!doctype html><meta charset="utf-8">
<iframe id="page" src="/pending.html" width="400" height="500"></iframe><pre id="out"></pre>
<script>
const frame = document.getElementById('page');
frame.addEventListener('load', () => {
  const doc = frame.contentDocument;
  doc.querySelector('section.pending button.deny').click();
  setTimeout(() => {
    const box = doc.getElementById('result').getBoundingClientRect();
    const hit = doc.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
    const taken = Boolean(hit && hit.closest('#result'));
    hit.click();
    const cleared = doc.getElementById('result').textContent === '';
    const rested = [...doc.querySelectorAll('section.pending:not(.ended) button.deny')]
      .every((button) => button.disabled);
    document.getElementById('out').textContent =
      `taken:${taken} cleared:${cleared} rested:${rested}`;
  }, 1000);
}, { once: true });
</script>
"""
FADE_PAGE = "/fade.html"
# Test harness only: denies a card and reports the message at 2 s and at 10 s.
FADE_HARNESS = """<!doctype html><meta charset="utf-8">
<iframe id="page" src="/pending.html" width="400" height="900"></iframe><pre id="out"></pre>
<script>
const frame = document.getElementById('page');
frame.addEventListener('load', () => {
  const doc = frame.contentDocument;
  const said = () => doc.getElementById('result').textContent;
  doc.querySelector('section.pending button.deny').click();
  let early = '';
  setTimeout(() => { early = said(); }, 2000);
  setTimeout(() => {
    document.getElementById('out').textContent = `early:[${early}] late:[${said()}]`;
  }, 10000);
}, { once: true });
</script>
"""
NOTE_PAGE = "/note.html"
# Test harness only: counts the changes to the note about updating over some polls.
NOTE_HARNESS = """<!doctype html><meta charset="utf-8">
<iframe id="page" src="/pending.html" width="400" height="900"></iframe><pre id="out"></pre>
<script>
const frame = document.getElementById('page');
frame.addEventListener('load', () => {
  let changes = 0;
  new MutationObserver((list) => { changes += list.length; }).observe(
    frame.contentDocument.getElementById('live-state'), { childList: true, characterData: true });
  setTimeout(() => { document.getElementById('out').textContent = `changes:${changes}`; }, 18000);
}, { once: true });
</script>
"""
RECOVER_PAGE = "/recover.html"
# Test harness only: denies the last card with the refresh failing, hides the page,
# lets the refresh work again, shows the page, and reports the cards and the note.
RECOVER_HARNESS = """<!doctype html><meta charset="utf-8">
<iframe id="page" src="/pending-last.html" width="400" height="900"></iframe><pre id="out"></pre>
<script>
const frame = document.getElementById('page');
frame.addEventListener('load', () => {
  const doc = frame.contentDocument;
  const seen = (state) => {
    Object.defineProperty(doc, 'visibilityState', { configurable: true, get: () => state });
    doc.dispatchEvent(new Event('visibilitychange'));
  };
  doc.querySelector('section.pending button.deny').click();
  setTimeout(() => {
    const failed = doc.getElementById('live-state').textContent;
    seen('hidden');
    fetch('/mock/page-ok').then(() => seen('visible'));
    setTimeout(() => {
      const ids = [...doc.querySelectorAll('section.pending')].map((c) => c.dataset.request);
      document.getElementById('out').textContent =
        `failed:[${failed}] cards:${ids.join(',')} note:[${doc.getElementById('live-state').textContent}]`;
    }, 2000);
  }, 1000);
}, { once: true });
</script>
"""
TAP_PAGE = "/tap.html"
# Test harness only, never served by the broker: frames the fixture, and reports
# where a card's Deny button is at load and 8 s later.
TAP_HARNESS = f"""<!doctype html><meta charset="utf-8">
<iframe id="page" src="{PENDING_PAGE}" width="400" height="3000"></iframe><pre id="out"></pre>
<script>
const frame = document.getElementById('page');
const at = () => frame.contentDocument
  .querySelector('section.pending[data-request="{PENDING_IDS[1]}"] button.deny')
  .getBoundingClientRect().top;
frame.addEventListener('load', () => {{
  const before = at();
  setTimeout(() => {{
    document.getElementById('out').textContent = 'moved:' + (at() - before);
  }}, 8000);
}}, {{ once: true }});
</script>
"""
# Test harness only, never served by the broker: frames a fixture of one card,
# denies it, and reports the status line once the empty state is showing.
DENY_HARNESS = """<!doctype html><meta charset="utf-8">
<iframe id="page" src="/pending-last.html" width="400" height="900"></iframe><pre id="out"></pre>
<script>
const frame = document.getElementById('page');
frame.addEventListener('load', () => {
  frame.contentDocument.querySelector('section.pending button.deny').click();
  setTimeout(() => {
    const doc = frame.contentDocument;
    const main = doc.querySelector('main[data-pending]');
    document.getElementById('out').textContent =
      'state:' + main.dataset.pending + ' said:' + doc.getElementById('result').textContent;
  }, 3000);
}, { once: true });
</script>
"""
# Test harness only, never served by the broker: frames the fixture, focuses
# the first card's Revoke button, and reports what has focus 8 s later.
FOCUS_HARNESS = f"""<!doctype html><meta charset="utf-8">
<iframe id="page" src="{PAGE}" width="400" height="900"></iframe><pre id="out"></pre>
<script>
const frame = document.getElementById('page');
frame.addEventListener('load', () => {{
  const doc = frame.contentDocument;
  doc.querySelector('button.revoke[data-grant="{RELAY}"]').focus();
  setTimeout(() => {{
    const active = doc.activeElement;
    document.getElementById('out').textContent =
      'focused:' + (active.dataset.grant || active.tagName.toLowerCase());
  }}, 8000);
}}, {{ once: true }});
</script>
"""


IDLE_PAGE = "/idle.html"
# Test harness only, never served by the broker: frames the fixture, takes the
# first session's idle time after the first poll rendered it, and reports 12 s
# later whether that same node is still in the page, and what it says.
IDLE_HARNESS = f"""<!doctype html><meta charset="utf-8">
<iframe id="page" src="{PAGE}" width="400" height="900"></iframe><pre id="out"></pre>
<script>
const frame = document.getElementById('page');
frame.addEventListener('load', () => {{
  setTimeout(() => {{
    const node = frame.contentDocument
      .querySelector('.live-area[data-grant="{RELAY}"] .idle');
    const before = node.textContent;
    setTimeout(() => {{
      document.getElementById('out').textContent =
        'kept:' + node.isConnected + ' before:' + before + ' after:' + node.textContent + ';';
    }}, 12000);
  }}, 6000);
}}, {{ once: true }});
</script>
"""


class CheckError(Exception):
    """A step of the check itself failed (not a behaviour under test)."""


def live_body(*grant_ids, idle_secs=None, clock_wrong=False):
    """The answer listing `grant_ids`, with a session under RELAY if `idle_secs` is set."""
    def sessions(grant):
        if idle_secs is None or grant != RELAY:
            return ""
        return (
            '{"started_at":1800000000,"bytes_to_target":1,"bytes_from_target":2,'
            f'"idle_secs":{idle_secs}}}'
        )

    grants = ",".join(
        f'{{"grant_id":"{g}","relay_sessions":[{sessions(g)}],"proxy_calls":[]}}'
        for g in grant_ids
    )
    return f'{{"clock_wrong":{str(clock_wrong).lower()},"grants":[{grants}]}}'.encode()


def pending_body(*ids, remaining=300, clock_wrong=False, ended=()):
    """The answer in which `ids` wait and `ended` ended as caller timeouts."""
    return json.dumps({
        "clock_wrong": clock_wrong,
        "requests": [{"id": i, "remaining": None if clock_wrong else remaining} for i in ids],
        "ended": [{"id": i, "title": ENDED_TITLE, "text": ENDED_SAYS} for i in ended],
    }).encode()


class Mock:
    """What the live routes and GET /pending answer, every path requested, and the requests
    that each poll of the pending route asked about."""

    def __init__(self):
        self.lock = threading.Lock()
        self.status, self.body, self.page, self.paths = 200, b"", b"", []
        self.asked = []
        self.page_status = 200
        self.denied_says = DENIED_SAYS

    def set(self, status, body, page=b"", page_status=200, denied_says=DENIED_SAYS):
        with self.lock:
            self.status, self.body, self.page, self.paths = status, body, page, []
            self.asked = []
            self.page_status, self.denied_says = page_status, denied_says

    def count(self, path):
        with self.lock:
            return self.paths.count(path)


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, mock, **kwargs):
        self.mock = mock
        super().__init__(*args, **kwargs)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        with self.mock.lock:
            self.mock.paths.append(path)
            if path == "/pending/live":
                shown = query.removeprefix("shown=")
                self.mock.asked.append(shown.split(",") if shown else [])
            status, body = self.mock.status, self.mock.body
        # A callable answers differently on each request.
        if callable(body):
            body = body()
        if self.path == "/mock/page-ok":
            with self.mock.lock:
                self.mock.page_status = 200
            self.send_response(204)
            self.end_headers()
            return
        if self.path == "/pending":
            with self.mock.lock:
                page, page_status = self.mock.page, self.mock.page_status
            self.send_response(page_status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)
            return
        if path not in ("/grants/live", "/pending/live"):
            super().do_GET()
            return
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        with self.mock.lock:
            self.mock.paths.append(f"POST {self.path}")
            says = self.mock.denied_says
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        body = f'{{"message":"{says}"}}'.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def load_dom(browser, url, budget_ms):
    """The page's DOM after `budget_ms` of virtual time; empty if the browser
    does not get through the budget (a page that keeps reloading never does)."""
    context = browser.new_context()
    try:
        page = context.new_page()
        cdp = context.new_cdp_session(page)
        expired = threading.Event()
        cdp.on("Emulation.virtualTimeBudgetExpired", lambda _: expired.set())
        try:
            # The page loads in real time; the budget then covers its polling.
            page.goto(url, wait_until="load", timeout=LOAD_TIMEOUT_MS)
            cdp.send("Emulation.setVirtualTimePolicy", {
                "policy": "pauseIfNetworkFetchesPending",
                "budget": budget_ms,
            })
            deadline = time.monotonic() + LOAD_TIMEOUT_MS / 1000
            while not expired.is_set():
                if time.monotonic() > deadline:
                    return ""
                page.wait_for_timeout(10)
            return page.content()
        except PlaywrightTimeout:
            return ""
        except Error as e:
            raise CheckError(f"browser failed on {url}: {e.message.splitlines()[0]}") from e
    finally:
        context.close()


def cards(dom):
    return re.findall(r'class="live-area" data-grant="([0-9a-f]+)"', dom)


def pending_cards(dom):
    return re.findall(r'data-request="([0-9a-f]+)"', dom)


def ended_cards(dom):
    return re.findall(r'class="card pending ended" data-request="([0-9a-f]+)"', dom)


def main():
    try:
        return run()
    except CheckError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


def run():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <out-dir>", file=sys.stderr)
        return 2
    base = Path(os.path.realpath(sys.argv[1]))
    if base == ROOT or ROOT in base.parents:
        print("error: <out-dir> must be outside the repository", file=sys.stderr)
        return 2
    if base in (Path("/"), Path(os.path.realpath(Path.home()))):
        print("error: <out-dir> must not be / or the home directory", file=sys.stderr)
        return 2
    out = base / "warden-live-check"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    rendered = subprocess.run(
        ["cargo", "test", "--manifest-path", str(ROOT / "Cargo.toml"), "-p",
         "warden-broker", "--lib", "--locked", "every_page_renders_self_contained"],
        env={**os.environ, "WARDEN_RENDER_PAGES_DIR": str(out)},
        check=False,
    )
    if rendered.returncode != 0:
        raise CheckError(f"rendering the page fixtures failed (cargo exit {rendered.returncode})")
    (out / FOCUS_PAGE.lstrip("/")).write_text(FOCUS_HARNESS)
    (out / IDLE_PAGE.lstrip("/")).write_text(IDLE_HARNESS)
    (out / DENY_PAGE.lstrip("/")).write_text(DENY_HARNESS)
    (out / TAP_PAGE.lstrip("/")).write_text(TAP_HARNESS)
    (out / OVERLAY_PAGE.lstrip("/")).write_text(OVERLAY_HARNESS)
    (out / FADE_PAGE.lstrip("/")).write_text(FADE_HARNESS)
    (out / NOTE_PAGE.lstrip("/")).write_text(NOTE_HARNESS)
    (out / RECOVER_PAGE.lstrip("/")).write_text(RECOVER_HARNESS)
    listed = (out / PENDING_PAGE.lstrip("/")).read_text()
    empty = (out / PENDING_EMPTY_PAGE.lstrip("/")).read_text().encode()
    with_new = listed.replace(PENDING_IDS[3], NEW_REQUEST).encode()
    # One card: the fixture's first, cut out of the page around it.
    first = listed.index("<section class=\"card pending\"")
    second = listed.index("<section class=\"card pending\"", first + 1)
    end = listed.rindex("</section>") + len("</section>")
    (out / "pending-last.html").write_text(listed[:second] + listed[end:])

    mock = Mock()
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), partial(Handler, mock=mock, directory=str(out))
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{server.server_address[1]}"
    url = f"{origin}{PAGE}"
    failures = []

    def check(name, ok, detail):
        print(f"{'ok  ' if ok else 'FAIL'} {name}")
        if not ok:
            failures.append(f"{name}: {detail}")

    with sync_playwright() as p:
        # No channel and no executable path: only Playwright's own headless
        # shell, never an installed Chrome.
        try:
            browser = p.chromium.launch()
        except Error as e:
            raise CheckError(f"Chromium headless shell failed to start: "
                             f"{e.message.splitlines()[0]}\nhint: {INSTALL_HINT}") from e
        try:
            run_checks(browser, mock, origin, url, out, listed, with_new, empty, check)
            check_decisions(browser, origin, check)
            check_calls(browser, mock, origin, check)
            check_wrong_clock(browser, mock, origin, url, out, listed, check)
            check_ended_cards(browser, mock, origin, empty, check)
            check_arriving_set(browser, mock, origin, out, check)
            check_ended_approval(browser, mock, origin, check)
        finally:
            browser.close()
            server.shutdown()

    for failure in failures:
        print(f"error: {failure}", file=sys.stderr)
    return 1 if failures else 0


def check_decisions(browser, origin, check):
    page = browser.new_page(timezone_id="UTC", locale="en-US")
    page.add_init_script("""navigator.credentials.get = async () => ({
      id: 'fixture', type: 'public-key', rawId: new ArrayBuffer(1),
      response: {}, getClientExtensionResults: () => ({})
    })""")
    page.route("**/begin", lambda route: route.fulfill(json={
        "options": {"publicKey": {"challenge": "AAAA"}}, "ceremony": "fixture"
    }))
    page.route("**/finish", lambda route: route.fulfill(json={
        "message": "Approved for 1h.", "not_after": 1893456000
    }))
    page.route("**/deny", lambda route: route.fulfill(json={"message": "Denied."}))
    operation = origin + "/approve-operation.html"
    page.goto(operation)
    target = page.locator("#approval").get_attribute("data-target")
    with page.expect_request("**/begin") as begun:
        page.locator("#approve").click()
    sent = begun.value.post_data_json
    check("an approval of a call binds the reviewed digest",
          sent.get("target") == target and len(target) == 64 and sent.get("window") == "15m",
          str(sent))
    page.locator(".receipt-status").wait_for()
    check("the receipt of a call leads to History and promises no grant",
          page.locator('a[href="/history"].btn').count() == 1
          and not page.locator('a[href="/grants"].btn').count()
          and "One call" not in page.locator("main").inner_text()
          and page.locator(".disclosure").count() == 1,
          page.locator("main").inner_text())
    # The agent writes the call, the names in it and the reason: none may push what the call
    # targets off a phone, or hide a part of the call without the line that says so.
    for name, scrolls in [("approve-operation", False), ("approve-operation-exec", True),
                          ("approve-operation-unknown", False),
                          ("approve-operation-long-path", True),
                          ("approve-operation-long-query", True),
                          ("approve-operation-longer-query", True),
                          ("approve-operation-long-names", True),
                          ("approve-operation-long-agent", True),
                          ("approve-operation-wide-names", True),
                          ("approve-operation-longest-fingerprint", True),
                          ("approve-operation-every-region", True),
                          ("approve-operation-plan", False),
                          ("approve-deployment", True), ("approve-deployment-log", True)]:
        for width, height in [(320, 568), (390, 844)]:
            page.set_viewport_size({"width": width, "height": height})
            page.goto(f"{origin}/{name}.html")
            column = page.locator("#approval > .col").first
            target = column.locator(":scope > .target")
            call = column.locator(":scope > .field.tight").first
            boxes = [box.bounding_box() for box in
                     (target, call, page.locator("#approval > .col").last)]
            target_end, call_end = (box["y"] + box["height"] for box in boxes[:2])
            panel = min(boxes[2]["y"], height)
            check(f"{name} shows the target above the decision at {width}x{height}",
                  boxes[0]["y"] >= 0 and target_end <= panel
                  and target.get_by_text(re.compile("^Namespace ")).count() == 1
                  and target.get_by_text("Scroll to read").count() == scrolls
                  and (scrolls or call_end <= panel), str(boxes))
    page.goto(origin + "/approve-deployment.html")
    page.locator("#approve").click()
    page.locator(".receipt-status").wait_for()
    check("the receipt of a deployment leads to Access, where it can be revoked",
          page.locator('a[href="/grants"].btn').count() == 1, page.locator("main").inner_text())
    url = origin + "/approve-ssh-cert.html"
    page.goto(url)
    for width, height, paired in [(466, 678, False), (669, 951, False),
                                  (669, 819, False), (951, 669, True), (678, 466, True)]:
        page.set_viewport_size({"width": width, "height": height})
        left, right = page.locator("#approval > .col").all()
        side_by_side = right.bounding_box()["x"] > left.bounding_box()["x"] + 100
        visible = page.locator("#set-up-rule").bounding_box()
        check(f"decision layout at {width}x{height}",
              side_by_side == paired and visible["y"] + visible["height"] <= height
              and page.evaluate("document.documentElement.scrollWidth <= innerWidth"),
              str(visible))
    for action, message in [("approve", "Approved for 1h."), ("deny", "Denied.")]:
        page.goto(url)
        page.locator("#" + action).click()
        page.locator(".receipt-status").wait_for()
        receipt = page.locator("#approval").inner_text()
        check(f"{action} replaces the countdown and controls",
              message in receipt and not page.locator("#countdown, #approval button").count()
              and page.locator('#approval a[href="/pending"]').count() == 1
              and ("Jan 1, 2030" in receipt) == (action == "approve")
              and ("No rule added" in receipt) == (action == "approve"), receipt)

    page.route("**/finish", lambda route: route.fulfill(json={
        "message": "Approved for 8h.", "rule_ends": 1893456000
    }))
    page.goto(origin + "/approve-ahead.html")
    page.locator("#approve").click()
    page.locator(".receipt-status").wait_for()
    receipt = page.locator("#approval").inner_text()
    check("the receipt of a permission asked for ahead says when its rule ends",
          "Approved for 8h." in receipt and "Rule added until" in receipt and "Jan 1, 2030" in receipt
          and "No rule added" not in receipt and "Grant expiry" not in receipt
          and "You cannot approve just one" not in receipt
          and page.locator('a[href="/grants"].btn').count() == 1, receipt)
    page.set_viewport_size({"width": 320, "height": 568})
    page.goto(origin + "/approve-ahead.html")
    page.locator("#approve").click()
    page.locator(".receipt-status").wait_for()
    ends, button = (page.get_by_text(text).bounding_box() for text in ("Rule added until", "Back to requests"))
    check("and shows it with its buttons on a small phone",
          ends["y"] >= 0 and button["y"] + button["height"] <= 568, str((ends, button)))

    for name, in_part in [("approve-github-token-part", True), ("approve-github-token-many", False)]:
        page.goto(f"{origin}/{name}.html")
        shown = page.locator("#approval")
        keep, target = shown.get_attribute("data-keep"), shown.get_attribute("data-target")
        with page.expect_request("**/begin") as begun:
            page.locator("#approve").click()
        page.locator(".receipt-status").wait_for()
        body = begun.value.post_data_json
        kept = body.get("keep")
        check(f"approving {name} sends what the page keeps",
              body["target"] == target
              and (kept == json.loads(keep) and len(kept["repositories"]) == 3
                   and "contents:write" in kept["permissions"] if in_part
                   else keep is None and "keep" not in body)
              and not page.locator(".choice-links").count(), str(body))

    for action, left_out in [("approve", 1), ("deny", 0)]:
        page.goto(origin + "/approve-github-token-fewer-permissions.html")
        shown = page.locator(".already-held, .left-out").count()
        page.locator("#" + action).click()
        page.locator(".receipt-status").wait_for()
        check(f"the receipt after {action} says no more of denying, or of what was not denied",
              shown == 2 and not page.locator(".already-held").count()
              and page.locator(".left-out").count() == left_out,
              page.locator("#approval").inner_text())

    page.goto(origin + "/unreadable-grant.html")
    posted = []
    page.on("request", lambda request: posted.append(request.url) if request.method == "POST" else None)
    page.locator("#deny").click()
    page.locator(".receipt-status").wait_for()
    receipt = page.locator("main").inner_text()
    check("deny beside an unreadable grant replaces the message and the button",
          "Denied." in receipt and "Cannot approve" not in receipt
          and posted == [origin + "/unreadable-grant.html/deny"]
          and page.title() == "Request denied · warden"
          and not page.locator("main button").count()
          and page.locator('main a[href="/pending"]').count() == 1
          and page.locator('main a[href="/grants"]').count() == 1
          and page.evaluate("document.activeElement.className") == "receipt-status", receipt)
    page.unroute("**/deny")
    page.route("**/deny", lambda route: route.fulfill(status=410, json={"error": "It expired."}))
    page.goto(origin + "/unreadable-grant.html")
    page.locator("#deny").click()
    page.locator("#result.err").wait_for()
    check("a refused denial beside an unreadable grant says why",
          page.locator("#result").inner_text() == "It expired." and page.locator("#deny").is_enabled(),
          page.locator("main").inner_text())
    page.close()


def check_calls(browser, mock, origin, check):
    """The cards of approved calls follow GET /grants/live, as those of grants do."""
    path = "/grants-operations.html"
    # The two calls and the unreadable one of the fixture.
    deployment, ready, damaged = (f"{n:032x}" for n in (11, 12, 13))
    page = browser.new_page()
    page.goto(origin + path)
    grants = page.locator(".live-area[data-grant]").evaluate_all(
        "(areas) => areas.map((area) => area.dataset.grant)")
    page.close()

    def answer(*calls):
        listed = [{"request": call, "running": True, "state": "Mocked state"} for call in calls]
        return json.dumps({**json.loads(live_body(*grants)), "operations": listed}).encode()

    def shown(dom):
        return re.findall(r'class="live-area" data-request="([0-9a-f]+)"', dom)

    mock.set(200, answer(ready, damaged))
    dom = load_dom(browser, origin + path, 12_000)
    check("a call that is over loses its card", shown(dom) == [ready, damaged], shown(dom))
    check("a call's state follows the answer",
          dom.count('<p class="live">Mocked state</p>') == 2, "not shown")
    check("the grants beside the calls stay", cards(dom) == grants and grants, cards(dom))
    loads = mock.count(path)
    check("matching calls do not reload", loads == 1, f"{loads} page loads")

    mock.set(200, answer(deployment, ready, damaged, NEW_REQUEST))
    load_dom(browser, origin + path, 30_000)
    loads = mock.count(path)
    check("a new call reloads the page once", loads == 2, f"{loads} page loads")

    mock.set(200, answer(deployment, ready, damaged))
    page = browser.new_page()
    page.goto(origin + path)
    with page.expect_request(lambda request: request.method == "POST") as posted:
        page.locator(f'button.revoke[data-request="{deployment}"]').click()
    check("Revoke on a call ends that call",
          posted.value.url == f"{origin}/requests/{deployment}/revoke", posted.value.url)
    page.close()


def check_wrong_clock(browser, mock, origin, url, out, listed, check):
    """The server's clock goes wrong, or is set right, while a page is open."""
    load = partial(load_dom, browser)
    grants = (RELAY, API, CERT)
    # Only the first answer differs from the page, as a reload would bring the other page.
    mock.set(200, lambda: live_body(*grants, clock_wrong=mock.count("/grants/live") == 1))
    load(url, 12_000)
    loads = mock.count(PAGE)
    check("a clock gone wrong reloads the access page", loads == 2, f"{loads} page loads")

    wrong = (out / PENDING_WRONG_PAGE.lstrip("/")).read_text()
    for name, page, body, fresh, reviews in [
        ("gone wrong", PENDING_PAGE, pending_body(*PENDING_IDS, clock_wrong=True), wrong, 0),
        ("still wrong", PENDING_WRONG_PAGE, pending_body(*PENDING_IDS, clock_wrong=True), wrong, 0),
        ("set right", PENDING_WRONG_PAGE, pending_body(*PENDING_IDS), listed, 4),
    ]:
        mock.set(200, body, fresh.encode())
        dom = load(origin + page, 17_000)
        got = (pending_cards(dom) == PENDING_IDS, ended_cards(dom), dom.count(" Review</button>"),
               "clock is wrong" in dom, mock.count(page), len(re.findall(r"<button[^>]*disabled", dom)))
        check(f"pending: a clock {name} shows what works, in place",
              got == (True, [], reviews, reviews == 0, 1, 0), got)

    # In real time, as focus and the moment the buttons rest are what is checked.
    mock.set(200, pending_body(*PENDING_IDS, clock_wrong=True), wrong.encode())
    page = browser.new_page()
    page.goto(origin + PENDING_PAGE)
    card = f'section.pending[data-request="{PENDING_IDS[1]}"]'
    page.locator(f"{card} details").first.evaluate("(node) => { node.open = true; }")
    page.locator(f"{card} button.deny").focus()
    page.locator('main[data-clock="wrong"]').wait_for()
    check("pending: details stay open when the clock goes wrong",
          page.locator("section.pending details[open]").count() == 1
          and page.locator(f"{card} details[open]").count() == 1, "not that one alone")
    try:
        page.wait_for_function(
            "(card) => document.activeElement === document.querySelector(`${card} button.deny`)",
            arg=card, timeout=5000)
        focused = True
    except PlaywrightTimeout:
        focused = False
    check("pending: focus stays on Deny of the same request", focused,
          page.evaluate("document.activeElement.outerHTML.slice(0, 80)"))
    page.goto(origin + PENDING_PAGE)
    page.locator(f"{card} summary").first.focus()
    page.locator('main[data-clock="wrong"]').wait_for()
    # Past the moment after which Deny would take focus.
    page.wait_for_function("(card) => !document.querySelector(`${card} button.deny`).disabled", arg=card)
    page.wait_for_timeout(200)
    check("pending: focus stays on the details of the same request, not on Deny",
          page.evaluate("(card) => document.activeElement === document.querySelector(`${card} summary`)", card),
          page.evaluate("document.activeElement.outerHTML.slice(0, 80)"))
    mock.set(200, pending_body(*PENDING_IDS[1:], clock_wrong=True),
             wrong.replace(PENDING_IDS[0], NEW_REQUEST).encode())
    page.goto(origin + PENDING_PAGE)
    page.locator("section.pending button.deny").first.focus()
    page.locator('main[data-clock="wrong"]').wait_for()
    try:
        page.wait_for_function("document.activeElement.tagName === 'H1'", timeout=5000)
        focused = True
    except PlaywrightTimeout:
        focused = False
    check("pending: focus moves to the title when its request is gone", focused,
          page.evaluate("document.activeElement.outerHTML.slice(0, 80)"))
    page.close()

    mock.set(200, lambda: live_body(*grants, clock_wrong=mock.count("/grants/live") == 1))
    page = browser.new_page()
    page.add_init_script("""document.addEventListener('DOMContentLoaded', () => setTimeout(() => {
      const buttons = [...document.querySelectorAll(
        'button.revoke, button.renew, button[data-stop-rule], button[data-remove-rule]')];
      window.resting = [buttons.filter((button) => button.disabled).length, buttons.length];
    }));""")
    page.goto(url)
    page.wait_for_function("window.resting !== undefined")
    first = page.evaluate("window.resting")
    page.wait_for_function(
        "performance.getEntriesByType('navigation')[0].type === 'reload' && window.resting !== undefined")
    rested = page.evaluate("window.resting")
    page.wait_for_function("!document.querySelector('button.revoke:disabled')")
    check("access: the buttons rest for a moment after the clock reloads the page",
          first[0] == 0 and rested[0] == rested[1] >= len(grants), (first, rested))
    page.close()

    page = browser.new_page(viewport={"width": 320, "height": 568})
    for path in sorted(out.glob("*clock-wrong.html")):
        page.goto(f"{origin}/{path.name}")
        check(f"{path.stem} does not scroll sideways at 320",
              page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "it does")
    page.close()


def poll(page):
    """Let the time of one poll pass on `page`, whose clock is installed, and see it answered."""
    with page.expect_response(lambda response: "/pending/live" in response.url):
        page.clock.run_for(5000)


def poll_twice(page, mock):
    """Let the time of two polls pass on `page`. The second starts only once the page applied
    the answer to the first."""
    end = mock.count("/pending/live") + 2
    for _ in range(1000):
        if mock.count("/pending/live") >= end:
            return
        page.clock.run_for(5000)
    raise CheckError("the page does not poll twice")


def check_ended_cards(browser, mock, origin, empty, check):
    """A card says why its request ended, and stays until the page is hidden."""
    page = browser.new_page(viewport={"width": 320, "height": 568})
    page.clock.install()
    last = PENDING_IDS[0]
    mock.set(200, pending_body(ended=[last]), empty)
    page.goto(f"{origin}/pending-last.html")
    card = page.locator(f'section.pending[data-request="{last}"]')
    size = card.bounding_box()
    why = card.locator(".why")
    check("pending: nothing is said of a request that waits",
          why.inner_text() == "" and why.get_attribute("role") == "status", why.inner_text())
    poll(page)
    page.wait_for_function("document.querySelector('.why').textContent")
    fits = "(node, text) => { node.textContent = text; return node.scrollHeight <= node.clientHeight; }"
    check("pending: the last card says why its request ended before it goes",
          why.inner_text() == ENDED_SAYS and card.bounding_box() == size
          and not card.locator(".btn").first.is_visible()
          and mock.count("/pending") == 0, (why.inner_text(), size, card.bounding_box()))
    # No other cause is longer.
    check("pending: the longest cause fits over the buttons at 320", why.evaluate(fits, ENDED_SAYS),
          why.bounding_box())
    poll_twice(page, mock)
    check("pending: it stays while the page is shown, and no poll asks about it again",
          card.count() == 1 and mock.count("/pending") == 0
          and mock.asked[0] == [last] and not any(mock.asked[1:]), mock.asked)
    show = """(state) => {
      Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => state });
      document.dispatchEvent(new Event('visibilitychange'));
    }"""
    page.evaluate(show, "hidden")
    check("pending: it goes when the page is hidden", not card.count(), card.count())
    page.evaluate(show, "visible")
    page.locator('main[data-pending="empty"]').wait_for()
    page.close()


def check_arriving_set(browser, mock, origin, out, check):
    """One of a set can be opened alone also when the set came while the page was open, from
    the empty state or after other cards."""
    fresh = (out / "pending-set.html").read_bytes()
    # Ids of the "pending-set" fixture.
    set_id, members = f"{99:032x}", [f"{n:032x}" for n in (20, 21, 22, 23)]
    answer = json.loads(pending_body(*PENDING_IDS))
    answer["requests"].append({"id": set_id, "remaining": 300, "members": members})
    for name in (PENDING_EMPTY_PAGE, PENDING_PAGE):
        mock.set(200, json.dumps(answer).encode(), fresh)
        page = browser.new_page()
        page.clock.install()
        page.goto(f"{origin}{name}")
        poll(page)
        card = page.locator(f'section.pending[data-request="{set_id}"]')
        card.wait_for()
        card.locator(".disclosure summary").click()
        opener = card.locator(f'[data-open="{members[1]}"]')
        resting = opener.is_visible() and opener.is_disabled()
        # The buttons of a new card wake up a moment later.
        page.clock.run_for(1100)
        check(f"pending: one of a set that came to {name} can be opened alone, a moment later",
              resting and opener.is_enabled(), (resting, opener.is_enabled()))
        with page.expect_request(f"**/pending/{members[1]}/open"):
            opener.click(timeout=5000)
        page.close()


def check_ended_approval(browser, mock, origin, check):
    """An open approval page says how its request ended, and changes nothing else."""
    page = browser.new_page(viewport={"width": 390, "height": 844})
    page.clock.install()
    # The passkey prompt stays open until it is taken back, or answered by `window.answer`.
    page.add_init_script("""navigator.credentials.get = ({ signal }) => new Promise((resolve, reject) => {
      window.answer = () => resolve({
        id: 'fixture', type: 'public-key', rawId: new ArrayBuffer(1),
        response: {}, getClientExtensionResults: () => ({})
      });
      if (!window.deaf) signal.addEventListener('abort', () => reject(signal.reason));
    })""")
    posted = []
    page.on("request", lambda request: posted.append(request.url.rsplit("/", 1)[1])
            if request.method == "POST" else None)
    page.route("**/begin", lambda route: route.fulfill(json={
        "options": {"publicKey": {"challenge": "AAAA"}}, "ceremony": "fixture"
    }))
    result, controls = page.locator("#result"), "#approve, #deny, #set-up-rule, #grant-window"

    def opened(name, waits=False):
        page.goto(f"{origin}/{name}.html")
        request = page.locator("#approval").get_attribute("data-request")
        mock.set(200, pending_body(request) if waits else pending_body(ended=[request]))
        posted.clear()
        return request

    def said():
        page.wait_for_function("document.getElementById('result').textContent.startsWith('Caller')")
        return result.inner_text() == ENDED_SAYS and not page.locator(controls).count()

    asked_for = "[...document.querySelectorAll('#approval .field, #approval .target, .fingerprint')].map((n) => n.textContent)"
    # The decision follows the rest of the page of the one with long names.
    for name in ["approve-ssh-cert", "approve-operation", "approve-operation-long-names",
                 "approve-deployment", "approve-github-token-many"]:
        request = opened(name, waits=True)
        before = page.evaluate(asked_for)
        poll_twice(page, mock)
        check(f"{name}: a request that waits changes nothing",
              page.evaluate(asked_for) == before and page.locator("#approve").is_enabled()
              and page.locator("#set-up-rule").is_enabled()
              and result.inner_text() == "" and mock.asked == [[request]] * 2, mock.asked)
        mock.set(200, pending_body(ended=[request]))
        poll(page)
        ended = said()
        check(f"{name}: an ended request says why, without Approve or Deny",
              ended and result.get_attribute("role") == "status"
              and page.locator(".receipt-status").inner_text() == ENDED_TITLE
              and not page.locator("#countdown").count()
              and page.locator('#approval a[href="/pending"]').count() == 1
              and page.title() == "Request ended · warden", page.locator("main").inner_text())
        check(f"{name}: what it asked for stays as it was",
              page.evaluate(asked_for) == before, page.evaluate(asked_for))
        check(f"{name}: focus stays where the owner had it",
              page.evaluate("document.activeElement === document.body"), "it moved")
        polls = mock.count("/pending/live")
        page.clock.run_for(15000)
        check(f"{name}: polling stops with the request", mock.count("/pending/live") == polls,
              mock.count("/pending/live"))

    opened("approve-ssh-cert")
    page.locator("#approve").focus()
    poll(page)
    check("focus on a button that goes moves to what is said",
          said() and page.evaluate("document.activeElement.id") == "result",
          page.evaluate("document.activeElement.outerHTML.slice(0, 80)"))

    for deaf in (False, True):
        opened("approve-ssh-cert")
        page.evaluate("(deaf) => { window.deaf = deaf; }", deaf)
        page.locator("#approve").click()
        page.get_by_text("Confirm with your passkey").wait_for()
        poll(page)
        ended = said()
        page.evaluate("window.answer()")
        page.evaluate("new Promise((done) => queueMicrotask(done))")
        check(f"a request that ends under the passkey prompt gives nothing (prompt stays: {deaf})",
              ended and said() and posted == ["begin"], (posted, result.inner_text()))

    # The server refuses an approval that came too late, before any poll said so.
    opened("approve-ssh-cert")
    page.route("**/finish", lambda route: route.fulfill(status=409, json={"error": ENDED_SAYS}))
    page.locator("#approve").click()
    page.get_by_text("Confirm with your passkey").wait_for()
    page.evaluate("window.answer()")
    check("a late approval says why at once", said() and posted == ["begin", "finish"], posted)
    page.unroute("**/finish")

    # A poll hears of the owner's own approval before its answer arrives.
    opened("approve-ssh-cert")
    held = []
    page.route("**/finish", lambda route: held.append(route))
    page.locator("#approve").click()
    page.get_by_text("Confirm with your passkey").wait_for()
    with page.expect_request("**/finish"):
        page.evaluate("window.answer()")
    poll(page)
    while not held:
        page.wait_for_timeout(10)
    held[0].fulfill(json={"message": "Approved for 1h.", "not_after": 1893456000})
    page.locator(".receipt-status").wait_for()
    receipt = page.locator("#approval").inner_text()
    check("the owner's own approval comes before how the request ended",
          "Approved for 1h." in receipt and ENDED_TITLE not in receipt, receipt)
    page.close()

    context = browser.new_context(java_script_enabled=False)
    page = context.new_page()
    page.goto(origin + "/approve-ssh-cert.html")
    check("without JavaScript the page keeps its question, says why it has no buttons",
          page.locator("h1").is_visible() and page.locator(".expiry").is_visible()
          and page.locator("noscript").is_visible() and not page.locator("button:visible").count(),
          page.locator("body").inner_text())
    context.close()


def run_checks(browser, mock, origin, url, out, listed, with_new, empty, check):
    load = partial(load_dom, browser)
    for status in (401, 403):
        mock.set(status, b'{"error":"forbidden"}')
        load(url, 30_000)
        polls = mock.count("/grants/live")
        check(f"a {status} stops polling", polls == 1, f"{polls} requests")

    mock.set(200, live_body(RELAY, CERT))
    dom = load(url, 12_000)
    check("an ended grant loses its card", cards(dom) == [RELAY, CERT], cards(dom))
    polls = mock.count("/grants/live")
    check("polling goes on after a removal", polls >= 2, f"{polls} requests")

    mock.set(200, live_body(CERT))
    dom = load(f"{origin}{FOCUS_PAGE}", 12_000)
    focused = re.search(r"focused:(\w+)", dom)
    focused = focused.group(1) if focused else "nothing reported"
    check("focus skips the cards removed with its own", focused == CERT, focused)

    mock.set(200, live_body(RELAY, API, CERT, NEW))
    load(url, 30_000)
    loads = mock.count(PAGE)
    check("a new grant reloads the page once", loads == 2, f"{loads} page loads")

    mock.set(200, live_body(RELAY, API, CERT))
    load(url, 12_000)
    loads = mock.count(PAGE)
    check("matching grants do not reload", loads == 1, f"{loads} page loads")

    mock.set(200, live_body(RELAY, API, CERT, idle_secs=3660))
    dom = load(url, 12_000)
    check("a session's idle time follows the answer", "Idle 1 h 1 min" in dom, "not shown")
    check("a certificate grant keeps its issue time", "Certificate issued" in dom, "gone")
    check("a certificate grant still says logins are not visible",
          "not visible to warden" in dom, "gone")

    minutes = itertools.count(1)
    mock.set(200, lambda: live_body(RELAY, API, CERT, idle_secs=60 * next(minutes)))
    dom = load(f"{origin}{IDLE_PAGE}", 22_000)
    report = re.search(r"kept:(\w+) before:([^;]*) after:([^;]*);", dom)
    check("an idle time updates without rebuilding the card",
          bool(report) and report.group(1) == "true"
          and report.group(2) != report.group(3) and "Idle" in report.group(3),
          report.group(0) if report else "nothing reported")

    pending_url = f"{origin}{PENDING_PAGE}"
    for status in (401, 403):
        mock.set(status, b'{"error":"forbidden"}')
        load(pending_url, 30_000)
        polls = mock.count("/pending/live")
        dom = load(pending_url, 12_000)
        check(f"pending: a {status} stops polling", polls == 1, f"{polls} requests")
        check(f"pending: a {status} says the list stopped updating",
              "stopped updating" in dom, "no note")

    mock.set(500, b'{"error":"internal error"}')
    dom = load(pending_url, 12_000)
    check("pending: a failing poll says the list is not updating",
          "not updating" in dom, "no note")

    mock.set(200, pending_body(*PENDING_IDS[:3]), with_new)
    dom = load(pending_url, 12_000)
    shown = pending_cards(dom)
    check("pending: an ended request stays in place", shown == PENDING_IDS, shown)
    check("pending: and is marked as ended", ended_cards(dom) == PENDING_IDS[3:],
          ended_cards(dom))
    polls = mock.count("/pending/live")
    check("pending: polling goes on after a removal", polls >= 2, f"{polls} requests")
    check("pending: a removal fetches no page", mock.count("/pending") == 0,
          f"{mock.count('/pending')} fetches")

    mock.set(200, pending_body(*PENDING_IDS[1:], NEW_REQUEST, ended=PENDING_IDS[:1]), with_new)
    dom = load(f"{origin}{TAP_PAGE}", 12_000)
    moved = re.search(r"moved:(-?[\d.]+)", dom)
    moved = moved.group(1) if moved else "nothing reported"
    check("pending: an ended and a new card move nothing", moved == "0", moved)

    mock.set(200, pending_body(*PENDING_IDS, NEW_REQUEST), with_new)
    dom = load(pending_url, 12_000)
    shown = pending_cards(dom)
    check("pending: a new request goes at the end",
          shown == PENDING_IDS + [NEW_REQUEST], shown)
    loads = mock.count(PENDING_PAGE)
    check("pending: a new request does not reload", loads == 1, f"{loads} page loads")
    fetched = mock.count("/pending")
    check("pending: it is fetched once", fetched == 1, f"{fetched} fetches")

    mock.set(200, pending_body(), empty)
    dom = load(pending_url, 22_000)
    check("pending: the last card going leaves the empty state",
          'data-pending="empty"' in dom and not pending_cards(dom), pending_cards(dom))
    polls = mock.count("/pending/live")
    check("pending: the empty state polls on", polls >= 2, f"{polls} requests")

    mock.set(200, pending_body(NEW_REQUEST), with_new)
    dom = load(f"{origin}{PENDING_EMPTY_PAGE}", 12_000)
    check("pending: a request appears from the empty state", NEW_REQUEST in pending_cards(dom),
          pending_cards(dom))

    mock.set(200, pending_body(*PENDING_IDS, remaining=240), listed.encode())
    dom = load(pending_url, 7_000)
    check("pending: the time left follows the answer", "in 4 min" in dom, "no \"in 4 min\"")
    posts = sum(1 for path in mock.paths if path.startswith("POST"))
    check("pending: polling posts nothing", posts == 0, f"{posts} posts")

    mock.set(200, pending_body(), empty)
    dom = load(f"{origin}{DENY_PAGE}", 10_000)
    said = re.search(r"state:(\w+) said:([^<]*)", dom)
    said = said.groups() if said else ("nothing reported", "")
    check("pending: what a denial said stays on the empty state",
          said[0] == "empty" and DENIED_SAYS in said[1], said)

    mock.set(200, pending_body(NEW_REQUEST), with_new, page_status=500)
    dom = load(f"{origin}{RECOVER_PAGE}", 8_000)
    got = re.search(r"failed:\[([^\]]*)\] cards:([0-9a-f,]*) note:\[([^\]]*)\]", dom)
    got = got.groups() if got else ("nothing reported", "", "")
    check("pending: a failed refresh says the list is not updating",
          "not updating" in got[0], got)
    check("pending: a new request appears after cards went while hidden",
          NEW_REQUEST in got[1].split(","), got)
    check("pending: the note clears after that", got[2] == "", got)

    mock.set(200, pending_body(*PENDING_IDS), listed.encode())
    dom = load(f"{origin}{OVERLAY_PAGE}", 6_000)
    check("pending: the overlaid message takes a tap, clears and rests the buttons",
          "taken:true cleared:true rested:true" in dom,
          re.findall(r"taken:\w+ cleared:\w+ rested:\w+", dom))

    mock.set(200, pending_body(*PENDING_IDS), listed.encode(), denied_says="Denied.")
    dom = load(f"{origin}{FADE_PAGE}", 14_000)
    check("pending: a plain denial shows, then fades",
          "early:[Denied.] late:[]" in dom, re.findall(r"early:.*late:\[[^\]]*\]", dom))
    mock.set(200, pending_body(*PENDING_IDS), listed.encode())
    dom = load(f"{origin}{FADE_PAGE}", 14_000)
    check("pending: a warning does not fade", f"late:[{DENIED_SAYS}" in dom,
          re.findall(r"early:.*late:\[[^\]]*\]", dom))

    mock.set(500, b'{"error":"internal error"}')
    dom = load(f"{origin}{NOTE_PAGE}", 24_000)
    changes = re.search(r"changes:(\d+)", dom)
    changes = changes.group(1) if changes else "nothing reported"
    check("pending: an unchanged note is not written again", changes == "1", changes)


if __name__ == "__main__":
    sys.exit(main())
