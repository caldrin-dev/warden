"""Check the page of a set and its card on Pending in Playwright's Chromium headless shell.

Run scripts/playwright-run.sh scripts/check-set-page.py <rendered pages>, with the
directory that scripts/screenshot-pages.sh wrote (<out-dir>/warden-pages). It checks the
choices, the button and what is sent, the keyboard, durations that cannot be read, a
permission that ends while the page is open, a changed set, denying, and the live refresh of
the card. The server's answers are mocked, and the page's clock is moved by hand.
"""

import sys
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from playwright.sync_api import sync_playwright

# Request ids of the fixtures in crates/broker/src/approval/pages/tests/set_page.rs.
IDS = [f"{n:032x}" for n in (1, 2, 3, 4)]
MEMBERS = [f"{n:032x}" for n in (20, 21, 22, 23)]
SET = f"{99:032x}"
ALONE = [f"{n:032x}" for n in (2, 5)]
PASSKEY = """navigator.credentials.get = async () => ({
  id: 'fixture', type: 'public-key', rawId: new ArrayBuffer(1),
  response: {}, getClientExtensionResults: () => ({})
})"""


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


class Server:
    """What the mocked server says, and what the page sent it."""

    def __init__(self, page):
        self.waiting = list(IDS)
        self.ended = {}
        self.requests = None
        self.sent = {}
        self.finish = (200, {"message": "Approved 2 of 4. The rest is denied."})
        page.route("**/pending/live*", self.live)
        page.route("**/begin", self.begin)
        page.route("**/finish", lambda route: self.answer("finish", route, *self.finish))
        page.route("**/deny", lambda route: self.answer("deny", route, 200, {"message": "Denied."}))

    def answer(self, step, route, status, body):
        self.sent[step] = route.request.post_data_json
        route.fulfill(status=status, json=body)

    def begin(self, route):
        self.answer("begin", route, 200,
                    {"options": {"publicKey": {"challenge": "AAAA"}}, "ceremony": "fixture"})

    def live(self, route):
        shown = parse_qs(urlparse(route.request.url).query).get("shown", [""])[0].split(",")
        alive = [{"id": SET, "remaining": 600, "members": self.waiting}] if self.waiting else []
        route.fulfill(json={
            "requests": alive if self.requests is None else self.requests,
            "ended": [{"id": id, "title": title, "text": text}
                      for id, (title, text) in self.ended.items() if id in shown],
        })


def choose(page, at, value):
    page.locator(f'input[name="choice-{at}"][value="{value}"]').check()


def button(page):
    approve = page.locator("#approve-set")
    return approve.inner_text(), approve.is_enabled()


def poll(page):
    page.clock.run_for(5100)
    page.wait_for_timeout(100)


def check_choices(open_page, check):
    page, server = open_page("approve-set")
    check("nothing is chosen beforehand", not page.locator("input:checked").count(), "")
    check("the button counts what is undecided", button(page) == ("3 undecided", True), button(page))
    choose(page, 1, "always")
    check("the rule shows with Always approve", page.locator(".set-rule").first.is_visible(), "")
    page.locator("#approve-set").click()
    focused = page.evaluate("[document.activeElement.name, document.activeElement.value]")
    check("the button leads to the first undecided", focused == ["choice-2", "approve"], focused)
    check("and sends nothing", not server.sent, server.sent)
    page.keyboard.press("Space")
    check("a choice is made with the keyboard", button(page) == ("1 undecided", True), button(page))
    page.keyboard.press("ArrowDown")
    page.keyboard.press("ArrowUp")
    choose(page, 3, "leave_out")
    check("the button counts what is approved", button(page) == ("Approve 2 of 4", True), button(page))
    page.locator('[data-choose="leave_out"]').click()
    check("nothing to approve cannot be sent", button(page) == ("Nothing to approve", False), button(page))
    page.locator('[data-choose="approve"]').click()
    check("Approve all sets each that can be", button(page) == ("Approve 3 of 4", True), button(page))

    choose(page, 3, "leave_out")
    choose(page, 1, "always")
    card = page.locator(".set-entry").nth(1)
    card.locator(".duration summary").click()
    field = card.locator(".window-field input")
    field.fill("soon")
    page.locator("#approve-set").click()
    check("a duration that cannot be read is pointed out",
          not server.sent and field.get_attribute("aria-invalid") == "true"
          and field.evaluate("one => one === document.activeElement")
          and "cannot be read" in page.locator("#result").inner_text(),
          page.locator("#result").inner_text())
    card.locator('button[data-window="1d"]').click()
    page.locator("#approve-set").click()
    page.locator(".receipt-status").wait_for()
    entries = server.sent["begin"]["entries"]
    rule = {"always": {"window": "30m", "rule": "1" * 64}}
    check("exactly what was chosen is sent, in order",
          [one["id"] for one in entries] == IDS
          and [one["choice"] for one in entries]
          == [rule, {"approve": {"window": "1d"}}, "leave_out", "leave_out"]
          and entries[3]["target"] is None and len(entries[0]["target"]) == 64, entries)
    check("finish takes no choice", sorted(server.sent["finish"]) == ["ceremony", "credential"],
          server.sent["finish"])
    check("the receipt leads to Access",
          page.locator('a[href="/grants"].btn').count() == 1
          and "Approved 2 of 4" in page.locator("main").inner_text(),
          page.locator("main").inner_text())


def check_keyboard(open_page, check):
    page, _ = open_page("approve-set")
    page.locator('[data-choose="approve"]').focus()
    seen = []
    for _ in range(40):
        seen.append(page.evaluate("""() => { const at = document.activeElement;
            const box = at.getBoundingClientRect();
            const bar = document.querySelector('.set > .actions');
            return [at.dataset.choose || at.id || at.name || at.textContent.trim().slice(0, 24),
                bar.contains(at) || box.top < bar.getBoundingClientRect().top]; }"""))
        if seen[-1][0] == "approve-set":
            break
        page.keyboard.press("Tab")
    order = [name for name, _ in seen]
    wanted = ["approve", "leave_out", "choice-1", "choice-2", "choice-3", "deny-set", "approve-set"]
    check("Tab goes through the choices in order, then Deny and Approve",
          [name for name in order if name in wanted] == wanted, order)
    check("what has the focus is never under the pinned buttons", all(clear for _, clear in seen), seen)
    page.evaluate("document.activeElement.blur()")
    names = page.locator(".choices").evaluate_all(
        "all => all.map(one => document.getElementById(one.getAttribute('aria-labelledby')).textContent)")
    check("each group of choices has a name of its own", len(set(names)) == len(names) == 3, names)


def check_ending(open_page, check):
    page, server = open_page("approve-set")
    page.locator('[data-choose="approve"]').click()
    tops = "all => all.map(one => one.offsetTop)"
    before = page.locator(".set-entry").evaluate_all(tops)
    server.waiting = [IDS[0], IDS[2], IDS[3]]
    server.ended = {IDS[1]: ("Cancelled", "Cancelled by the agent.")}
    poll(page)
    ended = page.locator(".set-entry").nth(1)
    check("a permission that ends says how in its place",
          "Cancelled by the agent." in ended.locator(".why").inner_text()
          and not ended.locator("input:enabled").count(), ended.inner_text())
    check("and moves no card", page.locator(".set-entry").evaluate_all(tops) == before, before)
    check("and is no longer counted", button(page) == ("Approve 2 of 3", True), button(page))
    check("the time left follows the answer",
          page.locator("#set-expiry").inner_text() == "expires in 10 min",
          page.locator("#set-expiry").inner_text())
    page.locator("#approve-set").click()
    page.locator(".receipt-status").wait_for()
    check("and is not sent", [one["id"] for one in server.sent["begin"]["entries"]]
          == [IDS[0], IDS[2], IDS[3]], server.sent["begin"])

    page, server = open_page("approve-set")
    server.waiting = []
    server.ended = {id: ("Expired", "You did not answer within 30 minutes.") for id in IDS}
    poll(page)
    text = page.locator("main").inner_text()
    check("a set that expires leaves nothing to decide",
          "You did not answer within 30 minutes." in text and not page.locator("#approve-set").count()
          and page.locator('a[href="/pending"].btn').count() == 1, text)


def check_refusal(open_page, check):
    page, server = open_page("approve-set")
    server.finish = (409, {"error": "Something changed."})
    page.locator('[data-choose="approve"]').click()
    with page.expect_navigation():
        page.locator("#approve-set").click()
    page.locator("#result", has_text="Something changed.").wait_for()
    check("a changed set is shown again, with nothing chosen and why",
          button(page) == ("3 undecided", True), button(page))
    page.locator("#deny-set").click()
    page.locator(".receipt-status").wait_for()
    check("Deny all needs no choice", server.sent["deny"] == {}
          and "Permissions denied" in page.locator("main").inner_text(), server.sent)


def check_one(open_page, check):
    page, _ = open_page("approve-set-one")
    check("one permission has no buttons for all",
          not page.locator("[data-choose]").count() and page.locator("#deny-set").inner_text() == "Deny",
          page.locator("main").inner_text())
    choose(page, 1, "approve")
    check("and no count", button(page) == ("Approve", True), button(page))


def check_pending(open_page, check):
    page, server = open_page("pending-set")
    alone = [{"id": id, "remaining": 300} for id in ALONE]
    together = {"id": SET, "remaining": 300, "members": MEMBERS}
    server.requests = [*alone, together]
    poll(page)
    card = page.locator(f'section[data-request="{SET}"]')
    height = card.bounding_box()["height"]
    check("a set that waits is one live card",
          page.locator("section.pending").count() == 3 and card.locator("button:enabled").count() == 2
          and not card.locator("li.over").count(), card.inner_text())
    server.requests = [*alone, {**together, "members": MEMBERS[1:]}]
    poll(page)
    check("a permission of it that ended is struck through where it is",
          card.locator("li.over").count() == 1 and card.bounding_box()["height"] == height
          and card.locator("button:enabled").count() == 2, card.inner_text())
    card.locator("button.deny").click()
    page.locator("#result", has_text="Denied.").wait_for()
    check("Deny all ends the card", "ended" in card.get_attribute("class"), card.get_attribute("class"))

    page, server = open_page("pending-set")
    server.requests = alone
    server.ended = {SET: ("Expired", "You did not answer within 30 minutes.")}
    poll(page)
    card = page.locator(f'section[data-request="{SET}"]')
    check("a set that ends says how over its buttons",
          "You did not answer" in card.locator(".why").inner_text(), card.inner_text())


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <rendered pages>", file=sys.stderr)
        return 2
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=sys.argv[1]))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    failed = []

    def check(name, ok, detail):
        print(f"{'ok' if ok else 'FAILED'}: {name}" + ("" if ok else f"\n  {detail}"))
        if not ok:
            failed.append(name)

    with sync_playwright() as p:
        # Only Playwright's own headless shell, never an installed Chrome.
        browser = p.chromium.launch()

        def open_page(name):
            page = browser.new_page(viewport={"width": 390, "height": 844})
            page.on("pageerror", lambda error: check(f"no script error on {name}", False, error))
            page.add_init_script(PASSKEY)
            page.clock.install()
            mock = Server(page)
            page.goto(f"http://127.0.0.1:{server.server_port}/{name}.html")
            return page, mock

        try:
            for run in (check_choices, check_keyboard, check_ending, check_refusal, check_one,
                        check_pending):
                run(open_page, check)
        finally:
            browser.close()
            server.shutdown()
    print(f"{len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
