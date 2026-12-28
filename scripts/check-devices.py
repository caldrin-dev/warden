"""Check enrolling and removing a phone on the page of approver devices (devices.js, and the
removal in warden.js) in Playwright's Chromium headless shell.

Run scripts/playwright-run.sh scripts/check-devices.py <rendered pages>, with the directory
that scripts/screenshot-pages.sh wrote (<out-dir>/warden-pages). It checks what is sent, what
is said and where, what has focus, and when the page reloads, for:

- a code that is found, confirmed with the passkey and enrolled;
- a code that nothing has, and one that is not looked at after too many;
- cancelling, by the button and by Escape;
- a passkey that is refused, and an enrolment that is refused after it;
- a removal that is cancelled, refused and confirmed.

The server's answers and the passkey are mocked.
"""

import sys
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright

# The approver device of the fixtures in crates/broker/src/approval/pages/tests/devices_page.rs.
DEVICE = f"{1:032x}"
CEREMONY = "c" * 32
BEGIN = "/devices/enrol/begin"
FINISH = "/devices/enrol/finish"
REMOVE = f"/devices/{DEVICE}/remove"
WRONG = "no waiting phone has this code"
LOCKED = "too many wrong codes"
OVER = "this enrollment is over, so nothing was enrolled; start again on the phone"
GONE = "this phone is not enrolled any more"
NOT_ALLOWED = "The operation was not allowed."
# `window.refuses` makes the person refuse the passkey.
PASSKEY = """navigator.credentials.get = async () => {
  if (window.refuses) throw new DOMException('%s', 'NotAllowedError');
  return {
    id: 'fixture', type: 'public-key', rawId: new ArrayBuffer(1),
    response: {}, getClientExtensionResults: () => ({})
  };
}""" % NOT_ALLOWED
# What has focus, by its id or its text.
FOCUSED = "document.activeElement.id || document.activeElement.textContent"
FOUND = (200, {
    "ceremony": CEREMONY,
    "label": "Test phone",
    "app": "desk-app",
    "options": {"publicKey": {"challenge": "AAAA"}},
})


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


class Server:
    """What the mocked server answers on each path, and what the page sent it, in order."""

    def __init__(self, page):
        self.answers = {BEGIN: FOUND}
        self.sent = []
        self.loads = 0
        page.on("load", self.loaded)
        page.route("**/devices/**", self.answer)

    def loaded(self, _):
        self.loads += 1

    def answer(self, route):
        path = "/" + route.request.url.split("/", 3)[3]
        self.sent.append((path, route.request.post_data_json))
        status, body = self.answers[path]
        route.fulfill(status=status, json=body)

    def paths(self):
        return [path for path, _ in self.sent]


def confirmation(page):
    return page.locator("#confirm-device")


def type_code(page, code="PBLK-4HCC"):
    page.locator("#device-code").fill(code)
    page.locator("#find-device").click()


def find(page):
    """Type a code that is found, and wait for the question."""
    type_code(page)
    confirmation(page).wait_for(state="visible")


def said(page, message, where="#enroll-result"):
    """What is said at `where`, once it has `message`."""
    page.locator(where, has_text=message).wait_for()
    return page.locator(where).inner_text()


def check_enrolled(open_page, check):
    page, server = open_page("devices-live")
    server.answers[FINISH] = (200, {"message": "Enrolled."})
    page.locator("#device-code").fill("pblk 4hcc")
    page.locator("#device-code").press("Enter")
    confirmation(page).wait_for(state="visible")
    check("Enter sends the code as it was typed",
          server.sent == [(BEGIN, {"code": "pblk 4hcc"})], server.sent)
    text = confirmation(page).inner_text()
    check("the question names the app and what it calls the phone",
          "The app desk-app calls it Test phone." in text, text)
    check("and starts on Cancel", page.evaluate(FOCUSED) == "Cancel", page.evaluate(FOCUSED))
    with page.expect_event("load"):
        page.locator("#enroll-with-passkey").click()
    path, body = server.sent[-1]
    check("the passkey finishes the ceremony that was begun",
          server.paths() == [BEGIN, FINISH] and set(body) == {"ceremony", "credential"}
          and body["ceremony"] == CEREMONY and body["credential"]["id"] == "fixture", server.sent)
    check("and the page loads again", server.loads == 2, server.loads)


def check_wrong_codes(open_page, check):
    page, server = open_page("devices-live")
    for status, message in ((404, WRONG), (429, LOCKED)):
        server.answers[BEGIN] = (status, {"error": message})
        type_code(page, "AAAA-BBBB")
        text = said(page, message)
        check(f"{status}: the page says why next to the code and asks nothing",
              text == message and not confirmation(page).is_visible(), text)
        check(f"{status}: the code stays, with focus",
              page.locator("#device-code").input_value() == "AAAA-BBBB"
              and page.evaluate(FOCUSED) == "device-code", page.evaluate(FOCUSED))
    server.answers[BEGIN] = FOUND
    find(page)
    text = page.locator("#enroll-result").inner_text()
    check("a code that is found takes the refusal away", text == "", text)


def check_cancelled(open_page, check):
    page, server = open_page("devices-live")
    for how in ("Cancel", "Escape"):
        find(page)
        if how == "Cancel":
            confirmation(page).get_by_role("button", name="Cancel").click()
        else:
            page.keyboard.press("Escape")
        confirmation(page).wait_for(state="hidden")
        page.wait_for_function(f"({FOCUSED}) === 'device-code'")
        check(f"{how} confirms nothing", FINISH not in server.paths(), server.sent)


def check_refused_passkey(open_page, check):
    page, server = open_page("devices-live")
    server.answers[FINISH] = (200, {"message": "Enrolled."})
    page.evaluate("window.refuses = true")
    find(page)
    page.locator("#enroll-with-passkey").click()
    text = said(page, NOT_ALLOWED)
    check("a refused passkey closes the question and says why next to the code",
          text == NOT_ALLOWED and not confirmation(page).is_visible(), text)
    check("focus is on the code", page.evaluate(FOCUSED) == "device-code", page.evaluate(FOCUSED))
    check("nothing is confirmed", server.paths() == [BEGIN], server.sent)
    page.evaluate("window.refuses = false")
    find(page)
    with page.expect_event("load"):
        page.locator("#enroll-with-passkey").click()
    check("the same code can be confirmed after it",
          server.paths() == [BEGIN, BEGIN, FINISH], server.sent)


def check_refused_enrolment(open_page, check):
    page, server = open_page("devices-live")
    # The question with its answer is longer than this screen.
    page.set_viewport_size({"width": 320, "height": 568})
    server.answers[FINISH] = (409, {"error": OVER})
    find(page)
    page.locator("#enroll-with-passkey").click()
    text = said(page, OVER, "#confirm-device .result")
    check("a refused enrolment is said in the question, which stays",
          text == OVER and confirmation(page).is_visible(), text)
    box = page.locator("#confirm-device .result").bounding_box()
    asked = confirmation(page).bounding_box()
    check("all of it is on a small screen",
          asked["y"] <= box["y"] and box["y"] + box["height"] <= asked["y"] + asked["height"], (box, asked))
    check("only Cancel is left, with focus",
          page.locator("#enroll-with-passkey").is_disabled() and page.evaluate(FOCUSED) == "Cancel",
          page.evaluate(FOCUSED))
    check("the page does not load again", server.loads == 1, server.loads)
    confirmation(page).get_by_role("button", name="Cancel").click()
    find(page)
    text = page.locator("#confirm-device .result").inner_text()
    check("the next question starts afresh",
          text == "" and page.locator("#enroll-with-passkey").is_enabled(), text)


def check_removal(open_page, check):
    page, server = open_page("devices-live")
    asked = page.locator(f'dialog[data-rule="{DEVICE}"]')
    opener = page.locator(f'button[data-remove-rule="{DEVICE}"]')
    opener.click()
    asked.wait_for(state="visible")
    check("the removal starts on Cancel", page.evaluate(FOCUSED) == "Cancel", page.evaluate(FOCUSED))
    asked.get_by_role("button", name="Cancel").click()
    asked.wait_for(state="hidden")
    check("a cancelled removal sends nothing", not server.sent, server.sent)
    server.answers[REMOVE] = (404, {"error": GONE})
    opener.click()
    asked.get_by_role("button", name="Remove phone").click()
    text = said(page, GONE, f'dialog[data-rule="{DEVICE}"] .result')
    check("a refused removal is said in its question, which stays",
          text == GONE and asked.is_visible() and server.loads == 1, text)
    server.answers[REMOVE] = (200, {"message": "Removed."})
    with page.expect_event("load"):
        asked.get_by_role("button", name="Remove phone").click()
    check("a confirmed removal is sent, and the page loads again",
          server.sent == [(REMOVE, {})] * 2 and server.loads == 2, server.sent)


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
            # Only for what never comes: each step waits for what it checks.
            page.set_default_timeout(10_000)
            page.on("pageerror", lambda error: check(f"no script error on {name}", False, error))
            page.add_init_script(PASSKEY)
            mock = Server(page)
            page.goto(f"http://127.0.0.1:{server.server_port}/{name}.html")
            return page, mock

        try:
            for run in (check_enrolled, check_wrong_codes, check_cancelled, check_refused_passkey,
                        check_refused_enrolment, check_removal):
                try:
                    run(open_page, check)
                except PlaywrightError as error:
                    check(f"{run.__name__} ran to its end", False, error)
        finally:
            browser.close()
            server.shutdown()
    print(f"{len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
