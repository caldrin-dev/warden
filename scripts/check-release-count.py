"""Exercise the number of releases that an owner approves ahead, on its broker-rendered page.

Run scripts/playwright-run.sh scripts/check-release-count.py <rendered pages>, with the directory
that scripts/screenshot-pages.sh wrote (<out-dir>/warden-pages). The first line of the request must
always say the number that Approve sends, and no number once the request ended elsewhere. The field
must go once nothing is left to decide. The server and the passkey are mocked: no broker is involved.
"""
import sys
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

ORIGIN = "https://broker.test"
PAGE = "/approve/example-token"
FIELD = "#release-count"
WORDS = ".release-words"
# The browser fills in what the field held before, and tells no script.
RESTORES = "<script>document.getElementById('release-count').value = '5';</script>"
PASSKEY = """navigator.credentials.get = async () => ({
  id: 'fixture', type: 'public-key', rawId: new ArrayBuffer(1),
  response: {}, getClientExtensionResults: () => ({})
});"""


class Broker:
    """Serves the page, and keeps what it sent."""

    def __init__(self, root, restores):
        self.root = root
        self.restores = restores
        self.ended = []
        self.begun = None

    def answer(self, route):
        url = urlsplit(route.request.url)
        assert url.netloc == "broker.test", url
        if url.path == PAGE:
            html = (self.root / "approve-release-ahead.html").read_text()
            field = html.index(">", html.index('id="release-count"')) + 1
            added = RESTORES if self.restores else ""
            route.fulfill(content_type="text/html", body=html[:field] + added + html[field:])
        elif url.path.startswith("/static/"):
            route.fulfill(path=self.root / url.path.lstrip("/"))
        elif url.path == "/pending/live":
            route.fulfill(json={"ended": self.ended})
        elif url.path == f"{PAGE}/begin":
            self.begun = route.request.post_data_json
            route.fulfill(json={"ceremony": "c" * 32,
                                "options": {"publicKey": {"challenge": "AAAA"}}})
        elif url.path == f"{PAGE}/finish":
            route.fulfill(json={"message": "Approved for 7d.", "rule_ends": 1_800_000_000})
        elif url.path == f"{PAGE}/deny":
            route.fulfill(json={"message": "Denied."})
        else:
            route.abort()


def closed(page, words):
    """The request is over: its first line says `words`, and there is no field."""
    page.locator(".receipt-status").wait_for()
    expect(page.locator(WORDS)).to_have_text(words)
    for gone in (FIELD, "#release-range"):
        expect(page.locator(gone)).to_have_count(0)


def restored(page, broker):
    expect(page.locator(FIELD)).to_have_value("5")
    expect(page.locator(WORDS)).to_have_text("The next 5 releases")


def approved(page, broker):
    page.locator(FIELD).fill("1")
    expect(page.locator(WORDS)).to_have_text("The next release")
    page.locator("#approve").click()
    closed(page, "The next release")
    assert broker.begun["releases"] == 1, broker.begun


def denied(page, broker):
    """What it asked for is what stays, not what the owner thought of."""
    page.locator(FIELD).fill("5")
    page.locator("#deny").click()
    closed(page, "The next 2 releases")


def ended_elsewhere(page, broker):
    """Another page may have approved another number, so this one says none."""
    page.locator(FIELD).fill("")
    request = page.locator("#approval").get_attribute("data-request")
    broker.ended = [{"id": request, "title": "Approved", "text": "It was approved."}]
    closed(page, "The next releases")
    expect(page.locator(".receipt-status")).to_have_text("Approved")


def main(root):
    failed = 0
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        for check in (restored, approved, denied, ended_elsewhere):
            context = browser.new_context(viewport={"width": 390, "height": 844})
            context.add_init_script(PASSKEY)
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda error, errors=errors: errors.append(str(error)))
            broker = Broker(root, restores=check is restored)
            page.route("**/*", broker.answer)
            page.goto(f"{ORIGIN}{PAGE}")
            try:
                check(page, broker)
                assert not errors, errors
            except AssertionError as error:
                failed += 1
                print(f"FAIL {check.__name__}: {error}")
            else:
                print(f"ok   {check.__name__}")
            context.close()
        browser.close()
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(Path(sys.argv[1])))
