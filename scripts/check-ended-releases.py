"""warden-vfsa.8: check the release count before and after a live update.

Run scripts/playwright-run.sh scripts/check-ended-releases.py <warden-pages> <shots>.
Use the broker's rendered pages and mock only the reply from /pending/live.
"""

import sys
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

ORIGIN = "https://broker.test"
WAITING = "The next 2 releases of example-owner/example-repo"
ENDED = "The next releases of example-owner/example-repo"
RELEASE, SIGNING, SET = (f"{n:032x}" for n in (1, 2, 99))
CASES = [
    ("pending-release-ahead", ".pending .field h2", False),
    ("approve-release-set", ".set-entry .field h2", False),
    ("pending-release-set", "li[data-member] code", True),
    ("pending-release-unavailable", ".pending .field.tight code", True),
]
OUTCOMES = [
    ("Approved", "It was approved."),
    ("Denied", "It was denied."),
    ("Expired", "The request expired."),
]
SIZES = [(390, 844), (320, 568), (466, 678), (678, 466), (626, 890),
         (890, 626), (669, 951), (951, 669), (1280, 800)]


def check(page, root, name, selector, lower, title, text, shots):
    """End just the release request. The second permission keeps a set on screen."""
    in_set = name.endswith("-set")
    remaining = [{"id": SET, "remaining": 180, "members": [SIGNING]}] if in_set else []

    def answer(route):
        url = urlsplit(route.request.url)
        assert url.netloc == "broker.test", url
        if url.path == "/pending/live":
            route.fulfill(json={"requests": remaining,
                                "ended": [{"id": RELEASE, "title": title, "text": text}]})
        elif url.path == f"/{name}.html" or url.path.startswith("/static/"):
            route.fulfill(path=root / url.path.lstrip("/"))
        else:
            route.abort()

    page.route("**/*", answer)
    page.clock.install()
    page.goto(f"{ORIGIN}/{name}.html")
    subject = page.locator(selector).first
    expect(subject).to_be_visible()
    before = subject.inner_text()
    assert before == (WAITING.lower() if lower else WAITING), before
    line = name == "pending-release-set"
    if in_set:
        other = page.locator("li[data-member]" if line else ".set-entry").nth(1)
        top = other.bounding_box()["y"]
    if line:
        details = page.locator(".one-asked h2").first
        expect(details).to_have_text(WAITING)
    with page.expect_response("**/pending/live*"):
        page.clock.run_for(5000)
    if line:
        page.locator("li.over").wait_for()
        expect(page.locator("li:not(.over)")).to_have_count(1)
    else:
        expect(page.locator(".ended .why")).to_have_text(text)
    after = subject.inner_text()
    print(f"{name} ({title}): {before!r} -> {after!r}")
    assert after == (ENDED.lower() if lower else ENDED), f"still says {after!r}"
    if in_set:
        assert other.bounding_box()["y"] == top, "the next permission moved"
    if line:
        expect(details).to_have_text(ENDED)
    if shots:
        for width, height in SIZES:
            page.set_viewport_size({"width": width, "height": height})
            for scheme in ("light", "dark"):
                page.emulate_media(color_scheme=scheme)
                path = shots / f"{name}-{width}x{height}-{scheme}.png"
                page.screenshot(path=path, full_page=True)


def main(root, shots):
    failed = 0
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        for case in CASES:
            for title, text in OUTCOMES:
                page = browser.new_page(viewport={"width": 390, "height": 844})
                errors = []
                page.on("pageerror", lambda error, errors=errors: errors.append(str(error)))
                try:
                    check(page, root, *case, title, text, shots if title == "Approved" else None)
                    assert not errors, errors
                except AssertionError as error:
                    failed += 1
                    print(f"FAIL {case[0]} ({title}): {error}")
                page.close()
        browser.close()
    if failed:
        sys.exit(f"{failed} checks failed")
    print(f"All four places passed for approval, denial and expiry. Screenshots in {shots}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(Path(sys.argv[1]), Path(sys.argv[2]))
