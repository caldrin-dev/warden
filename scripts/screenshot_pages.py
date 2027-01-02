"""Screenshot rendered approval pages with Playwright's Chromium headless shell.

Usage: screenshot_pages.py <pages-dir> <base-url> <shots-dir> <WxH>...
  Run by scripts/screenshot-pages.sh, which renders the pages into <pages-dir>
  and serves them at <base-url>; run it with scripts/playwright-run.sh, which
  reads the Playwright version from scripts/playwright-pin.env (the one place
  to edit it). Not executable: it is not run directly.
  Launches the browser once, then takes every <pages-dir>/*.html at every size
  in light and dark, as <shots-dir>/<name>-<WxH>-<light|dark>.png at device
  scale 2 and viewport height (what is on screen without scrolling). Each
  screenshot's size is checked against the viewport.
  Then takes each of STATES the same way, as <name>+<state>-<WxH>-<light|dark>.png:
  what a page of a launcher's rule shows once the owner opened or pressed
  something. One marked as whole is of all of the page, however long it is.
  The answer to a removal is mocked. Last, it takes the pages of IN_LARGE again
  with every size of text multiplied, as check-warnings.py does.
"""

import json
import re
import struct
import sys
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

from playwright.sync_api import Error, sync_playwright

SCALE = 2
INSTALL_HINT = "scripts/playwright-run.sh install"
DETAILS = "main.of-call > .disclosure > summary"
END = "main.of-call > .duration > summary"
# A date that the owner typed into the end field and has not reviewed yet.
TYPED_END = ("#rule-end", "2027-03-01T09:00")
# The button that reviews that date, brought into view as the browser does for one that gets the focus.
SHOWN_REVIEW = ('main.of-call .rule-form button[type="submit"]', None)
# The last link of Access, brought into view in the same way.
LAST_LINK = ('main.access > a[href="/devices"]', None)
# The end of the page.
BOTTOM = (None, None)
# A page, the name of its state, the steps to it, and whether all of the page is taken. A step is a
# selector to click, or a pair of a selector and a text to type into it, or None to bring it into view, or
# BOTTOM.
STATES = [
    ("automatic-call-ssh", "edited", [END, TYPED_END, SHOWN_REVIEW], False),
    ("automatic-call-ssh", "details", [DETAILS], True),
    ("automatic-call-push", "details", [DETAILS], True),
    ("automatic-call-ssh-renewed", "details", [DETAILS], True),
    ("automatic-call-ssh", "end", [END], True),
    ("automatic-call-ssh-renewed", "end", [END], True),
    ("automatic-call-ssh-long", "whole", [], True),
    ("automatic-call-push-long", "whole", [], True),
    ("automatic-call-service-long", "whole", [], True),
    ("automatic-call-list", "whole", [], True),
    ("automatic-call-list-kinds", "whole", [], True),
    ("automatic-call-list-long", "whole", [], True),
    ("automatic-call-list-paused", "details", [".rule-card summary"], True),
    ("automatic-call-list", "details", [".rule-card summary"], False),
    ("automatic-call-list", "remove", ["[data-remove-rule]"], False),
    ("automatic-call-list-long", "remove", ["[data-remove-rule]"], False),
    ("automatic-call-list-paused", "removed", ["[data-remove-rule]", "dialog [data-stop-rule]"], True),
    ("approve-app-call-left-ssh", "details", ["#approval .disclosure > summary"], True),
    ("approve-app-call-left-long", "whole", [], True),
    ("grants-app-call-pass", "end", ["[data-remove-rule]"], False),
    ("grants-app-call-pass-long", "end", ["[data-remove-rule]"], False),
    ("grants-app-call-pass", "ended", ["[data-remove-rule]", "dialog [data-stop-rule]"], False),
    ("grants-app-call-pass", "ended-bottom", ["[data-remove-rule]", "dialog [data-stop-rule]", BOTTOM], False),
    ("grants-app-call-pass", "ended-focus", ["[data-remove-rule]", "dialog [data-stop-rule]", LAST_LINK], False),
    ("history-app-call-left", "whole", [], True),
    # What an approval becomes if the command leaves later, on the page of a call that waits.
    ("approve-app-call-ssh", "details", ["#approval .disclosure > summary"], True),
    ("approve-app-call-service", "details", ["#approval .disclosure > summary"], True),
    ("approve-app-call-left-unshown", "whole", [], True),
    ("automatic-call-ssh-left", "details", [DETAILS], True),
    ("automatic-call-push-left", "details", [DETAILS], True),
    ("automatic-call-commit-left", "details", [DETAILS], True),
    ("approve-aws-read", "whole", [], True),
    ("approve-aws-delete", "whole", [], True),
    ("approve-aws-secret-and-code", "whole", [], True),
    ("approve-aws-unknown", "whole", [], True),
    ("approve-aws-whole-role", "whole", [], True),
    ("approve-aws-unsigned", "whole", [], True),
    ("approve-aws-global", "whole", [], True),
    ("approve-aws-cut-body", "whole", [], True),
    ("approve-aws-binary-body", "whole", [], True),
    ("approve-aws-public-copy", "whole", [], True),
    ("pending-aws", "whole", [], True),
    ("grants-aws", "whole", [], True),
    ("history-aws", "whole", [], True),
    ("approve-ahead-aws-read", "whole", [], True),
    ("approve-ahead-aws-whole-role", "whole", [], True),
    ("pending-ahead-aws", "whole", [], True),
    ("history-ahead-aws", "whole", [], True),
    ("operation-rule-aws-change", "whole", [], True),
    ("operation-rule-aws-unknown", "whole", [], True),
    ("operation-rule-aws-unsigned", "whole", [], True),
    ("operation-rule-aws-global", "whole", [], True),
]
# The pages that are taken in large text too, as <name>+large and, all of the page, as <name>+large-whole.
IN_LARGE = re.compile(r"(approve|pending|grants|history|automatic)-(app-)?call-.*(left|pass)")
REMOVED = {"message": "Rule removed. This revokes the calls that it approved and that have not finished."}
ENDED = {"message": "Ended. If this session tries again, it asks you, unless a saved rule or another approval covers it."}


def larger():
    """What makes a style sheet one with large text: the function that check-warnings.py checks pages with. Its
    file is loaded by its path, as its name is none that can be imported."""
    spec = spec_from_file_location("check_warnings", Path(__file__).with_name("check-warnings.py"))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.larger


def png_size(path):
    header = path.read_bytes()[:24]
    return struct.unpack(">II", header[16:24])


def take(context, address, final, viewport, clicks=(), whole=False):
    """Screenshot the page at `address` as `final`, after the steps `clicks`, as STATES has them. Returns
    what is wrong with it."""
    width, height = (side * SCALE for side in viewport)
    try:
        page = context.new_page()
        page.route("**/automatic/*/delete", lambda route: route.fulfill(
            content_type="application/json", body=json.dumps(REMOVED)))
        page.route("**/requests/*/revoke", lambda route: route.fulfill(
            content_type="application/json", body=json.dumps(ENDED)))
        page.goto(address, wait_until="load")
        page.evaluate("document.fonts.ready.then(() => true)")
        for step in clicks:
            if isinstance(step, tuple):
                selector, typed = step
                if step == BOTTOM:
                    page.evaluate("window.scrollTo(0, document.documentElement.scrollHeight)")
                elif typed is None:
                    page.locator(selector).evaluate("node => node.scrollIntoView({ block: 'nearest' })")
                else:
                    page.locator(selector).fill(typed)
            else:
                page.locator(step).first.click()
                if "data-stop-rule" in step:
                    page.locator("dialog[open]").wait_for(state="detached")
        if whole:
            # A screen as high as the page, so that no pinned panel covers a part of it. The page grows
            # once with it, as a high screen has more space between the lines than a small phone.
            for _ in range(2):
                high = page.evaluate("document.documentElement.scrollHeight")
                page.set_viewport_size({"width": viewport[0], "height": high})
            page.evaluate("window.scrollTo(0, 0)")
        page.screenshot(path=str(final))
        page.close()
    except Error as e:
        return f"failed: {e.message.splitlines()[0]}"
    got = png_size(final)
    if got[0] != width or (got[1] < height if whole else got[1] != height):
        return f"{final.name} is {got[0]}x{got[1]}, expected {width}x{height}{' or higher' if whole else ''}"
    return None


def main():
    if len(sys.argv) < 5:
        print(f"usage: {sys.argv[0]} <pages-dir> <base-url> <shots-dir> <WxH>...", file=sys.stderr)
        return 2
    pages_dir, base_url, shots = Path(sys.argv[1]), sys.argv[2].rstrip("/"), Path(sys.argv[3])
    sizes = [tuple(int(n) for n in size.split("x")) for size in sys.argv[4:]]
    names = sorted(page.stem for page in pages_dir.glob("*.html"))
    if not names:
        print(f"error: no pages in {pages_dir}", file=sys.stderr)
        return 1
    stills = [(name, name, (), False) for name in names]
    stills += [(name, f"{name}+{state}", clicks, whole) for name, state, clicks, whole in STATES]
    of_large = [name for name in names if IN_LARGE.match(name)]
    if not of_large:
        print("error: found no page to take in large text", file=sys.stderr)
        return 1
    large_stills = [(name, f"{name}+large", (), False) for name in of_large]
    large_stills += [(name, f"{name}+large-whole", (), True) for name in of_large]
    grow = larger()

    def in_large(route):
        name = route.request.url.split("/", 3)[3]
        route.fulfill(content_type="text/css", body=grow((pages_dir / name).read_text()))

    with sync_playwright() as p:
        # No channel and no executable path: only Playwright's own headless shell,
        # never an installed Chrome.
        try:
            browser = p.chromium.launch()
        except Error as e:
            print(f"error: Chromium headless shell failed to start: {e.message.splitlines()[0]}\n"
                  f"hint: {INSTALL_HINT}", file=sys.stderr)
            return 1
        try:
            for width, height in sizes:
                for mode in ("light", "dark"):
                    context = browser.new_context(
                        viewport={"width": width, "height": height},
                        device_scale_factor=SCALE,
                        color_scheme=mode,
                    )
                    for name, still, clicks, whole in stills + large_stills:
                        if (name, still) == large_stills[0][:2]:
                            context.route("**/*.css", in_large)
                        final = shots / f"{still}-{width}x{height}-{mode}.png"
                        wrong = take(context, f"{base_url}/{name}.html", final, (width, height), clicks, whole)
                        if wrong:
                            print(f"error: screenshot of {still} at {width}x{height} ({mode}): {wrong}",
                                  file=sys.stderr)
                            return 1
                    context.close()
        finally:
            browser.close()
    print(f"took {(len(stills) + len(large_stills)) * len(sizes) * 2} screenshots")
    return 0


if __name__ == "__main__":
    sys.exit(main())
