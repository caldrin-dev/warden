"""Check that no approval page offers to approve while its warning is out of sight.

Run scripts/playwright-run.sh scripts/check-warnings.py <rendered pages>, with the directory
that scripts/screenshot-pages.sh wrote (<out-dir>/warden-pages). It opens every page of one
request and of a rule to review on small screens, light and dark, in the usual and in large text.
Where a button that approves shows as the page opens, all of its warnings must too. On the page
of a set, the choices for each permission follow its warnings instead.
"""

import re
import sys
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import sync_playwright

SIZES = [(320, 568), (390, 844), (678, 466)]
LARGE = 1.5
# The names of the warnings that are out of sight although a button that approves is not.
UNSEEN = """() => {
  const WARNINGS = '.danger-note, .badge.modify, .sensitive-line, .sensitive-note[role="note"], .replaces, '
    + '.app-key, .app-standing, .call-length';
  const seen = (node, points) => {
    const box = node.getBoundingClientRect();
    return points.every(([x, y]) => {
      const at = document.elementFromPoint(box.left + box.width * x, box.top + 1 + (box.height - 2) * y);
      return at !== null && (node.contains(at) || at.contains(node));
    });
  };
  const offers = [...document.querySelectorAll('#approve, #set-up-rule, #enable-rule')];
  if (!offers.some((button) => seen(button, [[0.5, 0.5]]))) return [];
  return [...document.querySelectorAll(`main :is(${WARNINGS})`)]
    .filter((warning) => warning.checkVisibility() && !seen(warning, [[0.1, 0], [0.1, 0.5], [0.1, 1]]))
    .map((warning) => warning.innerText);
}"""


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def larger(css):
    """The style sheet `css` with every size of text multiplied."""
    def grow(declaration):
        return re.sub(r"([\d.]+)px", lambda size: f"{float(size[1]) * LARGE:g}px", declaration[0])

    return re.sub(r"\bfont(-size)?:[^;}]+", grow, css)


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <rendered pages>", file=sys.stderr)
        return 2
    pages = Path(sys.argv[1])
    names = sorted(page.stem for page in pages.glob("*.html")
                   if re.search(r'id="(approve|enable-rule)"', page.read_text()))
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=pages))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    failed, checked = 0, 0
    with sync_playwright() as p:
        # Only Playwright's own headless shell, never an installed Chrome.
        browser = p.chromium.launch()
        try:
            for width, height in SIZES:
                for mode in ("light", "dark"):
                    for text in ("usual", "large"):
                        context = browser.new_context(viewport={"width": width, "height": height},
                                                      color_scheme=mode)
                        if text == "large":
                            context.route("**/*.css", lambda route: route.fulfill(
                                content_type="text/css",
                                body=larger((pages / route.request.url.split("/", 3)[3]).read_text())))
                        page = context.new_page()
                        for name in names:
                            page.goto(f"http://127.0.0.1:{server.server_port}/{name}.html")
                            unseen = page.evaluate(UNSEEN)
                            checked += 1
                            if unseen:
                                failed += 1
                                print(f"FAILED: {name} at {width}x{height}, {mode}, {text} text: {unseen}")
                        context.close()
        finally:
            browser.close()
            server.shutdown()
    print(f"{checked} checked, {failed} failed")
    return 1 if failed or not checked else 0


if __name__ == "__main__":
    sys.exit(main())
