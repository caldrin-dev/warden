"""Check that no approval page offers to approve while its warning is out of sight.

Run scripts/playwright-run.sh scripts/check-warnings.py <rendered pages>, with the directory
that scripts/screenshot-pages.sh wrote (<out-dir>/warden-pages). It opens every page of one
request and of a rule to review on small screens, light and dark, in the usual and in large text.
Where a button that approves shows as the page opens, all of its warnings must too. On the page
of a set, the choices for each permission follow its warnings instead.

The page of a launcher's call says that there is more to read when, and only when, a part of the call
is out of sight beside that button. It also says so when the buttons come after the call, and where
they are. It never shows only the first pixels of a part. The run fails if it found no such page to check.

Nor is that page wider than the screen. The page of a git fetch says between its badge and the call that
its content is not shown, in view without scrolling on every one of these screens.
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

# What is wrong when the page is wider than the screen.
TOO_WIDE = """() => {
  const width = document.documentElement.scrollWidth;
  return width <= window.innerWidth ? [] : [['the page is wider than the screen', width]];
}"""

# What is wrong with what the page of a launcher's call says of its parts that are out of sight,
# or null on any other page.
UNSAID = """() => {
  const end = document.querySelector('#approval > .col > .receipt-row');
  const button = document.getElementById('approve');
  if (!end || !button || !document.body.innerText.includes('Call (from the launcher)')) return null;
  const box = (node) => node.getBoundingClientRect();
  const shows = (node) => node !== null && node.checkVisibility();
  const panel = document.getElementById('approval').lastElementChild;
  const pinned = getComputedStyle(panel).position === 'sticky';
  const fold = pinned && getComputedStyle(panel).bottom === '0px' ? box(panel).top : innerHeight;
  const notice = document.querySelector('.call-length');
  const atEnd = document.querySelector('.call-length .at-end');
  const wrong = [];
  const parts = [...end.parentElement.children].filter((part) =>
    part.matches('.field, .danger-note, .badge') && part !== notice && part.checkVisibility());
  const out = parts.filter((part) => box(part).bottom > fold).map((part) => part.innerText);
  if (out.length && !(shows(notice) && (!pinned || box(notice).bottom <= fold))) wrong.push(['nothing says that this is out of sight', out]);
  if (!out.length && shows(notice)) wrong.push('it says that there is more, and there is not');
  if (shows(atEnd) === pinned) wrong.push('it is wrong about where the buttons are');
  if (pinned) {
    wrong.push(...parts.filter((part) => box(part).top < fold && box(part).bottom > fold && fold - box(part).top < 24)
      .map((part) => ['only a sliver shows', part.innerText]));
  }
  return wrong;
}"""


# What is wrong with where the page of a git fetch says that its content is not shown, or null on any
# other page. It is between the badge and the call, and all of it is in view as the page opens.
UNSHOWN = """() => {
  const isFetch = [...document.querySelectorAll('#approval .request-bytes')].some((call) => call.innerText.trim() === 'git fetch');
  if (!isFetch || !document.getElementById('approve')) return null;
  const line = document.querySelector('.badge.readonly + .unseen');
  if (!line || !line.innerText.includes('is not shown') || !line.nextElementSibling.matches('.call-length')) {
    return ['nothing right under the badge says that the content is not shown'];
  }
  const box = line.getBoundingClientRect();
  const shows = [0, 0.5, 1].every((y) => {
    const at = document.elementFromPoint(box.left + box.width * 0.1, box.top + 1 + (box.height - 2) * y);
    return at !== null && line.contains(at);
  });
  return shows ? [] : ['that the content is not shown is out of sight'];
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
    failed, checked, launcher_calls, fetches = 0, 0, 0, 0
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
                            unsaid = page.evaluate(UNSAID)
                            launcher_calls += unsaid is not None
                            unseen = page.evaluate(UNSEEN)
                            if unsaid is not None:
                                unseen += unsaid + page.evaluate(TOO_WIDE)
                            unshown = page.evaluate(UNSHOWN)
                            fetches += unshown is not None
                            unseen += unshown or []
                            checked += 1
                            if unseen:
                                failed += 1
                                print(f"FAILED: {name} at {width}x{height}, {mode}, {text} text: {unseen}")
                        context.close()
        finally:
            browser.close()
            server.shutdown()
    if not launcher_calls:
        print("FAILED: found no page of a launcher's call to check")
    if not fetches:
        print("FAILED: found no page of a launcher's git fetch to check")
    print(f"{checked} checked, {failed} failed, {launcher_calls} of them of a launcher's call, {fetches} of a git fetch")
    return 1 if failed or not checked or not launcher_calls or not fetches else 0


if __name__ == "__main__":
    sys.exit(main())
