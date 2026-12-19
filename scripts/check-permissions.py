"""Exercise the two owner permission forms using broker-rendered fixture pages.

Run scripts/playwright-run.sh scripts/check-permissions.py <rendered pages>.
The browser uses only fixture data. No GitHub connection or access grant.
"""
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright


def serve(route, root, inventory):
    url = urlsplit(route.request.url)
    assert url.netloc == "broker.test"
    if url.path == "/automatic":
        route.fulfill(path=root / "automatic-read-settings.html")
    elif url.path in ("/static/warden.js", "/static/warden.css"):
        route.fulfill(path=root / url.path.lstrip("/"))
    elif url.path == "/automatic/github-permissions":
        assert parse_qs(url.query) == {"owner": ["orchard"]}
        route.fulfill(status=inventory["status"], json=inventory["report"])
    elif url.path == "/automatic/review":
        route.fulfill(path=root / "automatic-picked.html")
    else:
        route.abort()


def open_form(page, root, inventory):
    # warden-47s. The installation form has no editable end date and
    # cannot prevent setup of the adjacent repository form.
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.route("**/*", lambda route: serve(route, root, inventory))
    page.goto("https://broker.test/automatic")
    assert not errors, errors
    return errors


SIZES = [(320, 568), (390, 844), (466, 678), (678, 466), (669, 951),
         (951, 669), (626, 890), (890, 626), (1280, 800)]


def report(narrow=False):
    def row(name, app="write", installed="write", levels=("read", "write"), scope="repository"):
        base = {"metadata": "read", "contents": "write", "pull_requests": "read"}.get(name)
        return dict(name=name, app=app, installed=installed, extras=[] if base else levels,
                    defaultLevel=base, requestable=levels, scope=scope,
                    sensitive=levels if scope != "repository" else [], unrecognized=False)
    return dict(version=1, revision=("b" if narrow else "a") * 64, catalogue=dict(
        referenceComplete=True, permissions=[
            row("contents"), row("issues", installed="read" if narrow else "write",
                                 levels=["read"] if narrow else ["read", "write"]),
            row("pull_requests", "write", "read", ["read"]),
            row("checks", "read", "read", ["read"]),
            row("actions", "read", "read", []),
            row("deployments", "read", None, []),
            row("discussions", None, None, []),
            row("metadata", "read", "read", ["read"]),
            row("organization_projects", "admin", "admin", ["read", "write", "admin"], "organization"),
            row("email_addresses", None, None, [], "account"),
            row("new_permission_2027", "read", "read", ["read"], "other"),
            row("enterprise_custom_properties_and_other_long_permissions", None, None, [], "enterprise"),
        ]))


def scenario(page, root, shots, size, scheme):
    inventory = dict(status=200, report=report())
    errors = open_form(page, root, inventory)
    form = page.locator("form").filter(has=page.locator("#rule-repositories"))
    picker = form.locator(".github-picker")
    page.set_default_timeout(4000)
    form.locator("#rule-repositories").fill("orchard/harvest")
    review = picker.locator(".picker-review")
    search = picker.get_by_role("searchbox")
    issues = picker.locator('[data-name="issues"]')
    refresh = picker.locator(".picker-refresh")

    def shot(state):
        assert not errors, errors
        page.evaluate("() => Promise.all(document.getAnimations().map(a => a.finished.catch(() => {})))")
        assert page.evaluate("""() => [document.documentElement, ...document.querySelectorAll(
            '.github-picker[open],.github-picker[open] .picker-layout,.github-picker[open] .picker-item'
        )].every(n => n.scrollWidth <= n.clientWidth + 1)"""), (size, scheme, state)
        if picker.is_visible():
            expect(review).to_be_in_viewport(ratio=0.95)
            assert picker.locator(".picker-refresh").evaluate(
                "(button) => button.clientHeight < 2 * parseFloat(getComputedStyle(button).lineHeight) + 8 || button.clientHeight === 44")
        page.screenshot(path=shots / f"{size[0]}x{size[1]}-{scheme}-{state}.png")

    def entry(selector, name):
        field = page.locator(selector)
        field.evaluate("el => el.scrollIntoView({block:'center',behavior:'instant'})")
        shot(name)
        # warden-47s. Keep the full selected option clear of the arrow.
        assert field.evaluate("""select => {
            const style = getComputedStyle(select)
            const ctx = document.createElement('canvas').getContext('2d')
            ctx.font = style.font
            return ctx.measureText(select.selectedOptions[0].text).width
                + parseFloat(style.paddingLeft) + parseFloat(style.paddingRight)
                + parseFloat(style.fontSize) <= select.clientWidth
        }"""), (size, name)

    entry("#rule-mode", "entry")
    form.locator(".picker-open").click()
    expect(issues).to_have_count(1)
    expect(picker.locator(".picker-close")).to_be_focused()
    expect(review).to_be_disabled()
    shot("initial")
    expect(picker.locator('[data-name="contents"] button')).to_have_count(0)
    search.fill("comments")
    expect(issues).to_have_count(1)
    expect(picker.locator('[data-name="checks"]')).to_have_count(0)
    search.fill("")
    issues.get_by_role("button", name="Write").click()
    expect(review).to_be_enabled()
    picker.get_by_role("button", name="Selected", exact=True).click()
    expect(picker.locator(".picker-item")).to_have_count(1)
    shot("selected")
    inventory["report"] = report(narrow=True)
    refresh.click()
    expect(picker.locator(".picker-item")).to_have_count(0)
    expect(review).to_be_disabled()
    shot("changed")
    picker.get_by_role("button", name="Missing").click()
    expect(picker.locator('[data-name="deployments"]')).to_have_count(1)
    picker.get_by_role("button", name="Available").click()
    expect(picker.locator('[data-name="deployments"]')).to_have_count(0)
    search.fill("New permission 2027")
    picker.locator('[data-name="new_permission_2027"]').get_by_role("button", name="Read").click()
    inventory["status"] = 503
    refresh.click()
    expect(picker.locator(".picker-levels button").first).to_be_disabled()
    expect(refresh).to_be_enabled()
    expect(review).to_be_disabled()
    shot("offline")
    inventory["status"] = 200
    refresh.click()
    expect(review).to_be_enabled()
    search.fill("organization")
    admin = picker.get_by_role("button", name="Admin")
    admin.click()
    expect(picker.locator(".picker-count")).to_have_text("2 selected")
    shot("admin")
    # warden-47s. On the small phone the last letter moved to its own line.
    assert admin.evaluate("""button => {
        const text = document.createRange()
        text.selectNodeContents(button)
        return text.getClientRects().length === 1 && button.scrollWidth <= button.clientWidth
    }"""), size
    search.fill("")
    picker.get_by_role("button", name="All", exact=True).click()
    picker.locator(".picker-list").evaluate("(list) => list.scrollTop = list.scrollHeight")
    shot("last")
    review.click()
    page.wait_for_url("**/automatic/review?*")
    values = parse_qs(urlsplit(page.url).query)
    assert values["extras"] == ["new_permission_2027:read,organization_projects:admin"]
    assert values["catalogue_revision"] == ["b" * 64]
    assert values["repositories"] == ["orchard/harvest"]
    assert "expires_at" not in values
    expect(page.locator("body")).to_contain_text("organization_projects")
    expect(page.locator("body")).to_contain_text("orchard/harvest")
    shot("review")
    page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
    expect(page.get_by_role("button", name="Enable with passkey")).to_be_in_viewport()
    expect(page.get_by_text("Cancel", exact=True).first).to_be_in_viewport()
    shot("review-end")
    page.goto("https://broker.test/automatic")
    page.get_by_text("GitHub approvals", exact=True).click()
    owner = page.locator("#installation")
    choose = page.get_by_role("button", name="Choose GitHub permissions")
    entry("#installation-mode", "entry-install")
    # warden-47s. Look up and review the very same installation name.
    owner.fill("orchard,orchard")
    choose.click()
    expect(page.locator("#install-picker")).not_to_be_visible()
    owner.fill("  Orchard  ")
    choose.click()
    picker = page.locator("#install-picker")
    review = picker.locator(".picker-review")
    item = picker.locator('[data-name="issues"]')
    choice = item.get_by_role("button", name="Read")
    expect(choice).to_be_enabled()
    page.evaluate("() => Promise.all(document.getAnimations().map(a => a.finished.catch(() => {})))")
    item.evaluate("el => el.scrollIntoView({block:'center',behavior:'instant'})")
    label = item.locator("h3")
    expect(label).to_be_in_viewport()
    before = choice.bounding_box()
    shot("installation-before")
    choice.click()
    expect(choice).to_be_focused()
    after = choice.bounding_box()
    assert abs(after["y"] - before["y"]) < 1, (size, before, after)
    expect(label).to_be_in_viewport()
    shot("installation")
    review.click()
    page.wait_for_url("**/automatic/review?*")
    query = parse_qs(urlsplit(page.url).query)
    assert query["installation"] == ["orchard"] and query["scheduled"] == ["selected"]
    assert query["extras"] == ["issues:read"] and query["catalogue_revision"] == ["b" * 64]
    page.goto("https://broker.test/automatic")
    page.get_by_text("GitHub approvals", exact=True).click()
    owner.fill("  Orchard  ")
    choose.click()
    expect(picker).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator("#install-picker")).not_to_be_visible()
    expect(page.locator('[aria-controls="install-picker"]')).to_be_focused()
    page.locator("#installation-mode").select_option("all")
    entry("#installation-mode", "entry-all")
    page.locator(".all-review").click()
    page.wait_for_url("**/automatic/review?*")
    query = parse_qs(urlsplit(page.url).query)
    assert query["installation"] == ["orchard"]
    assert query["scheduled"] == ["all"] and "extras" not in query and "catalogue_revision" not in query
    assert not errors, errors


def run(browser, root):
    shots = root / "picker"
    shots.mkdir(exist_ok=True)
    for size in SIZES:
        for scheme in ("light", "dark"):
            viewport = dict(width=size[0], height=size[1])
            page = browser.new_page(viewport=viewport, color_scheme=scheme,
                                    record_video_dir=shots, record_video_size=viewport)
            video = page.video
            try:
                scenario(page, root, shots, size, scheme)
                print("PASS", *size, scheme, flush=True)
            except BaseException:
                page.screenshot(path=shots / "error.png")
                raise
            finally:
                page.close()
                video.save_as(shots / f"{size[0]}x{size[1]}-{scheme}.webm")
                video.delete()


if __name__ == "__main__":
    with sync_playwright() as p:
        shell = p.chromium.launch()
        try:
            run(shell, Path(sys.argv[1]))
        finally:
            shell.close()
