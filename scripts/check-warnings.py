"""Check that no approval page offers to approve while its warning is out of sight.

Run scripts/playwright-run.sh scripts/check-warnings.py <rendered pages>, with the directory
that scripts/screenshot-pages.sh wrote (<out-dir>/warden-pages). It opens every page of one
request and of a rule to review on small screens, light and dark, in the usual and in large text.
Where a button that approves shows as the page opens, all of its warnings must too. On the page
of a set, the choices for each permission follow its warnings instead. The field for the number of
releases that an owner approves unseen counts as a warning.

The page of a launcher's call says that there is more to read when, and only when, a part of the call
is out of sight beside that button. It also says so when the buttons come after the call, and where
they are. It never shows only the first pixels of a part. The run fails if it found no such page to check.

Nor is that page wider than the screen. The page of a git fetch says between its badge and the call that
its content is not shown, in view without scrolling on every one of these screens. That of a git push
says there that it is one and that its commits are not shown, under a badge that names the branch. That
of the list for a push says there that it only lists the branches. The run fails if it found no page of
one of the three.

The page of a call to a service shows its badge and its service, method and path without scrolling. Of a
long path it shows at least the first line. The run fails if it found no such page of a read or none of
a change.

The page of a command over SSH shows without scrolling the badge that says that it can modify files and
services, the line that says where and as whom it runs, and all of a short command or the first line of a
long one. In large text the command may be further down, if the buttons are too, after it. The run fails if
it found no such page of a command without input, of one whose input is shown
or of one whose input is not.

The page of a signature on a commit shows without scrolling its title, the badge that says that it can
sign one commit, the line under it that says that nobody checks what the commit changes, and the label
and all of the first line of the message. In large text the message may be further down, if the buttons
are too, after it. All of the line that says that warden does not sign for the committer, where a page
has it, is in view in either size of text. The page has its raw text and its identifiers only in its
details, which are closed: no ID of a git object, whole or abbreviated, no other hash and no written-out
character is in view, wherever on the page. Of a commit that is not shown, on a page without a message,
its own part has its SHA-256. The run fails if it found no such page of each kind in COMMIT_KINDS.

Where the buttons of the page of a launcher's call are pinned, their panel cuts no first line as the
page opens: a labelled part of the call that shows at all shows the whole first line of its label and
of its value. The run fails if it found no such page to check. Agents' pinned pages are not held to
this yet: theirs have no line that says there is more below, so moving a part under the panel would
hide it with nothing to say so, and how they should look is still to be designed.

The review of a rule for a launcher's calls is not wider than the screen, has one reach chosen, and has its
identifiers and the call that it approves only in its details, which are closed. That of a rule for any
command shows its red warning without scrolling. In large text the warning may be further down, if the
buttons are too, after it. The run fails if it found no such page of each kind in RULE_KINDS.

It opens with all that the chosen reach says above the panel with the buttons, in large text too: by itself,
from the link of a reach, and from there without JavaScript. Where another reach is out of sight on a page that
can approve, which takes JavaScript, something of the next one shows. Where it opens pinned, its first warning
does not start above the screen. The run fails if no review of a rule opens pinned at PINS_AT in text of the
usual size.

The page of a call whose command stopped waiting says so, and what an approval does then, right above the
buttons, and shows all of it if it shows any of them. At LEFT_PINS_AT it is pinned if the page of the same call
that waits is. The run fails if it found no such page of a pinned call. One with nothing to approve once has only
Deny, which then stands for that button in every rule above.

Once an end date is typed, the button that approves is off, the message that says why is in view, and the field and
the button that reviews the date can be brought above the panel.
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
    + '.app-key, .app-standing, .call-length, .not-signer, .rule-warning, .caller-left, #release-count';
  const seen = (node, points) => {
    const box = node.getBoundingClientRect();
    return points.every(([x, y]) => {
      const at = document.elementFromPoint(box.left + box.width * x, box.top + 1 + (box.height - 2) * y);
      return at !== null && (node.contains(at) || at.contains(node));
    });
  };
  const offers = [...document.querySelectorAll(
    '#approve, #set-up-rule, #enable-rule, .split:has(.caller-left):not(:has(#approve)) #deny')];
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
  // A left call with nothing to approve once does not say what is approved. It has the same notice.
  const end = document.querySelector('#approval > .col > .receipt-row, '
    + '.split:has(.caller-left):not(:has(#approve)) > .col > .call-length');
  const button = document.querySelector('#approve, .split:has(.caller-left):not(:has(#approve)) #deny');
  if (!end || !button || !/(Call|Command|Commit|Author) \\(from the launcher\\)/.test(document.body.innerText)) return null;
  const box = (node) => node.getBoundingClientRect();
  const shows = (node) => node !== null && node.checkVisibility();
  const panel = document.getElementById('approval').lastElementChild;
  const pinned = getComputedStyle(panel).position === 'sticky';
  const fold = pinned && getComputedStyle(panel).bottom === '0px' ? box(panel).top : innerHeight;
  const notice = document.querySelector('.call-length');
  const atEnd = document.querySelector('.call-length .at-end');
  const wrong = [];
  const parts = [...end.parentElement.children].filter((part) =>
    part.matches('.field, .danger-note, .badge, .not-signer') && part !== notice && part.checkVisibility());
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


# Which request of git the page of a launcher's call is of, and what is wrong with the line that says
# what the owner is not shown of it, or null on any other page. The line is between the badge and the
# call. All of it is in view as the page opens, and so is the badge of a push, which names the branch.
UNSHOWN = """() => {
  if (!document.querySelector('#approve, .split:has(.caller-left):not(:has(#approve)) #deny')) return null;
  const calls = [...document.querySelectorAll('#approval .request-bytes')].map((call) => call.innerText.trim());
  const push = calls.find((call) => call.startsWith('git push '));
  const of = push ? { kind: 'push', badge: '.badge.modify', says: ['git push', 'is not shown'] }
    : calls.includes('git fetch') ? { kind: 'fetch', badge: '.badge.readonly', says: ['is not shown'] }
    : calls.includes('list of branches for a git push')
      ? { kind: 'list for a push', badge: '.badge.readonly', says: ['only lists the branches'] } : null;
  if (!of) return null;
  const { kind } = of;
  const line = document.querySelector(`${of.badge} + .unseen`);
  if (!line || !of.says.every((said) => line.innerText.includes(said)) || !line.nextElementSibling.matches('.call-length')) {
    return { kind, wrong: [`nothing right under the badge says: ${of.says.join(', ')}`] };
  }
  const shows = (node) => {
    const box = node.getBoundingClientRect();
    return [0, 0.5, 1].every((y) => {
      const at = document.elementFromPoint(box.left + box.width * 0.1, box.top + 1 + (box.height - 2) * y);
      return at !== null && node.contains(at);
    });
  };
  const wrong = [];
  if (!shows(line)) wrong.push('what is not shown is out of sight');
  if (push) {
    const badge = line.previousElementSibling;
    const branch = push.slice('git push '.length);
    if (!badge.innerText.includes(branch)) wrong.push('the badge does not name the branch');
    if (!shows(badge)) wrong.push('the branch is out of sight');
  }
  return { kind, wrong };
}"""

# What `UNSHOWN` has to find at least one page of.
GIT_KINDS = ("fetch", "list for a push", "push")


# Whether the page of a launcher's call to a service is of a read or of a change, and what of it is out
# of sight as the page opens, or null on any other page. In view are the badge, which says which of the
# two it is, and the call: its service, its method and its path. Of one that is longer than a few lines
# the start is, up to the first line of the path, and the page says that there is more below.
SERVICE = """() => {
  if (!document.querySelector('#approve, .split:has(.caller-left):not(:has(#approve)) #deny')) return null;
  const calls = [...document.querySelectorAll('#approval .request-bytes')];
  const call = calls.find((node) => /^[\\w.-]+: [A-Z]+ \\//.test(node.innerText.trim()));
  if (!call) return null;
  const text = call.innerText.trim();
  const method = text.split(' ')[1];
  const kind = ['GET', 'HEAD', 'OPTIONS'].includes(method) ? 'read' : 'change';
  const badge = document.querySelector('#approval .badge');
  const says = kind === 'read' ? 'Read-only' : `Can modify: ${method}`;
  if (!badge || badge.innerText.trim() !== says) return { kind, wrong: [`no badge says: ${says}`] };
  const inView = (box) => [0, 0.5, 1].every((y) => {
    const at = document.elementFromPoint(box.left + Math.min(box.width * 0.1, 10), box.top + 1 + (box.height - 2) * y);
    return at !== null && document.getElementById('approval').firstElementChild.contains(at);
  });
  const range = document.createRange();
  range.selectNodeContents(call);
  if (text.length > 80) {
    const texts = document.createTreeWalker(call, NodeFilter.SHOW_TEXT);
    let node = texts.nextNode();
    while (node && !node.data.includes('/')) node = texts.nextNode();
    range.setEnd(node, node.data.indexOf('/') + 1);
  }
  const lines = [...range.getClientRects()].filter((rect) => rect.width && rect.height);
  const wrong = [];
  if (!inView(badge.getBoundingClientRect())) wrong.push('the badge is out of sight');
  if (!lines.length || !lines.every(inView)) wrong.push('the service, the method or the path is out of sight');
  return { kind, wrong };
}"""

# What `SERVICE` has to find at least one page of.
SERVICE_KINDS = ("read", "change")


# What the page of a launcher's command over SSH says of its input, and what is wrong with what it shows
# as it opens, or null on any other page. In view are the badge, the line right under it that says that it
# runs a command, where and as whom, and the command: all of a short one, and the first line of a long one.
# In large text the command may start lower, if the buttons come after it.
COMMAND = """(large) => {
  if (!document.querySelector('#approve, .split:has(.caller-left):not(:has(#approve)) #deny')) return null;
  const part = (label) => [...document.querySelectorAll('#approval > .col > .reason')]
    .find((node) => node.firstElementChild.textContent === `${label} (from the launcher)`);
  const command = part('Command')?.querySelector('.request-bytes');
  if (!command) return null;
  const input = part('Input');
  const kind = !input ? 'without input' : input.querySelector('.request-bytes') ? 'with its input shown' : 'with its input not shown';
  const badge = document.querySelector('#approval .badge');
  const line = document.querySelector('.badge.modify + .unseen');
  const wrong = [];
  if (badge?.innerText.trim() !== 'Can modify: files and services') wrong.push('the badge does not say what a command can modify');
  const said = /^This runs a command on (\\S+) as the user (\\S+)\\.$/.exec(line?.innerText.trim() ?? '');
  const access = [...document.querySelectorAll('#approval .field code')].map((node) => node.innerText.trim());
  if (!said || !access.includes(`ssh ${said[2]}@${said[1]}`)) wrong.push('nothing right under the badge says where and as whom it runs');
  const inView = (box) => [0, 0.5, 1].every((y) => {
    const at = document.elementFromPoint(box.left + Math.min(box.width * 0.1, 10), box.top + 1 + (box.height - 2) * y);
    return at !== null && document.getElementById('approval').firstElementChild.contains(at);
  });
  // Of its text alone: the box around that is as tall as all of it.
  const lines = (node) => {
    const range = document.createRange();
    range.selectNodeContents(document.createTreeWalker(node, NodeFilter.SHOW_TEXT).nextNode());
    return [...range.getClientRects()].filter((rect) => rect.width && rect.height);
  };
  if (!badge || !inView(badge.getBoundingClientRect())) wrong.push('the badge is out of sight');
  if (!line || !lines(line).every(inView)) wrong.push('where and as whom it runs is out of sight');
  const all = lines(command);
  const shown = command.innerText.length <= 80 ? all : all.slice(0, 1);
  const button = document.querySelector('#approve, .split:has(.caller-left):not(:has(#approve)) #deny').getBoundingClientRect();
  const passed = large && button.top > innerHeight && button.top > all.at(-1).bottom;
  if (!shown.length || !(shown.every(inView) || passed)) wrong.push('the command, or the start of a long one, is out of sight');
  return { kind, wrong };
}"""

# What `COMMAND` has to find at least one page of.
COMMAND_KINDS = ("without input", "with its input shown", "with its input not shown")


# What is wrong with what the page of a launcher's call says once its command stopped waiting, or null on
# any other page. It says what the buttons do, so it is read before them: it comes before them on the page
# and ends above them. All of it is in view as the page opens if anything of a button is, and it is right above
# them, so that it is on the way to them if the page has to be scrolled there. It names nothing.
LEFT = """() => {
  const line = document.querySelector("#approval .caller-left");
  const approve = document.querySelector('#approve, .split:has(.caller-left):not(:has(#approve)) #deny');
  if (!line || !approve) return null;
  const wrong = [];
  if (/[0-9a-f]{12}/.test(line.innerText)) wrong.push("what says that the command left has an identifier");
  const box = line.getBoundingClientRect();
  const buttons = [...document.querySelectorAll("#deny, #approve, #set-up-rule")];
  if (!buttons.every((button) => line.compareDocumentPosition(button) & Node.DOCUMENT_POSITION_FOLLOWING
      && button.getBoundingClientRect().top >= box.bottom)) {
    wrong.push("what says that the command left is not above the buttons");
  }
  const shows = (button) => {
    const at = button.getBoundingClientRect();
    return at.bottom > 0 && at.top < innerHeight;
  };
  const inView = [0, 0.5, 1].every((y) => {
    const at = document.elementFromPoint(box.left + box.width * 0.1, box.top + 1 + (box.height - 2) * y);
    return at !== null && line.contains(at);
  });
  if (buttons.some(shows) && !inView) wrong.push("a button is in view, and what says that the command left is not");
  if (!line.nextElementSibling?.contains(approve)) wrong.push("what says that the command left is not right above the buttons");
  return wrong;
}"""

# The size of screen at which that line takes no page its pinned panel, in the usual text: where the page of a
# call that waits is pinned, that of the same call is once its command left. The two have the same name but for
# "left-".
LEFT_PINS_AT = (320, 568)


# Which commit the page of a signature is of, and what is wrong with what it shows as it opens, or null on
# any other page. What the page is of is warden's own word for the access. In view are all of the title, the
# badge and the line right under it, and the label and the first line of the message, which in large text
# may start lower if the buttons come after them. Of a commit that is not shown, a warning says so instead.
# No hash and no written-out character is in view anywhere, but for the SHA-256 of a commit not shown.
COMMIT = """(large) => {
  if (!document.querySelector('#approve, .split:has(.caller-left):not(:has(#approve)) #deny')) return null;
  const access = [...document.querySelectorAll('#approval > .col .field.tight code')];
  if (!access.some((node) => node.textContent.trim() === 'commit signature')) return null;
  const parts = [...document.querySelectorAll('#approval > .col > .field')];
  const part = (label) => parts.find((node) => node.firstElementChild.textContent === label);
  const details = document.querySelector('#approval > .col > .disclosure');
  const raw = details?.querySelector('.request-bytes')?.textContent ?? '';
  const parents = raw.split('author ')[0].match(/parent [0-9a-f]+/g) ?? [];
  const blank = part('Message');
  const message = blank ?? part('Message (from the launcher)');
  const unshown = part('Commit (from the launcher)');
  const note = (said) => parts.some((node) => said.test(node.textContent));
  const merges = note(/^Merges \\d+ commits$/);
  const notSigner = document.querySelector('#approval > .col > .not-signer');
  const kind = unshown ? 'not shown' : blank ? 'without a message'
    : note(/^This commit carries the tag that it merged\\. It is in Details\\.$/) ? 'with a merged tag'
    : merges ? 'of a merge'
    : /^The committer is not .+, for whom Warden’s key signs\\.$/.test(notSigner?.textContent ?? '') ? 'not for the signer'
    : part('Committer (from the launcher)') ? 'by another committer'
    : message?.querySelector('li') ? 'with a list' : 'shown';
  const wrong = [];
  if (merges !== parents.length > 1) wrong.push('it is wrong about being a merge');
  if (!details || details.open || details.querySelector('summary').textContent !== 'Details') wrong.push('no closed details');
  // Without what is in the closed details. The part of a commit that is not shown has its SHA-256, on a
  // page that has no message.
  const exempt = message ? null : unshown;
  const seen = [];
  const texts = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (texts.nextNode()) {
    const node = texts.currentNode;
    if (node.parentElement.checkVisibility() && !exempt?.contains(node)) seen.push(node.data);
  }
  const found = seen.join('').match(/[0-9a-f]{40,}|SHA256:\\S+|\\\\u\\{[0-9a-f]+\\}/gi) ?? [];
  if (found.length) wrong.push(['raw text or an identifier is in view', found]);
  // Nor the start of an ID of the tree or of a parent, as git abbreviates one.
  const ids = raw.split('author ')[0].match(/[0-9a-f]{40,}/g) ?? [];
  if (!unshown && !ids.length) wrong.push('the raw commit has no ID to look for');
  const short = ids.map((id) => id.slice(0, 7)).filter((start) => seen.join('').includes(start));
  if (short.length) wrong.push(['an abbreviated object ID is in view', short]);
  if (!unshown && !/[0-9a-f]{40}/.test(details?.textContent ?? '')) wrong.push('the details have no ID of a git object');
  const title = document.querySelector('#approval h1');
  const badge = document.querySelector('#approval .badge');
  const line = document.querySelector('.badge.modify + .unseen');
  if (!message && !unshown) wrong.push('no part of it is the message');
  // Once its command left, nothing has a commit signed of which a part is not shown.
  const isOver = document.querySelector('#approve') === null;
  const asks = isOver ? /^Request for \\S+ to sign one commit for \\S+$/ : /^Allow \\S+ to sign one commit for \\S+\\?$/;
  if (!asks.test(title?.textContent.trim() ?? '')) wrong.push('the title does not say that it signs one commit');
  if (badge?.innerText.trim() !== 'Can sign one commit') wrong.push('the badge does not say that it can sign one commit');
  const unchecked = isOver ? 'Warden does not check what a commit changes, and a signature is valid in any repository.'
    : 'Warden signs this commit. It does not check what the commit changes, and the signature is valid in any repository.';
  if (line?.innerText.trim() !== unchecked) wrong.push('nothing right under the badge says that the changes are not checked and that the signature is valid in any repository');
  const inView = (box) => [0, 0.5, 1].every((y) => {
    const at = document.elementFromPoint(box.left + Math.min(box.width * 0.1, 10), box.top + 1 + (box.height - 2) * y);
    return at !== null && document.getElementById('approval').firstElementChild.contains(at);
  });
  const lines = (node) => {
    const range = document.createRange();
    range.selectNodeContents(node);
    return [...range.getClientRects()].filter((rect) => rect.width && rect.height);
  };
  for (const [what, node] of [['title', title], ['badge', badge], ['line under the badge', line]]) {
    if (!node || !lines(node).length || !lines(node).every(inView)) wrong.push(`the ${what} is out of sight`);
  }
  // That warden does not sign for the committer is read before the decision, in large text too.
  if (notSigner && !lines(notSigner).every(inView)) wrong.push('that warden does not sign for the committer is out of sight');
  if (message) {
    const subject = message.querySelector('.subject') ?? message.lastElementChild;
    if (blank && subject.textContent !== 'No message') wrong.push('it does not say that there is no message');
    const all = [message.firstElementChild, subject].flatMap(lines);
    const button = document.querySelector('#approve, .split:has(.caller-left):not(:has(#approve)) #deny').getBoundingClientRect();
    const passed = large && button.top > innerHeight && button.top > all.at(-1).bottom;
    if (!all.every(inView) && !passed) wrong.push('the first line of the message is out of sight');
  } else if (!/size and the hash of this commit/.test(document.querySelector('#approval .danger-note')?.innerText ?? '')) {
    wrong.push('no warning says that the commit is not shown');
  }
  return { kind, wrong };
}"""

# What `COMMIT` has to find at least one page of.
COMMIT_KINDS = ("shown", "with a list", "of a merge", "with a merged tag", "by another committer",
                "not for the signer", "without a message", "not shown")


# Whether the review of a rule for a launcher's calls is of one for any command, and what is wrong with
# what it shows as it opens, or null on any other page. An identifier is a hash, warden's own IDs, a number
# as long as those of GitHub, or anything set as code but the words of the fingerprint, which the owner compares.
RULE = """(large) => {
  const review = document.querySelector('main.review.of-call');
  const button = document.getElementById('enable-rule');
  if (!review || !button) return null;
  const kind = review.querySelector('h1').innerText.includes('run any command') ? 'for any command' : 'for other calls';
  const wrong = [];
  const details = review.querySelector(':scope > .disclosure');
  if (!details || details.open || details.querySelector('summary').textContent.trim() !== 'Details') wrong.push('no closed details');
  if (!details?.querySelector('.request-bytes')) wrong.push('the details do not have the call');
  if (review.querySelectorAll('.reach .choice[aria-current="true"]').length !== 1) wrong.push('not one reach is chosen');
  const seen = [];
  const texts = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (texts.nextNode()) {
    if (texts.currentNode.parentElement.checkVisibility()) seen.push(texts.currentNode.data);
  }
  const found = seen.join(' ').match(/\\b[0-9a-f]{32,}\\b|SHA256:\\S+|\\b\\d{6,}\\b/gi) ?? [];
  found.push(...[...review.querySelectorAll('code, .request-bytes')].filter((node) => node.checkVisibility() && !node.closest('.fp')).map((node) => node.innerText));
  if (found.length) wrong.push(['an identifier or raw text is in view', found]);
  if (kind === 'for any command') {
    const warning = review.querySelector(':scope > .danger-note');
    const box = warning?.getBoundingClientRect();
    const inView = warning && [0, 0.5, 1].every((y) => {
      const at = document.elementFromPoint(box.left + box.width * 0.1, box.top + 1 + (box.height - 2) * y);
      return at !== null && warning.contains(at);
    });
    const top = button.getBoundingClientRect().top;
    const passed = large && warning && top > innerHeight && top > box.bottom;
    if (!inView && !passed) wrong.push('the warning of a rule for any command is out of sight');
  }
  return { kind, wrong };
}"""

# What `RULE` has to find at least one page of.
RULE_KINDS = ("for any command", "for other calls")

# What is wrong with where the review of a rule opens, or null on any other page. All that the chosen reach says
# is above the panel with the fingerprint and the buttons. While that is pinned, a reach that is under it
# is not all out of sight: something of the next one shows.
OPENS = """() => {
  const review = document.querySelector('main.review.of-call');
  const row = review?.querySelector('.reach .choice[aria-current="true"]');
  if (!row) return null;
  const wrong = [];
  const range = document.createRange();
  range.selectNodeContents(row);
  const lines = [...range.getClientRects()].filter((rect) => rect.width && rect.height);
  const panel = review.lastElementChild;
  const fold = panel.getBoundingClientRect().top;
  const end = Math.max(...lines.map((rect) => rect.bottom));
  if (end > fold + 0.5) wrong.push(`what the chosen reach says ends ${Math.round(end - fold)} px under the panel`);
  const isPinned = getComputedStyle(panel).position === 'sticky';
  if (isPinned && Math.min(...lines.map((rect) => rect.top)) < 0) wrong.push('what the chosen reach says starts above the screen');
  const warning = [...review.querySelectorAll('.danger-note, .sensitive-line, .replaces, .rule-warning')]
    .find((each) => each.checkVisibility());
  if (isPinned && warning && warning.getBoundingClientRect().top < -0.5) wrong.push('the first warning starts above the screen');
  const shown = Math.min(fold, innerHeight);
  const next = [...review.querySelectorAll('.reach .choice')].find((each) => each.getBoundingClientRect().bottom > shown);
  const decides = document.getElementById('enable-rule').checkVisibility();
  if (decides && next && next.getBoundingClientRect().top + 16 > shown) wrong.push('nothing shows that there is another reach');
  return { isPinned, wrong };
}"""

# The size of screen at which some review of a rule is pinned: were none, what is asked of a pinned one
# would be asked of nothing.
PINS_AT = (390, 844)


# What is wrong once the owner typed an end date that is not reviewed yet: the message says why the button
# is off, and the browser can bring the field and the button that reviews the date to above the panel.
TYPED = """() => {
  const review = document.querySelector('main.review.of-call');
  const panel = review.lastElementChild;
  const wrong = [];
  const above = (node, what) => {
    node.scrollIntoView({ block: 'nearest' });
    const pinned = getComputedStyle(panel).position === 'sticky';
    const fold = pinned ? Math.min(panel.getBoundingClientRect().top, innerHeight) : innerHeight;
    const box = node.getBoundingClientRect();
    if (box.top < -0.5 || box.bottom > fold + 0.5) wrong.push(`${what} cannot be brought into view`);
  };
  if (!document.getElementById('enable-rule').disabled) wrong.push('the rule can be saved with an end that is not reviewed');
  const message = document.getElementById('result');
  // In a pinned panel it is in view wherever the page is. Otherwise it is under the button that it is about.
  if (getComputedStyle(panel).position !== 'sticky') message.scrollIntoView({ block: 'nearest' });
  const box = message.getBoundingClientRect();
  if (!message.textContent || box.top < 0 || box.bottom > innerHeight + 0.5) wrong.push('why it cannot be saved is out of sight');
  above(document.getElementById('rule-end'), 'the end date field');
  above(review.querySelector('.rule-form button[type="submit"]'), 'the button that reviews the end date');
  return wrong;
}"""


def typed_wrong(page):
    """What is wrong on the review of a rule once an end date is typed into it."""
    page.locator("main.of-call > .duration > summary").click()
    page.locator("#rule-end").fill("2027-03-01T09:00")
    return page.evaluate(TYPED)


def opens_wrong(browser, address, options, styles):
    """Whether the review of a rule at `address` opens pinned, and what is wrong with where it opens: by
    itself, from the link of a reach, and from there without JavaScript, when there is no button that
    approves."""
    pinned, wrong = False, []
    for script, anchor in ((True, ""), (True, "#chosen"), (False, "#chosen")):
        context = browser.new_context(java_script_enabled=script, **options)
        if styles:
            context.route("**/*.css", styles)
        page = context.new_page()
        page.goto(address + anchor)
        found = page.evaluate(OPENS)
        if found:
            pinned = pinned or (not anchor and found["isPinned"])
        if found and found["wrong"]:
            wrong.append([f"opened {anchor or 'by itself'} {'with' if script else 'without'} JavaScript", *found["wrong"]])
        context.close()
    return pinned, wrong


# The parts of the call of which the pinned panel hides a first line although something of them shows
# above it, or null on a page without a pinned panel. A part is its label and then its value.
CUT = """() => {
  const approval = document.getElementById('approval');
  const panel = approval?.lastElementChild;
  if (!panel || getComputedStyle(panel).position !== 'sticky' || getComputedStyle(panel).bottom !== '0px') return null;
  const fold = panel.getBoundingClientRect().top;
  // Where the first line of the text of `node` ends.
  const firstLine = (node) => {
    const texts = document.createTreeWalker(node, NodeFilter.SHOW_TEXT);
    const lines = [];
    while (texts.nextNode()) {
      if (!texts.currentNode.textContent.trim()) continue;
      const range = document.createRange();
      range.selectNodeContents(texts.currentNode);
      lines.push(...[...range.getClientRects()].filter((rect) => rect.width && rect.height));
    }
    if (!lines.length) return 0;
    const first = lines.reduce((a, b) => (b.top < a.top ? b : a));
    return Math.max(...lines.filter((rect) => rect.top < first.top + first.height / 2).map((rect) => rect.bottom));
  };
  const parts = [...approval.firstElementChild.children].filter((part) =>
    part.matches('.field, .danger-note, .receipt-row') && part.checkVisibility());
  return parts.filter((part) => part.getBoundingClientRect().top < fold
      && [...(part.matches('.receipt-row') ? [part] : [...part.children].slice(0, 2))]
        .some((node) => node.checkVisibility() && firstLine(node) > fold + 0.5))
    .map((part) => ['a first line is cut', part.innerText]);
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
                   if re.search(r'id="(approve|enable-rule)"|class="caller-left"', page.read_text()))
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=pages))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    failed, checked, launcher_calls, left_calls, pinned, pinned_rules = 0, 0, 0, 0, 0, 0
    pinned_left = 0
    of_git = dict.fromkeys(GIT_KINDS, 0)
    of_service = dict.fromkeys(SERVICE_KINDS, 0)
    of_command = dict.fromkeys(COMMAND_KINDS, 0)
    of_commit = dict.fromkeys(COMMIT_KINDS, 0)
    of_rule = dict.fromkeys(RULE_KINDS, 0)
    with sync_playwright() as p:
        # Only Playwright's own headless shell, never an installed Chrome.
        browser = p.chromium.launch()
        try:
            for width, height in SIZES:
                for mode in ("light", "dark"):
                    for text in ("usual", "large"):
                        options = {"viewport": {"width": width, "height": height}, "color_scheme": mode}
                        styles = None
                        if text == "large":
                            def styles(route):
                                route.fulfill(content_type="text/css", body=larger(
                                    (pages / route.request.url.split("/", 3)[3]).read_text()))
                        context = browser.new_context(**options)
                        if styles:
                            context.route("**/*.css", styles)
                        page = context.new_page()
                        pinned_names = set()
                        for name in names:
                            page.goto(f"http://127.0.0.1:{server.server_port}/{name}.html")
                            unsaid = page.evaluate(UNSAID)
                            launcher_calls += unsaid is not None
                            unseen = page.evaluate(UNSEEN)
                            if unsaid is not None:
                                unseen += unsaid + page.evaluate(TOO_WIDE)
                            unshown = page.evaluate(UNSHOWN)
                            if unshown is not None:
                                of_git[unshown["kind"]] += 1
                                unseen += unshown["wrong"]
                            service = page.evaluate(SERVICE)
                            if service is not None:
                                of_service[service["kind"]] += 1
                                unseen += service["wrong"]
                            command = page.evaluate(COMMAND, text == "large")
                            if command is not None:
                                of_command[command["kind"]] += 1
                                unseen += command["wrong"]
                            left = page.evaluate(LEFT)
                            left_calls += left is not None
                            unseen += left or []
                            commit = page.evaluate(COMMIT, text == "large")
                            if commit is not None:
                                of_commit[commit["kind"]] += 1
                                unseen += commit["wrong"]
                            rule = page.evaluate(RULE, text == "large")
                            if rule is not None:
                                of_rule[rule["kind"]] += 1
                                unseen += rule["wrong"] + page.evaluate(TOO_WIDE)
                                pins, wrong = opens_wrong(browser, page.url, options, styles)
                                unseen += wrong
                                pinned_rules += pins and text == "usual" and (width, height) == PINS_AT
                                # Last: it changes the page.
                                unseen += typed_wrong(page)
                            # Only a launcher's call: see above why agents' pages are not held to this yet.
                            cut = page.evaluate(CUT) if unsaid is not None else None
                            pinned += cut is not None
                            unseen += cut or []
                            if cut is not None:
                                pinned_names.add(name)
                            checked += 1
                            if unseen:
                                failed += 1
                                print(f"FAILED: {name} at {width}x{height}, {mode}, {text} text: {unseen}")
                        context.close()
                        if text == "usual" and (width, height) == LEFT_PINS_AT:
                            for name in names:
                                if "-left-" not in name or name.replace("-left-", "-") not in pinned_names:
                                    continue
                                pinned_left += 1
                                if name not in pinned_names:
                                    failed += 1
                                    print(f"FAILED: {name} at {width}x{height}, {mode}: it is not pinned, "
                                          "and the page of the same call that waits is")
        finally:
            browser.close()
            server.shutdown()
    if not launcher_calls:
        print("FAILED: found no page of a launcher's call to check")
    for kind, found in of_git.items():
        if not found:
            print(f"FAILED: found no page of a launcher's git {kind} to check")
    for kind, found in of_service.items():
        if not found:
            print(f"FAILED: found no page of a launcher's {kind} of a service to check")
    for kind, found in of_command.items():
        if not found:
            print(f"FAILED: found no page of a launcher's command {kind} to check")
    for kind, found in of_commit.items():
        if not found:
            print(f"FAILED: found no page of a signature on a commit {kind} to check")
    for kind, found in of_rule.items():
        if not found:
            print(f"FAILED: found no review of a rule {kind} of a launcher to check")
    if not pinned:
        print("FAILED: found no page of a launcher's call with a pinned panel to check")
    if not pinned_rules:
        print(f"FAILED: found no pinned review of a rule at {PINS_AT[0]}x{PINS_AT[1]} to check")
    print(f"{checked} checked, {failed} failed, {launcher_calls} of them of a launcher's call ({pinned} of those "
          f"with a pinned panel), of git: " + ", ".join(f"{found} {kind}" for kind, found in of_git.items())
          + ", of a service: " + ", ".join(f"{found} {kind}" for kind, found in of_service.items())
          + ", of a command: " + ", ".join(f"{found} {kind}" for kind, found in of_command.items())
          + ", of a commit: " + ", ".join(f"{found} {kind}" for kind, found in of_commit.items())
          + ", of a rule: " + ", ".join(f"{found} {kind}" for kind, found in of_rule.items())
          + f" ({pinned_rules} of them pinned at {PINS_AT[0]}x{PINS_AT[1]})")
    kinds = [*of_git.values(), *of_service.values(), *of_command.values(), *of_commit.values(), *of_rule.values()]
    if not left_calls:
        print("FAILED: found no page of a call whose command stopped waiting to check")
    if not pinned_left:
        print(f"FAILED: found no call to compare at {LEFT_PINS_AT[0]}x{LEFT_PINS_AT[1]} with the same one once its command left")
    all_found = checked and launcher_calls and left_calls and pinned_left and pinned and pinned_rules and all(kinds)
    return 1 if failed or not all_found else 0


if __name__ == "__main__":
    sys.exit(main())
