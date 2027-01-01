# Design language: Sky Guard

Every page of the approval UI uses this design language: the same tokens,
components and mascot, and no page-specific colours or one-off components.
A pull request that adds or changes a page includes screenshots of it (see
[Screenshots](#screenshots)).

The broker’s rendered pages are the visual reference. Generate them with the
[screenshot script](#screenshots). The older standalone files in
[`design/reference/`](design/reference/) illustrate the original design.

## Principles

- **The decision comes first.** Ask a plain-language question naming the
  agent and permission. Keep the scope, effects and agent’s reason visible.
  Use disclosures for addresses, identifiers and extra context. Give Deny and
  Approve once equal space. Always approve… opens a separate review. Where warden cannot make a
  rule of the request, a muted line (`.detail`) in its place says why.
- **A page says first what the request is about, in text that is easy to read.** Text that people wrote for
  people is set as such: its first line leads, and its paragraphs and lists are paragraphs and lists. Raw text, hashes
  and other identifiers are behind **Details**, closed until the owner opens it. The form is always Warden's own markup
  around escaped text. Nothing in the text becomes a link, an image or a heading. The page of a signature on a commit
  follows this now, and the others as they are reworked. The fingerprint stays in view on every approval page, and a
  commit that is not shown has its size and its SHA-256 in view, as there is nothing else to show of it.
- **Colourful but calm.** One colour family (cobalt) with one accent
  (sunflower) used sparingly: the mascot's plume and keyhole, live indicators.
  The accent never carries text.
- **Phone first, any shape.** The owner approves on a phone, including a
  foldable used folded or unfolded, in either orientation. Desktop works too.
- **Nothing external.** The broker's content security policy allows no
  external fonts, stylesheets, scripts or images: system fonts, CSS from the
  broker, the mascot as inline SVG.

## Tokens

| Token | Light | Dark | Use |
|---|---|---|---|
| `--ground` | `#F3F6FD` | `#0B1530` | Page background |
| `--surface` | `#FFFFFF` | `#142348` | Cards, header, decision panel |
| `--ink` | `#0F1E3D` | `#EAF0FF` | Body text |
| `--muted` | `#4A5A7C` | `#A5B4D8` | Labels, secondary text |
| `--line` | `#DDE5F5` | `#22346A` | Borders, dividers |
| `--primary` | `#2557D6` | `#8FB0FF` | Approve button, agent and target names, links |
| `--on-primary` | `#FFFFFF` | `#0B1530` | Text on `--primary` |
| `--soft` | `#E3EBFC` | `#1B2D5C` | Chips, segmented control track, read-only badge |
| `--soft-ink` | `#1D45AB` | `#C9D7FF` | Text on `--soft` |
| `--raised` | `#FFFFFF` | `#2B4180` | Selected segment's fill, lifted above its `--soft` track; its `--primary` border carries the 3:1 |
| `--accent` | `#F5B800` | `#F5B800` | Mascot plume and keyhole, live dot; never text |
| `--accent-edge` | `#9A6B00` | `#F5B800` | Edge of the live dot, so it keeps 3:1 against a light card |
| `--warn-bg` / `--warn-ink` / `--warn-line` | `#FFF1D6` / `#7A3300` / `#C25100` | `#3A2306` / `#FFD08A` / `#E08A2C` | "Can modify" badge; the warnings that the server's clock is wrong and that audit log entries are waiting |
| `--deny` | `#B42318` | `#FF8A80` | Deny and Revoke buttons; a sensitive GitHub permission and its note; the plain token note |

Dark mode follows `prefers-color-scheme`. (The reference pages switch with a
`dark` class on `<html>` so both modes can be captured.) All text pairs meet
WCAG AA contrast in both modes.

## Type and shape

- **Fonts**: `system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`; and
  `ui-monospace, SFMono-Regular, Menlo, monospace` for fingerprints, access
  lines and ids.
- **Headings**: bold, `letter-spacing: -0.025em`; page title 29 px (21–23 px on
  short screens).
- **Labels**: 12 px, bold, uppercase, `letter-spacing: 0.06em`, `--muted`.
- **Radii**: cards 18 px, buttons 14 px, chips and pills fully rounded.
- **Borders**: 1 px `--line`; almost no shadows (only the selected segment).
- **Touch targets**: at least 44 px high.

## Components

- **Header**: mascot (38 px) and the `warden` wordmark; navigation (Pending,
  Access, History, Enroll a passkey) inline from 720 px, behind a menu
  button below. Its two `<nav>` landmarks have different labels, "Main" and
  "Main menu".
- **Status chip**: pill on `--soft`, an icon and short text ("Pending ·
  expires in 9 min", "Approved").
- **Card**: `--surface`, label / value fields.
- **Badges**: read-only (lock icon, `--soft` with a `--primary` border) and
  can modify (warning icon, `--warn-*`), always with text, never colour alone.
- **Repository count notice** (`.notice-count`): a pill on `--soft` / `--soft-ink`,
  without border or icon, saying how many repositories a GitHub token request
  covers. It informs and is never a warning: the one orange badge stays the push
  warning.
- **Also live** (`.also-live`): a panel on `--soft`, without icon, listing the agent's
  other grants on a GitHub token request's repositories, which approving leaves as they
  are: repositories, permissions (extras and sensitive ones marked as below) and the end's
  date and time, all in `--soft-ink`. It informs and is never a warning, and nothing in it
  acts on those grants.
- **Left out** (`.left-out`): on the approval page of a part of a request, a panel that looks like
  Also live, with the heading "You are leaving out" and the repositories and permissions, or the
  HTTP methods of an API request, as text.
  The links **Change** and **Back to everything asked** follow it. The chip above the
  repositories says what there is less of, as the first screen of a phone shows no more:
  "3 of the 10 repositories asked for", "Fewer permissions than asked for", or "3 of the 10
  repositories asked for, with fewer permissions". A name moves to the next line whole, and
  breaks only when it is longer than a line. A decision takes away what is said of denying,
  and a denial the panel too. The chip stays with the list it describes.
- **Choice rows** (`.choice`): on the page "Choose what to allow", one row for each repository and
  permission, or each method of an API request with a line saying whether it reads or modifies, at least 44 px high with a `--line` divider above. The whole row is the label of its 24 px
  checkbox. Permissions keep their marks, and a line under the name says what a sensitive one
  can do. Ticks that cannot change are disabled, with one sentence above that says why. **Back** and
  **Review** are pinned at the bottom. Ticks and Approve once never share a page.
- **Extra GitHub permissions** (`code.perm`): the permissions a token request or
  grant holds beyond the owner's default are marked in the permission list, never
  by colour alone. A read extra (`.extra-read`) has a dotted underline, a write
  extra (`.extra-write`) is bold with a solid underline, and the count ("N beyond
  the default") follows the list. A sensitive permission (`.sensitive`), of the default
  or an extra, is in
  `--deny`, bold, with a double underline, and wins over the read and write marks. The list
  names the sensitive ones first.
  When a request holds extras, one sentence says that every session of the agent gets them.
- **Sensitive line** (`.sensitive-line`): "Sensitive: " and the name, or for more than one
  their number ("7 sensitive: ") and the names, at 15 px / 700 in
  `--deny` with a warning icon, directly under the heading of the approval page and of the review
  of a rule. The names are sorted by what they allow, `admin` first, then `write`, then `read`,
  and by name within each, as in the notification: what does not fit is the weakest. It is there
  only when the access holds a sensitive permission, and wraps when it names many. Nothing whose
  length the agent chooses comes before it: repositories, other extras and replaced grants follow.
  It must show without scrolling at 320 × 568.
- **Sensitive note** (`.sensitive-note`): under the permission list, with a 1.5 px `--deny`
  frame, a warning icon and the heading "Sensitive permissions", then one fixed
  line for each: the permission and what it can do. It uses no new colour.
- **List of trusted apps** (`/apps`, from Access): one `.rule-card` for each app, those that are trusted first. It has
  the name, the whole fingerprint of the key, and each role with one line: **Ends**, **Ended** or **Removed** and
  when. Only what still holds has a button, "Remove the launcher role" or "Remove app", which names what goes.
  Each opens the confirmation of a saved rule, which names the app and says what ends. A removed app has the
  chip "Removed" and no button.
- **List of approver devices** (`/devices`, from Access): as the list of trusted apps, one `.rule-card` for
  each phone. First comes the card **Enroll a phone**, with one field for the code that the phone shows. Its
  result stays in that card, under **Continue**, as the list below can be long. A code that is known opens
  the same confirmation as a removal, which names the app and what the app calls the phone, says what the
  code does not prove, and has the button **Enroll with passkey**. An enrolment that is refused after the
  passkey says why in the confirmation, where only **Cancel** is left. However the confirmation closes,
  focus goes back to the code. The page never shows a code. A phone that saved rules which still approve
  requests lists them in one sentence each, with **Stop a rule under Access**, also once it is removed, and the
  confirmation of its removal says that they go on. Without a receipt key, or with a wrong clock,
  the card is not there and the page says why.
- **Trusted app**: a request to trust an app asks "Trust desk-app as an approval screen?". The same
  note comes right under the question, before the agent's reason, on Pending too: its heading says
  what is asked ("Makes this app an approval screen"), which stays true once the request is denied or over,
  and its line says what the role allows and what it does not. A second paragraph says what both roles allow together, only
  when the app has the other one already. On a screen up to 700 px tall the note is then smaller and closer together, so that
  the buttons stay in view as they do for one role. The app's name and the whole fingerprint of its key follow, and
  whether warden knows the app. The key and that line are what the owner checks, so like a warning they are
  never out of sight while Approve is not. The duration row reads **Trusted for**. There is one button to approve,
  **Approve**, and the reason that no rule can. The receipt keeps the key, drops the line on what warden
  knew before, and leads to History, which says when the role ends.
- **Launcher operation**: a call through `warden launch`. The same note, right under the title,
  says in one bold line the worst the call can do. A call that only reads has the Read-only
  badge there instead, and a plain line under it when the answer tells more than most, such as the
  policy file of a tailnet. On Pending, Access and the pages of a rule, another plain line follows
  when there is more to know of the call, such as that its token has every tag of the tailnet; the
  approval page says it with what the call does. On the page of a rule the note and these lines come
  above its sentence when that names something of more than 128 characters. Every page takes these
  words, and what the call does, from its type of call, so that they are the same on all of them. A call whose type warden does not know, or can no
  longer read, has the note. The note adds a sentence when a deployment also returns a log. Then what
  the call targets, as warden reads it (`.target`, 14 px): namespace, region and, for a
  registration, a plan or a deployment, the job. For Tailscale it is the tailnet. Then the call, method and path, and for a
  deployment both of its steps, and then the reason. The agent writes the call and the reason, so
  neither may push the target off a phone's screen. A bold line under the target says "This call
  has 648 characters. Scroll to read all of it." whenever a part of the call can be out of sight at
  320 × 568 under the longest note: from 65 characters on, those of the names in the target
  and of the agent and the target in the question included. What the body of a call to Tailscale asks
  of a key counts as a part of the call. Names of more than 52 characters in
  all leave no room for that line above a pinned
  panel. The decision then follows everything else on the page (`.unpinned`), on every screen.
  A stop in every region says so where the region is. When Nomad finds what the call names by its
  ID, a line under the names says that it does not check the namespace. For a call that warden does
  not know, that line says that warden cannot tell whether the names limit it. Both limits are
  then 8 characters lower.
  After the reason come what the call does and the repository, what the agent gets back,
  **Approves** ("One call" or "One deployment, up to 5 minutes from approval") and
  Technical details with the headers and body. The decision panel holds only the fingerprint and
  the buttons, which leaves room for the target at 320 × 568. Pending and Access repeat the note,
  and say so when they shorten a long path: the whole path is in the details. History says the same words without red, as nothing is decided
  there. A chip on Access says "One call" or "One deployment". When a
  rule stands behind it, a second chip says "Auto-approved", or "Rule linked" when the owner saved
  the rule with this approval, and a link leads to that version of the rule. A grant has the same
  chip and link. Below 360 px the fingerprint is
  13 px, so that any five words take two lines.
  A call to AWS can have several warnings, the worst first. The red ones are lines of one note, a change that is
  not red has the orange badge, and a read has a plain line and never the Read-only badge. The target
  starts with the operation, or ends with it when warden does not know it, as the agent then wrote the name. Most of these calls are
  a `POST /`, so the body is on the page under the call, and above it any header that tools do not send with every
  call. Both have the bar of a reason and a heading that ends "(from the agent)". A form is one `name = value` line
  per field, and any other text is as it was sent. A page shows 1,000 bytes of each, and where it cuts one it says in
  bold how many of how many. The headers that decide most, such as who may read an object of S3, come before that and are never
  left out: each has a bar of its own under the one heading "Headers (from the agent)", with up to 200 bytes of its value and
  the same words under it if it is cut. What follows them is then "Other headers (from the agent)". A byte that is no text
  is `\xff`, with its own value. The line "This call has N characters" is only for a call that a phone does not show whole, where a short line counts as a whole one. It is "This
  page shows N characters of this call and not all of it" when a part, such as the headers of every tool, is only in
  the details. A name that warden does not know is code, as the agent wrote it, also in a rule. The decision always
  follows everything else (`.unpinned`). Lists shorten a long name as they do a path.
- **A launcher's call**: a call that a trusted app asks for, with the layout of a launcher operation. Every value
  that the launcher wrote has the bar of a reason (`.reason`) and a heading that ends "(from the launcher)", so that
  they look like one family; warden's own lines have no bar. From the top: the badge, the call (method, path and
  query), a `.danger-note` when the launcher gave only the size and hash of the body, the session, the project and
  the body. The warning of a GraphQL call names the permissions that are only claimed, and says that warden has not
  checked the repository yet. The call and the body are `code.request-bytes`, read left to right. Of a body that is not
  shown, only the size and the hash are code, and the words around them are a `.detail`. The page of a git fetch
  says right under its badge, above everything that can be out of sight, "What it asks git for is not shown. Warden
  checks that it only reads." (`.unseen`). That of a git push says there "This is a git push. What its commits contain is not
  shown.", under a badge that names the branch, and has the two commits and the pack after the project. Its details say
  that it can also remove commits from the branch, unless it creates the branch. That of the list of
  branches says "It only lists the branches and tags. The push
  itself needs its own approval." That of a command over SSH says there "This runs a command on build-host as the user
  deploy.", and the command and its input are in the places of the call and the body. All of a command of two lines is in
  view beside the buttons at 320 × 568, unless its target and its user have long names or its input is not shown: the
  buttons then follow the call. That of a signature on a commit says there "Warden signs this commit. It does not check
  what the commit changes, and the signature is valid in any repository.", under the badge "Can sign one commit". Right under
  that, if the committer is not the one for whom Warden's key signs, a plain warning says so (`.not-signer`), which is in view
  like every warning. Its line about what is below says "this commit" and not "this call". In the place of the
  call it has the message (`.message`): its first line in bold, with paragraphs and lists under it, or "No message" in Warden's
  words. Then come the author, the committer if that is another one, and in plain lines without a bar "Merges 2 commits" or
  "The first commit of a history", and "This commit carries the tag that it merged. It is in Details." An approver device has
  these lines in the same order. Its disclosure is called
  Details, and has the access, the signing key, what a signature means, the tree, the parents, the dates and any other header, and all of the commit on one line with
  each line feed as `\u{a}`. Each `.unseen` line must show without scrolling on every
  screen. A size of a KiB or more is shown in that unit, or in MiB, with the exact bytes beside it. History says of an
  answered push that Git answered, and not that the push is completed. Then the permissions with how warden
  knows them, which have the bar too when they are only the launcher's claim: a GraphQL call with a hidden body.
  Then **Approves** "One call", "One command" or "One signature", and Technical details with the digests and IDs. The decision panel has no duration
  choice: it has the fingerprint, Deny, Approve once and "Always approve…", which opens the review of a rule for this
  session. If a part of the call is not shown, a sentence says that no rule can be saved, in the place of that button.
  The line "There is more of
  this call below. Scroll to read it." (`.call-length`) is right above the call. The page decides whether it shows
  when it is opened and when its width changes, not when only its height does: it shows then if, and only if, any
  part of the call, down to its permissions, is out of sight beside the buttons. The server puts the line on every
  page and the script takes it away once it has measured that all of the call is in view, so a script that fails
  leaves it there. The
  panel is not unpinned for the length of the names alone, only when the script finds that a warning, that line or
  the first line of the call would be out of sight. The line then adds "Deny and Approve once are at the end." Where
  a part would show above the panel without the whole first line of its label and of its value, that part starts
  under it. Access and History, and Pending
  for a call that warden does not hold, say "May modify: not known without the body" of every GraphQL call, and
  "Permissions (not confirmed here, as Warden does not keep the body)": what is stored does not say whether warden
  could read its body. The session has its bar and its heading on Pending, Access and in the cell of History too.
- **Unmerged code**: the same note, with the heading "This code was not merged into the
  default branch", above the line that names the release, because the agent chooses the tag and
  a long one would push the note off a phone's screen. It is on the request, on a rule for it and on its grant. The request's question also asks "to release unmerged code", so that a small
  phone shows it before the owner scrolls. Both are there only when GitHub said that the
  commit is not on that branch.
- **Repository headline** (`.repos.headline`): the single repository of a GitHub token
  request, at 17 px / 600 like the agent's name; several repositories are a list.
- **Fingerprint**. Show the five words prominently near the decision, in bold
  monospace. Wrap only at hyphens. Put the hex form under Technical details.
  On lists, keep both forms together inside the relevant details disclosure.
- **Grant duration**. The **Access for** row shows the current choice. For calls of `warden launch`
  asked for ahead it reads **Without asking you for**, as approving gives no grant, and the page says
  why it has no Approve once: no call is made yet. Expand
  it to see the original request, editable duration and three presets
  (15 minutes, 1 day and 30 days). The selected preset uses `aria-pressed`
  and a 2 px `--primary` border with 3:1 contrast against its track and fill.
- **Buttons**. Fill Approve once with `--primary`. Use `--deny` for the text
  and outline of Deny and Revoke. Use `--line` for secondary outlines.
- **Pending**. Each request card names the agent in a heading, shows access,
  reason, requested duration and expiry, and keeps the fingerprint and
  agent-supplied context in Request details. Deny and Review have equal space.
  A card that ends keeps its place and size, dimmed no further than its text
  keeps 4.5:1. How it ended (`.why`, "Caller timeout. The command stopped waiting, or lost
  contact with warden, before you answered.") takes the place of the buttons, bold in
  `--soft-ink`, in a live region. An ended card stays until the page is hidden or left, the last
  one too.
- **Several permissions at once** (`main.set`). When an agent asks for a set, one page asks
  "Allow build-agent these 4 permissions?", with the sensitive line and the agent's one reason
  under it. Each permission is a card, numbered "2 of 4", with the same access, badges and notes as
  a page of its own, its own **Access for** row, its fingerprint and three choice rows with radio
  buttons: **Approve**, **Always approve** and **Leave out**. Nothing is chosen beforehand.
  **Approve all** and **Leave out all** set every card at once, and each can then be changed.
  Always approve opens what the rule does under the choices, with a `.warning` when each approval
  lasts longer than an hour. Where no rule can be made, a muted line says why and that choice is
  not there. A card that cannot be approved says why, has no choices and counts as left out. One
  whose stored request is damaged is titled "a request that cannot be read" and shows only what
  can still be told.
  **Deny all** and one button are pinned at the bottom. While a choice is missing that button is
  outlined, says "3 undecided" and leads to the next one. After that it is filled, says "Approve 2
  of 4", and one passkey decides the whole page. It is disabled when nothing would be approved. A
  duration that cannot be read opens its row and takes the focus. A set of one has no
  buttons for all, no number and no count.
  A permission that ends while the page is open says how in place of its choices, and moves no
  card. If anything changed when the owner confirms, nothing is approved, and the page loads again
  with the reason and nothing chosen. As it has loaded again, no reason asks the owner to reload. A
  reason that is about some of the permissions starts with their numbers and titles as the page
  shows them, "3 of 4 (to sign commits): …" or "2 of 4 (to make API calls) and 3 of 4 (to sign
  commits): …".
  **Open alone**, at the end of a card, leads to the page of that permission, where it can also be
  approved in part or with another rule. The script shows the button, as it does nothing without it.
- **A set on Pending** is one card, "build-agent → 4 permissions", with a line for each
  permission and its badges or sensitive line. What each gives, its fingerprint and **Open alone**
  are in Request details. **Deny all** and
  **Review** act on all that still waits. A permission that ended without the others is struck
  through in its line, with "no longer waits" for a screen reader, and the card keeps its size.
- **Ended while open**. An approval page whose request ends says the title of the end in place of
  the countdown, and all of it where Approve and Deny were, in the status line that a screen
  reader follows. The question becomes "Request for …". What was asked and the fingerprint stay
  as they are. The one button left, Back to requests, takes no tap for its first second.
- **Automatic approval**. Use a secondary `--soft` button under the immediate
  decisions. The review shows the exact permission, current grant, future
  cap and rule lifetime before the passkey confirmation. The cap has the presets of
  Grant duration, and a `.warning` when it is above one hour. For an agent with a bearer key,
  a `.danger-note` with the look of the sensitive note says that whoever copies the token gets
  what the rule allows: directly under the review's title, and on the card and the version of
  a rule while it gives access. A rule for a launcher operation says in one sentence which type of
  call it allows, then where. A `.danger-note` says the worst that any such call can do, or the
  Read-only badge that it only reads. It has no cap to choose. A new version of a saved
  rule lists each old and new value that differs in a card of its own. Where the old
  value was not kept, the card says so and shows the current one under "… now".
- **The note that a command left** (`.caller-left`). When the command behind a launcher's call stopped waiting, the
  decision panel begins with it, right above the buttons, so it is read before them: "The command that asked stopped
  waiting." in bold, and one sentence on what an approval does now, such as "Approving once lets the same call through one
  time if this session tries again within 10 minutes." It names no button, as a card on Pending has only Deny and Review.
  Where a part of the call is not shown, it says "There is nothing to approve once now: a part of this is not shown.",
  and the page has no **Approve once**. Nothing else on that page speaks of approving the call or of sending it: the title
  is "Request for …" and no question, there is no row "Approves", the red warning says only what the launcher did not give,
  and the lines on how Warden sends the call are left out. That of a signature says "Warden does not check what a commit
  changes, and a signature is valid in any repository." under its badge. The review of a rule for a left call has no row
  "Approves" either. The note has no identifier. What denying or ignoring gives is in Details.
  It is short so that the panel stays pinned at 320 × 568 in usual text wherever it is pinned without the note. Where a
  warning is too tall for that, or in large text, the decision follows the page as it does without the note. A card on
  Pending has the same words. A call that still waits has only a line in Details, that the approval counts for 10 minutes if
  the command leaves.
- **The card of a pass** (in Access, before the approved calls). An approval that covers the next same call of a session.
  A chip says how much it covers, such as "One call", and beside it is when it ends, such as "Ends 14:05 (in 7 min)". Under
  what the call does, a muted line says "If this session tries again, the same call goes through one time without asking
  you.", or that it covers nothing any more. **End approval** looks like Revoke on the other cards. It opens a dialog
  (`.rule-confirm`): "End this approval?", what the call does, "If this session tries again, it asks you, unless a saved
  rule or another approval covers it.", then End approval and Cancel, which has the focus. The page then loads again and
  says that it ended.
- **What an action on Access gave** (`.result`) stays at the bottom of the screen, on a surface of its own, wherever the
  page is scrolled to. It is empty, and takes no room, until there is something to say. It is the last thing on the page
  and has its own place there, so at the end of the page it covers no button. A button that gets the focus is scrolled
  above it.
- **A rule for a launcher's calls**. The title is the question, in plain words: "Let … without asking
  you?", with the app and a host in the accent colour. Right under it is what the owner will not see: muted
  for what only reads, `.warning.rule-warning` for what changes something, `.danger-note` where nothing bounds it.
  The first sentence of a warning is bold. Then come the reaches on offer (`.reach`), narrowest first, as
  rows with a round mark. The chosen row has one sentence that says what the rule covers and the launcher's label for
  the session or, for a repository or a project, for the project, marked as its word. The other rows are links: each reach is a review of its own, as
  the passkey signs one, so choosing works without JavaScript. "Ends" says when, such as "16 Jan 2027, 08:00 UTC", and opens the choice of
  a date. A date that has passed answers with a page that says so, with Back. The page opens as far down as it takes to have
  the whole chosen row above the panel, under the warning, with the start of the next row. Where both do not fit, the
  decision follows everything else (`.unpinned`). The app and the host in the title move to the next line whole. Everything else is in closed Details: what the rule does not cover, IDs and digests, what a
  replaced rule had, and "You also approve this call now" with the call as its own page shows it. No identifier is in
  view before that. The panel has the fingerprint, a muted line that the call that is waiting is approved too, Back
  and "Approve and save rule".
- **The card of a rule for a launcher's calls** (`.rule-card`, in Access and Automatic approvals). The title says what the
  app may do, such as "Run any command on build-host as deploy". One line says in which sessions, with the launcher's label
  while a launch of that session or project goes on, and otherwise "Only in one session" or "Any session of one project".
  A rule for any command has its `.danger-note` while it is on. Then "For desk-app · Until you remove it", Pause and Remove,
  and closed Details with IDs, limits and the history. There is no Edit rule: a stopped rule has its chip,
  loses Pause and says that "Always approve…" on the next such call from the same session, project or repository, with
  the same reach, turns it on again. A rule for a repository names its project too. An end reads
  "Until 16 Jan 2027, 08:00 UTC". Names in the title move to the next line whole.
- **The card of a rule for the next releases** (`.rule-card`, in Access and Automatic approvals). The title says who can
  release which repository. Then "2 of 3 releases left", what each release does, and that only commits on the default
  branch count, with the key. A `.sensitive-note` with the heading "You will not see a release before it is made" says that
  whatever reaches the default branch can be released until the end, and that a published release cannot be recalled.
  Edit has a number field, "Releases left from now on", from 1 to 20, that starts at what is left, and an end date that is
  required. It has no longest approval to choose. The form and its review say in a `.warning` that saving ends the release
  grants that the rule gave. The review compares what is left on the saved rule with the new number, as "Releases left",
  and not with the number once approved.
- **The request for the next releases**. Under the question: "The next 2 releases of" the repository, the same
  `.sensitive-note`, the plain token note if the agent has a bearer key, what each release does with the key, and, if
  there is a rule for the repository, a muted line that says which rule it replaces, what that one had left or when it
  ended, and that the release grants it gave end. Then the number, a field "Releases" with "From 1 to 20." under it
  that looks like the field for a duration, and the reason. The first line says the number in the field while that is from 1 to 20. Once
  nothing is left to decide the field is gone, and the first line has the number approved, or else the one asked for.
  If the request ended elsewhere, it says "The next releases of", as another number may have been approved there.
  The duration row reads "Without asking you for", and opened says "The rule ends this long after
  you approve." The button is **Approve** and there is no "Always approve…". The number counts as a warning: if it
  would be out of sight beside the buttons, they follow the page. On the page of a set the number is text, and the
  Approve choice says "Saves the rule, which ends this long after you approve." History names the number approved, or
  only "releases of" the repository if the saved rule cannot be read.
- **Without JavaScript**. A page that needs the script to decide or change anything says so in a
  line on `--soft` under the header. Everything that would then do nothing is hidden, not disabled:
  buttons, choices, durations, and the forms and links to add or edit a rule. What is asked, granted
  or saved can still be read.
- **Server clock warning** (`.warning`). While the server's clock is wrong, the first
  thing under the title of Pending, Access, History and Automatic approvals (above
  the mascot on an empty page). A bold line says what is wrong, then one sentence says
  what does not work and one what still does. What cannot be done is left out, not
  disabled: a pending card has Deny alone, across its width, a grant no Renew, and a
  rule only pause and remove. Access adds that certificates and tokens already issued
  work until they end.
- **Unreadable entry**. A damaged grant, launcher operation, request or rule keeps its place as a card with an
  Unreadable chip, its agent or app and its id if they can be read, one sentence that says what is not
  known, and only the button that ends it. Without an id, a sentence says what to do instead.
  The approval page of a request held up by such a grant is a finished state that names the
  grant, links to Access and has Deny alone.
- **Access**. Active now lists grants, their expiry, reason and live use.
  Show Auto-approved for an automatic decision and Rule linked for the
  original grant approved alongside a rule. Show Approved in part, with a "Not granted" line, for a
  grant from which the owner left something out. Saved rules lists the
  rules even when no grant is active, those that are paused or have an end date too. Revoke grant
  affects one grant. Remove rule opens a confirmation that names the scope, then says what ends for
  this kind of rule and what warden cannot end, such as a GitHub token that is already issued. The
  answer after pausing or removing says the same. Approved launcher operations come before the grants,
  each saying whether it was sent, with Revoke and the sentence that what was already sent may
  still take effect. A git fetch only reads, so its sentence is that the launcher keeps what it already got. That
  of a git push is that one that was sent may still update the branch.
- **History**. Keep the agent, time, access, goal and outcome on each card. A call of a trusted app has the app's
  name in the place of the agent, with "Trusted app" above the time. Under the outcome, one muted line
  says what the owner approved with, the passkey or a phone and its app, or which app sent a denial. Such a denial has
  the chip "Denied in an app", as an app can deny without the owner. The access is what was
  asked: Approved in part comes with the "Not granted" line. An approved launcher operation says
  how far it went. An unanswered one is never called failed: its outcome is unknown. One that was
  answered with an HTTP status from 400 on is never called completed.
  Use disclosures for the request and grant metadata.
- **Stated session and link**: what the agent says about itself. Always worded as
  stated by the agent, never as checked. A link is `--primary` text at least 44 px
  high, showing its real host, in the details and never beside Approve. It is the one
  way a page points away from warden, and opens in a new tab. The release approval
  page adds one more, to GitHub's comparison of the commit with the previous release,
  worded the same way and placed in the details.
- **Release facts**: the commit, the changelog section and the steps are read from
  GitHub by the broker and labelled so. The changelog is a `<pre>` that wraps and
  scrolls inside the card, with every character escaped; control, direction-changing
  and invisible characters (zero-width, soft hyphen, line and paragraph separators,
  tag characters, blank and unassigned characters) other than the line feed and the tab
  are written out as `\u{..}`. The commit's title is one plain line in `bdi.said`,
  or warden's own muted "(no title)" when nothing visible is left of it.
  A section cut at 16 KiB says so. The release steps note that the grant can
  end early when its last step is done. On the
  grants page a release card lists its steps as "used" or "not yet": a step is used
  once warden has started it, even if it then failed, and the card points to the
  audit log for the result of each.
- **Live indicator**: `--accent` dot with a 2 px `--accent-edge` ring, plus
  `--soft-ink` text ("1 session open"). Under it, the live area of a grant
  card lists what is open, across the card below a `--line` divider.

## Mascot

A small knight in a round helmet: brave, not scary. [`design/mascot.svg`](design/mascot.svg)
is the master. Helmet and body in `--primary` cobalt, visor in ink, plume and
keyhole badge in `--accent`. It appears at 38 px in the header and at about
160 px on finished and empty states (approved, denied, nothing to approve). It
is inlined in the page (no image request), carries `aria-hidden="true"` where
it is decoration, and never animates in a way that delays the decision
(respect `prefers-reduced-motion`).

<img src="design/mascot.svg" alt="The warden mascot" width="120">

## Layout

| Screen | Approve page layout |
|---|---|
| Under 600 px wide, or portrait below 800 px wide | One column with the decision panel pinned to the bottom. Portrait foldables have a wider reading column. |
| Landscape from 600 px wide, or any screen from 800 px wide | Two columns with a 64 px gap. Pending and Access pair adjacent cards within each section. |
| Up to 700 px tall | Compact spacing and type. The decision panel scrolls independently when a disclosure opens. |
| Any screen where a warning would be out of sight as the page opens | One column, with the decision after everything else (`.unpinned`). |

A warning is never under the decision panel, nor below the screen while the buttons are on it: the
owner has to pass it on the way to them. `warden.js` measures this as the page opens and when its
width changes, so it also holds for large text. `scripts/check-warnings.py` checks it, that the page of a
launcher's call says when a part of it is out of sight and that its pinned panel cuts no first line of a part, and that
the pages of a git fetch, a git push and the list of branches for a push open with their line under the badge in view. It also
checks that the review of a rule for a launcher's calls has no identifier in view, and opens with all that the chosen
reach says above its panel, also without JavaScript. Agents' pinned pages are not yet
held to the rule on first lines.

After a decision, replace the countdown and controls with the broker's
confirmation and a link to Pending. A one-time approval shows the grant
expiry in local time, confirms no new rule was added and links to Access.

The page uses `viewport-fit=cover` and pads with `env(safe-area-inset-*)`.
Agent-controlled text (goals, agent names, session labels) wraps and stays in `<bdi>`; it
never pushes the fingerprint or the buttons off screen. An agent's free text (goals,
session labels, directories, calls) is `bdi.said`, a box of its own that clips, so that
stacked marks cannot draw over the lines around it. A link standing on its own, such as
Back to Access, is `.text-link`: `--primary`, at least 44 px high. Lists such as
Pending and Access use cards on phones.

### Foldables

Use the [iOS 27.1 simulator window sizes](https://individuation.dev/guides/iphone-duo-screen-sizes/)
for the iPhone Duo. Safari toolbars can reduce the available height.

| State | Window (points) |
|---|---|
| Folded, portrait | 466 × 678 |
| Folded, landscape | 678 × 466 |
| Unfolded, portrait | 669 × 951 |
| Unfolded, landscape | 951 × 669 |

## Screenshots

A pull request that adds or changes a page of the approval UI includes
screenshots of every page it touches at these sizes, in light and dark:

- Small phone: 320 × 568 (no horizontal scroll)
- Phone: 390 × 844
- Foldable: 466 × 678, 678 × 466, 669 × 951, 951 × 669, plus 626 × 890 and 890 × 626 for regression coverage
- Desktop: 1280 × 800
