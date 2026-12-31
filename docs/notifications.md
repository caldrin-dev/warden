# Notifications

When an agent asks for access, warden tells the owner with a link to the
approval page. The channels to use are chosen at startup with `WARDEN_NOTIFY`,
a comma-separated list in priority order. warden tries the first channel; if
it errors, answers non-2xx, or does not answer within 5 seconds, it tries the
next one, and so on. The first channel that accepts wins. If every channel
fails, the request ends in `error`. The worst-case delay before the owner is
notified (or the request fails) is 5 s times the number of channels. The audit
log's `notified` entry names the channel that delivered the notification.

For a call of a trusted app whose [approval screen](approver-devices.md#who-notifies-the-owner) reads its asks, warden
notifies you only if the screen does not acknowledge the call within 10 seconds, or if the app loses that role while
the call still waits.

A notification contains the agent, the target and user, the [sensitive GitHub
permissions](github-app.md#sensitive-permissions) of the request, the session label if the
agent stated one (worded as its statement), the goal (truncated to 200 characters,
with `…` appended when cut) and the approval link. It never contains secrets, or a
link stated in the request, which a notifier could preview. The sensitive permissions are the first
line of the message (`2 sensitive: workflows:write, secrets:read`), so that a long title or goal
cannot hide them. They are sorted by what they allow, `admin` first, then `write`, then `read`, and by
name within each. The line starts with their number when there is more than one, and names up to
five, then the number of others. The approval link opens the passkey approval page, which is
only reachable over the tailnet.

warden also tells you a few days before a commit signing or [GitHub token](github-app.md)
grant ends: 3 days before, or sooner for a grant of a week or less. That notification names
the agent and, for a GitHub token, its repositories (`GitHub token for example-owner/example-repo
ends in 3 days`), and links to Access, where **Renew** leads to the usual approval page
and passkey, for the same length or as long as the server now allows. If that agent already
has a request of the same kind waiting, Renew opens that one, with the goal and window it
asked for, which the page shows. The notification is sent once per grant, and tried again
hourly if no channel took it. The audit log's `commit_signing_renewal_notified` or
`github_token_renewal_notified` entry names the channel. Renewing a GitHub token grant is
refused on Access if the broker no longer holds a GitHub App.

warden tells you too if a commit signing grant reaches its limit of signatures for the day:
once that day per grant, with one try. Its commits fail until 00:00 UTC.

warden tells you as well if a release was published unlike it was checked, or may have been
published without warden knowing, also when a stop or a crash cut the publish. Check that release
on GitHub before anyone installs it. The notification is tried again hourly, and when the server
starts, until a channel takes it. There is no hourly retry while the server's clock is unusable:
a running server tries once more at most, and again as soon as the clock is repaired. A start
tries whatever the clock says. The audit log's
`release_published_changed_notified` or `release_publish_unconfirmed_notified` entry names the
channel, and an `error` entry records the first try that failed.

If warden cannot tell which release it was, because what it stored cannot be read or does not
agree with the grant, the notification says so and names only the grant. Look for that grant in
the audit log to find the release to check.

warden tells you when an [approver device](approver-devices.md) was enrolled: `warden: a new approver
device`, with the app that enrolled it and what that app calls it. It links to **Approver devices**, where
you can remove it. If you did not enroll it, do that at once: someone used your passkey. The notification
goes to the first channel that takes it. If none does, it is not sent again. It has no entry in the audit
log, where `approver_device_enrolled` records the enrolment itself.

warden also tells you when an approver device saved a rule: `warden: a phone saved a rule`, with what the rule
lets which agent do, and until when. A name that the agent chose, such as that of a job, comes last, in quotes.
For a launcher's calls it says in which sessions the rule holds, as its card does, with what the launcher calls the
session or the project, in quotes and marked `(from the launcher)`.
It links to **Access**, where you pause the rule. A rule lasts, and removing the phone does not stop it. If you did
not approve it, pause the rule, remove the phone, then look at **Access** again: until the phone was removed it could
save the rule once more, or another one. An approval that saves no rule sends nothing: History names
the phone. The rule stays if no channel takes the notice, which the server's log then says.

If the database did not confirm that the rule was saved, the title is `warden: a phone may have saved a rule`.
warden cannot tell then, so look under **Saved rules** on **Access**. If the rule is there and you did not
approve it, pause it, remove the phone, then look at **Access** again.

warden tells you each time your [rule for the next releases](github-app.md#automatic-approvals) of a
repository approves one: `warden: build-agent can release v1.2.3`, with the repository, the tag, the first 7
characters of the commit and how many releases are left on the rule. It also says when the tag has characters
that can look like others. It links to the request in History. **The agent does not wait for you to read
it:** the release can be public by then. To stop the rest, pause or remove the rule on **Access**, which also
ends the grant of a release in progress. An agent that is handed its live grant again sends you nothing. If no
channel takes the notification, it is not sent again and the release goes on: the audit log has
`notify_failed`, and the request is in History.

warden also tells you if its audit log was cut, replaced or changed by something else, which
may mean that someone tampered with it. Whatever must be recorded first has then stopped. You
get one notification when it begins, also if the server does not start because of it, and one a
day while it lasts. It says where to look and holds nothing an agent wrote. See
[what to do](deployment.md#if-the-audit-log-was-cut-or-replaced). A running server rereads only
the last entry it knows, so an earlier entry edited in place is found, and you are told, at the
next start; `warden-server audit verify` and `warden-server doctor` find it too.

A different notification says that the log could not be checked or written for 5 minutes,
whatever the reason, such as a full disk or a file that another program keeps locked. It too
comes once a day while it lasts. See
[what to do then](deployment.md#if-the-audit-log-cannot-be-written). Each of the two is sent at
most once an hour, however often the trouble or the server comes and goes. The one exception is
a server that cannot start, whose database cannot store that you were told: it stays up for up
to an hour so as not to repeat itself, but if something else stops and restarts it meanwhile,
each start can notify you again.

If you let a GitHub token grant end instead, the agent's next `git` or `gh` call to GitHub
asks you for a new one, which arrives as a request like any other and ends the old grant
when you approve it.

## If you miss a notification

A request stays pending whether or not the notification was seen: for 30 minutes
[by default](configuration.md#how-long-a-request-waits), or until about two minutes after
the agent that waited for it stops waiting. An agent that asks again meanwhile
gets the same request back with no new notification. So open the **Pending**
page of the approval UI (`/pending`) instead. It lists every pending request, with the
same details to judge it by, and it keeps itself current while it is open,
so you can wait on it. It says so if it stops updating. A request that ends
meanwhile stays dimmed where it is and says why it ended, so that nothing moves
under your finger, until you leave the page or no other request waits. An approval
page that you left open says it too, in place of its buttons.

- **Deny** decides there and then.
- **Approve…** opens the request's approval page, where you choose the window and
  use your passkey as usual. warden stores only a hash of each link, so it cannot
  show the old one again: it makes a new one, and **the link in the notification
  stops working**, as does a page still open on it. They say the link has nothing
  to approve, and point back to the list.

Opening a request twice leaves the newest link as the only valid one. Replacing a
link is written to the audit log as `approval_link_replaced`, without the link. It
needs the audit log to be writable, as approving does. Denying does not.

## Configuration

| Variable | Meaning |
|----------|---------|
| `WARDEN_NOTIFY` | Required. Enabled channels in priority order, for example `homeassistant,ntfy`. |
| `WARDEN_NOTIFY_HOMEASSISTANT_WEBHOOK_URL` | Required when `homeassistant` is listed. |
| `WARDEN_NOTIFY_NTFY_URL` | Required when `ntfy` is listed. |
| `WARDEN_NOTIFY_NTFY_TOKEN` | Optional bearer token for ntfy. |

Home Assistant first, ntfy as the fallback:

```sh
WARDEN_NOTIFY=homeassistant,ntfy
WARDEN_NOTIFY_HOMEASSISTANT_WEBHOOK_URL=https://ha.example.com/api/webhook/<webhook_id>
WARDEN_NOTIFY_NTFY_URL=https://ntfy.example.com/warden-<random>
```

Any single channel works on its own (`WARDEN_NOTIFY=ntfy`), and the order is
yours to choose (`ntfy,homeassistant`).

Startup refuses, with a message naming the variable:

- an unset or empty `WARDEN_NOTIFY`, an empty entry, an unknown channel name,
  a name with upper-case letters (channel names are lowercase) or a channel
  listed twice;
- a listed channel with a missing or invalid setting;
- a setting for a channel that is not listed (most likely a forgotten list
  entry);
- the variables of the earlier fixed wiring, `WARDEN_HA_WEBHOOK_URL`,
  `WARDEN_NTFY_URL` and `WARDEN_NTFY_TOKEN`. They are removed, not deprecated;
  the error names the replacement.

## Home Assistant

Name the channel `homeassistant` and set
`WARDEN_NOTIFY_HOMEASSISTANT_WEBHOOK_URL` to the webhook URL, for example
`http://homeassistant.local:8123/api/webhook/<webhook_id>`. The webhook id is a
secret: warden redacts the URL in logs and errors and does not follow
redirects. Plain `http` is for a [local or private host](configuration.md#plain-http);
use `https` for any other, which also applies to the ntfy URL.

warden POSTs JSON `{"title": "...", "message": "...", "url": "..."}`. Create
an automation that triggers on the webhook and forwards it to the phone:

```yaml
alias: Warden approval request
mode: queued
triggers:
  - trigger: webhook
    webhook_id: "<webhook_id>"
    allowed_methods:
      - POST
    # Set to false when warden reaches Home Assistant over the tailnet
    # (see below).
    local_only: true
actions:
  - action: notify.mobile_app_<phone>
    data:
      title: "{{ trigger.json.title }}"
      message: "{{ trigger.json.message }}"
      data:
        # iOS: tapping the notification opens the approval page.
        url: "{{ trigger.json.url }}"
        # Android: same, via clickAction.
        clickAction: "{{ trigger.json.url }}"
        push:
          interruption-level: time-sensitive
```

Replace `<phone>` with your device name as shown under `notify.` in
Developer Tools, and `<webhook_id>` with a long random value (for example
`openssl rand -hex 24`).

**`local_only`.** With `local_only: true`, Home Assistant accepts the webhook
only from addresses it considers local (its LAN). A tailnet address is not
one of them, so if warden reaches Home Assistant over Tailscale, Home
Assistant refuses the call and the owner is never notified. Use
`local_only: true` only when warden reaches Home Assistant on its local
network; otherwise set it to `false`. Either way, anyone who can reach Home
Assistant and knows the webhook id can trigger the automation (to send a
fake notification, never to approve anything), so keep the id long, random
and secret, and keep Home Assistant off the internet.

Test the automation once, from the warden host and with the URL warden will
use, before relying on it. Home Assistant answers a webhook it refuses (or
does not know) as if it had accepted it, and only logs a warning in its own
log. warden then records the notification as delivered and does not try the
next channel: the owner simply never hears of the request.

## ntfy

Name the channel `ntfy` and set `WARDEN_NOTIFY_NTFY_URL` to the topic URL, for
example `https://ntfy.example.com/warden-<random>`, and optionally
`WARDEN_NOTIFY_NTFY_TOKEN` for an access token (sent as
`Authorization: Bearer ...`). The token is redacted in logs and debug output.

warden POSTs the message as the body with the headers `Title`, `Click` (the
approval link), `Priority: high` and `Tags: lock`. A title containing
non-ASCII characters is sent as an RFC 2047 encoded word (`=?UTF-8?B?...?=`),
which ntfy decodes. The message body is UTF-8 and needs no encoding.

Use a hard-to-guess topic name, or a server with access control and a token
that can only publish to the topic. Subscribe to the topic in the ntfy app on
your phone.

## Adding a channel

Channels are a compile-time registry (no plugins are loaded at runtime). A new
channel is one module plus its registration, in `crates/broker/src/notify/`:

1. Implement `Notifier` (`name()` and `ring()`) in its own module. `name()` is
   the channel's `ChannelKind` name, used in errors, logs and the audit log;
   `ring()` returns it on success.
2. Write a settings parser with validation. Settings come from
   `WARDEN_NOTIFY_<KIND>_*` variables: a missing required one is
   `ConfigError::Missing`, a bad value `ConfigError::Invalid` (never echo the
   value). Wrap anything secret in a redacting type (`SecretUrl`,
   `SecretString`) so `Debug` cannot leak it.
3. Register it in `channels.rs`: add a `ChannelKind` variant (name, variables)
   and a `ChannelSettings` variant (parse, build), and add the kind to
   `ChannelKind::ALL` (a unit test fails if you forget). The compiler lists
   every `match` that needs the new arm.
4. Keep secrets out of the payload: the doorbell carries the title, the
   sensitive permissions, the stated session label, the truncated goal and the approval link only. Never add
   the link a request states.
5. Use the shared HTTP client (`http_client()`): fixed connect and request
   timeouts, no redirects. Never add a configurable timeout; the chain also
   enforces 5 s per channel.
6. Never put a URL or response body in a `NotifyError`; use
   `NotifyError::request` and `check_status`. Error text reaches the audit log
   and must not leak webhook ids, and it is never echoed to agents.
7. Test it against a fake endpoint (wiremock) in
   `crates/broker/tests/it/notify.rs`, plus config parsing tests in
   `crates/broker/tests/it/agents/notify.rs`, and document the channel on this page.
