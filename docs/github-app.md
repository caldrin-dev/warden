# GitHub tokens for agents

warden can give an agent a token for GitHub, so that `git push` and `gh` work on the agent's
machine with no personal access token or deploy key stored there. The broker holds the
private key of a GitHub App that you create for your agents. With a grant from you, it
exchanges that key for an installation token and hands the agent the token, which GitHub ends
after an hour.

**This is the one access where the agent holds a usable credential.** For an API, SSH
certificate or relay target, the secret stays on the broker or in the agent's memory for
minutes. Here the agent has a token it can use on its own, from any machine, for up to an
hour, even if its grant is revoked or expires meanwhile, and warden cannot take it back. Read [what that means](#what-the-agent-holds) before you
set it up.

## What an agent gets

- A token for **one repository**, the one the agent names and you approved. A grant covers
  one to ten repositories, and the agent asks for a token per repository. GitHub is asked to
  scope the token to that repository's id, so a token for A cannot push, open a pull request,
  comment or edit issues on B, even though the App is installed on B. What the agent can do
  on the repository is what you installed the App on and the rules you set there: see
  [the three levels](#the-three-levels-per-repository). Issues on public repositories reach further: see below.
- **The permissions you configure**: by default `contents` write, `pull_requests` write,
  `issues` write and `metadata` read. You can set a different default (see
  [Permissions](#permissions)). warden asks GitHub for at most the grant's set, and nothing
  else, whatever the App itself may do: the permissions the request names, or all of the
  grant's. Think twice before putting `workflows` or `administration` in the default: see [Sensitive permissions](#sensitive-permissions).
- **One hour.** The token lasts as long as GitHub lets it, and the CLI gets a new one when
  less than 5 minutes of the old one remain.
- **A grant from 1 minute to 365 days.** The CLI asks for 30 days by default,
  or 15 minutes with a sensitive extra. You can edit the duration before approving.
  The grant determines when warden can mint more tokens.
- **An unused grant ends by itself**, after 14 days, or 3 with a sensitive permission: see
  [Grants that nobody uses](#grants-that-nobody-uses).
- **Several grants at a time per agent**, one for each set of repositories and extra permissions.
  Approving a grant ends the agent's other grants that share a repository with it, by
  GitHub's id or by name (ignoring case), and were approved with exactly the same extra permissions (the owner's default is not compared); the approval
  page lists them before you approve. A grant with other extras stays, and so does a
  request waiting for them, so a short grant with a sensitive permission never ends the
  agent's everyday one, and revoking it leaves that one working. A grant that names no
  repository (made before grants were scoped) ends at upgrade and is replaced by asking
  again.
- **Issues on public repositories, too.** Measured on real GitHub: a token scoped to
  repository A got 403 creating a branch, a pull request or a comment, and editing issues on
  B, and 404 reading a private B, but it could still open a new issue on a public repository
  B the App is installed on. Nothing else was possible on that B. That is the only case
  measured for a scoped token. Opening an issue (and, to be assumed, commenting) takes only
  read access, and an unscoped token did it on a public repository the App is not installed
  on (finding F22 in the [security assessment](security-assessment.md#findings-of-this-review)), so assume
  a scoped token can open issues and comment on public repositories the App is not installed
  on, anyone's. What it posts shows as the App (`<app name>[bot]`), and GitHub's logs, not
  warden's, record it.

## What the agent holds

- **Neither revoking a grant nor its expiry recalls a token already minted.** GitHub, not
  warden, ends it, an hour after it was minted, so up to an hour past the grant's end, for
  each repository the agent held a token for. A token is a bearer secret: whoever has it can use it until then.
- **Device logins keep tokens off disk.** The broker rechecks authorization
  and reuses tokens in memory until less than five minutes remain. Only
  new mint attempts count toward the 60 per agent per hour. Other programs
  receiving the token may store it.
- **For key and bearer logins the CLI keeps the token** in `github-token.json` in its state directory, mode 0600, for
  that agent and broker, with one entry per repository and asked permission set. It serves a token from that file while it has 5 minutes left, without
  asking the broker, even after the grant expired or you revoked it in the approval UI, because
  nothing tells the CLI. `warden revoke <grant>` on the
  agent's machine deletes it. To be sure, also remove the App's access on GitHub (below).
- **A compromised agent machine gets the token**, and the agent's key can mint more for as
  long as the grant lasts, for the repositories it covers. Revoke the grant, then revoke the agent with
  `warden-server agent revoke` if the machine is lost, and suspend the App or remove its
  installation on GitHub if you must end a token at once.
- **Everything the token can do is allowed**, on its repository and within the permissions
  above: push to any
  branch the repository's rules allow, open and edit pull requests and issues, and read and
  write file contents. warden does not see what the agent does with it; GitHub's own logs
  show it, as the App.

The audit log records each token minted (grant, agent, installation, repository and its id,
the permissions GitHub granted, expiry) and each refusal, never the token. See [the threat model](threat-model.md#github-tokens).

## Automatic approvals

For a rule spanning repositories, see [installation rules](#installation-rules).
The following table describes rules saved from individual requests.

Choose **Always approve…** on a pending request to review the permission
and approve it with your passkey. **Approve once** leaves no new rule.
A rule works for the same agent key or [enrolled device](trusted-devices.md) and the same access even if
the goal, session or link changes. Anyone controlling that key or device can repeatedly
request the access. Use **Approve once** when the reason matters each time.

| Request | What must match |
|---|---|
| SSH | Target, account and destination policy, including relay or certificate mode. Each new grant uses its own SSH key. |
| API | Secret name, methods, path prefix and destination policy. A [Nomad health operation](agent-usage.md#nomad-workload-counts) binds the target and policy name and limits grants to 15 minutes. |
| Commit signing | The signing key. The agent can sign arbitrary commits under a grant. |
| GitHub | The complete repository selection, names and IDs, App installation and exact permissions. After you change `default_permissions`, the rule stops until you review it. The item's `extra_permissions` still limits extras. |
| Release | Repository, tag, commit, release policy and facts, including the remaining steps. A different version or commit requires a separate approval, or the rule in the next row. |
| Next releases of a repository | Repository and release policy, for any tag that is not in place yet and any commit on the default branch: up to the number that you approve, from 1 to 20, and until an end date. An agent [asks for it ahead](agent-protocol.md#post-v1requests), and only your passkey approves it. You do not see a release before it is made, and [are told](notifications.md) of each one. The [threat model](threat-model.md#automatic-approvals) says what that allows. |
| Call of `warden launch` | The [type of call](proxy-operation.md#always-approve-a-type-of-call): target, project, repository, region, namespace, action and the job, node or variable it names. Any query values, headers and body. |

An agent with a [bearer key](agent-usage.md#with-a-bearer-key) can have rules too. Its key is a
plain token: whoever copies it gets what the rule allows, without asking you. The review, the
rule and a request for the next releases say so in red, and
[what to do after a copy](#if-a-plain-token-was-copied) is below.
warden ties the rule to a fingerprint
of that key, which cannot be used as a key. When an agent of either kind gets another key, its
rules stop for review and their grants end. Revoking the agent ends its grants, and its rules
can give nothing more. [`warden launch`](agent-usage.md#standalone-launcher) still needs a signing key or a trusted
device.

### If a plain token was copied

The broker accepts a bearer key only with the owner's Tailscale login, so the copy also has to
come from a device of that login, or from a process on the broker's own host that
[forges it](deployment.md#who-can-reach-the-listeners).

- **Remove rule** or **Pause rule and revoke** ends the grants that the rule gave, and it gives no
  more. The copy still authenticates: it can use the agent's other live grants and ask for access.
- To end the token itself, run `warden-server agent revoke <name>`, or move the agent to a signing
  key with `warden-server agent set-key <name> '<public key>'`. No command replaces a bearer key
  with another. A revoked name stays taken.
- Neither step recalls what was already issued. An SSH certificate stays valid on its hosts until
  it expires. A GitHub token works until an hour after it was minted.

For trusted devices, every process shares the device identity. Operator-approved GETs remain separate
from passkey rules and keep their exact URL and request restrictions.

**Access** shows active grants and saved rules, including rules with no
current grant. **Manage automatic approvals** also lets you add GitHub
rules ahead of time, one per selected repository. Saving a multi-repository
request instead remembers that exact group together.

A rule can stay on until paused or removed, or have an end date. One for the next releases
always has an end date, and no cap of its own. Each
fresh automatic grant is limited by the request, the rule's cap and the rule's
remaining time. The cap is 15 minutes by default and can be any duration that an
ordinary approval offers. Above one hour, the review page warns. A limit that the
operator set on a secret still applies. Reusing a live
GitHub, commit signing or release grant does not extend it. The first grant uses the duration shown for
the current request.

A rule stops and shows **Needs review** when a matching request finds that its
destination changed, or when the agent's key changed. **Review and enable** reads the
current destination and lists what differs from the saved rule. Your passkey then saves
a new version for that destination. A rule keeps only a digest of some settings. When that
digest changed, the page says that the old values were not kept and shows the current ones
to compare:

- SSH: the SHA-256 fingerprints of the host keys.
- API: the header format with `{{secret}}` in place of the secret, the methods and path that
  the secret allows, and the SHA-256 fingerprint of each pinned CA certificate, or that none
  is pinned.
- Release, on a new request for one release or on the page of a rule for the next releases: the
  signing key's fingerprint, the tagger name and email, the manifest file pattern and namespace,
  and the release App's ID.
- GitHub access: the App ID and the installation ID.
- Nomad: only which settings it can be about. Check the item before you enable the rule. For a
  call of `warden launch`, also the old and new address and version of the launcher policy.

You can also choose **Always approve…** on a new request: it replaces the rule that needs
review for the same access. A rule for one release needs such a new request, because it is for the
facts of that release. A rule for the next releases does not: **Review and enable** accepts the
change, and you set how many releases are left from then on. For a rule for one release, the
exception is a new agent key: you can then enable the rule again, and the page shows both keys
and says that the release was not read again. The page says the same of the App of an
[installation rule](#installation-rules). If the App was replaced, that rule approves nothing: remove it and add it again. Editing the limits of a rule that does not
need review keeps its destination. Editing a rule for the next releases also ends the release
grants that it gave: a release in progress stops, and its remaining steps need your approval.

A scheduled read lasts at most an hour, also under a longer cap.

**Revoke grant** leaves the rule enabled. An agent that revokes its own
grant can ask again immediately. **Remove rule** revokes its active grants
and stops future automatic approvals. **Pause rule and revoke** keeps the
rule for later review. An issued GitHub token can last up to an hour from
minting, also after its grant was revoked or expired. Issued SSH certificates remain valid until expiry and direct
sessions can stay open. Revocation closes SSH relay sessions.

**History** shows the goal and access requested, the approved duration,
which rule version approved it, and whether the grant expired or was revoked.
It also shows owner decisions and recorded policy refusals. Filter by agent,
repository, or outcome, or open History for a rule directly from settings.

## Installation rules

In **Access → Manage automatic approvals → GitHub approvals**, choose an
agent or enrolled device and enter the GitHub account that
selects the App. Verify the installation ID in the review before signing
with your passkey. The rule covers every repository the installation can
reach now or later. The account is a lookup hint. A single App configured
without an owner serves every account it can reach.

- **Allow all** includes future permissions as GitHub enables them, including
  administration and workflow writes. Any process with the agent identity
  can use them. Keep the App limited to repositories you trust that agent with.
- **Selected only** opens **Choose GitHub permissions**. Search or filter by
  **Available**, **Missing** or **Selected**. Pick a level on each row and
  review the set. A request must fit entirely within the set. Pull request
  write includes editing as well as creation.
  Ask for a narrow token with `--permissions pull_requests:write` to avoid
  requesting the broader default set. A default grant still requires every
  default permission. An existing grant can also authorize a token.

Both rules start with a 15-minute grant cap. Pause and revoke **Allow all**
to return to the separate selected rule. Pause or remove that rule too to
stop both. Repository rules, unrelated grants and scheduled reads remain
separate. Issued tokens can last up to an hour, past their grant's end.

For one repository use **Repository-specific rules → Defaults and extras →
Add GitHub permissions**. The default set stays in place. Choose only the
levels to add. Scheduled reads and **Allow all** are separate choices.

The picker checks the App and installation when opened, when you return
to the page, every minute while visible and when you press **Refresh**.
Check the owner and repository before saving. A refresh can remove an
unavailable selection. A change between review and either passkey step
requires another review. A failed lookup cannot approve a selection.

A limit in the App item's `extra_permissions` applies to these rules too.
**Without that field, Allow all gives whatever the App and its installation
hold**, administration and admin levels included.

A rule saved by 0.36.0 or earlier keeps the reach it had: the default
permissions that are not sensitive, and the extras that the item lists. Other
requests wait for you. Its card says so, and **Review wider access** opens the
review, which shows what the rule will cover from then on. Any new version of
the rule, also one that changes only its limits, has the wider reach.

## File-managed approvals

Set `WARDEN_GITHUB_RULES_FILE` to an absolute path on the broker. This
replaces the installation form with a read-only web review. The file
contains no credentials. For example, to propose pull request writes for
one agent and turn off installation approvals for another owner,
use this TOML file.

```toml
[[github]]
agent = "build-agent"
owner = "example-org"
mode = "selected"
permissions = "pull_requests:write"

[[github]]
agent = "build-agent"
owner = "another-org"
mode = "off"
```

Each pair of agent and GitHub owner appears once. The owner selects the
configured App installation. A rule matches requests for that owner only.
Choose `selected` with a comma-separated permissions string, or `all` or
`off` without a permissions field. Use `github = []` to turn off every
installation rule. Broker and GitHub App limits still apply.

In **Access → Manage automatic approvals**, review each increase and verify
the agent, owner and installation ID. Each approval lasts until paused or
reduced and caps grants at 15 minutes. Allow all covers future permissions
and repositories. A new identity or installation needs a fresh review.
Existing web-only installation rules stop when file management starts.
Repository-specific rules, scheduled reads and independent grants remain separate.

The broker reads the file before installation use and token delivery, and
during its 15-second sweep. Ending access this way does not wait for
the audit log. Publish edits by atomic rename. On a reduction,
the broker revokes live grants from the rule and retains the intersection
of approved and desired rights. Additional rights wait for another passkey.
Changing the file back cannot undo an observed reduction. Issued tokens
may still work until expiry. The broker cannot observe intermediate edits
replaced between reads or while it is stopped.

A missing, unreadable, oversized (over 64 KiB) or invalid file disables
installation rules. Correct the file and review the proposals again.
Removing the environment setting and restarting stops file rules and
restores the manual installation form.

## Scheduled reads

Under Automatic approvals, the GitHub access selector keeps the usual default
and offers two read-only profiles. Both read repository metadata, pull requests
and checks. The second also reads issues. Each repository gets a separate
rule. The review shows every permission before the owner signs. The App
installation and the combined default and allowed extra permissions must
cover the profile. Write access in the default never carries over.

Each scan names the exact repository, numeric ID and profile. Only an enabled
rule for that key or enrolled device can start a grant. Grant expiry permits
a new short grant under the same rule. Pause or remove the rule to stop future
scans. Revoking a single grant leaves the rule active. Existing GitHub tokens
remain usable until GitHub expires them. Every process sharing the enrolled
identity can use that rule.

## Permissions

A grant holds a fixed set of up to 128 distinct `name:level` entries,
including mandatory `metadata:read`. A name starts with a lowercase ASCII
letter and uses up to 64 lowercase letters, digits and underscores. Each
level is `read`, `write` or `admin` where GitHub offers it. Two optional
fields of the `warden:github-app` item set the limits
([1Password items](1password-items.md#github-app)).

- `default_permissions`: the set every request gets. Missing means `contents:write`,
  `issues:write`, `metadata:read` and `pull_requests:write`, which is what warden granted
  before this setting existed.
- `extra_permissions`: your limit on what an agent may ask for on top of the default, with
  `warden request github --extra-permissions <set>`. **Missing means no limit**: an agent may
  ask for any permission that the installation holds, and you decide on each request. When it
  is set, a request that names a permission outside this list, or at a higher level than
  listed, is refused before you are asked. To allow no extras at all, set it to
  `metadata:read`.

The approval page marks each extra, and names each sensitive permission in red directly under its
heading. A permission that
the installation lacks is refused by name, because GitHub would not give it. `warden list`
shows the agent the default set and the extras it may ask for.

A set is written as `name:level` pairs separated by commas, such as
`checks:read,contents:write,metadata:read`. The approval page lists the set, so you see it
before you approve.

### Approve only part of a request

When a GitHub token request names several repositories, or several permissions besides
`metadata:read`, its approval page has the link **Choose what to allow**. Untick what the agent
should not get, press **Review**, and check the page of what is left: it lists what you are leaving
out, and the passkey approves exactly what it shows. Nothing is approved while you choose.

- This section is about GitHub token requests. The same page lets you leave
  [HTTP methods out of an API request](agent-usage.md#an-http-api). SSH, commit signing and release
  requests you approve whole, or deny.
- You can leave an item out, not lower it: `contents:write` cannot become `contents:read`.
- At least one repository and one permission besides `metadata:read` must stay. To allow nothing,
  deny the request.
- **An agent with an older `warden` can only lose permissions.** It revokes a grant that lacks a
  repository it asked for, so the page shows its repositories as fixed. Upgrade the CLI there to
  choose repositories too.
- An extra that the App does not hold, or that your list no longer allows, blocks the whole
  request. You can leave it out and approve the rest.
- The page works out again which grants the approval ends. Without its extras, a request can end the
  agent's everyday grant: read that part again after you choose.
- **What you leave out stays out of renewals**, also a permission of your default. The renewal's page
  names the permissions. To give one back, approve a new request of the agent.
- **Always approve…** is not offered for part of a request, because a rule matches a whole one.
  The page says so where the button would be.

The agent is told what it did not get. Access and History show **Approved in part** with the
list, and the audit log holds what was asked and what was granted.

**Leaving something out is not a ban.** Another grant of the agent or an automatic approval rule can
still give it, and the agent can ask again. `git` or `gh` in a repository that you left out
sends you a new request for that repository. To rule something out, limit the App's installation
or permissions on GitHub, or set `extra_permissions`.

### Sensitive permissions

Examples include `administration`, `workflows`, `secrets`, `environments`,
`dependabot_secrets`, `repository_hooks`, `actions_variables` and the
`organization_*` permissions. Repository secrets, environments and
workflow files let whoever holds a token
change what runs with the repository's own credentials. A webhook keeps sending the
repository's events to whoever created it after the token has expired and the grant is revoked,
so `repository_hooks` gives access that outlives the grant. `actions_variables` is sensitive although a
variable is not a secret: with `actions_variables:write` a token sets a repository Actions variable that a
workflow expands as `${{ vars.* }}` in a `run:` step (which runs with the repository's secrets) or in
`runs-on`, so it injects shell or picks the runner without a pull request review, and the value stays
after the grant ends. Reading variables needs collaborator access to the repository. On GitHub the
App holds it as the repository permission Variables, which GitHub's API names `actions_variables`.

Every admin level and every name new to warden counts as sensitive too. You can allow all
of them, as extras or in `default_permissions`, but not delegate them to a controller. The
approval page shows them in red and says what each can do, or that this version of warden does
not know the name. Check that before approving one.
**In the default, a sensitive permission is part of every new request**, and
`warden-server doctor` warns of it. The CLI asks for 15 minutes by default when an extra is
sensitive, and for 30 days otherwise, also when the default is. A token minted near the end
of the grant can last up to an hour past expiry.

The picker combines the live registration and installation with GitHub's
[permission matrix](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps)
and [REST schema](https://github.com/github/rest-api-description). The
public sources supply missing names and supported levels. The broker
caches them for an hour and retries incomplete reads after two minutes.
New rights reported by GitHub can appear before the public lists catch
up. A partial list is labeled. The broker can still check exact levels
reported by GitHub. If a lower level cannot be verified during an outage,
retry later. A higher rank alone never proves a lower rank is offered.
For example, `workflows:write` does not create a `workflows:read` option.

**An extra you approve reaches every session of that agent.** A token request that names no
permissions, such as a plain `git push` or `gh` call, gets everything its grant holds, the
extras too. An agent can ask for less, with `warden github token --permissions <set>` or, for
git, `WARDEN_GITHUB_PERMISSIONS`. Nothing can mint more than the grant.

When an agent holds several grants on a repository, a request that names permissions uses the
least privileged grant that holds them. One that names none never uses a grant whose
permissions another grant holds too, with more. Among the others it takes one that can push
(`contents:write`) first, then one from which you left nothing out, then the newest. So a plain
`git push` has the extra you just approved, except when another grant comes first in that order:
you left out part of the request, or the new grant lacks `contents:write` and another has it. The
agent then names what it needs, as in
`WARDEN_GITHUB_PERMISSIONS=contents:write,workflows:write git push`. The audit log names the
grant that was used.

If you take a permission from the App, a request that names none gets what is left of its grant,
and the answer lists what is lost. When that is `contents:write`, `git` and `gh` print a warning that
a push will fail. After you give the permission back, an agent can hold the reduced token for up to
an hour: `warden github token --repo <owner/name> --fresh` replaces it at once.

**The App and installation must both hold what you set.** The approval
page checks both on display and at the beginning and end of approval.
Give the App those permissions on GitHub first
(step 4 below) and accept the change on the installation. A grant keeps the set it was
approved with, so its tokens never hold more than that set. A changed default reaches only new
requests and renewals: **to take a permission back from a live grant, revoke it.** If you remove a permission from the App after a grant was approved with
it, GitHub may refuse to mint the grant's tokens. The broker then reads what the installation
holds. A token request that names no permissions gets those of the grant that are left, and the
audit entry lists them. One that names a missing permission, or a grant with nothing but
`metadata` left, gets `409` naming what is missing. Give it back to the App, or have the agent
ask for a new grant. If the broker cannot read the
installation, the agent gets the repository-unreachable error instead, and you should check
the App's permissions on GitHub against the grant's set, which the grants page lists. Where GitHub instead grants a token less than
the grant holds, the token is served with what GitHub granted, and the response and the audit
entry list that.

A field that is repeated, present but empty, or not a valid set makes the
App unusable for GitHub tokens, the same as a bad `installation_id`: tokens are refused,
and `warden-server doctor`'s `github-app` check fails and names the field, never its value.
SSH, APIs, signing and releases keep working.

## Create the App

Create a private agent App on each personal account or organization you want
the broker to cover. Install it only on the repositories agents may need.
All agents on this broker can request access to any configured account.
Use separate brokers for different trust levels.

1. On GitHub, **Settings**, **Developer settings**, **GitHub Apps**, **New GitHub App**.
2. Give it a name that says what it is, such as `warden agents`, and any homepage URL.
3. **Webhook**: turn **Active** off. warden never receives events, and there is nothing for a
   webhook to reach.
4. **Repository permissions**: set exactly these, and no others. (If you change
    `default_permissions`, add the permissions it names, at those levels.)

    | Permission | Level |
    |---|---|
    | Contents | Read and write |
    | Issues | Read and write |
    | Pull requests | Read and write |
    | Metadata | Read-only (GitHub requires it) |

    Leave **Workflows** and **Administration** at no access, and leave account and
    organization permissions empty. warden never asks for them, but an App that cannot do
    them is what protects you if warden has a bug.
5. **Where can this GitHub App be installed?** Choose **Only on this account**.
6. **Create GitHub App**. Note the **App ID** on the App's page.
7. On the same page, **Generate a private key**. GitHub downloads a `.pem` file, which starts
   with `-----BEGIN RSA PRIVATE KEY-----` (PKCS#1). warden also reads PKCS#8
   (`-----BEGIN PRIVATE KEY-----`). It refuses a key protected by a passphrase, and any key
   that is not RSA or is shorter than 2048 bits.
8. **Install App**, then **Only select repositories**, and choose the repositories the agents
   may reach. Never **All repositories**: tokens are scoped to the repository an agent names,
   but the installation is the outer limit, and a bug in the scoping must not meet an
   installation that reaches everything. The installation id is the number at the end of the
   installation's settings URL, `https://github.com/settings/installations/<installation id>`,
   or `https://github.com/organizations/<org>/settings/installations/<installation id>` for
   an organization.

## Put the App in 1Password

Add one item per account to warden's vault, tagged `warden:github-app`. Set
`owner` to the account login, such as `example-owner` or `example-org`. Use a
different installation for each. Set each item's permissions independently.
The broker selects the item by the owner in `owner/repository`, ignoring case.
An unknown owner gets no access. A single older item without `owner` still
works. Give it its owner before adding a second item.

The remaining required fields are `app_id`, `installation_id` and `private_key` (text for the ids, concealed for the key). The exact rules are in
[1Password items](1password-items.md#github-app). Paste the whole `.pem` file, header and
footer lines included, into `private_key`, and delete the downloaded file.

`warden-server doctor` has a `github-app` check that loads all items and lists the configured
accounts or reports a configuration error. That does not show that GitHub accepts the App. To ask
GitHub, run `warden-server doctor --check-github`: it also says whether the installation is
active, holds the permissions the item offers, and is limited to selected repositories. See
[Checking a setup](configuration.md#checking-a-setup).
GitHub tokens are off while there is no such item.

Changing the App id or the installation ends every grant made for the old one, and the agents
ask again. Replacing only the private key keeps the grants, so you can rotate it: add a new
key to the App on GitHub, put it in the item, and delete the old key on GitHub.

## The three levels, per repository

The App has the same permissions on every repository it is installed on. What differs is
what the repository itself allows an App to do, which is yours to set on GitHub. Choose one of
three levels for each repository, and install the App on a repository only when you have
chosen.

1. **No access.** The App is not installed there. Do this for repositories whose loss would
   hurt and that no agent needs, and for any repository you have not decided about.
2. **Pull requests only.** The agent can push branches and open pull requests, but nothing
   reaches the default branch without you. Install the App and add a
   [ruleset](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)
   on the default branch that requires a pull request with an approving review from the code
   owners, with a `CODEOWNERS` file that names you, and leave the App out of its bypass list.
   The agent's token has pull request write, so it can post a review too: naming you as the
   owner is what makes the required review yours. Do the same for any other branch a release
   is built from.
3. **Full.** The agent can push to the default branch and merge. Use it only for
   repositories where a bad push costs little, such as a scratch repository.

**A repository whose content runs as you is at most "pull requests only".** That means
repositories that your machines pull and run (dotfiles, install scripts, infrastructure
code, a tool you run daily), and those with CI that deploys or holds secrets. A push or a merge
there is code execution as you. Reviewing the diff is the check, so make it a real one, and
do not approve a pull request that you did not read because an agent asked nicely.

**Workflow files are left to you.** Without the `workflows` permission, GitHub refuses a push
that creates or changes a file under `.github/workflows/`. An agent that needs a workflow
changed should say so in a pull request or an issue, and you make the change. Do not give the
App `workflows` to get around this: it would let an agent change what CI runs, with the
repository's secrets.

## Set up the agent's machine

**The broker needs outbound HTTPS to `api.github.com`.** If you limit its egress as
[the deployment guide](deployment.md#lock-wardens-egress) does, allow that name, or every mint
fails with "GitHub could not issue a token".

Once the App is in the vault (warden reads the item afresh, so the server needs no restart),
run this on each agent machine:

```sh
warden request github example-owner/example-repo --goal "Push branches and open PRs for build-agent's fixes"
warden setup github
```

`warden request github <owner/name>...` takes the repositories (up to ten, and a notice says
when there is more than one) and asks for 30 days (`--for 1d`, `7d` or `30d`) and waits for your
passkey. It is optional: with no grant, the first `git` or `gh` call to GitHub files the
request itself, and waits for you. See [Agent usage](agent-usage.md#github-tokens).

`warden setup github` makes git use warden for `https://github.com` and puts a `gh` wrapper
in `~/.local/bin`. With `--local` it sets up git for the current repository only, for a machine
where other repositories keep their own credentials. It changes nothing on GitHub. See
[Agent usage](agent-usage.md#github-tokens) for what it writes and checks.

## The release App

Configure release Apps independently of agent Apps. For multiple owners,
set the [release App item's owner](1password-items.md#release-github-app) to the
account that owns the repositories. After a transfer, check the installation,
the tag ruleset exception and the repository on the signing item before
requesting a fresh grant under the new name.

[Releases](agent-usage.md#releases) use a second GitHub App, apart from the one above. The
agent never holds its token: the broker mints it, creates the tag, attaches the manifest and
publishes the draft with it, and drops it. So this App has none of the risks of
[the agent's token](#what-the-agent-holds), but it can do more than that one, and the broker
is the only thing that holds its key.

It must not be the agents' App. warden refuses releases, and `warden-server doctor` fails, when the
two items share an App id or a private key, or when the id or key of an agents' App item cannot
be read to compare. Agents' tokens keep being issued from the agents' App all the same, so never
list it as a bypass actor on the tag ruleset. warden
[cannot tell](1password-items.md#release-github-app) when they hold different ids and different
keys of one App.

- **Permissions**: `contents` write and `metadata` read, and no webhooks. warden asks GitHub for
  a token with exactly those two permissions, narrowed to the one repository of the release.
  No `workflows`, no `administration`, no `pull_requests`.
- **Install it on each repository you release from**, and on no other.
  `warden-server doctor --check-github` fails when it covers all repositories. The broker looks the
  installation up for the repository when it is needed, so the item holds only `app_id` and
  `private_key` ([1Password items](1password-items.md#release-github-app)). A repository
  without it is refused when the release is asked for.
- **Tag ruleset.** The tag step creates `refs/tags/<tag>` as the App. If you protect release
  tags with a [ruleset](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)
  that restricts creating, updating and deleting `v*` tags (you should, and also the tags of
  another form that you release, such as `cli/**`), the release App must be
  that ruleset's only bypass actor, in place of a repository administrator. Then the broker
  creates a release's tags, and so can an administrator only by changing the ruleset. GitHub
  lets an App be a bypass actor on a repository owned by a user as well as on one owned by an
  organization (confirmed on a user-owned repository). The server does not check your ruleset.
  `warden-server doctor --check-github` fails when no active ruleset restricts `v*` tags, and does not look at others. GitHub
  shows the bypass list only to those who can change the ruleset, which this App must not be able
  to, so doctor asks you to check that list yourself.
- **Workflows that a tag starts** get a name that the agent chose, which can hold text that a shell
  runs. In a `run` script, use `"$GITHUB_REF_NAME"`, never `${{ github.ref_name }}`: GitHub puts the second
  into the script before the shell reads it.
- **Egress.** The broker needs outbound HTTPS to `api.github.com` and to
  `uploads.github.com`, where it attaches the manifest to the draft release. If you limit its
  egress as [the deployment guide](deployment.md#lock-wardens-egress) does, allow both.
- **Rotation** works as for the agent's App: add a key on GitHub, put it in the item, delete
  the old key. Changing the App or the release key while a grant is open makes its remaining steps
  fail with `policy changed; request access again`: ask again.

### When GitHub refuses the tag

You can approve a release and GitHub can still refuse to put its tag in place. Two causes stay until
someone changes something, so another approval would not help:

- **The release changes workflow files.** The release App has no `workflows` permission. GitHub may
  refuse it a tag on a commit that is not on the default branch and whose files under
  `.github/workflows/` differ from that branch's. warden cannot know this before it tries.
- **A tag ruleset** does not let the release App create that tag.

The agent then says so, with the id of a tag object. That object is the release's tag, signed with your
release key, and it is already on GitHub: only its name is missing. Create the name yourself, in bash or
zsh, with a `gh` login that may write workflow files and that the ruleset lets create the tag.

The agent chose the tag, and a tag can hold quotes, `$(…)` and other text that a shell runs. So **never
type or paste the tag into a command**, also not between quotes, and use no command that the agent
gives you for this. The steps below read the tag from the signed object instead.

1. Take the id from the audit log: it is `signed` in the entry `release_step_started` of this grant. It
   must be the id that the agent gave. If it is not, stop: an agent that can push can make a tag object of
   its own, on other code.
2. Run this line alone. Then paste the id, press Enter and press Ctrl-D:

   ```sh
   id=$(cat)
   ```

3. Read the signed tag. This changes nothing. It prints the commit, then the tag's name after
   `refs/tags/` and the id. In the name, `\"` stands for a quote, and `\u0026`, `\u003c` and `\u003e` for
   `&`, `<` and `>`. If it prints only an empty line, the id is not one that GitHub has as a tag: go back
   to step 2.

   ```sh
   repo=example-owner/example-repo
   [[ $id =~ ^[0-9a-f]{40}$ ]] && ref=$(gh api "repos/$repo/git/tags/$id" \
     --jq '{ref: ("refs/tags/" + .tag), sha: .sha}') || ref=
   [[ -n $ref ]] && gh api "repos/$repo/git/tags/$id" --jq '.object.sha'
   printf '%s\n' "$ref"
   ```

4. If those are the commit and the tag you approved, put the tag in place:

   ```sh
   [[ -n $ref ]] && printf '%s\n' "$ref" | gh api "repos/$repo/git/refs" --method POST --input -
   ```

If GitHub answers `Reference already exists`, there is a tag of that name. **Do not delete or move an
existing tag** to make room: others may already use it, and a workflow may have released from it. Find
out who made it first. The same holds when the agent says that a tag of this name appeared before the
signed one was in place.

The agent then goes on with the steps that are left, under the approval you gave. The publish step
checks that the tag is signed by your release key and on the commit you approved.

The agent gets this answer for every refusal of GitHub's that is not a limit on calls or a login that
GitHub does not take. GitHub can also limit calls with an answer that looks like a refusal. The steps
are right for that case too.

What the broker will and will not do with it, and what stays open, is in
[the threat model](threat-model.md#phone-approved-releases). In short: it creates the tag you
approved at the commit you approved, and publishes the draft of that tag, and nothing else. It
cannot publish a draft early for the agent, but **the agent's own token can**, because it has
`contents` write (see [the accepted gap](threat-model.md#phone-approved-releases)). That costs a
version, not the integrity of a release.

## Grants that nobody uses

A grant ends by itself once its agent has asked for no token under it for 14 days, or for 3
days if it holds a [sensitive permission](#sensitive-permissions). Set another number of days
with [`WARDEN_GITHUB_UNUSED_DAYS`](configuration.md), or `0` to turn this off.

- **What counts as use:** a token call that the grant covers, also when the token comes from the
  broker's memory or GitHub then fails. A call for a permission the grant lacks does not count.
  Neither does a token that the CLI kept on the agent's machine, so the count can start up to an
  hour early.
- **With several grants, only the one that gives the token is used.** Each plain `git push` counts
  for the wider grant, so a sensitive extra that you approved for long does not end after 3 days
  while the agent pushes. The everyday grant beside it goes unused and can end first, and when the
  wider one ends too, the next push asks you again. Give a sensitive extra a short window.
- **How days are counted:** only while the server runs, never by its clock. A server that is
  often stopped ends a grant later, not earlier. The grant still ends at the time you approved.
- **What puts the end off:** a request of the same agent that waits for you, until it is decided
  or expires.
- **What you see:** from one day unused, the Access page says "Not used for 9 days. Ends in 5 days
  if it stays unused.", without the second sentence when the grant's own end comes first or a
  waiting request puts the end off. The notice that the grant ends soon says the
  same. After the end, History shows "Ended … · unused for 14 days", and the audit log a
  `github_grant_unused_ended` entry. The end itself rings no notification.
- **What the agent sees:** its next `git` or `gh` call says that the earlier grant went unused and
  asks you for a new one.
- **Refused calls:** a call refused before a grant is chosen and checked does not count as use, so
  a grant can end while its agent keeps asking. Examples are a call signed with a key when the clocks
  of the server and the agent's machine differ by more than a minute, and a call for a repository that
  two grants with the same extra permissions cover. It costs one new approval once the cause is
  fixed.

## Revoking

- **Revoke the grant** in the approval UI (or `warden revoke <grant>` on the agent machine).
  No new token is minted, as after a grant expires. A token already minted works until GitHub
  ends it, at most an hour later. The CLI's cached token is served until it has less than
  5 minutes left, unless you ran `warden revoke` on the agent's machine.
- **To end a token now**, suspend the App or remove its installation on GitHub. That ends
  every token of the App, including other agents'.
- **If the private key leaks**, delete it in the App's settings on GitHub, add a new one, and
  update the item. A leaked key lets its holder mint tokens for every installation of the App
  until you delete it, with no grant and no audit entry here.
