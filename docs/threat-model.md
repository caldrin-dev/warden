# Threat model

Cloudflare uploads over 5 MiB disclose size and digests for approval. A digest
does not identify what code does. Trust the source or compare a known digest.
The launcher stores ciphertext in an anonymous file with a fresh local key
and authenticates the position of every block. The broker verifies the approved
block digests before forwarding. An upstream can observe an approved prefix
even if a later block fails or the connection breaks.

Selecting a Wrangler project shares every visible file in that directory with the tool.
Keep secrets outside it. Warden skips hidden entries and rejects links, bounds the copy,
and grants write access only to the private staging directory. Build outputs there are discarded.

Treat the Cloudflare token issuer as account administration. The trusted Node installation is readable by the tool. Wrangler can fork and run bundled esbuild under the same sandbox. The supervisor still checks socket ownership against the original process. See [Cloudflare](cloudflare.md).

[Deployment approvals](proxy-operation.md#approved-deployments) rely on
the authenticated Nomad cluster for job indexes, evaluation IDs and
allocation provenance. A dishonest cluster can misattribute a workload.
Do not treat an index check as a guarantee of cluster capacity or of the
future effects of an approved job. Job registration can persist privileges.
Only approve task logs if the agent may read their contents.

PostgreSQL administrators and the offline catalog operator are trusted for
authorization state. Give the broker read-only access to the credential
catalog and isolate the database network, local sockets and backups.

The offline [catalog extension](postgres.md#adding-to-a-pinned-catalog)
trusts that operator to approve the new destination. It preserves existing
authority only when every prior entry and credential binding is unchanged, and
[adds only what cannot change what that authority means](#adding-to-the-catalog).
Nomad management keys and authentication scope must be dedicated.

Network connections verify the server name. The broker trusts public roots
as well as the configured CA bundle. The offline importer uses that bundle
alone. Restrict the managed endpoint at the network boundary.
The external digest checks
policy content on startup. A database administrator can still modify grants,
passkeys, the audience and the audit log.

**The audit log has no witness outside the database.** All of the broker's state is
there, and warden keeps no local file to compare it with. This gives up what a log file
on the warden host gave:

- A database administrator can rewrite the whole log, with the last entry recorded, and
  needs no access to the warden host. warden then verifies the new log and reports nothing.
- A restored older copy takes the log back with it. It verifies, and nothing reports the
  missing entries. Grants, rules, agents and passkeys that were ended since are live again,
  and spent uses can be spent again. A failover to a replica that lagged loses the last
  commits in the same way.
- Whoever has a copy of the database can start a broker on it with that authority, if they
  also have its credentials for the secrets. `WARDEN_DEPLOYMENT` is not secret, and the lock
  against a second broker does not reach from one copy to another.

Only an `audit export`, a backup or the server's log, kept where neither the warden host nor
the database's administrators can change it, shows such a change, and only if someone
compares them. warden does not. Compare them before service resumes after a restore
([the steps](deployment.md#restoring-an-older-backup)).

**One broker serves per deployment**, because a session of the database holds a lock. A broker
that loses that session ends within about 4 s, and the next one waits 5 s before it serves.
A [standby](deployment.md#staging-a-replacement) has the same secrets and must be trusted
as a broker. It exposes only a local readiness result before promotion. The scheduler's
role file gates startup, never replaces the lock, and does not revoke a running broker.
Two cases are not covered:

- **A failover that leaves the old primary running.** A broker that still reaches it keeps its
  lock there, and the new primary does not know that lock. Two brokers can then act, with no
  time limit, and what is ended on one stays live on the other. The operator must
  [fence the old primary](deployment.md#after-a-database-failover).
- **A machine that is paused together with its clock**, as in some pauses of a virtual machine.
  Its broker does not see that time has passed. Once the machine goes on, that broker can act
  for up to about 4 s beside the new one.
- **A server whose log output is stalled so far that nothing in it runs.** It cannot notice
  that it lost its database session until its output is read again, and can then still act
  beside a new broker before it ends.

Only the legacy importer uses
vault metadata. Connect remains trusted for the values of bound credentials.

This describes what warden protects, who it trusts, what it must never allow,
and the risks that are accepted. It covers the SSH certificate mode, the SSH
relay mode (sessions the broker relays to targets that cannot trust a CA) and
the HTTP proxy mode (brokered API calls that use a stored secret). The design
rationale is in [design.md](design.md), and how to deploy warden so that the
assumptions at the end of this page hold is in [deployment.md](deployment.md).
The [assurance case](assurance-case.md) argues how the code meets all this, and
the dated [security assessment](security-assessment.md) ranks what is most likely
to go wrong. Both are the project's own, not an independent review.

## In short

warden protects against an agent that holds standing credentials, against
an agent that approves its own access, and against secrets leaking to the
agent or to notification services. Grants are bounded in time and scope and
are audited. The owner's passkey authorizes individual approvals and
automatic approval rules. An [approver device](#approval-binding), which only the
passkey enrols, can approve ordinary requests too. Every version of a rule is authorized by the passkey,
or by an approver device: one that approves a permission asked ahead for calls of `warden launch`, or that
saves [a rule for a launcher's calls](#automatic-approvals) with the approval of one of them. A device never
turns on again a rule that is paused or needs review, and never saves [a rule for the next releases of a
repository](#automatic-approvals). With such a rule the owner approves releases before anyone can see
them: up to 20 of one repository, until an end date. Separately, the broker operator
can allow an exact device GET at enrolment. This is standing access.

warden does **not** protect against:

- **Whoever controls the warden host.** Root on that host (or on the
  container runtime) can read the CA key, the Connect token and relay
  credentials from memory, rewrite the database and the audit log, and
  issue grants. The host is the root of trust: keep it as locked down as
  the most sensitive target warden reaches.
- **Whoever controls the 1Password vault**, who decides what warden may hand
  out and where secrets may go. With the [local backend](#the-local-secret-backend)
  there is no vault: whoever can write its files decides that, and a compromised
  host gets every secret at rest.
- **A compromised agent machine, within its approvals.** Code running as the
  agent's OS user can make requests and use that agent's grants while they
  last. A compromised agent, whichever kind of key it has, can repeatedly
  obtain the exact access the owner enabled for it in an automatic approval rule.
- **Use of a grant for another task by the same agent.** Grants are not tied
  to a task: everything that runs as the agent's OS user can use any of the
  agent's active grants (issue
  [#49](https://github.com/caldrin-dev/warden/issues/49)).
- **The owner approving a misleading goal.** warden shows the goal, the
  scope and a fingerprint; it cannot judge whether the goal is honest.
- **What happens on the target or API during the window.** An approved
  shell or API scope can do anything it permits until the grant ends. On a
  certificate target warden does not see the logins at all, and a login already
  open does not end with the grant.
- **What an agent commits while it may sign.** A signature means warden signed the
  commit for that agent, not that anyone reviewed the change. See
  [Commit signing](#commit-signing).
- **A GitHub token an agent already holds.** A token lasts an hour, covers one
  repository of its grant, can still open issues (and, to be assumed, comment) on public
  repositories, including ones the GitHub App is not installed on, and is a bearer secret the agent has:
  revoking its grant, or the grant expiring, stops new tokens, not that one, so it can
  work for up to an hour past the grant's end. See [GitHub tokens](#github-tokens).
- **Keeping what warden covers from its own agents.** Any enrolled agent can list the
  targets and API secrets the owner has not hidden, with their addresses by default, and ask
  whether warden covers a repository it names. See
  [What an agent can learn about what warden covers](#what-an-agent-can-learn-about-what-warden-covers).
- **An agent reaching for credentials its OS user can already read.** The agent hook
  that `warden hook check` answers, and the Claude Code plugin that installs it, catch
  honest mistakes, such as reaching for the owner's SSH key. They are not a security
  boundary, and an agent that means to can go around them. See
  [The agent hook](#the-agent-hook).
- **Instant revocation everywhere.** An issued certificate stays valid on
  its target until it expires, and an open login to a certificate target continues
  even after that (issue
  [#35](https://github.com/caldrin-dev/warden/issues/35)). Stopping a proxied
  API call already in flight does not undo what the API has done with it.

This page is about a real deployment. The [local demo](demo.md) is a separate
binary that is not secure for real use: on it, everyone on the machine counts as
the owner. It is not in `warden-server` or the image, and a CI guard keeps it
out. The demo is available only from source.

## Actors and trust

A [trusted app](trusted-apps.md) is a program that the owner trusts, by its own key, for one role with an
end. For now, an app can read its own roles. One with the role `approval_screen` can also carry the
[enrolment of an approver device](#approval-binding), and list and remove those that it enrolled. It can
[read any waiting request](#approval-binding) whose ID it knows, of every agent, deny it, and carry the signed
decision of an approver device that it enrolled. It cannot approve by itself. The role `launcher` lets
an app register, renew and close launches of its own, for the projects that the operator enrolled. A launch gives no
access by itself.

With that role the app can also [read its own rules and requests](launchers.md#reading-rules-and-requests-back), signed
by its key and not by a launch's credential. That gives no access. Whoever holds the app's key learns from it what you
let the app do without asking, and what every session of the app asked for and how each call was decided: the labels of
the projects and sessions, repository names, methods and paths, targets and users. No query, header, body, command or
commit is in it, nothing of an agent or of another app, and nothing of an earlier app of the same name.

The app can also [pause or remove](launchers.md#a-launcher-stops-its-own-rule) one of those rules while it is enabled,
by the same key. That only reduces what is allowed: no request of an app resumes, edits or adds a rule, and the write
itself names the app's ID and the state. **An app cannot undo your pause by removing the rule**, nor take one that needs
review out of your sight: only you remove a stopped rule, so it goes on keeping an approver device from [saving a rule for
the same calls](approver-devices.md#rules-that-share-a-call). Whoever holds the app's key can use this to stop its rules
and cut the calls that they approved, so that it must ask you again. It can also remove an enabled rule before you pause
it. An approver device can then save that rule again, with your approval of a call, as after a removal of yours.
Warden marks a rule as needing review only at the next call that the rule covers. So after the destination or the
enrolment that a rule was saved for has changed, the app can remove the still enabled rule first, and an approver
device can then save a rule for the new destination without the passkey. That still needs your own device's signature
on a statement that holds that destination.

The broker can store one **call** of such an app among the requests: a method, path and permissions on one
repository, for one launch. The owner sees it on Pending, Access and History
under the app's name, and can [approve or deny it](launchers.md#deciding-a-call) once, with the passkey or, for a call
that a device can show in full, an approver device. The app then has the broker [send that call
once](launchers.md#using-a-call). It is no agent's: no agent can list, read or withdraw it, also not one with the app's name, and no rule for an agent covers one. A [rule for the app](#automatic-approvals) can approve
it in the owner's place.

Approving reads again, in the transaction that approves, the launch and the app's role, the enrolment and the GitHub
App. The approval is one row of the ledger, bound to the operation whose digest the owner saw, and good for 5
minutes. Its launch ending, a revocation on Access, the launcher's own cancel or a broker restart ends it sooner. A
restart while the broker's clock is unusable leaves it, as nothing says then whether it was over before: it still
allows that one call, until its 5 minutes are over. Changing the enrolment or the GitHub App does not end the
approval, but the use reads both again and then sends nothing. Removing the approver device or passkey that approved
ends the approval of a launcher's call in the transaction of the removal, with the cause `approver removed`, so an app
that works with whoever stole the device cannot hide that by withdrawing the call. The broker also reads whether the
approver is still there in the transaction that spends the approval and before each request to GitHub. Removing the
approval screen app of the device, or its role, removes no device, and so leaves the approval for the rest of its 5
minutes. Removing the device or passkey does not end what it approved for agents, which the owner revokes on Access.

**An approval can outlive the command it was for.** When the command behind a call [stops
waiting](launchers.md#when-the-command-stops-waiting), the approval of that call becomes a pass for the next identical
one. This moves the approved call in time: the pass covers one call from the same app and session, under the same
enrolment and to the same destination, that is the same in all that the owner was shown of what it does. Two kinds are
held to less than that. The pass of a push covers a push of the same branch from the same old to the same new commit, but
the pack may be another one than that whose size and SHA-256 the owner was shown, such as one with more objects in it.
The branch still ends at the approved commit. The pass of a fetch covers any one fetch of that repository: what a fetch
asks for is never shown. A pass can be used once, up to 10 minutes after the owner's answer, and the call then has its
own 5 minutes. A call that was not shown in full gives none.

The passkey and the signature of a device are bound to whether the page or the display said that the command had left, so
nobody approves a pass unawares there; that an approval becomes a pass if the command leaves later is in the details of
the page, and an approver device does not say it. A revocation on Access, the launcher's cancel, the end of the launch,
the removal of the app, of its role or of the approver, and a broker restart end it, the restart also while the clock is
unusable. If a later call used the pass, a revocation of the answered request stops that call in the same transaction,
also while it is being sent: that is as if the owner had revoked the later call itself, so the audit log says that the
owner stopped it, and what was already sent may still take effect. One that is finished stays as it is, and the owner is
told that nothing was left to revoke. The removal of the app or of the approver stops the later call as any other of
theirs. The launcher's cancel of the answered request does not: the launcher withdraws the later call by its own ID.
What remains: whoever controls the session within those minutes chooses when the approved call happens, and the owner
may no longer expect it then.

Two things stay open. A token that the broker got for a use is not revoked afterwards: it is only in the broker's
memory, and GitHub accepts it for up to an hour. And once an approval is spent, reading the secret backend is not
counted with the launcher's other reads. A use reads the GitHub App once before it spends the approval, which counts
among the app's [lookups](#actors-and-trust), and at most 3 times after it, which do not: for the token, before GitHub
is asked about an object that the call names by its ID, and before the call. What bounds those is 20 seconds for each
read, the approval's 5 minutes, 4 uses at once of one app and 8 of all, and 60 uses of one app in an hour, counted in
the database by the app, so that a new launch or a restart does not reset it.

**What a launcher can make the broker send** is the call that the owner approved, once, within 5 minutes, and nothing
else, whether the app is honest, mistaken or compromised:

- It hands over bytes, and the broker works out the repository, method, path, query, body and permissions from them
  itself and compares all of it, and the SHA-256, with what the owner was shown. Nothing that the app claimed about a
  body that it gave only as size and hash, or about the permissions of such a GraphQL call, is taken.
- The transaction that spends the approval reads again the launch, the app's role, the ledger row, the enrolment and
  the app's use limit, so what ended or changed before it stops the call, and two uses at once send one. The GitHub App
  is compared with the backend before that and again before each request to GitHub.
- The token is minted for the enrolled repository ID and name and exactly the approved permissions, and one that GitHub
  grants otherwise is not used. For a GraphQL call that names what it changes by an ID, GitHub is asked first that the
  object is in the repository. Redirects are not followed.
- **The app never gets the token.** It gets GitHub's status, a fixed set of headers and the body, with the token
  removed. The answer can hold anything that the approved call reads, including what others wrote at GitHub.
- A [call to a service](launchers.md#calling-a-service) goes to one of the API secrets of the backend, by the method and
  below the path prefix that the project is enrolled for. **The credential goes only to the address in the broker's own
  configuration**, which the page and an approver device show as warden's word: no app names an address. The approval is
  bound to the policy of the service, with its address, and that is compared when the owner approves, when the bytes are
  handed over, and with the credential right before the call is sent. Whether the call can modify anything is
  told by its method, and the page says that warden does not know what the service does with one that only reads. The
  app sets the same headers as an agent can: not the one of the credential, and none that frames, routes or overrides the
  request. It can set others that matter to a service, such as `cookie`, a second `authorization`, or one that makes the
  caller act as someone else. The page shows each one whole, and the owner judges it. It gets the service's answer with the credential
  [taken out](agent-protocol.md) as for an agent: a service that sends it back in a form that warden does not know could
  give it to the app. A body that the launcher gave only as size and SHA-256 is its claim, which the page says in red,
  and only the passkey approves it. Such calls have a daily limit for each app and take a place among the API calls of
  everybody, so an app can use up its own places and some of the common ones, and not those that another holds.
- A [command over SSH](launchers.md#running-a-command-over-ssh) runs on an SSH target of the backend, as one user. **An
  approved command can do all that this user can do there**, now and through what it leaves running, and warden cannot
  tell what a command does. What bounds it: the project has to be enrolled for that target and that user; `root` can be
  neither enrolled nor asked for; the owner sees all of the command, never a shortened one, with the target, the user and
  the address, which are warden's words; and one approval runs one command, once. The approval is bound to the address and
  the host keys of the target. These are compared when the owner approves, when the bytes are handed over, before the
  login and right before the command starts. An input that the launcher gave only as size and SHA-256 is its claim, which
  the page says in red, and only the passkey approves it: for a shell that reads its input, that is the command. The app
  never gets the login. A certificate is made for a key of this one use, ends with the approval, and names the app by a hash
  and the operation as its grant ID. The app gets the output, from which warden takes nothing out: it can hold any
  secret that the user can read. Ending the call only closes the connection: warden sends no signal, so the command itself can go on running on the
  target, with what it started. The page, Access and the message after a revocation say so. An app has 2 commands running
  at once and all apps have 4, apart from the places of their other calls, and each takes a place among the relayed sessions
  of agents. These are counted by app and launch, so a launch whose ID is that of a grant takes none of its places. A user
  that can become `root` on the target, such as with `sudo`, makes its commands as strong as those of `root`: enrol one that cannot.
- A [signature on a commit](launchers.md#signing-a-commit) is by the commit signing key of the broker, the one that signs for
  [agents](#commit-signing) and delegates too: whoever verifies it cannot tell for whom it was made. The project has to be
  enrolled to sign commits, and the owner approves each signature, once. The broker signs only a commit object, by the
  strict rules for agents, and only the one that the owner was asked about, with the key that the owner was shown. A
  commit whose `encoding` header names anything but UTF-8 is refused for a launcher, when it is asked for or, if it was not
  shown, when its bytes come: git would show another text than the owner read. Only
  the key is compared again later, not the name and the email address of the signer: the page says if the committer is another
  one than these were when the launcher asked. The page shows the message and the author to read, taken from the exact bytes that are
  signed, and all of the bytes under **Details**. **The broker does not know what the commit
  changes**, and the page says so. The author, the committer and the message are the launcher's words. **The signature is
  valid in any repository**, as a commit names none: the repository on the page is what the launcher asked for, and bounds
  nothing. A commit that the launcher gave only as size and SHA-256 needs the passkey, and the page says in red that its
  author and message are not shown. The app never gets the key. It gets the signature only once the audit log has it, by
  the SHA-256 of the commit object without a signature. So an entry can stand for a signature that nobody got, and never
  the other way round. **Revoking stops only a signature that the app does not have yet**: one that it has stays valid. The daily
  limit is counted for each app, and a signature takes a place among the 4 calls that one app, and the 8 that all, can have
  under way. Every call that is asked for, approved or used reads the commit signing key, the SSH CA key and every release
  signing key from the backend, within the limits on lookups, and a signature reads them once more.
- A [git fetch](launchers.md#fetching-with-git) is approved without its content, and the page says so. Its bytes are
  bound by their SHA-256 and checked to only read before the approval is spent, so it can read all of the one repository
  and change nothing. GitHub can answer for commits of a fork under the original repository, so a request that names one
  may get it too. The answer is passed on as it comes, and cut if the token is in it or if anything ends the call.
  What the app got before that, it keeps. A cut answer ends in an error, so it does not pass for a whole one.
- A [git push](launchers.md#pushing-with-git) is approved for one branch, between two commits, with a pack of one size and
  SHA-256. The broker derives all of these from the bytes before the approval is spent, and refuses a second update, a
  tag, a deletion and a push option. The page and an approver device say that the content of the commits is not shown,
  and **warden does not read them**: an app can push any content to the branch that was
  approved. It can also remove commits from it: the broker does not check that the new commit follows the old one, and the
  page and the device say so. To change a workflow file needs a permission of GitHub that the token does not have. But a push
  starts the workflows that are there and run `on: push`, and these run what the pushed commits contain, such as scripts,
  with their own secrets. The branch has to have an enrolled prefix. It cannot be the default branch, or one
  that GitHub protects or has a rule for: the broker asks GitHub before it sends the pack. For a branch that the push
  creates it finds only the rules, and not a branch protection whose pattern the new name matches. Someone who changes
  that at GitHub right then is not noticed. The old commit goes with the push, so GitHub refuses one for a branch
  that moved. Git says inside its answer whether it took the push. The broker does not read that, and **History** says so. The pack is sent once. What cuts a push under way does not undo it, so the app and the owner are told that the
  branch may have been updated.
- The list of branches before a push only reads, but GitHub gives it only to a token with `contents:write`. The broker holds
  that token for this one request, and sends nothing else with it.
- A failure after the approval is spent leaves it spent. The app is told that the call was never sent only if the
  broker failed before sending it, and otherwise that nobody knows. It can ask the owner for the same call again, which
  the owner should read with that in mind.

What it cannot bound: the effects at GitHub of the call that was approved. Revoking, ending the launch or withdrawing
the enrolment cuts a call under way, and does not undo it.

What warden stores of a call is on the request and its ledger row: the repository and its ID, method, path,
permissions, the project and its label, the app, session and launch, the session's label and the SHA-256 of the
call's bytes and of the shown parts. It never stores the query or the body, which it holds only in memory while the
request waits. That SHA-256 has no salt, so whoever sees it can confirm a guess of the bytes. While the call waits,
its query and its body pass through the approval page and, on an approver device, through the approval screen app,
which can read them. The device verifies the broker's signature over what it shows, so the app cannot change it.
The audit entry of a decision on a device, `device_decision`, keeps the message that the device signed. That has the
SHA-256 of the whole text that it showed, the query and the body included, and no salt either. So whoever reads the
audit log can confirm a guess of a short body for as long as the log is kept, as for the requests of agents.

What the launcher wrote, which is the labels of the project and of the session, the method, path, query and body,
stands only under labels that end in `(from the launcher)`, with line breaks, invisible and direction-changing
characters and wide gaps written as `\u{…}`, so none of it can pass for a line of the broker's. The broker's own
lines hold the repository, the permissions that it classified and names whose form it checked. It cannot check what a
body does that the launcher gave only as its size and SHA-256: the page says that this is the launcher's claim, and
warden checks it against the bytes before the call is sent. For a GraphQL call with such a body that claim is
also the permissions. **History** and **Access** show those of every GraphQL call as claimed, as the request does not
keep whether the body was shown. Lists and the title of a notification also name the method and the path, without a
label but escaped in the same way. Only the passkey approves a call with a body that is not shown.
For a GraphQL call that changes, or may change, something that it names by an ID, warden has not checked that this is
in the repository when the owner approves. It asks GitHub that before it sends the call.

Its entry `request_created` in the audit log has the
app's **name** in the field `agent` and its **ID** in the field `app_id`, which no entry of an agent's request
has. A name is never of both an agent and an app, also after a revocation or a removal. A removed app's name can
go to another app, and then the ID tells whose request it was. Removing an app cancels all its waiting calls.
The end of one launch leaves a call whose stored request is so damaged that it does not say its launch. That one
stays on Pending until it is denied or expires, and it cannot be approved.

Each [launch](launchers.md#launches) has a credential, which warden gives to the app once and stores only as a
digest. Whoever holds it is that launch, without the app's key: they can close it, and keep it alive by
renewing it. Until the lease ends they can ask the owner for [calls](launchers.md#asking-for-a-call) that the project is
enrolled for, within limits, so they can have the owner notified. They can [see where the calls of that launch stand, and
withdraw them](launchers.md#watching-and-withdrawing-a-call), also after it ended. While the launch is live, they can
[send a call of it that you approved](launchers.md#using-a-call), once, if they have its exact bytes, and they get the
answer. A call of another launch, app or agent is answered as one that never was. They can also have warden [describe a GitHub call](launchers.md#describing-a-call) from its bytes. That reads no secret,
calls nothing, stores nothing and gives nothing: it tells them which permissions warden finds in bytes that they have
already. At most 8 MiB of such bytes are read at once for all launches, apart from what agents and delegates send.
Removing the app, or its role `launcher`, ends all of its launches and their calls in the same transaction, also
without the audit log.
However often they renew it, that writes at most one audit entry a minute, and a renewal in between does not wait
for or hold the broker's write lock. Closing a launch that is closed already answers at once, without that
lock, so a credential that outlives its launch cannot be used to delay approvals or revocations by closing it
over and over. An app registers at most 1,024 launches in 15 minutes, closed ones included, which bounds what a
hostile launcher can add to the database and the audit log.
Whoever has a launcher's key can register a launch of any project enrolled for it, under any session and
label that they choose. The answer tells them the origin of each service and the host and port of each SSH
target that the project is enrolled for, whatever the `list` field of the item says, and nothing of a project
that the app is not enrolled for. For a project that may sign commits it also has the name, the email address and the
public key of the commit signer, which every signed commit shows too. The answer never has a secret. The secret backend
reads each item whole and gives warden's code for launches only these public parts: it derives the public key
from the private one and wipes that before it answers. With a stolen key, someone can ask the owner for
calls of such a launch, and [check](launchers.md#calls-that-never-ask-you) which calls a rule of this app would approve
now. The check says only what asking for the call would say: the ID of a rule of the same app, and nothing of the
rules, projects or enrolment of another app. It does not notify the owner, and it is in the server's log only, not in the
audit log, so whoever has the key can look for what a rule allows and only that log shows it. That is no more than the
rule gives them, as a call that it covers does not notify the owner either. A check that meets a limit is counted in the
audit log, as a call is. It changes no rule and takes no use of one. Only the owner approves a call, or a rule that the owner saved for the app: a stolen key gets everything that [such a
rule](#automatic-approvals) allows, without the owner being asked. Whoever holds the credential and
the bytes of an approved call can send it in the launcher's place. The launcher and whatever holds a credential must
keep it as a password.

With such a credential, or a stolen key, someone can also have the owner notified. One app can have 128 new calls
stored in a minute, and 1,024 in 15 minutes, which the limit on lookups below sets: about 98,000 a day, each with a
notification of its own, as long as it withdraws calls to stay under the 8 of a launch. **Warden has no cap on these
notifications yet.** Removing the app, or its role, stops them.

Registrations, new calls and uses of approvals share the secret backend with approvals and signing, so what a stolen
key or a launcher in a loop can have it read is bounded. A launcher's calls can so use up the lookups that its own
registrations and uses need:

- **One registration** looks up each name that the project is enrolled for once: at most 1,024, 8 at a time, for at
  most 20 seconds in all. With 1Password, one name costs the list of the items and the item itself, and a name of a
  Nomad cluster costs every Nomad item. The local backend reads its policy file again for each name. If the project
  may sign commits, the commit signing key is read too, with the SSH CA key and every release signing key to compare
  it with.
- **A check** of up to 20 calls looks up each destination of the calls that a rule covers once, one after the other, for
  at most 20 seconds in all. Each counts as the call itself would. A check of what no rule covers reads nothing of the
  backend, but it reads the rules of the app, once, from the database that approvals use too. So one app has at most 2
  checks under way at once.
- **At once**, one app has at most 2 registrations, calls or uses looked up, and all apps together 4. A registration
  reads up to 8 names at once, and a call or a use one, so 1Password is asked for at most 32 names at a time, whatever the
  number of apps and connections. Two launchers can hold all 4 places, and warden then refuses the registrations and
  calls of every other launcher. Only those are refused for that, and you enrolled both apps and can remove them.
- **Over time**, one app begins at most 1,024 lookups in 15 minutes. Each counts from before its first read, also
  if the backend then fails or the app hangs up, neither of which leaves a launch or a call that would count.

A registration, call, use or check beyond these is refused with `429` before anything is read for it. The reads of a use
after its approval is spent are [not counted here](#actors-and-trust). The counts are in memory: a restart of
warden forgets them, and the limits begin anew. An app that hangs up gives its place back at once. With the local
backend, the reads of files that it had begun still end by themselves, so the limit of 32 does not hold there for an
app that hangs up again and again. Only the limit over time bounds it: about 1,024 × 8 = 8,192 reads for each app in
15 minutes. Approvals and signing need the backend too. They get a slower answer from it, or are refused if it
becomes slower than their own limits: 5 seconds for one request to 1Password, and 20 seconds for the reads of one
commit signature. The limits do not stop a stolen key: remove the app for that.

What a launcher may ask for is a [list that the operator
enrols](trusted-apps.md#what-a-launcher-may-ask-for) on the server, by project and permission. It is there so
that whoever has the key of a launcher can ask for nothing outside it, nor have the owner asked.
It is read when a launch is registered, at each renewal and for each call that is asked for: a launch of any other
project is refused, and so is a call outside the list. No page
and no API call changes it: the service role can only read it, and the schema owner writes it. It cannot hold a sensitive GitHub permission or SSH as `root`. A permission on
GitHub names the repository by its ID too, so that another repository that takes over the name is not meant.
The list outlives the end of the role, and counts again when the owner approves the role again: the operator
can empty it at any time while the app is trusted. Each change is in the audit log, with a digest of the list.
The operator can [print the ceiling of a native controller](launchers.md#from-a-native-controller) as such a
list. That enrols nothing, and leaves out whatever the list cannot say exactly, so it never widens the ceiling.

| Role | What the owner trusts it with | What it cannot do |
|---|---|---|
| `launcher` | Saying which session and project a call comes from. If the app is also an approval screen, telling the owner of its launches' calls [in warden's place](approver-devices.md#who-notifies-the-owner) | Approve, or make a rule. The owner can save [one for its calls](launchers.md#always-approving-a-kind-of-call) |
| `approval_screen` | Reading every waiting request with its commands and data, denying, and carrying the answers of [approver devices](approver-devices.md). If the app is also a launcher, telling the owner of its launches' calls [in warden's place](approver-devices.md#who-notifies-the-owner) | Approve |

An agent asks for it, so an agent can propose any app and any name. The name proves nothing: compare the
fingerprint on the page with the one that the app shows. Whoever has the app's key is the app.

[Named CLI profiles](agent-usage.md#parallel-programs-on-one-host) select
an enrolled principal and separate local state. The SSH signature proves
the identity. An environment variable, goal or session label cannot.
Protect each signing socket, local grant socket and cache from other
programs. A peer with the same OS privileges can change profiles and read
local files. Use isolated launchers for mutually untrusted programs.

An optional [native controller](native-controller.md) is a trusted approver
for its explicit operator ceiling. It attests to the process, generation,
logical session, working tree and owner decision. The broker independently
binds a nonce and payload hash to the selected target, operation and rights.
A compromised controller with the owner's Serve identity can fabricate
these attestations and exercise its full ceiling. An ordinary agent must
never receive this credential. The controller cannot authorize another
agent's request or retrieve upstream keys. The target user's effective SSH
privileges include any elevation granted by the remote host.

The [standalone macOS launcher](agent-usage.md#standalone-launcher)
trusts its host, local enrollment, signing socket, installation and the
operator's checkout mapping. The broker can verify the enrolled signer
and policy, but cannot observe a remote process. Whoever controls that
signer can claim launch identity. Keep it out of the tool environment.
The launcher checks both ends of an established loopback connection and
restricts one child to that listener. Before entering the sandbox, the
child replaces itself with only the standard streams and refuses to
proceed if any extra descriptor remains. The launcher lowers its own soft
limit on open files to at most 4096, so that it inspects connections
quickly. The child takes back the original limit first, and refuses to
proceed if it cannot. A client can disclose any input
file or output it receives. Never enroll a credential as an input file.
Host commands approved outside the sandbox remain outside this boundary.
An interactive exec approval lets the enrolled tool read up to 1 MiB
from the operator through a pipe. Treat the command as able to transmit
that input. Never provide credentials through this channel. Independent
connections share one tool process and each needs its own broker decision.

The standalone Nomad deployment trusts the enrolled CLI to implement
its plan exit codes and monitor the resulting evaluation. Each command
has its own sandbox. The broker binds the plan and registration to one
approval and constrains follow-up reads to the resulting deployment.
Optional cleanup reads disclose only the exact registered ID, namespace
and revision. Deletion needs separate authorization because the job can change
between lookup and deletion.

The managed launcher additionally trusts its enrolled parent to verify
the caller, confine its network and close the private socket when the
caller disconnects or loses access. Warden checks the parent process,
executable path and socket peer at enrollment into the launch. A path
check cannot authenticate a replacement executable or a compromised host.
The controller must keep the socket private and never transfer it.
Neither session identifiers nor the socket convey broker approval.

An explicit GitHub REST entry delegates the entire method and path to
one launch. The broker verifies the repository, requested App rights
and payload digest. It cannot infer side effects or filter structured
secrets from arbitrary JSON. Authorize only routes whose full request
and response the controller may handle, including resource creation and
changes to repository state.

Warden stores no AWS secret. An [AWS target](aws.md) trusts [warden's own
issuer](1password-items.md#issuer), so whoever has the issuer's key, or can change its
published files, can log in to the role of every target with all that the role may do, until the key is
replaced. Restrict each role to one task. The role's trust policy must name the target's subject: with the
audience alone, a pass for any target opens it. A pass lives for 60 seconds and is sent to STS alone.
The credential that STS gives lives for 15 minutes in the broker's memory and works for as long at AWS,
which has no call to end it, also after its operation was revoked. Whoever reads that memory can do what
the operations of the last 15 minutes could. Local
session policy validation checks syntax only. AWS remains authoritative
for the role's identity policies and any resource-based grants.
The [native AWS adapter](native-controller.md#aws) trusts regional AWS
endpoints with the signed request. Only the broker uses the resulting
session. It can interrupt its use but cannot recall an AWS operation
already sent. Resource patterns follow IAM semantics. Granting access
to a credential-producing operation can confer independent authority.
Trust the controller to inspect the exact operation and the operator to
restrict the underlying role.

A [call of a launch](proxy-operation.md#aws-calls) is signed only as the bytes that were approved, and logs in for itself
alone. The session gets AWS's whole answer, with any secret that AWS puts in it: the page warns of those that warden knows.
An answer that repeats the session token, the secret key or the signature of the call is withheld, and the audit log says so.
Warden looks for their usual encodings, so a service that returned one changed in another way could pass it on, and the
credential works for 15 minutes at most. A rule for such calls stands only for the target as the owner saw it. Warden compares
at each proposed call and when the owner resumes a paused rule, so it does not see a target that was changed and changed back
between two of those. Warden does not fetch the issuer's public files for a call. If they differ from the broker's key, AWS
refuses the login, so nothing is sent, the session is told that AWS refused warden's login, and `warden-server doctor` names
the cause.

[`warden launch` runs the AWS CLI](aws.md#use-the-aws-cli) in the sandbox of every tool, with three more things to read: the folder of
the tool and all below it, one configuration file that warden writes and that has no secret, and the metadata, not the
contents, of the folders above the tool. A tool whose folder holds the checkout, the configuration of warden or the home folder, as the
session or the system names it, is refused. The tool's environment has a placeholder for a key, which opens nothing. Its
signature says only which region and service the call is for: the launcher removes it, and the broker
compares both with the target. The profile, which the session chooses, decides which enrolled target a call is for, and
the page of the call names it. Whoever can write to the folder of the tool decides what it asks for, and not what is approved.

Started under another name than its own, [warden runs the tool of that name](aws.md#use-the-aws-cli) through `warden launch`. It
runs only a tool that the checkout is enrolled for, by exactly that name, and no name that starts with
`warden` is one. This gives nothing that `warden launch` does not. Whoever can write to a folder on the agent's `PATH` can put
another program there instead, as for every command.

For [Nomad](native-controller.md#nomad), trust the operator controlling the
cluster, auth method, bindings, server CA and job definitions. The
broker checks the exact returned policy and role names. Cluster operators
can change their contents and the token remains valid until expiry.
API mode exposes operations within the combined ACL, including sensitive
outputs when enabled. Job mode also pins the namespace and job and filters
results. Template changes can alter future dispatches. Use immutable job
names. Revoking Warden access cannot undo a dispatch. Protect the JWT
signing key and client certificate as authority over all mapped roles.
Use a separate audience and dedicated key for each trust domain.

For services that trust [warden's own issuer](1password-items.md#issuer), two things stand for
warden. The issuer's private key signs for every one of them, so whoever copies it can pose as
warden to all of them, until the key is out of the published files and out of the services' caches. And whoever can
change the published files, through the web host, its pipeline or the domain's DNS, can add a key of
their own, with the same result. warden cannot prevent the second. `warden-server doctor` reports a
file that lacks the key or lists another one, but only when it runs, and only as the host answers it.
warden refuses an issuer whose key a Nomad target or a GitHub App in the catalog also has. It cannot see a copy of the key
elsewhere.

A [Tailscale target](1password-items.md#tailscale-target) trusts the issuer for its *parent* identity, whose
scopes and tags are the most that warden, or whoever poses as warden, can do in that tailnet. They
include `federated_keys`, so such a person can also make identities there that outlive the issuer's
key: after a leak, look for identities that warden did not make. warden signs in as the parent every ten
minutes, to read what it holds and to delete what a call left, and once for each approved call. The token is
kept in memory for that and is never logged. No call of an agent is ever sent with it: [each has a token of its
own](#calls-to-tailscale).

The Nomad management identity is reserved for the broker. Its resolver checks
both public keys against active Nomad entries, including when resolving
clients. Connect reads are not atomic. Quiesce traffic during rotations and
remove old cluster trust before allowing access again. The operator must
also prevent reuse outside that inventory, including withdrawn credentials
that remain trusted by the cluster. A valid local item does not establish
the cluster's token lifetime or binding policy.

A management JWT authorizes a local token with cluster-wide privileges.
The adapter verifies type, locality and an issuance-to-expiration interval
of at most two minutes. A management operation can execute code, create
other credentials or replace the broker. Expiry and revocation cannot undo
those effects. Treat unknown operations as privileged, even for a GET.
The [HTTP response policy](proxy-operation.md#nomad-http-output) permits
selected workload metadata. Resource names and identifiers are cluster
data. Use non-sensitive names, and trust the cluster to populate those
fields honestly. A hostile cluster can encode secrets there. Warnings,
specifications and free-form error messages are excluded.

A separate `read_node_status` permission lets the caller observe the
scheduling state, health and CPU and memory capacity of one worker. The
cluster is trusted to report these values honestly. The generic routing
probe and node list remain status-only. A successful scheduling write
does not prove that workloads have stopped. Check allocations before
maintenance and check eligibility again before returning a worker to use.

For [allocation streams](proxy-operation.md#nomad-allocation-streams),
approval explicitly includes task output. Logs, stdout and stderr can
contain arbitrary secrets and terminal control sequences. Treat them as
untrusted. The broker checks for reflected management tokens across
decoded chunks. That check cannot prevent deliberate encoding by a
malicious cluster. Interactive access permits additional commands after
approval. Revocation cannot recall bytes already in transit.

Agent API grants authorize repeated calls to an exact Nomad path with the
selected methods and ACL names. Query parameters, including namespace, and
payloads can vary. The named ACLs must enforce the resource boundary.
Responses can contain secrets. A policy name can retain its spelling while
its authority changes. Review recurring rules before changing ACLs.

Health mode lets an approved agent learn workload counts across the
namespaces visible to the configured ACL. Counts and their changes can
reveal activity. The broker discards all upstream fields except the
validated job name and state and builds a new response. Job names are
visible across projects. Keep secrets and confidential data out of names. No raw proxy or controller
action can use this target. An owner-approved rule covers all processes
using the same agent identity. Separate identities are required for
isolation. A change in the underlying ACL under the same name is invisible
to the broker. Restrict changes to cluster administrators.

| Actor | Trust |
|---|---|
| Owner (phone, workstation) | Root of trust. Holds the passkey and any approver device. Edits the 1Password vault. |
| The warden host (its root, its container runtime) | Root of trust. Can read everything warden holds and act as warden. |
| Agent (for example an AI coding agent on the owner's workstation) | Semi-trusted: well-intentioned but may be prompt-injected. Bounded by its stated goal, the approved window, and the targets and users the vault allows. It can request access and use what was granted, never approve it. |
| warden server | Trusted. Holds a read-only 1Password Connect token in memory, and for short times what it reads with it: the SSH CA private key, from the read at an approval until the certificate is signed, the commit signing key while it signs (the release signing keys are read then too, to check that they are different keys, and dropped; a launcher's registration of a project that may sign commits reads and drops all of these keys too, for the public half, and any registration reads and drops the API secret values and relay credentials of the items that its project is enrolled for), the GitHub App's private key while it mints a token and while it compares the App for a launcher's approved call (every agents' App key is also read at each release request, approval check and step, to compare with the release App's, and dropped), API secrets during a call, and relay login credentials (see below). Answering an agent's question about a repository, it also reads the GitHub App's private key to mint a token it drops, and the release signing items, keys included, and where one names the repository, every release App key and every agents' App key to compare them; and for a `GET /v1/offers` it holds no recent answer to, it reads every target and API secret item, so every API secret value and relay credential is read and dropped unused. Compromise of the server is compromise of everything it brokers, so it is hardened accordingly. |
| 1Password Connect | Trusted secret backend. Reachable only from warden, on its own network, and unable to reach warden's listeners. |
| Notifiers (Home Assistant Companion, ntfy, push providers) | Untrusted doorbells. They receive the goal text, the session label the agent stated, agent, target and a link to the approval page, and nothing else. For a launcher's call that is the app, the repository, method and path, and the labels of the project and the session, but never the query or the body. They cannot approve anything. Which channels are used is fixed at startup from a compile-time set (`WARDEN_NOTIFY`); agents cannot influence it. |
| Tailscale | Transport and network-level identity. The tailnet policy is the outer access control. |

## Anti-goals

These are failures even if everything else "works". Each lists how warden
defends against it.

- **An approval is forged, replayed, widened or applied to a different request
  than the one displayed.** Approval needs a WebAuthn assertion from an
  enrolled passkey, a signature of an enrolled [approver device](#approval-binding), or a rule that one of
  the two saved. The approval token is at least 128 bits of randomness,
  stored only as a SHA-256 hash, single use, tied to one request, or to the requests
  that an agent made together, and expiring with them. A request has one valid token at a
  time. One made together with others has the one of all of them too, and gets a link of its
  own only when the owner opens it alone, from the page of all of them or from Pending. The
  owner can choose 1 minute through 365 days for any grant. An approval is
  valid only on the approved target: the certificate's single principal is
  `warden:<target>:<user>`, which only that target's host maps to the account
  (see "Targets trust the CA, per target" below). See "Approval binding"
  below.
- **A notification channel sees secrets or can approve.** Notifications carry
  the agent, target, user, the session label the agent stated, a goal truncated to
  200 characters, and a link. A link stated in the request goes to no notifier: one
  could preview it, which fetches a page the agent chose.
  The link opens a page that only the owner's phone can reach and that still
  requires a passkey.
- **Private keys are written to disk on the workstation.** The CLI keeps the
  ephemeral Ed25519 key in memory and hands it to a dedicated per-grant
  `ssh-agent`. For a key-signed agent the CLI stores no secret at all: it signs
  through an `ssh-agent`, and whether that key sits in hardware or in a file is
  the operator's choice. A bearer key lives in the macOS Keychain (or in
  `WARDEN_AGENT_KEY`). Otherwise the CLI
  stores only its configuration (server URL, agent name, the signing key's
  public half, the `ssh-agent` socket, the pinned audience and the
  [pinned server key](agent-usage.md#pinning-the-servers-key)), grant
  records, sockets and `known_hosts` files, in 0700 directories with 0600
  files. Whoever can rewrite the configuration can also remove that pin. On Linux the sockets are not in the shared `/tmp`, where another
  user could take the name first. An agent whose socket is gone is stopped by its
  pid only if that process shows the command line warden started it with, so that a
  process that got the pid since is not signalled. The cost is that an SSH request
  cannot outlive the `warden request ssh` that made it: if that run dies, the owner can still approve the request, and the
  resulting grant is unusable, as nothing holds its key. See "A client dies with a
  request pending" below.
- **warden becomes the easiest way into the network.** It runs as a non-root
  user in a distroless image with no shell, listens only where Tailscale
  Serve can reach it (on a network of its own behind a host whose Serve
  publishes it as Tailscale Services, or on loopback in the network
  namespace of its Tailscale sidecar), and is exposed only through that
  Serve. It holds a read-only Connect token. Run as a systemd service instead,
  it has no image of its own: see "systemd service" under "Deployment
  assumptions".
- **Silent failure.** The CLI always receives an explicit terminal state:
  `approved`, `denied`, `expired`, `cancelled`, `revoked` or `error` with a
  message.
- **An API secret reaches the agent.** In proxy mode the broker reads the
  secret from 1Password only when a call is made, in the same single read of
  the item as the policy it is checked against, builds the header from the
  policy, sends the call itself and redacts the answer. The agent supplies no
  placeholder and no part of the header. The destination is the item's origin
  (exact match), a path prefix on a segment boundary, and an allowed method
  list; changing any of them, the header, its format or the pinned CA between
  approval and use invalidates the grant (409).

## Approval binding

An [enrolled launcher](postgres.md#trusted-launchers) registers a project,
repository, target and origin under offline policy. With a signed agent,
trust the key holder to verify the process and checkout. Keep its key
outside the sandbox. With a [trusted device](trusted-devices.md), every
process sharing the Serve capability can register these labels directly. The broker cannot verify a remote checkout
or process. The owner sees device-wide scope before deciding.
The lease conveys no authority to approve a provider operation. A launcher renews it for as long
as its tool runs, so a launch has no fixed end. An operation is sent only while the lease is
live: when renewals stop, everything the launch asked for ends within 15 minutes.

From launch protocol 3 on, an agent's launch is called with [a credential of its
own](agent-protocol.md#the-credential-of-an-agents-launch). Whoever holds it acts as that launch and as nothing else: they
ask for calls under its policy, which the owner or a rule decides as before, send the approved ones, and renew
the lease for as long as the policy, the agent's enrolment and its key stay as they were. They cannot register a launch,
call another one of the same agent, or use a grant. Unlike a signature, the credential is not bound to one request, so one
that leaks can be used again until the launch is closed: only the launcher holds it, in memory, outside the tool's sandbox.
Warden stores only its SHA-256, with the fingerprint of the key that registered the launch, and never logs, audits or shows
the credential or that hash. An agent's own
signature cannot make a call for such a launch, so the key can stay where the registration is signed. It can only close
the launch, which ends access, for a launcher that never got the credential.

The credential of a launch that a [trusted device](trusted-devices.md) registered works from that device only: each call
also needs the capability that Serve sets, as the registration did. Only closing the launch and giving up one of its calls
take the credential alone, as they end access. A stream that runs is not cut when the capability goes: with every launch
protocol, that is checked when a stream is opened.

**A launch can be renewed without end**, so whoever copied its credential can keep it alive after the launcher is gone. No
page and no command of the owner ends one launch by itself. What ends it:

- Its launcher closes it, or does not renew it. Warden then ends it for good within a sweep, also if nobody calls it.
- The operator [removes its policy row](postgres.md#trusted-launchers). That ends every launch of the agent for that
  project, repository and target, and nothing else. A new row does not bring them back.
- `warden-server agent revoke` ends all that the agent has.
- For an agent with a signing key, `warden-server agent set-key` closes each launch with a credential that the earlier key
  registered, for good, also if the agent gets that key back. A device has no key to replace.
- For a device, removing its capability in the tailnet policy stops the calls, but closes nothing: with the capability
  back, a launch whose lease still goes on works again.

A [launcher stream](agent-protocol.md#launcher-streams) requires an
empty authenticated GET bound to the exact opening message. Each upgraded
socket retains a listener slot and a per-agent wait slot, including
during the opening timeout. The connection ends on listener shutdown.
The broker enforces the operation deadline and monitors revocation
throughout streaming. Treat bytes delivered before a disconnect as
already disclosed. Revocation cannot recall them.

The [proxy operation ledger](proxy-operation.md) accepts trusted broker
inputs only. [Authenticated launcher routes](agent-protocol.md#launcher-operations)
create an [ordinary request](proxy-operation.md#a-call-is-a-request). Only the owner listener
can approve it, on the same page and through the same checks as any other request, or a
[rule](#automatic-approvals) that the owner saved there.
The broker holds the query, headers and body in memory, and sends them to the owner page and to a
[trusted app](#actors-and-trust) with the role `approval_screen` that asks for the request. It
forgets them when the request ends without an approval, when the operation was answered or
cancelled, when the launch or its agent ends, or 5 minutes after the approval. They are never in
the database, the logs, the audit log or a notification, except the ID of the job that a body
registers or plans. Keep secrets out of requests, and out of job IDs.
What became riskier: the method, the path without its query, the namespace, the region,
the type of the call and that job ID are now stored with the request, in the database and its
backups, and shown in Pending, in Access, in History and to the agent that asked. The HTTP status
of the answer is stored too, in the audit log as well, and nothing else of the answer. The
notification and the audit log name the type, the job ID, the method and the path too. A path can
hold a job name or an allocation ID. The
type says that a list has a filter, or that a stop deletes the job, and never a value of the query.
Every page says what a call does from that type alone. One that is stored and cannot be read is
shown as unknown, with the red warning, never as a read.
An operation can also be approved as long as any other request waits, 30 minutes by default,
where it was five minutes, so the bytes are in memory for longer and the cluster can have changed
more since the agent asked. The approval itself is worth no more than before: one exact call,
sent at most once, within five minutes. One agent can hold at most 40 of the 128 calls the
broker has room for, and 12 of the 16 MiB, so several agents together can still use up the room,
and operations are then refused.
The goal is untrusted. Effects and permitted output come from broker policy.
The passkey challenge is
bound in memory to the full operation digest, which commits to every byte of the call. The adapter
must establish the launch and current policy, show the exact effects and
disclosures to the owner, and supervise the entire upstream exchange.
The ledger cannot verify a remote process or undo a dispatched write.
If the broker loses the response after recording consumption, treat the
result as uncertain. A restored database may predate consumption. Keep
old launches offline during [recovery](postgres.md#proxy-operation-records).

The [permission preview](native-controller.md#preview-a-permission-set)
reveals whether an authenticated controller's own policy covers a set
for a claimed session. Only the controller can attest that session.
A preview is advisory. Enforcement checks the current policy at use.
Sensitive preview entries must name an exact launch.

The design called for a WebAuthn challenge derived from the hash of the exact
request plus the chosen window. webauthn-rs generates and verifies the
challenge itself and uses RustCrypto for passkey cryptography. warden binds the
approval to server-side state, with an equivalent
guarantee because the server is the trusted party. The passkey's signature does
not itself cover the request: it covers a random challenge, and the link between
the two is state on the server. So the signature alone cannot prove afterwards
what was approved, and a compromised broker could misapply it. This is deliberate: the
signature is not evidence of what the owner approved, because a compromised broker
could show one thing and have the passkey sign another, and needs no signature to act.
[The design](design/passkey-binding.md) explains the decision.

- The server starts the passkey ceremony for one specific request and window.
  The ceremony state, including the challenge, is kept server-side and keyed
  to that request, the chosen window and the approval token. It is consumed by
  the first completion attempt.
- The assertion is verified against that stored state, so it cannot be used
  for another request or another window, and a replay finds no state.
- **Several requests made together** are ordinary requests, each with its own fingerprint, that
  share a link and [one page](agent-usage.md#asking-for-several-permissions-at-once). One
  passkey decides all that wait. The choices are sent once, when the ceremony begins, and the
  end takes none from the browser. The server keeps a digest of the set, the hash of the link's
  token and, for each request, its ID, its fingerprint, the destination shown, the choice, the
  duration and the rule that is saved. It works the digest out again from the stored requests and
  the current policy before it checks the assertion. Any difference refuses all of it: another destination, a changed
  request, one that ended or was decided alone, or a new link from Pending. The approvals, the
  rules, the denials of what was left out and their audit entries are one commit, or nothing
  changes. The agent has no part in the choices, and nothing is chosen when the page opens.
- What an assertion approves, a request, an operation or a rule, is committed only if its
  passkey is enrolled at that moment. The transaction that records the decision checks it
  while it holds the write lock, which removing a passkey takes too. Otherwise nothing is
  changed, no approval is audited, and the owner is told (403).
- **Trusting an app is never automatic.** Each approval needs the passkey, on the page of that one
  request. No rule can be made of it, a request for several permissions that names it is refused whole,
  and the function that stores the app takes only a passkey's assertion. The assertion is bound to the
  app's name, its role, its key's fingerprint and what warden knew of the app. The transaction that
  approves it checks all of that again from the stored request, with the proof that whoever asked has the
  key. A name or a key is one of an agent or of an app, never of both, also after a revocation or a
  removal: every change that adds either checks the other while it holds the write lock. A removed key is
  never trusted again.
- **Enrolling an [approver device](approver-devices.md#enrolling) takes a code and the passkey.** The app
  that carries the enrolment is not trusted with it. The approver device commits to its key and a nonce
  before the broker gives its receipt key and its own nonce, so nobody can look for values that give a
  wanted code. Both sides then work out the same 40-bit code from both keys and both nonces, and from
  nothing else. The owner types the code that the approver device shows: an app that swapped a key or a
  nonce made the two differ, and then the broker finds no enrolment. The page never shows a code, so none
  is confirmed without being read.
    - What is left to an app is luck, one in 2^40 for each enrolment. Four can be under way for 10
        minutes over all apps, and one that failed keeps its place until then. After five wrong codes, no
        code is taken for up to 10 minutes.
    - The passkey ceremony is bound to that enrolment and that key, serves once, and decides nothing else.
        No ceremony for anything else enrols an approver device. The enrolment is taken in the
        transaction that stores the key: one that expired or ended while the passkey was checked is not
        stored.
    - The app has to hold its role when the code is typed, when the passkey confirms, and in the transaction
        that stores the key. That transaction also checks the passkey and writes the audit entry. A key is
        enrolled once, ever. The owner is then told by a notification, whoever confirmed it.
    - The code does not cover what else the app carries. The label is the app's claim, so the page gives
        it as what "the app calls it" before the owner confirms. The approver device catches a changed
        audience after the enrolment, by the signature that it verifies. The broker ends an enrolment by
        its own clock, whatever end the app passed on.
    - An approver device trusts one receipt key. With another in its place, the broker takes none of those
        that learned the earlier one.
    - Removing one needs the owner login or the app that enrolled it, and no passkey, as it only ends
        trust.
    - Removing a phone ends neither the rules it saved nor the access it approved. End those on Access.
        **Approver devices** lists the rules that still approve requests, also after the removal, and so
        does `warden-server approver-device remove`.
- **An approval screen reads what the owner's page alone got until now.** An app with the role
  `approval_screen` can read [the text of any waiting request](approver-devices.md#getting-a-statement) whose
  ID it knows, whichever agent made it, and [is
  sent](approver-devices.md#the-stream-of-asks) those of its own launches as they come. The text has the goal, the session, the
  link, and all that a call through `warden launch` sends, its query, headers and body included. Such a body can hold a secret that somebody
  put there. Whoever has the app's key, or can read its memory, its logs or its screen, can read the same.
  Trust an app as an approval screen only if it may see all of that, and keep secrets out of requests.
    - An approval screen [takes the notification](approver-devices.md#who-notifies-the-owner) of a call of its own
        app's launches by acknowledging it. One that acknowledges and shows nothing can so hide a call until it
        expires. Warden cannot check that anything was shown. The app gains no access by that: the call stays
        unapproved, is on **Pending** all the same, and in **History** once it is over. The audit log gets
        `ask_acknowledged` for it right after, but not in the same transaction. A crash or a database failure at that
        moment can leave it out, and so can more than 1000 entries that wait for a log which cannot be written, of
        which the log then has only the number. The database keeps when the ask was acknowledged in each case. The page
        that gives an app its second role, whichever that is, says that it can do this. An app that had both roles
        before the upgrade from 0.44.0 can do it without a new approval, and no page told the owner: see [Upgrading from
        0.44.0](upgrading.md#upgrading-from-0440). Without the
        role, warden notifies the owner also of the calls that the app had acknowledged and that still wait.
    - The app is not trusted with what it passes on. The receipt key signs the SHA-256 of the text with the
        request, its destination, what may be chosen and when it expires, so an approver device detects a text
        that the app changed or swapped. The app can still withhold a request, or show the owner something
        else on its own screen: only what the approver device itself shows counts.
    - What the agent wrote freely stands only on lines whose label says so. No value can end its line: every
        hidden character is written out, and so is every space beyond a single plain one, which could push
        what follows to where a line begins. A value can still hold words that look like a line of warden's,
        and a screen can wrap it just before them. So it also takes an approver device that
        [shows each line as its own block](approver-devices.md#what-an-approver-device-must-do), with the label
        set apart. warden cannot check that it does. A text that would be too long is refused, never shortened.
    - A release, releases asked for ahead, trusting an app and a sensitive GitHub permission have no such text:
        they keep the passkey.
    - The broker does not log the text, and reading it changes nothing and leaves no audit entry.
- **A [challenge](approver-devices.md#getting-a-challenge) binds a decision to what was shown.** Once the
  owner chose on an approver device, the broker describes the request again, and gives a challenge only if
  the text is still the one that was shown and the window and the scope were offered. It keeps all of that
  with the challenge, so nothing about it is taken from the app later. A challenge is 256 random bits,
  serves once and ends after 120 seconds. It approves nothing.
    - What keeps the passkey gets no challenge: a release, releases asked for ahead, trusting an app, a
        sensitive GitHub permission, and a request that is too long to show. No approver device enrols another,
        decides several requests at once, or saves a rule with an approval but for calls of `warden launch` that were
        asked for ahead and for a launcher's call. A rule for the next releases is refused again where it would be
        stored, whatever the device was shown.
    - Only the app that enrolled the approver device can ask for one, and only that app can use it.
        Another app that has its ID can neither use it nor spend it, and gets the answer for an unknown one.
    - An approver device has at most four. A fifth, or any new one while every place is taken, ends its
        oldest: its app can end only challenges of its own. There are 64 over all, so 16 approver devices can
        take every place for two minutes. Each of them needed the owner's passkey.
- **An approver device approves by [a signature](approver-devices.md#sending-a-decision) over all that was
  shown and chosen.** The broker takes the challenge, which is then spent, rebuilds the signed bytes from
  what it kept, and verifies them with the enrolled key. The time that was signed may be 30 seconds from the
  broker's clock, no more. Then come the checks of an approval with the passkey, and the text is made and compared
  again. The transaction that approves checks that the device is still enrolled. The audit log keeps the
  signed message and the signature, so they can be verified without the broker, and the answer is an outcome that the
  receipt key signs.
    - **A stolen key of an approval screen** reads the requests whose ID the thief knows, denies them, and can hold a
        signature that it carries for up to 30 seconds. It never approves.
    - **If that app is also a launcher, the thief can keep its launches' calls from the owner.** The thief is sent what
        they ask for, can take both places for [a stream](approver-devices.md#the-stream-of-asks), so that the app
        itself gets none, and can acknowledge each call, so that warden does not notify the owner of it. The thief can
        also acknowledge how a call ended, which the app is then not told. That gives no access: a call that nobody
        answers expires. It is on **Pending** meanwhile and in **History** after, and the audit log has
        `ask_acknowledged`. An app that is refused a stream with `busy` while it has none open should say so to the
        owner. Removing the role `approval_screen` ends it, and warden then notifies the owner of the calls that still
        wait.
    - When an approver device saves a rule, the owner is notified. History names the approver device and its app for
        each approval, and the app for each denial that an app sent.
- The approval page and the CLI both show a short fingerprint of the request
  (a hash of the agent name and the whole request: target, user, requested
  window, goal, public key, and any session label and link). It is 48 bits, for people to compare, so an agent
  could craft two requests that share one: it detects a mix-up, not an attacker
  who controls both. Both show it as five words from a fixed list, the EFF Short
  Wordlist 2.0, a reversible way of writing the same 48 bits, with the hex beside
  them. Any two words of that list differ by at least 3 edits, so one misread letter
  does not make another word. The words make it easier to compare, not harder to
  forge, and a person who compares only some of the words checks fewer bits. The API,
  the database and the audit log hold the hex. If the
  owner is talking to the person or agent
  that made the request, they can compare the two before approving. A mismatch
  means the owner is looking at a different request and should deny it.
- The destination the page shows (host, port and the target's host keys; for
  an API secret its origin, path prefix, methods, header, value format and
  whether a CA is pinned) is bound too. The page embeds a digest of it, the
  ceremony begins only if the target or secret still has that digest, and the
  approval completes only if the item re-read at that moment still matches.
  If the 1Password item changed in between, the owner is asked to reload and
  review.
- The certificate is signed for the exact ephemeral public key in the request.
  One certificate is issued per grant. The grant id is not a bearer credential
  and cannot mint further certificates.
- **The pending screen goes through all of the above.** `GET /pending` lists the
  pending requests. Approve… there is `POST /pending/{id}/open`, which gives the
  request a new token, stores its hash in place of the old one, and returns the
  link: the same approval page, the same passkey ceremony, bound in the same way.
  It approves nothing, and no route of the screen does. The old token stops working
  in that statement. A page open on it ends in the not-pending outcome, a ceremony
  bound to it is refused before the assertion is checked and does not carry over
  to the new token, and an approval already past those checks either finishes first
  or fails on the token in its own update. A request that is no longer pending
  (decided, cancelled, expired, even before a sweep) gets no new token.
  `approval_link_replaced` is written before the change, or the change does not
  happen, and it holds the request id and no token or hash.

## What the audit log can miss

The audit log is the evidence warden leaves, so an action that gives access
must not happen without its entry. An action that ends access is the exception:
stopping access matters more than recording it. The log is in the same database as
the changes it records, so a change and its entries are committed together.

- **Recorded, or the action does not happen.** Creating a request, approving one, adding an
  agent or changing its key, enrolling or removing a passkey, making an enrollment code,
  registering a launch, extending the lease of a trusted app's launch, saving a rule and the changes of a
  controller that give access are committed in one transaction with their entries. If the log
  does not take an entry, nothing is changed and the caller gets an error. If the database does
  not confirm the commit, the change and its entries are both there or both absent, and the
  caller is told to look. If one connection to the database dies silently in the middle of an
  approval, warden can wait on it: the limits on its statements are PostgreSQL's, whose answer
  is lost too. Further requests and approvals then wait too, for about 10 minutes: the server then writes an
  error that says what is stuck and exits, which cuts the calls and relay sessions under way, and its
  [supervisor](deployment.md#what-restarts-warden) starts it again. Without one, warden stays
  down. Revocations do not take that lock, and the database lets go of its own after 10 s. The
  same limit covers each step of the periodic sweep and the writing of the entries that wait.
  Until then, marking requests as expired, ending GitHub grants that nobody uses, those
  entries and the checks of the log are delayed. That prolongs no grant: each use compares the
  end of the grant with the clock, and the relay ends its sessions by itself. Any other call
  that waits on such a connection holds up only itself, and is not ended. When the whole
  database is lost, the server exits after about 4 s. What happens outside the database cannot
  be part of that, so its start is recorded first: a proxied call and a relay session before
  anything reaches the target, and a release step (`release_step_started`) once it has
  claimed the step and, for the tag and the manifest, once the release key has signed,
  before the signature leaves the broker and before GitHub is changed. Each then checks the
  grant again. If the start cannot be recorded, it does not go out.
- **Ending access does not depend on the log (deliberate).** A failing log must not leave an
  owner unable to end access they have decided to end, and a compromise is when both are most
  likely to matter. Revoking, denying, cancelling and expiring add their entries in the
  transaction that makes the change. If the log does not take one, the change is made all the
  same, and the entry is stored in that transaction to wait in the database. That covers a
  log that is refused, a missing grant on its table, a wrong clock, an entry that is too long
  and a statement that takes over 2 s.
    - Access stops as usual. A revoked grant or agent is revoked in the database,
        pending requests of a revoked agent end, relay sessions close, and proxied calls
        and the agent's key are refused. A call or session waiting to record its start
        checks the grant again once it has, and does not go out. One already sent is
        stopped, and a certificate already issued stays valid until it expires, as for
        any revocation.
    - A waiting entry is not lost. It is tried again at once and by every sweep (each 15 s,
        and at start). It is added to the log and removed from where it waits in one
        transaction, so it is in the log once, whatever stops the server meanwhile. If it is
        over a minute late, a note follows that holds the entry, because its own time is when
        it was written. Until then it has no hash chain, and whoever controls the host could
        remove it.
    - Waiting entries are written in their order, but other entries can come before them: the
        order of the log is the order of writing. One that can never be written, because this
        version cannot read it back (after a downgrade) or it is too long for the log, stays
        in the database with the warnings below. Those after it are written.
    - The owner sees it. The grants page warns for as long as any entry is waiting,
        whatever the page reloads for. A revocation also sends a notification, with the
        grant id or agent name, because an agent can revoke its own grant with no owner
        there. The server log gets each entry once: when the server stores it to wait or,
        if a trigger of the database, a command or an earlier run of the server stored it, when
        a sweep first finds it still waiting. It also gets, at each attempt, an error that says how many still wait. `warden-server agent revoke` always
        stores its entries first and then writes them to the log. It has no server log, so
        it prints those that still wait and exits with an error, after revoking.
        `warden-server doctor` fails while entries wait, and `warden-server audit verify`
        warns.
    - What can still stop a revocation is the database. If it cannot commit, the revocation
        did not happen and the caller gets an error. If the connection is lost while the log
        is written, the change is made once more without the log. If it is lost during the
        commit, nobody knows whether the change was made: it is not repeated, and the error
        says so. A revocation also waits for other writers, for 5 s at most, and then fails.
        While another writer hangs, each try fails like that. The database ends a writer
        whose statement takes over 10 s (2 s for a statement that adds an entry), or that
        sends nothing for 10 s. It does not end a commit: one that waits for a standby that
        does not answer keeps the write lock until the standby does, also after warden gave
        up on it, and no revocation can be made until then. The relay ends its sessions by
        itself if it cannot read the database for 10 s (see "Fail closed when state cannot be
        read").
    - A session or call that a revocation ends can log its end before a revocation entry that
        waits.
- **`cert_issued` fails closed.** A certificate cannot be revoked before it
  expires, so one with no entry would be access with no evidence and no way to
  take it back. `cert_issued` is therefore committed with `approved` and the grant. The
  certificate is signed in memory and reaches the agent only through that grant, so if
  either entry cannot be written, it is dropped without having left the broker. The owner,
  who is looking at the approval page, sees that nothing changed and no access was given, and
  can approve again, which signs a new certificate. The agent is not told: its
  request is still `pending`, which is true, and ends in a decision or `expired`
  as usual, also if the log is still failing by then. If the database does not confirm the
  commit, both entries and the grant can exist, or none of them. The owner is then told
  that the approval may have been made and where to look, and the agent gets the grant if it
  was.
- **A start can overstate, not understate.** A call, session or release step whose start is
  recorded may not have gone out, because the grant ended meanwhile or the server stopped.
- **How a release step ended does not depend on the log either.** GitHub was changed by then,
  so refusing would undo nothing. Its entry goes the same way as those of a change that ends
  access. The start of the step stays strict: see above.
- **What already happened is recorded as well as possible.** Refusals, the ends of calls and
  sessions, notifications and the summaries of what was held back (such as
  `request_limited`, `notified`, `relay_session_ended` and `proxy_calls_refused_held`) give no
  access, so nothing can be refused any more.
    - If the log does not take such an entry and the database works, it waits in the database
        as above. At most 1000 of these wait there. The ones after that are only counted, and
        one entry then says how many there were. The entries of a change that ends access,
        and of how a release step ended, are never counted or left out like this. How a
        stopped call ended, and a refused GitHub token request that History keeps, count
        towards the 1000.
    - If the database does not take it, it waits in the server's memory. It is written to the
        server log then, or after 1 s if the database has not answered by that time. The server
        keeps 1000 of these. It counts the ones after that, and one entry then says how many
        there were.
    - Once the database answers, they are written in order, each followed by a note that it
        is late. The next entry that is written starts that, and so does each sweep. New
        entries do not wait for this, so some can be between them.
    - One such entry, or the end of a release step, can be in the log twice. If the database
        stores it to wait, but does not confirm that, the server also keeps it in memory,
        and both are written later. An entry whose commit to the log itself was not confirmed is
        looked up first, and is not written again.
    - A server that is stopped tries once more, for 2 s at most, and so does one that exits
        because its work is stuck. What is still in memory
        then, or at a crash, is only in the server log. A session's end is missing after a
        crash too; its `relay_session_started` is still there.
    - The answer of a proxied call is withheld if its end is neither in the log nor in the
        database. The agent is told that the call may have taken effect.
- **Not recorded at all.** Attempts that change nothing are not in the audit log:
  a failed passkey assertion (a counter regression is recorded), a wrong
  enrollment code, a call on a grant that is revoked or expired, a signed request
  that fails verification. They come from callers who passed the checks in front
  of those endpoints, and some are in the server log. An enrollment code that is
  spent but never finishes enrolling is not recorded either; only `passkey_enrolled`
  shows that it was used. An `enrollment_code_created` entry holds neither the
  code nor its hash, so it cannot be matched to one enrollment.
- **A log that cannot be written stops what gives access.** With a full disk or a log that is
  refused, no request can be created or approved, and relay sessions and proxied calls cannot
  start. A log that stalls holds those up until it answers or their time is over. With a
  refused log, ending access goes on as above. A full disk can also stop the database from
  committing anything, and then ending access fails with an error too. Watch the disk that
  holds the database.
- **The size and rate of proxied-call and relay entries are bounded, so that the log cannot
    be filled quickly.** The log is append-only and never rotated, so an unbounded source of
    entries would end in the failure above for every agent. The table gives the most proxied
    calls and relay sessions can write in a day with the defaults. Commit signing, GitHub
    token and release refusals and local backend errors are limited too, each with its own
    bound. Sizes are measured from a test log: a `proxy_call` line is about 370 bytes (about
    410 for a refusal) and `proxy_call_started` about 310, of which about 150 are the
    sequence number, time and hash chain. What the agent chooses is cut to a bound before it
    is recorded: the method to 32 bytes, the URL to 512, and the outcome, which can quote a
    header name of up to 64 KiB, to 512 bytes as the log writes it (a control character counts
    for the 6 bytes of its escape) plus ` (truncated)` (the agent still gets the whole
    message). The longest `proxy_call` line is then about 1.4 KB (a refusal with a
    64 KiB header name measured 891 bytes with a short URL, and a 512 byte URL and a 32 byte
    method add about 510), taken as 1.5 KB. The relay's entries hold only values of a fixed
    size: a target or user name of at most 32 characters, a grant id, an address of at most
    39 characters, counts, and a fixed phrase for a reason (at most 41 characters). The one
    free text is the command of a session, cut to 200 characters. Measured lines are
    `relay_session_started` 560 bytes (1560 with a command of 200 control characters, each
    written as 6 bytes), `relay_session_ended` 382, `relay_session_refused` 284 (about 300
    with the longest phrase), `relay_login_refused` 317 (a 32 character name and a 39
    character address) and the two summaries about 300. Every other message whose length a
    caller or an upstream answer sets is cut the same way, to 512 bytes as written plus
    ` (truncated)`: the reason of `commit_signing_refused`, `github_token_refused`,
    `release_refused` and `notify_failed`, and the message of an `error` entry. The one
    exception is the `error` entry that follows an entry written late, which quotes that entry
    whole and so takes at most about twice its size (or gives its length and SHA-256, for an entry
    over 64 KiB). The rest of the text in entries is bounded
    where it is accepted: names, ids, digests and fingerprints of a fixed form, fixed phrases,
    a request's summary (a goal of at most 500 characters without control characters, so at
    most 2000 bytes, and a session label of at most 64 characters), and a signed commit's
    author (at most 1024 bytes without control characters, so at most 2048 once escaped)
    and at most 64 parent ids. Typical is the measured size times the count; worst case is
    the longest size times the count.

    | Source | Bound | Typical a day | Worst case a day |
    |---|---|---|---|
    | Proxied calls sent, per API grant | 10000 calls, 2 entries each (`proxy_call_started` and `proxy_call`) | about 7 MB (10000 × 680 bytes) | about 30 MB (20000 × 1.5 KB) |
    | Proxied calls refused before they start, per agent | 30 entries a minute, plus 1 `proxy_calls_refused_held` summary a minute | about 18 MB (44640 × 410 bytes) | about 67 MB (44640 × 1.5 KB) |
    | Calls of `warden launch` that a rule approved, per rule | 100000 calls (`WARDEN_LAUNCH_MAX_CALLS_PER_DAY`), 4 entries each when the call is sent and answered (`request_created` and three `proxy_operation`). A deployment counts once, and each of its up to 25 steps adds 3 more | about 190 MB (100000 × 1.9 KB) | about 450 MB (100000 × 4.5 KB, with the longest goal), for calls that are no deployment |
    | Calls that trusted apps ask for, per app | 1024 in 15 minutes and 128 in a minute, 3 entries each (`request_created`, `notified` and the entry for how it ends); the lookups are counted in memory, so a restart begins them anew | about 100 MB (98304 × 1 KB) | about 200 MB (98304 × 2 KB, estimated from the longest path) |
    | Calls of trusted apps that were refused, and bytes handed over that do not make an approved call (`calls_refused`), per app | 1 entry a minute for each of the two, plus 1 `calls_refused` summary a minute for each | about 2 MB (5760 × 350 bytes) | about 2 MB (5760 × 400 bytes) |
    | Relay sessions started, per grant | 1000 sessions a UTC day (`WARDEN_RELAY_MAX_SESSIONS_PER_DAY`), counted before the start is recorded and not given back if the session then does not open, 2 entries each (`relay_session_started` and `relay_session_ended`) | about 1 MB (1000 × 940 bytes) | about 2 MB (1000 × 1.95 KB) |
    | Relay sessions refused after login, per grant | 30 entries a minute, plus 1 `relay_sessions_refused_held` summary a minute | about 13 MB (44640 × 290 bytes) | about 13 MB (44640 × 300 bytes) |
    | Relay logins refused, overall | 5 entries a minute per address (per /64 network for IPv6) and 10 overall, plus 1 `relay_logins_refused_held` summary a minute (its `peers` field at most 1025) | about 5 MB (15840 × 317 bytes) | about 5 MB (15840 × 330 bytes) |

    API and relay rules can issue repeated grants, so the
    per-grant figures multiply by all grants issued, and the refused-call
    figure by the agents, and those of trusted apps by the apps. The sizes of their entries are estimates: only
    `request_created` was measured, at about 440 bytes for a short call. An IPv4
    address that arrives mapped into IPv6 counts as the IPv4 address. What the relay holds is kept in memory (at most 1024 addresses) and written once
    its minute is over and at a clean shutdown, so a crash can lose up to about the last
    minute and a quarter of it. Revoking the agent stops every one of them. The bounds keep the log's growth
    to a rate an owner can watch, not to nothing: an owner still needs to watch the disk.
    Refused relay logins are the one source that needs no key, so a stranger can use all
    of their bound every day; the other sources need an enrolled agent with an approved grant.
- **Reading the log does not hold up the server's appends.** Every append takes the write lock
  of the database, which all its writers share, and gives up after waiting 5 s for it. One
  statement of an append ends after 2 s. The server stops waiting for such a statement 2 s
  later by itself, and for a commit after 32 s, also when the connection died without an error,
  and closes that connection.
  Opening the log, the daily check,
  `audit verify`, `audit export` and doctor read all of it in one snapshot without that lock, one
  entry at a time, and refuse a line over 16 MiB. The other side of one lock: a writer that is
  stuck with it stops every other one, so a revocation then fails with an error after 5 s and
  has to be made again.
- **warden does not follow a log that was cut or replaced.** The transaction that stores an
  entry also stores its number and hash as the last one recorded. The server and every
  `warden-server` command that writes to the log verify all of it when they open it, and check
  before each entry that it ends with the entry recorded. Otherwise they refuse the entry,
  change nothing in the log and report an error, and what gives access stops as above. A server
  starts on such a log, and only serves what ends access and the owner's pages. A command that
  revokes still revokes. The entries of what ended wait in the database. If only the end of the
  log was wrong when a running server looked, it goes on by itself once the log is put back. What
  a check of the whole log refused stays refused until the next one, at a restart or within a
  day. Only the owner can take another log, with `warden-server audit accept` on the host, which
  records the missing entry. That and `audit import` refuse to run beside a broker. See
  [what to do](deployment.md#if-the-audit-log-was-cut-or-replaced).
- **A log that is empty although entries were recorded is refused like any other.** It is the
  state before an [import](upgrading.md#the-audit-log-moves-to-postgresql), and also what is
  left when all entries are deleted. An import leaves the entries that waited in the database,
  and the server writes them after the imported ones.
- **The owner is told when the log is refused.** A running server checks the end of the log every
  15 s and all of it once a day, so it finds a cut without an agent asking for anything. It then
  sends a notification, and another each day while it lasts. One that no channel took is tried
  again each hour, and two refusals are never told less than an hour apart. The database keeps
  when the owner was last told, so a restart on the same refused log does not repeat the notice
  within the day. The text is fixed: it holds nothing from the log or from an agent, and no agent
  can cause it. A running server remembers by itself when it last told the owner, so changing
  the database does not silence it. One that starts has only the database to go by: whoever can
  change it can hold the notice back for a day, or make the cut one of those below.
- **The owner is also told when the log cannot be checked or written** for 5 minutes, whatever
  the reason: a full disk, a lock that is never released, a missing grant, a database that no
  longer answers. The notice is another one, with the same limits, and each kind has its own.
  Trouble that shows only when an entry is written, such as a full disk, is found by the entry
  that failed. The server remembers that, and every 15 s tries an entry in a transaction that it
  always rolls back, so nothing of it is on record. It is over once that works, or once a real
  entry is written. Only a real one ends it after a lack of resources, such as a full disk, or a
  failed commit, which the one that is rolled back may not meet. A
  restart forgets it until the next entry fails, and can then repeat the notice after an hour. A
  server that cannot read the log when it starts stays up, tries again every 15 s and counts the
  5 minutes by itself, so something that restarts it meanwhile starts them again. Not covered: a
  database that cannot be opened, which holds the server before it looks at the log, and a
  wrong clock, which also stops new entries.
- **The owner is also told when the server cannot open its database** for 5 minutes, and once a
  day while it lasts. That server has nowhere to store when it told them, so it stays up, serves
  nothing and tries again every 15 s, instead of exiting and being started over. Something that
  stops and starts it meanwhile starts the 5 minutes again. The server never creates a database, so
  one that is missing or not restored yet does not leave it with a new, empty one. What waiting does
  not help ends the server at once, and the owner is not told: a database that holds another
  deployment, that lacks a migration or that refuses warden's login.
- **These changes are still accepted**, and only a copy of the log outside the database, such as
  an `audit export` or the server's log, shows them:
    - One made with a matching change to the last entry recorded. Whoever can write both
        tables can do that, and the broker's own role can write the second.
        [Its grants](postgres.md#audit-log) let it add entries, not change or remove them.
    - A log and a last entry recorded that are both removed: that reads as a new database.
    - An older copy of the whole database.

    An earlier entry edited in place is not a cut: the end of the log is still right, so
    `audit verify`, doctor, the daily check or the next start finds it, not the next entry.
- **warden does not write an entry it could not read back.** An entry whose line would
  be over 16 MiB is refused before any byte reaches the log: the action that needed it
  fails as for any entry that cannot be written, the log stays usable for the next one,
  and the server log records the entry's type and size, not its content. So a log warden
  wrote always opens again.

## Authentication of callers

- Every endpoint on both listeners requires the `Tailscale-User-Login` header
  to equal `WARDEN_OWNER_LOGIN`, with these exceptions on the agent API:
  `GET /healthz` (unauthenticated for the container health check, a static
  body revealing nothing), `GET /v1/info` (the public signing protocols and
  audience, which a client reads before it can sign), signed requests and
  enrolled device requests (below). The header is set by Tailscale Serve after it
  authenticates the peer. The CLI never sets it. A request that carries it more than
  once has no identity, whatever the values say.
- **No exemption reaches the internet.** Every route of both listeners,
  `GET /healthz` and `GET /v1/info` included, refuses with
  `401 {"error":"unauthorized"}` a request carrying the
  `Tailscale-Funnel-Request` header, which Serve sets on requests that came
  through Tailscale Funnel, whatever credentials (signature or bearer key)
  it carries; a signed one's body is not read. The exemptions above assume
  a tailnet peer: published through Funnel by mistake, the API would let
  anyone on the internet read the audience and try signed requests. The
  approval UI also needs the owner's login, which Funnel requests never carry.
  Both refusals rely on Serve to set its headers, so neither protects a
  listener reached without Serve.
- Agent endpoints also require the agent to authenticate, in one of three ways.
    A request with any `Warden-*` header is authenticated by its signature or
    refused; it is never treated as a bearer request. The calls of a launch are
    the exception: from launch protocol 3 on they show [the credential of that
    launch](agent-protocol.md#the-credential-of-an-agents-launch), which the agent
    got by authenticating in the first or second way, and which opens no other route.
    - **Trusted devices** rely entirely on Serve to replace peer capability
        headers. The explicit Authorization scheme selects the enrolled name.
        It has no secrecy or replay protection. A direct listener connection,
        a compromised proxy or tailnet administrator, or any process on a peer
        with that capability can impersonate the device. Keep the listener
        isolated. Never assign a shared source. Removing a capability prevents
        further requests once policy propagates, those with the credential of a launch
        included, but for closing the launch and giving up its calls. It cuts no stream
        that runs. Revoke the agent to end grants, launches and streams.
        The broker operator can enable repeated exact GETs independently of
        passkeys. Changes in account rights behind a named secret can expand
        what the same URL returns. Each grant has its own usage limit. See
        [trusted devices](trusted-devices.md) for constraints and revocation.
    - **Signed requests** (`warden-request-v1`, see
        [agent-protocol.md](agent-protocol.md)). The broker checks, in order and
        stopping at the first failure: the four `Warden-*` headers are present
        once each and well formed, `Warden-Signature` is at most 4096
        characters (refused before decoding), and no `Authorization` header
        comes with them; the public key embedded in the signature is registered to
        an agent that is not revoked, or to a trusted app that is not removed
        (below); the timestamp is within 60 s of the broker's
        clock; there is room to read the body now (503 otherwise) and it fits
        the route's limit (413 otherwise, before the signature is verified); the
        SSHSIG verifies in namespace `warden-request-v1`, with hash `sha512` or
        `sha256`, by exactly the registered key (the key embedded in the
        signature must equal it), over the canonical message rebuilt from the
        request as received (audience, agent, method, path and query, timestamp,
        nonce, body SHA-256); `Warden-Agent` names the agent the key is registered
        to; and the `(agent, nonce)` pair is new. Every other
        failure is a 401 with a fixed body (a database failure is a 500); the reason
        is logged with the key's fingerprint, without private key material or
        signature bytes. A captured request cannot be replayed (the nonce is
        single use and remembered for 10 minutes, longer than the ±60 s window),
        sent to another broker (the audience), or altered (method, target and
        body are signed). The nonce is recorded only after the signature
        verified, so callers who cannot sign cannot fill the nonce table, and
        expired nonces are swept. Other `Warden-*` header names are reserved
        and refused.
    - Before a signed request is verified, its body is read capped in size
        (the route's limit: 16 KiB, 128 KiB for a release manifest, or 2 MiB
        for proxied calls and commit signing; 413) and in time (the larger of
        10 s and the limit at 128 KiB/s: 10 s, or 16 s for the 2 MiB routes;
        408), so a caller that has an agent's public key cannot
        hold a connection or memory beyond that without a valid signature. A
        caller whose signature carries no enrolled key is refused before its body
        is read, whatever agent it names.
    - **Many connections at once.** The bounds above hold per connection; these
        bound how many, so that agents, or a peer that has only an agent's public
        key, cannot use up the file descriptors and memory the approval UI
        shares with the agent API in one process, at the moment the owner wants
        to revoke. Bodies read before their signature is verified share one
        budget of 32 MiB over all callers, counted at their declared length or
        the route's limit, and those sent with one agent's key may take at most
        8 MiB of it (503 beyond either, before the body is read). The share is
        counted by the enrolled key, not by the name in `Warden-Agent`, so
        naming an agent takes nothing from its share, and made-up names have
        none. The broker also reads at most 32 bodies at once with one agent's
        key before their signatures are verified (503 beyond that), so that small
        slow bodies, which barely touch the byte share, cannot hold all
        of the listener's connections. A body has its place until it is read, fails,
        times out or its client goes away; a request without a body takes none,
        nor does a verified request while it is handled or waits. An agent may
        have at most 16 status long-polls waiting at once (429 beyond that).
        Each listener caps its open connections, 256 for the agent API and 64
        for the approval UI, and closes any beyond its cap as soon as it is
        accepted, so a full agent API leaves the approval UI its own share; both
        together, with the default relay and proxy limits, stay within the usual
        limit of 1024 open files (raise it if you raise those limits a lot). Request headers must arrive within 120 s, which also
        ends idle keep-alive connections; behind Serve, which forwards only
        complete request heads, this matters only for a listener reached without
        it. What remains:
        - A peer that has an agent's public key can use up that agent's share or
            its 32 places, so that the agent gets 503s for its requests with a body
            until it eases. Four agents' shares fill the whole budget, so it takes
            four public keys, or four compromised agents, to do that to every agent.
        - The connection cap itself has no share per agent or per address. The
            limits above count bodies and long-polls, not connections, so a
            compromised agent, peers that have eight agents' public keys, or a
            peer that reaches the listener without Serve can still fill it, and
            other agents get 502s meanwhile. warden sets no limit per source
            address: behind Tailscale Serve or a reverse proxy every connection
            comes from the proxy, and warden cannot check an address reported in a
            header.

        Both are availability of the agent API only, and fail closed: no access is
        given, and the owner can still open the approval UI and revoke.

    - **A signed request does not tell whether an agent name exists.** Until the
        signature is verified, the answer, the time it takes and the budget it
        counts in depend on the public key the signature carries, never on the
        name in `Warden-Agent`: a live agent, a revoked one, one with a bearer key
        and a made-up name get the same. What remains: a peer that already has a
        public key can tell whether that key is enrolled and not revoked, because
        only then is a body read (413, 408 or 503 instead of 401), but not to
        which name it belongs. This is accepted: a public key gives no way to
        sign. Agent names are still not secrets: they appear in notifications and
        logs.
    - Each refused signed request is logged at warn level with its reason
        (and, once its headers parsed, the agent name it claims and the
        fingerprint of its key), and not in the audit log. A caller can therefore
        add log lines at the rate it can send requests; this is bounded by who the
        tailnet policy lets reach the API port, and accepted.
    - **Bearer keys** (legacy): `wdn_` followed by 256 random bits, shown once
        and stored only as a SHA-256 hash, accepted only with the owner's
        `Tailscale-User-Login`.
- **Key-signed agents need no owner login (deliberate).** A key-signed agent
  may run on a tagged device (an agent host), which has no Tailscale user
  login, so the broker does not require `Tailscale-User-Login` for signed
  requests and ignores whatever login Serve reports for them. The signature
  is the authentication; who may reach the API port at all is decided by the
  tailnet policy (and, if you run one, a gateway's app capability). The
  consequence:
  any tailnet device the policy lets reach the API can send signed requests,
  and only possession of an enrolled signing key separates it from an
  agent. Keep the API port's grant as narrow as the agents that need it.
  Bearer-key agents keep requiring the owner's login.
- **A [trusted app](trusted-apps.md) is a fourth kind of caller.** It signs its
  calls as a key-signed agent does, with its own key and name, and the same
  checks run in the same order. It needs no owner login either.
    - An app is never taken for an agent, nor an agent for an app: a name and a
        key are each of one of them. One query looks in both tables, so what a
        peer learns from a public key stays the same: whether the key is
        enrolled, not whose it is. If a key were in both, the broker would refuse it.
    - The routes for agents refuse an app, and `GET /v1/apps/self` and
        `/v1/approver/*` refuse everyone else, with the fixed 401. An app
        without the role `approval_screen` gets 403 from the second.
    - Roles are read from the database for each request, so a role stops at its
        end, and a removed app gets the answer of an unknown key at once.
    - An app whose roles have all ended can still sign calls and read itself until
        it is removed, and holds no role. Until then its key also has its share of
        the bodies being read, as an agent without a grant does.
- Grants are bound to the agent that requested them. Revoking an agent
  disables its key at once, ends its pending requests and grants, and wakes
  its waiting CLI calls.
- The approval endpoints are meant to be reachable from the owner's phone and
  not from a machine an agent runs on (see "Deployment assumptions").

## Accepted residual risks

These were recorded during implementation and are accepted for this release.

- **An approver device that is compromised when it is enrolled enrols a key that outlives cleaning it.**
  The code proves that the key reached warden unchanged, and nothing of the approver device. Warden cannot
  tell a key that a secure chip holds from one that was copied. The page says not to enroll such a device.
  After cleaning one, remove it on **Approver devices**: a removed key is never trusted again.
- **Whoever ships the phone's app can show one thing and sign another.** The key stays in the secure chip, but
  the app decides what is on the screen and what the chip signs, and warden cannot tell. A bad update of the app
  can so approve any ordinary request while you believe that you approve another, or none if the app asks for no
  confirmation. What keeps the passkey is out of its reach. Enroll only an app whose maker you trust with that.
- **A rule outlives the approver device that saved it.** Whoever has an unlocked approver device can save a rule
  that approves again and again, until its end, and one saved with a launcher's call has none. The notification and the
  list on **Approver devices** are what tells the owner. Pause the rule under Saved rules on **Access**.
  Removing a phone ends neither the rules it saved nor the access it approved. End those on Access. So after losing
  one, pause on **Access** every rule that **Approver devices** lists for it and that you did not save, remove the
  phone, then look at the list again: until it was removed it could save others.
  A stolen or misused device key that can reach warden through an approval screen can so turn one waiting call into
  standing access up to its whole project, and only your reading the notification ends it. Pause such a rule, and do
  not only remove it: a paused one keeps the key from [saving it again](approver-devices.md#rules-that-share-a-call),
  with any call, and a removed one does not. The launcher that the rule is for cannot remove it once it is paused.
- **Confirming on the approver device that is being enrolled catches a wrong or malicious app, not a
  compromised system.** The system shows both the code and the page, and can change either. The passkey on
  another device does not help against an approver device that lies about its own code: it helps against one
  that alters the page.
- **An app with the role `approval_screen` can fill the four places for enrolments**, for as long as it
  has the role, and nobody else can then enroll an approver device. It gains nothing else. The log names the app
  that starts each. Remove its role or the app: its enrolments end within 10 minutes, and the places are
  free. In the same way, whoever has the owner login can type wrong codes and lock the page for 10 minutes
  at a time.

- **The CA key is copied into HTTP client buffers.** The CA private key PEM is
  read from 1Password Connect over HTTP. Parts of it can sit in reqwest and
  hyper buffers that warden does not control and cannot zeroize. The parsed
  key warden holds is zeroized on drop. The mitigation is the hardening
  described under "Deployment assumptions": an unprivileged process, no
  capabilities and, in a container, no other container on its network.
- **Signing protects the key, not the machine.** A key-signed agent's
  signature stops credential theft on the wire (nothing reusable is sent), and at
  rest when the key is in hardware (a key in the Secure Enclave, a TPM or a PIV
  token cannot be copied off the machine; a key file can), replay (single-use nonce, 60 s window) and reuse against another
  broker (the audience) or another endpoint or body (all signed). It does not
  stop code running as the agent's operating-system user: whatever can reach
  the agent's `ssh-agent` socket can ask it to sign, for as long as it runs
  there. That is the same position as a prompt-injected agent, and the
  defences are owner approval on the phone, short scoped grants, and limiting
  automatic approvals to narrowly scoped access. Revoking the agent
  ends all use of its key, hardware-backed or not. Hardware-backed keys are
  recommended because they leave the attacker only that access while they
  are on the machine, with nothing to take away; a plain key file can be
  copied and used from anywhere that can reach the API. Because key-signed
  agents are exempt from the owner-login check (above), the tailnet policy
  (and a gateway's app capability, if you run one) is the only network gate
  besides the signature.
- **Bearer agent keys are bearer credentials.** Anyone who obtains a bearer
  agent key can replay it from a host that can reach the API with the
  owner's login (key-signed agents do not have this problem; switch an agent
  with `warden-server agent set-key`). The key is the agent, so whoever holds it
  can use the agent's live API grants within their scope, read the answers, list
  and revoke its grants, and cancel its requests. A signing key copied from a file
  gives the same, without needing the owner's login. Neither can approve anything:
  a new request needs an approval with the passkey or on an approver device, which show the agent name and goal, unless
  the owner enabled an [automatic approval rule](#automatic-approvals) that covers it. Then
  the holder of the copy gets that access without a prompt, as often as they ask.
  Neither can use a live SSH grant, which needs that grant's ephemeral key.
  A leaked key is revoked with `warden-server agent revoke`, which ends all of this.
  The CLI accepts plain `http` to a loopback address, where nothing proves that
  the listener is the broker: another local user who holds the port while the
  broker is down would receive a bearer key. On a shared machine, use a signing
  key or the `https` address, as the [agent usage](agent-usage.md#either-way) says.
- **Certificates cannot be revoked before they expire, and open logins outlive
  them.** Revoking a grant stops new issuance and the CLI's use of it, but a
  certificate already issued stays valid on target hosts until it expires. The
  window is chosen by the owner (up to 365 days) and each certificate is bound to a key
  that exists only in the agent's memory, which limits new logins. It does not
  limit a login already open: `sshd` checks a certificate when it authenticates,
  so a session, and whatever it left running, continues after the window and after
  a revocation, until something on the target ends it. warden cannot see or end it.
  Use relay mode where sessions must end on time.
  [Ending them by hand](assurance-case.md#the-ssh-ca-key) is possible. Distributing
  a revocation list to targets is out of scope.
- **`warden ssh-config` lets another tool use a grant's agent.** It prints an
  `ssh_config` block that points at the grant's `ssh-agent` socket and pinned
  `known_hosts`, with the options `warden ssh` passes. It writes no key or
  certificate, and gives nothing the agent's operating-system user could not
  already reach: the socket is that user's. Expiry and revocation work as for
  `warden ssh` (the agent drops the key at `not_after`, and revoking removes the
  socket), but a connection already logged in, including a `ControlMaster`
  master kept by `ControlPersist`, lives until it closes, like any open login
  above. The block sets `ForwardAgent no`. A caller that adds the socket to
  `SSH_AUTH_SOCK` or to a normal `~/.ssh/config` would offer the grant's key to
  any host it connects to; the [agent usage](agent-usage.md#tools-that-run-ssh-themselves)
  says not to, and warden cannot stop it.
- **Revocation from the server CLI is not instant for waiting clients.** A
  `warden-server agent revoke` run from the command line changes the database,
  but the running server only re-reads it when a long poll wakes, so a waiting
  client can take up to 30 seconds to see the terminal state.
- **The approval token is not a second factor against the owner's login.** Since
    the pending screen can issue a new token, holding the owner's login is enough to
    get one, so only the passkey, or the key of an approver device, separates the login from an approval. Whoever has the
    login, or can [forge it](#deployment-assumptions), still cannot approve anything.
    They can deny any pending request without learning a link, and replace links.
    Replacing kills the link in a notification, and also any page the owner has open:
    by repeating `POST /pending/{id}/open`, they can kill every page the owner opens
    before the passkey finishes, for the whole life of the request, with an audit entry
    each time, at the rate they can send requests. They could read the same requests on
    `/history` already. All of it is on the record.

    Stopping access is not the limit of it. Anyone with browser tools on a machine that
    holds both the login and a passkey the owner can use, such as a synced passkey, can
    now get a link from `/pending` and put a real passkey prompt in front of the owner,
    where before they had to learn a link from a notification first. The prompt is for
    warden's real origin, so an owner who taps it has approved. No credential is forged,
    so the broker cannot tell this from the owner. The passkey's user verification is
    what remains, and it does not help a tired owner. This is why the tailnet policy
    should give the approval listener only to the owner's phone, and why the owner's
    passkey and sessions should stay off machines that run agents: a device logged in
    as the owner that the policy lets through, a workstation running an agent for
    example, has everything above. See [the owner identity design](design/owner-identity.md).
    Without that network layer, nothing but the owner's attention stands between an
    agent with those browser tools and an approval.
- **Passkey prompts in progress cannot crowd each other out.** A request keeps its
  4 newest ceremonies, and beginning another drops its oldest, so one request cannot
  fill the table, and replacing a link drops those of the old one. Enrollment has its
  own room for 8, each costing a code from the server's command line. Whoever holds
  the owner's login can still keep cancelling the prompts of a request they keep
  beginning, as they can by replacing its link, but not those of another request.
  Approval ceremonies as a whole stop at 1024, with a 429, to bound memory. A request
  that has ended keeps its ceremonies until they expire, after 120 s, so ended requests
  count too. With the default limits, reaching this takes the owner's login and about
  three agents spending up to 120 new requests each within 2 minutes, and fewer agents where
  the [request limits](configuration.md#request-limits) are raised. It would refuse new
  approvals for up to 120 s, not enrollment. An agent's own limits are spent doing it.
- **Cloned authenticators are detected, not prevented.** The broker keeps
  each passkey's signature counter in its own column and raises it with a
  single conditional update, so concurrent approvals can never store an older
  value. An assertion whose counter is not above the stored one (a non-zero
  authenticator that goes backwards or repeats) is refused with a fixed
  message, no grant is issued, and `passkey_counter_regressed` is audited.
  Two signatures from the same authenticator that arrive out of order are
  refused the same way; the owner simply approves again. An approval of a
  request that was already decided is refused as such before the passkey is
  checked, but two approvals of the same request finishing at the same moment
  can still be refused as a counter regression (and audited); exactly one of
  them is approved. Passkeys that always
  report a counter of 0 (most platform passkeys) cannot be checked this way: a
  cloned one of those is not detected.
- **Grants are not tied to a task** (issue
  [#49](https://github.com/caldrin-dev/warden/issues/49)). `warden ssh` and
  `warden http` use any active grant of the agent for the target or secret
  (the one that stays valid longest), and the broker accepts any grant of
  the calling agent. Two sessions of one agent, or one session across
  tasks, can therefore use a grant whose goal the owner approved for
  something else. The audit log still names the grant and the agent. The agent
  instructions make part of this intended: a session reuses another session's
  grant when it cannot do harm (SSH as a user that cannot run `sudo`, read-only
  API, commit signing, GitHub with no sensitive permission) and is for the same
  target and user or repository, so that the owner is not asked for the same
  thing again; scope and window bound it. The mitigations today: using a grant
  only for work its goal covers, never using another session's grant that can do
  harm, revoking each grant that can do harm (SSH as root or a user that can run
  `sudo`, API grants that change something, unfinished release grants, sensitive
  GitHub permissions) when its task ends, letting the window bound the rest, and
  separate agents (separate OS users and keys) for work that must not share
  grants.
- **An agent can list its own pending requests, and learns nothing else from it.**
  `GET /v1/requests` is signed like every agent route and filters on the
  authenticated agent, so another agent's request is absent, as it is `404` by ID. It
  returns what the agent sent, with the ID, the fingerprint and the times. It reads
  neither the approval link, which only the owner is sent, nor its token's hash. It
  only reads: no notification, no audit entry and no use of the request limits, so
  polling it cannot pester the owner or fill the log.
- **An agent can ask what it is allowed, and learns only its own state.**
  `POST /v1/permissions/check` is signed like every agent route and answers from the
  authenticated agent's grants, pending requests, rules and launch enrolment, and a
  device's enrolled reads. It notifies nobody, stores and counts nothing and
  writes no audit entry. Like a new request, it says that an SSH key of another
  request is taken. Like the other calls that only read warden's state, it has no
  limit on how often it is made. It reads the secret backend for one thing only: the policy of an
  [AWS target](aws.md#ask-for-calls-ahead) that a launcher policy of the agent covers, to say
  whether the calls can be asked for. So it says nothing about which other targets or secrets exist. An
  agent that is enrolled for such a target can have warden read that item as often as it asks. A new request
  that names such a target reads it too, before it takes a place in the request limits, so one that fails there is not
  counted. An agent whose launcher policy is for a target of another provider with the same name is told the same as
  for a name that does not exist.
  An answer of `allowed` gives nothing: the real request or call is checked again.
- **An agent can ask for up to 20 permissions with one notification.**
  `POST /v1/permissions/request` makes an ordinary request for each one that is missing.
  - They take one place in the request limits. So with the default of 5 places an agent can
    have 100 requests waiting, and make 1,200 every minute in sets of 20. The owner
    still gets as many notifications as before, and more to read behind each.
  - One place also allows more reads of the secret backend, and of GitHub for releases and extra
    permissions, where it allowed those of one request. For one answer warden reads the policy of
    an SSH target, of an API secret or of a GitHub App once for the check of all of them, so
    asking for the same one 20 times costs one read, and one more for each request that an
    automatic approval rule approves, which is checked against the policy of that moment. 20
    different ones cost the reads of 20 requests, with the default limits up to 1,200 requests'
    worth every minute for each agent, and Pending and the page of the set read them again
    each time the owner opens them.
  - The owner may approve all without reading. A dangerous permission can hide among harmless
    ones: the notification names only the first five, and **Approve all** takes one tap. Against that, each
    permission has a card with the warnings of a page of its own, the sensitive GitHub
    permissions are also named at the top, nothing is chosen beforehand, and the button says how
    many of how many it approves. This rests on the owner reading the page, as for one request.
  - A request of the set that is damaged in the database cannot be approved. The page says so,
    and the others can be decided: it is denied with them. If its ID is damaged, the page of the
    set does not open, and Pending shows each of the others alone. The damaged one can then not
    be denied, and it ends for good only when its time is over, as for a request made alone.
- **An agent can ask for calls of `warden launch` before it makes one.** The owner then approves a type
  of call and sees no bytes, which is the risk of [a rule for such calls](#automatic-approvals), and
  approving saves one. The page has the same sentence and the same red warning as the review of a rule. The
  passkey is bound to the type of call, the destination, the launcher policy and the rule that is
  replaced, so a change of any of them refuses the approval. The rule ends after the time that the
  owner set, unless they chose always. Nobody is rung for calls that no launcher policy of the
  agent covers or that a rule allows already. The audit log has `permission_approved`, which names the
  request and the version of the rule. The agent cannot end the rule: only the owner can.
  - **For [AWS](aws.md#ask-for-calls-ahead) the agent sends only names:** the target, the region, the service and the
    operation. Warden fills in the account and the role, and finds out what limits the calls and what they can do, from the
    target and its own catalog. Before it saves the rule it does so again, and refuses an approval of anything else
    than the page showed. An operation that the catalog lacks, or that the target lists as
    `whole_role`, is approved with all that the role may do, which the page, the notification and the
    lists say.
  - `list=name` and `list=hidden` keep the account, the role and the regions of a target out of the offers. They are no secret
    from an agent that is enrolled to launch there: the operation of each of its calls names the account and the role.
- **A client dies with a request pending.** Once a client has waited for a request with a
    long poll, the broker cancels the request two minutes after the last such wait ended,
    and the approval page, Pending, the history and the audit log call it a caller timeout.
    The broker infers this from silence, so it cannot tell a command that stopped from one that
    lost contact with it, and says so.
    For an operation of `warden launch`, the launcher can say so at once
    (`POST /v1/launch/abandon`). Only the agent that made the operation can, and it can only
    end it, never one that was sent. The cause is the agent's word: an agent that
    withdraws a request can have it shown as a caller timeout, which gives it nothing.
    The call of a trusted app is not cancelled for this. It waits on until it expires, marked as one whose
    command left, and [an approval can then outlive the command](#calls-from-a-trusted-launcher).
    A page left open says how its request ended, and reads that from a route that only the
    owner's login reaches and that says nothing of what was asked.

    Two minutes covers the retries of the CLI and a short network loss. A longer
    loss costs the agent its request, and it has to ask again. Time in which the broker
    could not hear a client does not count: the two minutes begin again when it starts, and
    after its database did not answer, its clock was unusable, or it was suspended or stuck
    for over 45 seconds. It checks this every 15 seconds, before it cancels anything. While
    such trouble keeps coming back, a request nobody waits for stays until it expires. A
    cancellation that fails is logged and tried again at the next check. An approval and this
    cancellation cannot both happen.

    An owner can still approve a request nobody waits for: in those two minutes, or when no
    client ever waited with a long poll, such as a renewal the owner started or a client that
    only reads the status now and then. Such a request stays approvable until it expires, 30
    minutes after it was made by default and at most a day
    ([configuration](configuration.md#how-long-a-request-waits)). An agent can also keep
    waiting for a request it has no use for any more. The harm is limited: the
    grant goes only to the same agent, within the window the owner chose, and shows
    on the owner's Grants page like any other, where it can be revoked.
    - **An api grant can be collected later**, with `warden request collect`. This gives
        the agent nothing new, as the grant answers to its login from any machine anyway,
        and the broker checks every call. The CLI only records it, and has no scope it
        asked for to compare with, so it prints the scope it found.
    - **A commit signing grant has nothing to collect.** The broker signs under it for
        the agent's login, so it works whether or not the run that asked is alive, and
        `warden request collect` says so and writes nothing.
    - **A GitHub token grant has nothing to collect** either: the broker mints under it for
        the agent's login, and the CLI gets tokens as it needs them.
    - **An SSH or relay grant of a dead `warden request ssh` is unusable.** The private key
        was only in that run's memory, so the certificate, which the agent can still read,
        gives no login, and the relay admits no one. Writing the key to disk so that a later
        run could finish the request would give up "Private keys are written to disk on the
        workstation" above, for little: a new request costs the owner one more tap. The
        certificate still cannot be revoked before it expires, but with no key that does not
        matter. A client of the API that keeps its own key takes on protecting it, and it can
        complete the request.
- **An agent can still send the owner some notifications.** A flood of requests
    makes a careless approval more likely and can hide one that matters, so each
    agent may have 5 requests pending and make 60 new ones per minute by
    default ([configuration](configuration.md#request-limits)). The counts come
    from the database, in the transaction that would store the request: creates
    cannot race past them, a restart does not reset them, and a database that
    cannot be read refuses the request. Every stored request counts, so cancelling
    and asking again gains nothing, but a duplicate of a pending request does not,
    as it stores nothing and rings nobody. Within the limits an agent can still
    cause up to 3,600 notifications an hour. An owner who sees that should revoke the
    agent. Requests that end in `error` because no notification channel worked
    count too, so an outage of the channels can use up an agent's allowance for
    one window.
    - **The limits cannot block anyone else for long.** The counts are per agent,
        and there is no shared limit, so one agent cannot use up another's allowance
        or stop the owner from deciding. An agent that uses up its own waits at most
        the window (an hour at the highest setting) for a new request, or for a
        pending slot until one of its requests expires (30 minutes by default, a day at the
        highest setting). A key that is stolen can only block its own agent.
    - **A clock set back is not a long block.** Requests dated ahead of the clock
        do not count towards the window, so a step back gives an agent one fresh
        allowance rather than holding the limit until the clock catches up. Pending
        requests dated ahead of it do count, as they really are pending until they
        expire: `Retry-After` then gives that longer wait, and the agent can cancel
        one to free a slot at once. After a small step back, `Retry-After` for the rate
        limit can be too short, as requests dated ahead start to count again when the
        clock reaches them; the next refusal gives the new wait. An agent cannot move
        the broker's clock.
    - **Refusals cannot fill the audit log.** An agent can send refused requests as
        fast as it can sign them. The first is audited as `request_limited` and the
        rest are counted and written at most once a minute; the count is written by
        the periodic sweep and at shutdown even if the agent stops. A crash can lose
        the count of up to a minute of repeats, never the fact of the first refusal.
        If an entry cannot be written, the request is still refused and the count is
        tried again a minute later, so an audit outage does not flood the server log. The owner gets one notice per agent per hour at most, with the
        agent's name and no text the agent chose. A notice that cannot be delivered
        is audited and not retried until that hour has passed.
    - **A request cannot make the broker read Connect without counting.** It takes a
        place in its agent's window, in the database, before its policy is read, and keeps
        it if it is refused or fails. A repeat of a pending request, or of a live device
        read, is answered from the database. That answer can be older than the policy, but
        it gives nothing new: approving a request and using a grant both check the policy
        as it is then. A device whose policy changed is so given its old read until it
        revokes it, as the refusal at use says, or it ends, within 15 minutes. The cost is
        that an outage of the backend, or an agent's own mistakes, can use up its allowance
        for one window. In a set of permissions, one read counts only while it lasts. If a rule
        of the owner allows the next releases of a repository by what the database holds, the
        broker reads the release key and the App to compare the rule with the release policy. The
        place is given back if the answer is then that the rule allows them, or a request for
        that repository that waits already, and nothing else of the set had to be looked up. So
        an agent with such a rule can repeat that read without end, also after the policy changed
        while a request waits, but not more at once than it has places. An agent without one
        cannot. The place is kept if the read fails, and as soon as any permission of the set is
        checked against its policy, even if it turns out to wait already: an API request in other
        words does. The comparison comes before the request that waits, so while the backend is
        down, or at the agent's limits, such a set is refused whole and not answered with it.
    - **Token calls under an automatic approval count apart.** A `POST /v1/github-token`
        call that no live grant covers, by an agent with an installation rule, takes a place
        before the broker reads the App to find the rule, and keeps it whatever comes of it.
        A scheduled read takes one before its App is read. These places have a separate allowance
        in the same database. The default is 10 checks per 10 minutes.
        Calls
        that fail while GitHub is down do not stop the agent's requests, which several
        sessions can share. These calls ring nobody. After a downgrade to 0.27.0 or earlier,
        the broker drops the places of these calls, so this allowance starts afresh once.
    - **Token calls under a live grant are counted before the App is read.** A token is
        given out only under the policy as it is then, one from the
        [device cache](trusted-devices.md) included, so every such call reads the App's item
        in 1Password. The policy is not kept to save those reads: a kept one would let a token
        out after the App was removed or its permissions changed. Instead, a call the
        cache may answer, or that names no permissions, takes one of 600 a minute per agent
        before the first read, and any other takes one of the 60 mints an hour before it. Both
        bound the reads one agent can cause, at a few for each call. A call that names no
        permissions reads the App's default first and takes its mint after that, so while
        1Password is down such calls use up at most the minute's 600, not the hour's mints. The 600 are counted in memory, so a restart of the
        broker resets them, and a fixed minute lets an agent make up to twice as many around
        the end of one. The refusal says when to try again and is audited as
        `github_token_refused`, written one by one up to 30 a minute and counted beyond that.
    - **Refused requests are not free.** The limits are checked before the policy, so
        a request over them does not read 1Password Connect. It still reads the shared
        database and, for a signed request, verifies a signature and stores a nonce,
        which takes the database's write lock. So a flooding agent can still slow others
        through the database. This is
        bounded by who the tailnet policy lets reach the API, as for other refused
        requests. The server log has one warning per agent per minute at most.
- **While the server's clock is wrong, access can be ended but not given.** This is
    about a clock that cannot be read as a date, such as one before 1970: a clock that
    is merely off cannot be told from a right one. Everything then counts as expired,
    but nothing is marked so, as that would last after the repair. Requests,
    approvals, enrollment, renewals and any use of a grant are refused with 503 and the
    reason, and an approved request's status does not hand over what it gave. Revoking,
    denying, cancelling and stopping a rule act on everything not already ended. The
    owner's pages say that the clock is wrong and list what can be ended, without a way
    to approve or renew. Some limits remain:
    - An agent that signs its requests cannot end its own access, as its timestamp
        cannot be judged, and a trusted app cannot stop a rule of its own. The owner can.
    - SSH certificates and GitHub tokens already issued work until they end, as at any
        other time: their targets and GitHub check them, not warden. The Access page says so.
    - The Access page then also lists grants that ran out by themselves, as nothing
        tells them from live ones. It lists the 100 that end last, so the live ones come
        first; revoking some makes room for others, and `warden-server agent revoke` ends
        everything an agent holds.
    - A passkey cannot be removed, because its removal is committed with its audit entry
        and the log takes no entry. `warden-server passkey remove` says so. The passkey
        approves nothing meanwhile, so remove it once the clock is right.
    - A grant that had run out by itself can be recorded as revoked, as nothing tells it
        from a live one. The audit entries of these changes wait in the database until the
        clock is repaired, and a note then says that their time is not that of the change.
- **A grant approved while the server's clock was ahead lasts longer once the clock is set
    back**, by as much as it was ahead, because a grant ends at a time on that clock. warden does
    not end such a grant or refuse its use: a clock that is behind for a moment, as after a start
    without network time, looks the same and would cut off access that the owner approved. An agent
    cannot move that clock. The Access page shows when each grant ends, so revoke one that ends
    too late. The same holds for an approved call of `warden launch`, which has five minutes on
    that clock: warden refuses it only when the clock reads earlier than when the call was asked
    for, which can be 30 minutes before the approval by default. So a clock set back can leave
    such a call about 35 minutes to be sent and answered. It is still sent once at most, and only
    while its launch is live.
- **Certificate logins are not audited.** They go straight to the target. warden
  records the approval and the certificate, and the target's `sshd` logs the login
  with the certificate's key id. Ship those logs if you need that trail. The
  Access page shows when the certificate was issued and when it expires,
  never whether it was used.
- **Connect and notifiers can be configured over plain HTTP.** warden accepts
  `http` for `WARDEN_OP_CONNECT_URL` and the notifier URLs when the URL shows a
  local or private host, because Connect on its own network and a local Home
  Assistant commonly use it, and refuses any other host unless the variable is
  listed in `WARDEN_ALLOW_PLAIN_HTTP` ([rules](configuration.md#plain-http)).
  Anyone else on that network can read the Connect token and everything it reads.
  The check reads the URL and resolves no name, so a local-looking name that
  resolves elsewhere is not caught, and it cannot see who shares a private network
  or whether a `100.64.0.0/10` address, which is also carrier NAT, is on your tailnet.
  With the opt-in, warden logs a warning at startup and doctor does not pass it.
- **Secrets in the environment.** Unless given through a `_FILE` variable (see
  [Configuration](configuration.md#secrets-in-files)), the Connect token and the
  notifier secrets are in the process environment, readable by root and the same
  user. A `_FILE` keeps them out, and may allow group access. It is checked and
  read through one open handle, once, at startup.
- **Goals are free text.** The goal is a single line of at most 500 characters
  without control characters, line or paragraph separators or invisible characters
  (bidi overrides, zero-width characters, blank, unassigned or private-use
  characters), with no space but U+0020, combining marks and presentation
  selectors only on a visible character, and no more than 4 stacked marks, checked
  when a request arrives. It therefore always shows something, and its spaces
  collapse, so it cannot lay itself out like several lines. A refusal names the code point and its position, never the
  text. The pages also clip an agent's text at its own box, so that it cannot draw
  over the lines around it. Requests stored by an earlier version are read with its
  rules, so that one cannot stop the pages, the relay or the CLI's lists, and the
  status lines the CLI prints replace invisible characters. The owner decides on
  the goal alone, and a prompt-injected agent can write a misleading goal. The
  fingerprint check, the narrow user and the short window limit the damage.

- **A session label is a claim.** It has the rules of a goal, at most 64 characters
  on one line, and the same limit: nothing checks it. Sessions of one agent run as
  one OS user with one key, so any of them can state any label, and a prompt-injected
  one can state another's. The pages say the agent stated it and that it is not
  verified. It is free text in the notification and the audit log, like the goal, so
  it can look like a link there. It does not stop one session from using another's
  grant ([#49](https://github.com/caldrin-dev/warden/issues/49)).
- **A link in a request is the agent's too.** It is off unless the owner lists hosts
    (`WARDEN_REQUEST_LINK_HOSTS`), matched exactly, and a request linking anywhere else
    is refused, with nothing stored or notified.
    - **The host shown is the host it goes to.** A link is reduced to `https`, a plain
        host name and a path, and anything that could read differently is refused rather
        than cleaned up: other schemes, a user or password, a port, percent-encoding in
        the name, non-ASCII (an international name is matched and shown as `xn--…`), IP
        addresses in any spelling, backslashes, whitespace and control characters that a
        URL parser would drop. A query and a fragment are refused too, as the usual places
        for a token and for a redirect's destination. At most 256 bytes.
    - **On the page.** A link is an escaped `https` address in a new tab with
        `rel="noopener noreferrer"`, under the details, apart from Approve and Deny, with
        the host as its text. It is a link only while its host is on the list at that
        moment. Errors never quote it, and it is not in the audit log.
    - **What is not stopped.** A listed host can still redirect, or let anyone publish on
        it, so list hosts accordingly. A secret in a link's path cannot be told from any
        other path: it would be stored, and shown to the owner. The page behind a link is
        written or chosen by the agent, so a compromised agent controls that context as
        well: it must not read as evidence, and the page says so. Opening a link tells
        that host the owner's address, and acts as the owner if they are signed in there,
        as any link does.

## Adding to the catalog

`stage-catalog --replace` can change what an approval leads to, so it refuses while a grant, a rule, a
request or a device's read access is in force. [`--extend`](postgres.md#adding-to-a-pinned-catalog) does
not, because it only adds, and only what cannot change the meaning of anything you approved:

- **Every existing entry stays exactly as it was**, with its credential bindings. The command compares each
  one and refuses a document that changes or leaves out any.
- **Nothing new can be taken for something old.** Approvals and rules name a target, so a new entry's name must
  differ from every other one, of any kind and in any case. An approval for a call through `warden launch` is
  also bound to a digest of its destination: for a tailnet that is the item's ID, the address, the tailnet and
  the parent. A new target has another item ID.
- **An issuer signs only for Tailscale and AWS targets.** Nomad targets sign with their own key and do not look
  for an issuer. `--extend` adds no issuer to a catalog that has an AWS target and none, because what a native
  controller may do with that target would start to work. The issuer's key must differ from those of Nomad targets
  and GitHub Apps, which the command checks, so it cannot stand in for one of them.
- **An AWS target is added only if no native controller can use it.** What a controller may do is set apart from the
  catalog and can name a target that is not in it yet, so that would start to work with the target. warden refuses every
  operation of a controller on a target without `service`, which in turn needs `custom`. `--extend` refuses a target that has
  either, or `policy` or `return_body`, which only a controller's operation reads. Of the fields that it takes, `whole_role` says
  which operations are sent without a session policy: each still needs an approval, which says so, and the preview names
  them. It does not change how an operation is sent that AWS takes without a credential. Neither the role nor warden limits
  such a call: the preview and its approval say that. `sensitive` and `max_window` change nothing for such a target, as only a
  controller's operation reads them, and `list` and `description` allow nothing.
- **No approval for an AWS target can be there before the target.** warden reads the target to ask you about a call, to save a rule,
  and to resume or edit a paused one, and refuses if there is none. The approval is bound to the item's ID, the issuer's URL,
  the role, the regions and `whole_role`. If `--replace` took a target out and `--extend` brings the very same one back, with the same item,
  a rule that you had paused stays paused until you resume it. A launcher can be enrolled for a name that no target has: that lets
  it ask, and approves nothing.
- **A new target gives nobody access.** Each call to it still needs an approval or a rule, and a [launcher
  enrolled](postgres.md#trusted-launchers) for it. Every enrolled agent sees a tailnet's name and ceiling,
  and the name, account, role and regions of an AWS target, unless its `list` is `name`, which shows the name alone, or
  `hidden`. An agent that is enrolled to launch there can name a hidden one all the same.

One addition would change something, so `--extend` refuses it: an issuer for a catalog that has a Tailscale
target already. You can approve a call or save a rule for a target without an issuer, but the call cannot be
sent. The exception is [a login of the tool](proxy-operation.md#a-login-of-the-tool), which carries the tool's
own credential and no token of warden's, so an issuer changes nothing for it. An issuer would make all the others
work, without a new decision. For the same reason `--extend` adds a Tailscale
or AWS target only where there is an issuer, or together with one. `--replace` makes both changes, once
you have ended what is in force, for every target.

What remains is trust in the operator, who reads the preview: `--extend` does not judge whether the item, the
issuer's URL, the tailnet or the parent is the right one. It shows everything that the catalog records of each new
entry. An item's own title and its fields that are not secret are never compared with that.

**The catalog approves where a key is, not which key it is.** That holds for every kind of entry. The revision covers the
IDs of the item and the field, so that you can rotate a key without a new approval. Whoever can edit the item can
therefore replace the key, also between the preview and `--commit`, and the revision stays the same. For the
issuer, both print the ID of the key that they read, so that you can compare them. The broker does not notice a
replaced key when it starts, unless the key cannot be used or another item has it. `warden-server doctor` notices one
that the published files do not list, but not if the files were written after the key was replaced. Whoever
can change the issuer's key or its published files can pose as warden to every service that trusts it, and the
preview says so.

## Removing from the catalog

[`stage-catalog --remove`](postgres.md#removing-from-a-pinned-catalog) takes API secrets out while approvals
for other entries stay in force. It only ends access:

- **Every other entry stays exactly as it was**, with its credential bindings. Only the rows of the named
  items are deleted, and the catalog that is read back must be the approved one without them.
- **Removing cannot redirect a name.** A name can be looked up among entries of several kinds, so removing
  an API secret could bring a Nomad target of the same name to life for old rules. The command refuses while
  an entry that stays has the removed one's name in any case.
- **Nothing in force names a removed secret afterwards.** Saved rules and live grants that name it, in any
  role, end in the same transaction. The command refuses while a waiting request, a request of a native
  controller, an approved call of a trusted app that was not sent, the limits of a delegate, a device's read
  access, a launcher row or what a trusted app is enrolled to ask for names it, and while any row that could
  name it cannot be read. An app counts also without the role `launcher`, because its enrolment is in force
  again once it has the role again. What has ended already gives nothing again: so a rule of a revoked agent
  that cannot be read, or whose ID cannot, and the enrolment of a removed app are left alone.
- **A launcher's call can name a service or an SSH target.** One that waits, or that is approved and was not
  sent, refuses the removal like the request of an agent or of a native controller. The approved one counts
  although the broker revokes such calls when it starts: it cannot while its clock is unusable, and the
  launcher has the bytes. It lives for at most 5 minutes. A launcher's call to GitHub names no entry.
- **Approved calls of `warden launch` are not looked at.** Such a call lives for at most 5 minutes, and its
  bytes are gone once the broker stops. It leads to a Nomad or Tailscale target, never to an API secret, and an
  entry that stays cannot have the removed one's name.
- **What is over goes by the database's clock**, as for `--replace`, so a wrong clock on the host that runs the
  command hides nothing that is in force. A wrong clock of the database can.
- **So a later entry with the same name or item ID meets nothing old.** This matters because the digest of
  an API destination does not cover the item or its credential: an old rule would fit a new item with the
  same name and settings.
- **The other kinds are refused.** A live SSH grant does not name its target and an issued certificate works
  until it ends. warden can still have identities to delete at a tailnet. Launches and approved calls of
  `warden launch` lead to Nomad targets. Grants and rules name a GitHub repository or a signing key rather than
  the entry, and other entries need the issuer.

A device's read access has no way to be ended on its own that the audit log would record, so a device that
reads with a removed secret has to be revoked first. As for `--extend`, the operator is trusted: they read
the preview, and choose what is removed.

## Calls to Tailscale

warden [sends each approved call](proxy-operation.md#how-a-call-to-tailscale-is-sent) with the token of a *child*
identity that it makes for that call and deletes after it. The child has the scopes and tags of the call that
the owner was shown. warden refuses one that Tailscale made with others, and deletes it. The session never
gets a token of warden's. [`warden launch`](agent-usage.md#tailscales-api) gives its tool a placeholder instead of a key. It
opens nothing, and it is taken out of each call before the call goes to the broker. These risks remain:

- **The parent's token holds the whole ceiling.** It is in the broker's memory for the few requests around
  each call, for the read every ten minutes and for doctor. Whoever reads that memory can also use the issuer's
  key, which gives the same for longer.
- **A child that is not deleted has a token that works for up to an hour**, with the scopes and tags of that one
  call. This happens when Tailscale refuses the deletion or cannot be reached, or the broker stops in between.
  After a refusal the broker tries again when Tailscale allows it, but not within a minute and after ten minutes at
  most, or after a minute if Tailscale does not say. What a broker that stopped has left is deleted once it is ten minutes old. Until the
  deletion is confirmed, History says how long the token may work, and doctor lists the child. Only warden had
  the token, and it does not store it.
- **warden only looks in the tailnets that are targets.** If you remove the item of a target, or change its tailnet,
  while a child is left there, warden never deletes that child and doctor no longer lists it. Its token still
  ends after its hour. Run doctor before you change the item, and delete at Tailscale what it lists.
- **What a call made outlives it.** Deleting the child does not undo a change, end an auth key that the call
  created or take back an invite. An auth key or an invite link goes to the session in the answer, by design.
  The page says so, and what a new key can do.
- **A tool can log in with a credential of its own.** A call below `/api/v2/oauth` goes out without a token of
  warden's, if the owner approves it. The session then has a real token, for whatever that credential allows and in
  whichever tailnet it is for. Warden can neither limit nor end it, and the page says so in red. The approval page also shows the
  credential, which is in the body of the call. Warden stores neither. The launcher answers the usual request for a token of an OAuth client itself, so that
  secret goes nowhere.
- **A call that warden does not know gets nearly the whole ceiling**: every scope and tag except those that
  make identities. The page says so in red. The parent's scopes are the limit that the owner controls.
- **A scope can allow more than the call.** Tailscale has no token for one request or one device, so warden
  itself holds the call to the exact method, path and body that were approved. All that a scope allows beyond that
  call is open only to someone who takes the token out of the broker's memory.
- **warden can only sweep what it can recognize.** It deletes an identity only if its issuer and its subject are
  those that warden uses. Someone with the scope `federated_keys` can change a child so that warden no
  longer knows it, or make one that warden deletes. If the list has identities that warden cannot read, doctor
  says so.
- **Tailscale's own audit log gains three entries for each call**, and Tailscale may limit how often it is
  called. warden reports a 429 as Tailscale's refusal and does not try again by itself, so a busy rule can
  see calls refused.

## Proxy mode residual risks

- **The destination sees the secret, by design.** The approved origin gets
  the real credential in every call. The owner must trust that origin and the
  path prefix. A secret whose origin can act on the agent's behalf beyond the
  stated goal (a broad token on a general-purpose API) is only as safe as that
  origin and the window allow. Keep the website, `path_prefix` and `methods`
  as narrow as the use needs, and use a token with the least scope the service
  offers.
- **Redaction is defence in depth, not a guarantee.** It removes the secret
  and the injected header value from responses in the raw, UTF-16, UTF-32,
  base64, percent-encoded, JSON and HTML forms listed in the design, so a
  service that echoes its input does not hand the secret to the agent. The
  agent may not send the headers that ask for a compressed answer, a part of one or another
  charset (`Accept-Encoding`, `Range`, `If-Range`, `Request-Range`, `A-IM`, `Accept-Charset`, a `charset` in `Accept` or
  `Content-Type`), but a service can offer other ways, such as a query
  parameter. So answers are also read as UTF-16 and UTF-32, declared or not, and
  one that declares a charset redaction cannot read is refused. An answer in such
  a charset (EBCDIC, UTF-7) that does not say so in `Content-Type` is not
  recognised, and an echo in it passes. So does an occurrence written half in UTF-16 or
  UTF-32 and half in another encoding. A response header
  whose name carries the secret is dropped, matched regardless of letter case.
  It cannot catch
  every transformation (encryption, hashing, other encodings, a secret split
  across calls) and, inside a larger base64 blob, at most 4 bits of the secret
  per side can remain at the boundary. Compressed responses are refused
  because they cannot be inspected, and so are answers that say they are partial, because
  the secret could be split between two. An answer cut by a query parameter, such as a page
  of a listing, passes, also when it has a `Content-Range` that does not count bytes and a
  status other than 206. The real control is the destination rule.
- **A clean stop finishes what is under way, within a limit.** When it is told to stop, the
  broker waits for the requests in flight, the notifications being sent and the calls whose
  agent has left, for 10 s at most in all, and then up to 2 s for the counts of refusals and
  for an audit entry nobody waits for any more. Whatever takes longer is cut, and the server
  log says how many tasks were left: a notification can then be missing, and so can the
  entry of how a call ended, although its start is on record. A controller's operation runs
  in its own request, so it is dropped when the controller leaves, during a stop or not.
  The database is then closed, 12.5 s after the stop began at the latest, and system calls
  still running get 2 s, so the broker exits within 15 s even if one is stuck. An audit entry
  for a database that has stalled can be cut there, 14.5 s after the stop began, about when
  the container would be killed anyway. A commit that is cut was made or was not, so no half
  entry is left. A kill or a crash waits for nothing.
- **Revoking stops a call in flight, but cannot undo it.** A revoke refuses new
    calls and stops those already out: the connection to the upstream closes and the
    agent gets a 409, including while a response is still arriving. A revocation does
    not wait for any of this. It commits, tells the calls and moves on, whatever the
    upstream or the audit log is doing. Limits:
    - **The upstream may have acted already.** Closing the connection tells it nothing
        useful: a state-changing call it has received may take effect, in part or in
        full. The call's `proxy_call` entry has `aborted` with the reason, and the
        status and bytes received so far, which show how far the answer came, not what
        the upstream did. Check there when the call could have changed something. The
        agent is told the same: the outcome is unknown, and `warden http` says to find
        out before repeating the call. An `outcome` without `during the call` means that
        the call was stopped while the broker was still connecting, so nothing was sent.
    - **The log does not hold this up.** A stopped call's `proxy_call` entry is treated
        like the revocation's (see "Ending access does not wait for the log"): stored in
        the database, then written to the log, waiting 2 s at most, and a stalled log does
        not hold up the agent's answer. With every database connection busy, the call is
        still stopped, but the answer waits for a free connection. The entry is lost only in a crash before it is stored, or if neither
        the database nor the log can take it, which is what the server log's error then
        holds; `proxy_call_started` is still there. The entry of a call that ran to its
        end is different: if it cannot be written, the agent gets an error and no response,
        and only `proxy_call_started` remains.
    - **How fast.** Through this broker it is at once. A revoke made by another process
        (the server CLI) and the end of the window are found by a check every second, so
        about 1 s, or about 2.5 s if the check is slow. If the grant's state cannot be
        read for 10 s, the call fails closed with a 503. The longest a call can run on
        without any of these is still the 30 s limit.
    - **A complete answer can still be delivered.** The grant is checked once more after
        redaction. A revoke after that, while the answer waits for its `proxy_call` entry
        or is on its way, does not hold it back.
    - **Nothing partial leaves the broker.** The whole response is read before it is
        redacted and returned, so a response that is cut part-way, which may quote the
        secret, is dropped unread. The agent gets the fixed message, and the audit entry
        holds only the counts.
- **An API grant has a daily limit of calls**, 10000 per UTC day by default
  (`WARDEN_PROXY_MAX_CALLS_PER_DAY`), because each call that starts writes two entries
  (`proxy_call_started` and `proxy_call`) and a looping agent could otherwise fill the disk
  that holds the audit log. It is counted per grant in the database, so a restart does not
  reset it. Past it, calls fail with a 429 until 00:00 UTC and the owner is notified once a
  day per grant, with `proxy_call_limit_reached` (the grant, the limit) and
  `proxy_call_limit_notified` entries; other grants go on. A call refused before it is
  counted (by `proxy::check`, a changed secret, the calls in flight or an outage of the
  backend) does not use the budget. It is counted just before `proxy_call_started` is
  written, and not given back if it then is not sent: that entry could not be written, the
  grant ended meanwhile, or the origin could not be reached. An outage of the log or of the
  origin can so use up a day's calls, which fails closed. The entry of a call that did not
  start is limited instead: at most 30 `proxy_call` entries a minute per agent, with the
  rest counted in one `proxy_calls_refused_held` entry per agent per minute, once the minute
  is over. A call that was sent always keeps both its entries. The limit bounds the log and
  does not limit what a grant may do: within it, an agent can make any call the grant allows.
- **Within the window, the agent can make any allowed call.** Approval is
  bound to an origin, prefix, method set and window, not to individual
  requests. A prompt-injected agent can issue any call the grant permits
  until it expires or is revoked, including state-changing calls if the owner
  approved `POST`, `PUT` or `DELETE`. Choose methods and window accordingly,
  and revoke when done if the grant allows more than `GET` or `HEAD`.
- **An item without `methods` leaves the methods to the approval.** An agent,
  also a prompt-injected one, can ask for `POST`, `DELETE` or any other method on
  such a secret, and the owner is notified. Before, warden refused the request.
  The page's **Can modify** warning, which names the methods, is then what stands
  between the request and a write. A method that warden does not know is listed last
  and called unknown, so that an invented name cannot pass for warden's own words.
  A [native controller](native-controller.md) has no page and no prompt: there, its
  ceiling is the only limit, and an entry that names a write method on such a secret,
  which was refused before, now works. Set `methods` on an item that must never write.
- **The agent cannot widen a request.** What the item sets is the ceiling. A
  request without `--methods` is read-only; requested methods or a path
  prefix outside the item's (`/apiary` for `/api`, dot segments, encoded
  separators and malformed, control or non-UTF-8 escapes), and `CONNECT` and
  `TRACE` on every item, are refused when the request
  is made, and nothing is notified. The broker stores the approved scope and
  checks it on every call; the agent never supplies it again, so a call
  outside the grant is refused even if the item allows it. Editing the item
  after approval invalidates the grant through the destination digest. The digest
  counts an item without `methods` as one that lists only `GET`, so each call also
  checks the grant's methods against what the item allows now. Removing the field
  from such a list gives no grant or rule a method that it did not have.
- **The owner can leave methods out of an API request, never add or change one.** The path stays as
  asked, at least one method stays, and `GET` does not bring `HEAD`. The choice names what to keep;
  an item that was not asked for, or is named twice, refuses it. The page of what is left, its
  digest and the passkey ceremony bind that choice, the broker compares the grant with the request
  and the choice before storing it, and each proxied call checks the grant against the request and
  the record of what was left out. **Leaving a method out is not a ban**: an enabled automatic rule
  that covers the API can still give it, and the agent can ask again. The page does not say when
  the agent already holds a grant for what is left.
- **The owner decides, and can misjudge.** The approval page shows
  **Read-only** or **Can modify:** with the methods; the notification says
  `(read-only)` or `(CAN MODIFY: …)` with them. A pending read-only request
  never absorbs a write request. A phone owner who approves a "Can modify"
  request without reading it, or on a persuasive goal, grants write access for
  the window. Residual: warden shows the scope; it does not decide whether the
  goal justifies it. Prefer short write windows and a separate read-only grant
  for the rest.
- **The query string and body are the agent's.** They are not restricted by
  the policy, and the query is not written to the audit log. An upstream that
  takes the method from them (a `_method` query or form field, as some web
  frameworks do on `POST`) lets an allowed `POST` act as `PUT`, `PATCH` or
  `DELETE`: the override headers are refused, but this cannot be, as it depends
  on the upstream. Allowing `POST` to such a service allows its overrides.
- **A path can still be read differently upstream.** The path rules refuse
  escapes that lenient servers turn into dots, slashes or nothing. They pass
  valid UTF-8, so a server that maps lookalike characters to ASCII (such as a
  fullwidth full stop or slash) or trims a trailing encoded space (`%20`) may
  resolve a path outside the prefix. Do not rely on `path_prefix` alone with such
  a server: use a token whose own scope is that narrow.
- **Redirects and other origins.** Redirects are never followed, so the secret
  cannot be carried to another origin by a 3xx. The 3xx is returned to the
  agent, which cannot reuse the secret elsewhere.
- **The server holds the secret briefly in memory.** It is fetched per call,
  wiped after use, and never logged or audited. Parts of it may sit in HTTP
  client buffers that warden cannot zeroize, as for the CA key above.

## Relay mode residual risks

- **The broker holds target credentials.** A relay target's private key or
  password is read from 1Password and validated whenever the target item is
  read (at request, at approval and at session start), and used only at
  session start, where it is held zeroized and dropped right after the onward
  login. A compromise of the running broker can therefore expose the
  credentials of relay targets it reads, in the same way it exposes the CA
  key. The relay is for targets that cannot trust a CA; prefer certificate
  mode where it is possible. The credential never reaches the agent, the
  notifiers or the audit log. Give each relay item a credential that is valid
  only for that target and account.
- **Anyone who can reach the relay port can make it write refused-login entries, and
  the bound is what stops that filling the log.** A peer needs no key and no grant for
  this: a connection that offers a key and fails to log in is recorded as
  `relay_login_refused`. The log is never rotated, and a log that cannot be written
  stops every request, approval, proxied call and session. So refused logins are
  limited to 5 entries a minute per address (per /64 network for IPv6) and 10 overall,
  with one `relay_logins_refused_held` summary a minute counting the rest and the peers
  behind them. The most they can write is in
  [the table above](#what-the-audit-log-can-miss), about 5 MB a day. The bound does not
  stop the peer from connecting, and the entries it holds back are counted, not
  recorded one by one; to stop it, restrict who can reach the port.
- **Parts of a password are copied beyond warden's reach.** The SSH library
  takes a password as a `String`, which warden cannot zeroize, and the
  credential also passes through HTTP client buffers (as the CA key does). A
  password therefore may remain in freed memory after use; a private key does
  not have this copy, which is why relay keys are limited to Ed25519 and
  passwords are the alternative for everything else.
- **Approval binds to the key, and the key to one access.** The relay accepts
  an agent only by the ephemeral public key bound into the approved request. A
  public key can be bound to one live request or grant at a time across all
  agents, so one agent cannot use another's approval. A stored request that a damaged
  database makes unreadable binds no key, and the relay admits nobody by it. The ephemeral
  private key exists only in the agent's `ssh-agent`, as in certificate mode.
- **Pinned host keys are required.** There is no trust on first use. Key
  exchange negotiates only the algorithms of the pinned keys. RSA and ECDSA
  host keys are accepted (verification only); SHA-1 signatures are never
  negotiated, and a signature with another algorithm than the negotiated one
  is refused. An attacker who holds a target's host key can impersonate it to the
  broker.
- **Everything inside the window passes through the target.** Once logged in,
  the agent has the approved account's shell for the window. The relay forbids
  port, agent and X11 forwarding and subsystems such as sftp, and filters the
  environment, but it does not inspect commands. The audit log records
  `exec` commands (first 200 characters) and byte counts, not interactive
  input.
- **Bounded, not instant, teardown.** Revocation, expiry, the 15 minute idle
  limit and failures end a session; once it is told to end, it has at most
  1 s to close before both connections are cut hard. Revoking through the
  broker acts at once and expiry is checked every second, so such a session
  is gone within about 2 s. A revoke made by another process (the server CLI)
  is found by a check every second, each query bounded to 1.5 s: about 5 to
  6 s in the worst case with a healthy database. With a database that cannot
  be read, the relay fails closed (below) within about 10 to 11 s.
- **Flow control is watchdog-based.** The SSH library has no reader-driven
  back-pressure, so each direction of a session has a byte-bounded queue
  (2 MiB towards the target, 8 MiB towards the agent) and a session whose
  receiver does not read is ended: after 60 s of held, undelivered data in one
  direction (reason `flow control: output to the agent not drained` or
  `flow control: input to the target not drained`), or 2 s when both
  directions are held up at once (`flow control: both directions held up`).
  The stall clock only catches a reader that has stopped: each message
  delivered restarts it, so an agent that keeps reading, however slowly, is
  not stalled. Its session keeps its place in the session limits and its
  queues until the idle timeout, its grant's end or a revocation. The idle
  timeout counts bytes the relay reads from either side, not bytes it delivers:
  a slow reader working through output already queued, with nothing new read
  either way, is ended after 15 minutes though it is still reading, while one
  whose target keeps producing makes room for more, so only the grant's end or
  a revocation ends its session.
  A target that stops reading its input is a target
  failure, and the session ends. An agent that disconnects meanwhile is
  still seen, through a read-ahead on its connection, and its session ends
  about 2 s later (`client closed`); its input still held is dropped. The
  read-ahead is bounded: the bytes it counts are capped at 4 KiB while a
  connection waits for its turn to log in (160 KiB across 40), 64 KiB while
  it logs in (640 KiB across 10), so 800 KiB in all before login, and 4 MiB
  per session after; heap use stays within a small constant factor of that
  (each chunk counts for at least 128 bytes), plus a read buffer (4 KiB
  while waiting, then 16 KiB) and at most one partly read 16 KiB chunk per
  connection. With the session's
  queues (2 MiB towards the target, 8 MiB towards the agent) a session
  counts for at most 14 MiB, so the total scales with
  `WARDEN_RELAY_MAX_SESSIONS`: 224 MiB at the default of 16 sessions, 64 MiB
  of it read-ahead. An agent
  that keeps its connection open and sends past its window, or in many tiny
  packets (no client does), only fills the read-ahead; its session ends by
  the 60 s stall rule.
- **The per-address pre-login limit is global behind Tailscale Serve.** The
  relay lets 5 connections per source address and 10 overall log in at
  once. Serve forwards every TCP stream from one address (the node's
  loopback in the sidecar layout), so every peer has the same address and the
  per-address limit acts as a global one: a peer that can reach the relay port
  can fill the login slots for a few seconds at a time (10 s login timeout, 3
  attempts). It does not let anyone in. The tailnet policy decides who can
  reach the port; grant it to the agent machines only.
- **Reconnecting without logging in is paced.** Connections that end without a login may
  come 100 at once and then 5 a second from one address, and 200 at once and then 10 a
  second overall. Beyond that a new connection waits for its turn, and the SSH library
  reads nothing from it until then. This bounds how much input a peer without a grant can
  have parsed. It does not stop a flaw that one connection is enough for. A connection
  that logs in gives its turn back, so agents that open many sessions, such as `scp` or
  Ansible runs, do not use up the pace.
  At most 20 connections of one address and 40 overall wait at once, apart from the 5
  and 10 that log in. At its turn a connection takes a place among those, or is
  refused if there is none. So a connection is refused only while 5 others of its
  address, or 10 overall, are logging in, or while the waiting room is full. Both can
  still be done on purpose by a peer that reaches the port, and behind Tailscale Serve
  one peer's connections then count against every agent.
  Turns go to the connection that came first of those whose address may have one, so the
  longest wait is about 4 s, with a full waiting room. The 10 s to log in start after it.
  Measured with OpenSSH from one address, against clients in a loop whose `ssh` refuses
  the relay's host key: with one such client, 100 of 100 logins made 5 at a time worked,
  each within 0.9 s; with five, 20 of 20 logins made one at a time worked, each within
  1.3 s.
  A peer that leaves while it waits frees its place, and takes no turn. One that filled
  the 4 KiB read ahead of its turn is seen to leave only at its turn. A waiting
  connection holds two open files, so 80 in all. The broker logs one warning when the pace
  starts to hold connections back, and the next only after the burst was whole again.
  IPv6 addresses are paced one by one, not per /64 network: all
  nodes of a tailnet can share one, so that one node could use up the pace of the others.
  A peer that has many addresses still meets the overall pace, which also keeps
  the addresses held in memory to a few hundred.
- **Fail closed when state cannot be read.** The relay checks the grants of
  its live sessions every second, each check bounded to 1.5 s. If none
  succeeds for 10 s, every relayed session ends (reason
  `grant state unavailable`) and no session starts until a check succeeds. A session
  whose grant a check no longer finds ends as if it were revoked. A
  database outage longer than 10 s therefore ends relay sessions, by design.
- **A session start is recorded first.** `relay_session_started` is written
  before the first byte reaches the target; if it cannot be written, the
  session does not start.

## Commit signing

A branch that requires signed commits means a signing key wherever commits are made. The
broker can hold that key instead. The goal is modest, and this must not be read for more:
**a signature means warden signed the commit for that agent, not that the owner reviewed
the change.** What it gives is that the key cannot be copied off the agent's machine, that
every signature is recorded, and that one agent can be cut off. An on-disk key on an agent's
machine can then be deleted.

The CLI asks for 30 days by default because a rebase can need many signatures.
The owner chooses a duration between 1 minute and 365 days. For that duration the
agent can obtain signatures without a further approval.

What an attacker gets, and what stops it:

- **During a grant, an agent gets anything it commits signed**, for as long as the grant
  lasts, with no prompt. A prompt-injected agent gets its commits signed too. They show as
  verified under the account the key is registered on, so a signature is not a reason to
  skip review. Keep code review as the check on what lands.
- **The fields in the audit log are the commit's own.** Author, parents and tree are what
  the agent's commit says, recorded as such. An agent that never stores the commit leaves an
  entry with no commit behind it, and one that lays the signature out differently gets another
  commit id: see [what the log can and cannot show](#rotating-the-commit-signing-key).
- **A signature can be moved to another repository**, since a commit names no repository.
  warden cannot limit signing to a repository, branch or pull request, and does not ask, as
  anything an agent said about that could not be checked. Repository limits belong to
  pushing.
- **Revoking stops new signatures at once**, including one being recorded when the
  revocation lands, and does not undo the ones already made.
- **A compromised warden host can sign anything with this key**, as with everything else it
  holds. That is one reason release signing must not use this key: see below.

What holds:

- **The key signs in one namespace, and only commits.** Only the `git` SSHSIG namespace, so
  the key signs for no other purpose, and only a payload that parses strictly as a commit,
  so not a tag object, a push certificate or anything else.
  [The rules](agent-protocol.md#commit-signing-grants-kindcommit_signing) refuse whatever git
  would not have written or another reader could take differently.
- **One agent's grant does not help another.** Signing looks up the calling agent's own
  grant, for each signature.
- **It fails closed.** A database that cannot be read, a key that cannot be read, or an
  entry that cannot be written all mean no signature. The signature leaves the broker only
  after its entry is written.
- **Every refusal is recorded.** Beyond 30 a minute per agent they are counted, so refused
  calls cannot fill the log; the count is written as one entry per agent per minute, when
  the minute that held it is over, and at a clean shutdown. Counts are kept in memory, so a
  crash can lose up to about the last minute and a quarter of them. A body over the route's
  2 MiB limit is refused before the signature is verified (413 with an enrolled key, otherwise
  401), and is not recorded, as on every route.
- **An agent cannot approve it, and nothing renews by itself.** The owner authorizes a grant with a passkey or an [approver device](approver-devices.md), and an exact rule with a passkey.
  The agent can request another grant under an enabled rule. warden notifies the owner a few days before a grant ends, and the
  notification names only the agent.
- **The key is handled like the CA key**: `ssh-ed25519` only, read for each use, in types
  that wipe it and print nothing, with the same residual copies in HTTP client buffers
  ([accepted residual risks](#accepted-residual-risks)). It is read for each approval page,
  each signature and each request for its public half, so it spends little time in memory
  but more often than the CA key. The owner causes the first; an agent causes the others only
  with an active grant, and a signature only within its daily limit. An agent with no grant
  cannot make the broker read it: asking for a grant only checks that a key is configured.
  A [launcher](launchers.md#registering) causes a read, without a grant, each time it registers a launch of a project
  that is enrolled to sign commits. That gives it the public half and no signature. For [a commit to
  sign](launchers.md#signing-a-commit) it causes more, and gets a signature only for a commit that the owner approved.
- **It must not be the SSH CA key or a release signing key.** warden compares the public keys
  and refuses to approve a
  grant while they are the same, or while a configured CA or release signing key cannot be read to tell: several
  CA items, a malformed key or an outage. Only a broker with neither has nothing to compare. Doctor fails on it, and
  with the local backend, which holds no release keys, so does the server's start on the CA key. With 1Password nothing is read at
  start, so this is caught at approval and by doctor. A grant is bound to the key it was
  approved for, so it cannot come to use another key later. But a release signing item can be
  given the commit signing key during a grant, so each signature also compares the
  release keys, and a refusal is in the audit log. This has a cost: each approval page and
  each signature reads every release signing item, private keys included, and drops them.
  One release signing key that cannot be read stops commit signing until the item is fixed.
  An archived or deleted release item is no longer compared, though verifiers may still trust
  its key: remove the key from them before reusing it.
- **A grant has a daily limit of signatures**, 5000 per UTC day by default
  (`WARDEN_COMMIT_SIGNING_MAX_PER_DAY`), far more than rebases need. Without it an agent with a
  grant could loop for the life of the grant, writing an entry of a few KB for each signature
  until the disk holding the audit log filled. It is counted in the database, so a restart does
  not reset it. At the limit, signing is refused and so the commit fails, the refusal is
  recorded, and warden tries once that day per grant to notify the owner. Other agents and
  their grants are not affected. It bounds the log, and does not limit what a grant can sign:
  the limit is high enough that a compromised agent can sign all it wants within it.

**When signing is not available, the commit fails.** With no grant, or with the broker out
of reach, git's signing program fails, so `git commit` fails, saying why and how to ask.
Nothing retries unsigned, wraps git or turns signing off. An agent on its own machine can
still change its own git configuration, which warden cannot prevent: bypassing takes
deliberate effort, and an unsigned commit is then visible, and refused by a branch that
requires signatures. GitHub's documentation says that unsigned commits on a pull request's
branch can block a squash merge into such a branch, even though GitHub signs the commit that
lands, so an unsigned commit is not a harmless way around.

**Tags are kept apart for later.** A release verifier should trust a separate key: commits
and tags share the `git` namespace, and a signature shows only which key made it. With one
key, a mistake in this payload check could let a commit grant sign a release. So tag objects
are refused here, and this key must not be listed in `docs/release-signers`.

### Rotating the commit signing key

Replace the key in the backend (the item tagged `warden:commit-signing`, or the file
`[commit_signing]` names). Every grant made for the old key stops working at once, since a
grant is bound to the key the owner approved, so agents ask again and each machine runs
`warden setup git`. For up to a minute after the replacement the broker can still show the
old public key, and it refuses to sign under the old grants meanwhile. Register the new
public key on the account.

Signatures made with the old key remain valid for whoever still trusts that key. GitHub's
documentation says that a commit verified when it was pushed keeps its verified status when
the key is later rotated or revoked. A commit first pushed after that is checked against the
keys on the account at that time.

**If the key leaks**, remove it from the account on GitHub at once (revoke it, if the account
offers that) and replace it as above. By the same documentation, commits already verified
stay verified, including any an attacker pushed before the removal, so check those by hand.
Check them against the audit log as below.

**What the log can and cannot show.** Each `commit_signed` entry holds the SHA-256 of what was
signed: the commit object without its signature header. Its commit id is only the id git gives
that signature as git lays it out: the signature's lines can be wrapped differently, which
makes another commit id that still verifies, with the same content. So look a commit up by
that digest, not by its id. A commit whose digest is in the log was signed through warden. One
whose digest is not there, but which verifies with this key, was signed some other way, or
under an entry the log no longer has: someone with control of the warden host can rewrite the
log. The entry also holds the commit's author and committer lines, which are the agent's word:
the log does not show whether they are true, whether a commit was stored or pushed, or where it
went.

## GitHub tokens

With file management enabled, the file supplies desired rights, while the
reviewed rule and its persistent limit bound issuance. The broker rechecks
changes around GitHub verification and before token delivery. A file writer
can stop service or propose broader rights. A file edit alone cannot approve
them. Anyone able to replace the broker executable or its database remains
inside the trusted computing base. Changes between reads and already issued
tokens are outside the file's revocation guarantee.

**Installation rules expand the trust boundary.** A passkey can authorize
an agent across every current and future repository of one App installation.
Allow all inherits future rights, including rights that can change code,
workflows and repository settings. The holder of the agent key can request
them without a second prompt. Selected mode checks the whole requested set.
Each grant still binds resolved repository IDs, the App and the agent key.
When the App's item sets no `extra_permissions`, Allow all covers every level
that the App and its installation hold, admin and future names included. Set
that field to bound it. A rule saved by 0.36.0 or earlier does not grow by
itself: it keeps to the default permissions that are not sensitive and the
extras that the item lists, until a passkey approves a review that shows the
wider reach. Loading a permission file is no such approval. Public GitHub documentation can
affect which levels appear, but cannot increase either live ceiling.
The broker fetches public data from fixed paths without credentials.
Partial data can delay approval. Pausing a rule cannot recall tokens
already issued.

**For a native controller's operation, only GitHub says what the App holds.** The
broker checks the operator's scopes and the App's item at each step, and does not
ask GitHub before it mints. Each operation mints its own token. GitHub refuses one
with a permission that the installation lacks, and the broker refuses one with less
than the operation needs, before anything is sent to the repository. A permission
that you take from the App therefore stops the next token. A token minted before
the change is GitHub's to stop.

**Multiple accounts share one broker and vault.** Every enrolled agent can
ask about any configured repository. A compromise of the host or vault
exposes all configured App keys. The broker reads all tagged items to
detect ambiguous routing, including when answering discovery questions.
Only the selected installation is contacted. Each request has one owner.
An explicit mapping has no fallback. Changing one installation invalidates
its grants without changing another account's grant digest. A transfer
requires fresh approval even when the repository ID stays the same.
Minting checks the returned owner and ID and rereads the App binding before
delivery. The hourly limit is shared across accounts. Cached discovery
answers confer no access.

An agent that pushes to GitHub needs a credential on its machine. The broker can hold the
private key of a GitHub App instead, and mint the agent an installation token under a grant.
This is **the one access where the agent holds a usable credential**: for an API, an SSH
certificate or a relay target, what the agent has is useless without warden or gone within
hours. A GitHub token is a bearer secret that works from anywhere, so the grant is not what
bounds the damage. The owner's setup on GitHub is. [GitHub tokens for agents](github-app.md)
describes that setup.

What an attacker gets, and what stops it:

- **A token covers one repository of the grant**, the one the owner approved and the agent
  named. warden asks GitHub for a token scoped to that repository's id, so a token for A
  cannot reach B, even when the App is installed on B. This was measured on real GitHub on
  2026-11-11: minting with a repository id on an All-repositories installation returned a
  token for exactly that repository; naming a repository the App cannot reach was refused
  (422, all or nothing); a token for A got 403 creating a branch, opening a pull request,
  commenting or editing issues on B, and 404 reading a private B. It is stated only as far
  as that went. The installation is still the outer limit: the owner chooses repositories by
  installing the App on them (never All repositories) and sets what each allows with
  GitHub's own rules: see [the three levels](github-app.md#the-three-levels-per-repository).
- **A scoped token can still open issues, and probably comment, on public repositories.**
  Measured on 2026-11-11: a token for A created an issue (201) on a public repository B that
  the App is installed on, and nothing else on B. That is the only case measured for scoped
  tokens. Assume it reaches further, as an unscoped token did on 2026-11-09
  ([F22](security-assessment.md#findings-of-this-review)): opening an issue, and presumably commenting,
  takes only read access, and an installation token can read public repositories, so assume
  a scoped token can do both on public repositories the App is not installed on, anyone's.
  That is untested for scoped tokens, and other accounts' repositories were never tried. A
  prompt-injected agent can use this to spam, or to post what it read. An agent with network
  access could post elsewhere anyway; what the token adds is the App's name, which carries
  the owner's standing. warden cannot narrow this; GitHub's logs show it.
- **The owner can approve the wrong repository.** The approval page shows the repositories
  the request names, resolved against GitHub (with their ids) when the owner first opens it,
  and the goal is the agent's claim. A persuasive goal for a repository the owner did not
  mean is the same risk as any approval ([risk 1](security-assessment.md#ranked-risks)).
  Approving a grant also ends the agent's other grants that share a repository by id or by
  name (ignoring case) and hold exactly the same extra permissions, listed on the page, and the approval is refused if that set changed
  between the page and the passkey. If GitHub cannot be reached when the page is first
  opened, the page shows an error and nothing is stored; the first stored answer wins.
- **The owner can approve part of a request, and only what the page shows.** The owner can leave out
  repositories and permissions, not lower a level.
  - *The browser or a crafted link cannot widen access.* The choice names what to keep, by
    repository id and exact `name:level`. An item that was not asked for, or is named twice, refuses the
    whole choice, and a missing one is not granted. Before the grant is stored, the broker compares
    it again with the stored request and the choice.
  - *What is approved is what was shown.* Ticks and Approve are on different pages. The digest
    covers the repositories and permissions granted and left out and the grants the approval ends.
    The choice is kept on the server with the ceremony, and `finish` takes none from the browser. Two tabs with
    different choices each approve what they show, and only the first counts.
  - *A change in the meantime refuses the approval.* The access, the allowed extras and the grants to end
    are worked out again at the beginning and end. Leaving out an extra can make the approval end a longer
    grant: the page lists the grants for what is left.
  - *A lost or changed record refuses the grant.* Each use compares the grant with the record of the
    part, or with the whole request if there is none.
  - *The agent is told.* `access` holds what was granted and `withheld` the rest. A false
    `partial=1` hurts only the client that sent it, or one that joins its request.
  - **Leaving something out is not a ban.** Another live grant or an enabled rule can still give it.
    The agent can ask again, within the request limits, and `git` or `gh` in a repository that was left out
    does so by itself. The CLI tells the agent not to, which is no boundary: as after a denial, an
    agent can wear the owner down. No rule is made from a part, and renewals keep out what
    was left out.
- **The CLI's choice of repository is not a boundary.** The CLI works out the repository from
  git's URL or `gh`'s arguments, but an agent that holds a key can call
  `POST /v1/github-token` itself with any repository. What bounds it is the grant: the broker
  mints only for a repository an active grant of that agent covers, by name ignoring case,
  and refuses with a 403 otherwise, or a 409 when two grants with the same extra
  permissions cover it.
- **The owner decides the permissions, on the phone or in the App's item.** Every request
  has the item's `default_permissions`: `contents`, `pull_requests` and `issues` write and
  `metadata` read when unset. The set is stored with the request when it is made, shown on the
  approval page, bound into the passkey's digest and held by the grant, so a later change to
  the item never widens an existing grant, a pending request or a saved rule for exact
  permissions. The broker asks GitHub for at most the grant's set, whatever the App is
  allowed. The token and the audit entry carry what GitHub granted.
- **Without `extra_permissions`, an agent can ask for anything the App holds.** That includes
  sensitive permissions such as `administration`, `workflows`, `secrets` and `organization_*`.
  **The controls are then the App's own permissions on GitHub and the owner's reading of the
  approval page**, which marks each sensitive permission in red and says what it can do, or that
  this version does not know the name. The names stand directly under the heading, and first in the
  notification's message, so that an agent cannot push them out of view with many repositories,
  extras or replaced grants. What each can do comes further down, and may need scrolling. An agent with a prompt-injected goal can ask for the most harmful one and give a good reason. To
  bound that, give the App only what agents may need, or set `extra_permissions`: the broker
  refuses anything outside it before the owner is asked, and again at each view, begin and
  finish of the page. Narrowing it does not end a live grant.
- **A sensitive permission in the default is in every new request**, also in the ones that
  `git` and `gh` make by themselves, which ask for 30 days. The page marks it in red each time,
  and an owner who sees that on every request stops reading it. With `workflows`, a push can
  change what runs with the repository's secrets. With `repository_hooks`, a webhook goes on
  sending events after the grant ended. `doctor` warns of such a default.
- **An approved extra is in every token of every session of that agent.** A mint that names
  nothing, such as a plain `git push`, gets everything its grant holds. So a session that never
  asked for `workflows:write` can push a workflow change, by accident or because of an injected
  prompt, while the grant of another session holds it. Before, such a session had to name the
  extra. That was never a boundary, because sessions share the agent's identity, but it stopped
  accidents. The approval page says it. Give an extra a short window, revoke it when the work is
  done, and use separate agents for work that must not share access.
- **A narrower default no longer narrows live grants.** Revoke a grant to take a permission
  back. A mint may name fewer permissions than the grant holds, and is refused (403) for one
  that it does not hold. A request with a sensitive extra defaults to 15 minutes, and the owner
  chooses the duration. A renewal starts with the previous approved duration and keeps the
  extras.
- **Which grant a token comes from** decides what a plain token can do, and which revoke stops
  it. A mint that names permissions uses the least privileged grant that holds them (no
  sensitive permission first, then the fewest permissions, then the soonest end). One that
  names none passes over a grant when another holds all of its permissions and more, then prefers
  one with `contents:write`, then one from which the owner left nothing out, then the newest. If
  the installation no longer holds all of that grant, such a mint gets what is left, never more
  than was approved, the audit entry lists it and the answer names what was lost. The audit log names the grant. The check after GitHub answers repeats that choice for the
  same request and withholds the token unless it finds the same grant still active, so
  revoking the grant during a mint gives that mint nothing.
- While any live grant of the agent cannot be read, whatever its kind, the mint is
  refused rather than that grant passed over for another, and no rule gives the agent a new
  one: nothing says what the damaged grant covers. Revoking it on Access ends that. A grant whose
  agent name is damaged counts as no agent's: it gives nothing, holds up nobody, and Access
  lists it as unreadable. A token minted near expiry can remain usable for up to another hour. At each mint
  the broker checks the stored duration and timestamp bounds and refuses, with an
  audit entry, if those bounds put the grant outside the supported range.
  Refusals for an extra outside `extra_permissions`, or that the installation lacks, are
  recorded as `github_token_refused`.
  Approval is
  refused when the installation does not hold the set, which the broker reads at each view,
  begin and finish of the page; a read it cannot make refuses too.
- **Within a grant, the agent gets tokens with no prompt**, up to 60
  mint attempts an hour (UTC) per agent across its grants. Cache reuse
  costs no mint. The broker reserves a slot before live App and level
  checks for a new mint. Failed checks spend the slot. A refusal is
  audited as `github_token_refused`. Separate grant issuance, checking
  current policy for cache reuse and the repository questions in
  `warden list` and `warden prime` can contact GitHub outside that limit.
  See [what an agent can learn](#what-an-agent-can-learn-about-what-warden-covers).
  A prompt-injected agent gets tokens too, and what a token can do includes pushing branches,
  opening pull requests and editing issues. Pushes to a protected default branch are stopped
  by the repository's rules on GitHub, and not by warden. A repository whose content runs as
  the owner must not allow more than pull requests, and a pull request there is code to read.
- **Neither revoking nor expiry recalls a token already minted.** The grant's end stops
  the next mint at once, including one finishing when the grant is revoked or expires:
  that token is not given out. A token already out lives until GitHub ends it, an hour
  after it was minted, so one minted just before the grant expires or is revoked works
  for up to an hour past that end. The agent may hold one for
  each repository it asked for. Device clients can request reuse in broker
  memory. The broker retains up to 256 audited tokens and sweeps those with
  less than five minutes left. It admits up to 32 pending scopes and 32
  waiters per scope. Reuse checks the current grant, identity, repository,
  App binding and permissions. Revocation stops delivery even if the secret
  remains in memory. The server logs reuse without creating another mint
  audit event. Key and bearer logins keep the tokens in `github-token.json` in the CLI's
  state directory (mode 0600, for that agent and broker, one per repository and permission set), and
  serves each without asking the broker while it has 5 minutes left, also after the grant
  expired or the owner revoked it in the approval UI, as nothing
  tells the CLI. `warden revoke` on the agent's machine drops it. An owner who must end a
  token at once suspends the App or removes its installation on GitHub, which ends the tokens
  of every agent.
- **A copied agent key mints tokens** for as long as the grant lasts, like any grant of a
  copied key ([risk 9](security-assessment.md#ranked-risks)). Calls are audited under the
  agent's name.
- **Whoever holds the App's private key mints tokens with no grant and no entry in the audit
  log**, because they talk to GitHub, not to warden. That is the broker host, as with the
  other keys it holds, and whoever can read the vault item. A leaked key is revoked on GitHub,
  not in warden: delete it in the App's settings.
- **A compromised warden host can mint any token** the App's installation allows, for as
  long as it holds the key.

What holds:

- **The private key never leaves the broker.** The agent gets a token, the key does not
  appear in any response, log, error or audit entry, and neither does the token or the JWT
  that asked for it. They are kept in types that wipe them and print nothing, with the same
  residual copies in HTTP client buffers as the other secrets
  ([accepted residual risks](#accepted-residual-risks)). The key is read for each approval
  page and each mint, so it is in memory more often than the CA key. The owner causes the
  first; an agent causes the others with an active grant, or with no grant by asking whether
  the App covers a repository, once per repository name every 5 minutes (see
  [What an agent can learn about what warden covers](#what-an-agent-can-learn-about-what-warden-covers)).
  That question signs a JWT and mints a token that the broker drops unused.
- **The key signs only the JWT GitHub asks for, through `aws-lc-rs`.** The `rsa` crate in the
  dependency tree is never given a
  private key: warden uses it for public keys only, to verify the pinned host keys of relay
  targets. The key must be unencrypted RSA of at least 2048 bits, PKCS#1 or PKCS#8.
- **One agent's grant does not help another.** Minting looks up the calling agent's own
  grants, for each token. A mint for a repository two of its grants cover is refused
  (`AMBIGUOUS_GRANT`) rather than guessed.
- **A token GitHub will not scope is discarded.** If GitHub refuses a token for the
  repository's id, which is what happens when the App no longer reaches it or it was deleted
  or replaced, the agent gets a fixed `REPOSITORY_UNREACHABLE` 409 and no token. If the
  installation instead lacks permissions of the grant, which the broker reads after the refusal,
  the 409 names those, all of them approved with the grant, and nothing else GitHub said. The attempt
  still costs the hourly budget and is never retried.
- **Grants stored before scoping end at upgrade.** A GitHub grant or pending request that
  names no repository ends, each recorded as `github_unscoped_ended`, and the agent asks
  again per repository. Nothing is minted under a grant without a repository. This check at
  start refuses a database in which what a live grant or a pending request allows is not JSON,
  whatever its kind: the server does not start and names it. Only the broker writes these, so
  something damaged or changed the database, and ending that grant and going on would hide it.
- **A grant that its agent leaves unused ends**, after 14 days, or 3 with a sensitive
  permission ([how it is counted](github-app.md#grants-that-nobody-uses)). This removes
  forgotten access, not hostile access: whoever holds the agent's key keeps a grant open with one
  call now and then, until the end you approved. Ordinary pushes do so too: a plain token comes
  from the widest grant, so one with a sensitive extra stays in use although nobody needs the
  extra. Only its window ends it then. Whatever is unclear, such as a damaged count, a
  damaged grant of the agent or a time when the check cannot run, makes a grant end later, never
  earlier. That gives no access by itself, as each use is still checked. The exception is a call
  refused before a grant is chosen and checked, as when the server's clock or the agent's is wrong by
  more than a minute, or when two grants with the same extra permissions cover the repository: it does
  not count as use, so a grant can end although its agent keeps asking. The cost is one new
  approval. The agent is told that its own last grant for the repository went unused, and nothing
  about other agents. Each end is recorded as `github_grant_unused_ended`.
- **Git-lfs is not supported through the helper.** It sends paths that warden does not take
  for a repository, so it gets no token, rather than a token for a guessed one.
- **It fails closed.** A database that cannot be read, an App that cannot be read, a grant
  that ended while GitHub was answering, or an entry that cannot be written all mean no token.
  The token leaves the broker only after its entry is written, and only if the same grant is
  still active afterwards. A grant is bound to the App and installation the owner approved:
  if either changed, the answer is a 409 and the agent asks again. Replacing only the key
  keeps grants.
- **GitHub's answer is not passed on.** The agent gets fixed texts for a refusal or an
  outage, so nothing GitHub said, including an echo of the JWT or token, reaches it. The
  client trusts the system roots, refuses redirects and reads at most 64 KiB.
- **Every mint and every refusal is recorded**. A `github_token_minted` entry can be followed by a `github_token_refused` entry for the same call, when the grant ended or was replaced during the mint: the token was then not given out. `github_token_minted` holds the grant, agent,
  installation, repository and its id, permissions and expiry, and `github_token_refused` the reason. New entries
  record the approval's effects too: `github_token_grant_replaced` for each of the agent's
  grants an approval ended, naming the repository ids both cover, and
  `github_repositories_resolved` when the broker asked GitHub about a request's repositories
  (the ids, and whether the App reaches them all). Two first renders of the same approval
  page can race: each may write a `github_repositories_resolved` entry, and the losing entry
  may disagree with the row that was stored, which is the first answer. Beyond 30
  refusals a minute per agent they are counted in `github_token_refusals_held`, through the
  limiter commit signing uses, so refused calls cannot fill the log. A body over the route's
  16 KiB limit is refused before the signature is verified (413 with an enrolled key, otherwise
  401), and is not recorded, as on every route.
- **An agent cannot approve it, and nothing renews by itself.** The owner authorizes a grant with a passkey or an [approver device](approver-devices.md), and an exact rule with a passkey.
  The agent can request another grant under an enabled rule. An agent may hold several grants, but two with the same extra permissions never cover the same
  repository: approving one ends the agent's overlapping ones with the same extras. As for commit signing, warden notifies the owner a few days before a grant
  ends, naming only the agent, and **Renew** on Access opens a request that still needs
  an approval; the grant works until that approval. If the owner lets it end, the agent's
  next call asks the owner again, so the request comes while the agent is working, and the
  owner approves it as a new grant.
- **The CLI asks for a grant itself** when `git` or `gh` needs a token and there is none, so
  a prompt-injected agent does not need a special command to ask. It is the same request as
  any other: it needs the passkey or an approver device, shows the goal the CLI wrote, and counts against the
  request limits. A denial ends the call with a message not to retry or work around it.
- **The credential helper answers for `https://github.com` only.** It ignores any other host
  or scheme and every operation but `get`, so other credentials are not touched. `warden
  setup github` makes git ask warden alone for that host. An agent on its own
  machine can change its git configuration back, which warden cannot prevent. With `--local`
  that holds for one repository: git elsewhere, and `gh` everywhere, keep the credentials
  they had, so an agent that shares the owner's account still has the owner's login there.
- **Setup records a path that git and `gh` run later.** Whoever can change what is at that
  path runs code as the agent. `warden setup git` and `warden setup github` record a link
  only when, by the owners, permission bits and access control lists on the way at that
  time, nobody can repoint it who could not replace the warden binary itself, and never one
  in a directory everyone can write or whose access control list lets anyone change it. On a
  shared Homebrew prefix that includes the prefix's owner and the group that manages it, with
  or without the link, but not a group that a directory above the binary keeps out. In a
  sticky directory a group can write, such as a Nix store, the link counts as its owner's.
  The permission bits of a directory do not count, even if everyone can write it, when it is
  below a private one on the same mount: owned by the user or root, with no permission for
  group or others and no access control list that lets anyone in. Nobody else can open a path
  through it. The private directory and those above it are still checked, and so is
  whatever a link leads to outside it.
  A path through a macOS volume mounted without ownership is refused, as the owners shown
  there mean nothing. The lists read are macOS's and Linux's POSIX ones: an NFSv4 list on Linux
  (a directory with one is not taken for private), what a file server enforces on its own, and
  a second place where root or the user shows a directory (a bind mount, a container's volume, an
  export) are not seen. Nor is a process of someone else that has had a directory open since before
  the one above it was made private: where it could write there, it still can. Nothing is
  watched after setup: opening up a private directory later exposes the links below it.
- **Setup does not call itself done when git would still use something else.** After writing,
  `warden setup github` asks git which credential helpers it will use, and whether it sends
  the repository for every `https://github.com` URL. A helper read after warden's could get
  the token to store, or the agent could push with the owner's login. Setup moves its own
  settings after such an entry in the file it writes to. If one remains, the command fails and
  names it, and `warden doctor` fails too. `warden setup git` does the same for the signing
  settings, and moves nothing.

**If GitHub is unavailable**, minting fails with a 503 and the agent's `git` or `gh` call
fails, saying so. Nothing falls back to another credential.

### Automatic approvals

Scheduled GitHub readers use a distinct rule for each repository and exact
read profile. A scheduled grant cannot be selected by the ordinary token
endpoint or renewed into a development grant. The scheduled endpoint checks
the rule revision, identity and current permission policy even on reuse.
It never creates pending requests. A compromised enrolled identity could
keep reading private review data while the rule is enabled. Limit the rule
lifetime and remove it to stop future issuance.

A rule can cover any kind of request. SSH rules bind the target, account
and destination policy but allow a fresh ephemeral public key. API rules
bind the requested methods and path and the effective destination. Commit
signing rules can repeatedly authorize signing arbitrary commits. There are
two rules for releases. One for a single release binds the exact repository,
tag, commit, policy and release facts. One for the next releases of a
repository binds the repository, the release policy, a number and an end date,
and leaves the tag and the commit to the agent. Revocation cannot
recall signed objects, issued SSH certificates or issued GitHub tokens.

**A rule for the next releases of a repository approves releases that the owner has not seen.** An agent
asks for it before there is a tag or a commit, and the owner approves it with the passkey. Without it, the
passkey approval of a release is the moment when a person reads the commit and the changelog. For the
releases of the rule, that moment is gone. The approval page and the rule's card say so in red.

- **What a compromised agent can do with it**, or whoever holds the key of that agent: release what is on the
  default branch, at any of its commits, also an old one, under any tag that is free and [that git
  accepts](#phone-approved-releases), signed with the repository's release key, up to the number of the rule and
  until its end. If it can also push or merge to that branch, it chooses the content too. The broker does not
  look at whether CI passed or who reviewed the commit: only the branch's own rules and the repository's release
  workflow do.
- **What bounds it:** one agent and its key, one repository, 1 to 20 releases and an end date, which the owner
  can change before approving, and commits on the default branch as GitHub says it when the agent asks. The
  signing key, the tagger, the manifest's name, whether the broker publishes, and the release App are bound as
  well: once a request finds that one changed, the rule stops for review. The approval is for the agent's key
  and all of these as the page showed them. If one changes before the passkey answers, nothing is saved.
- **One grant for each release, never a second.** The rule gives none for a tag and commit of a repository for
  which the agent ever had a release grant, whether the owner, another rule or an earlier version of this one
  gave it, and none for a tag that is in place. So a counted release has at most one tag, one signed manifest
  and one publication without the owner, and after a step that failed the owner is asked. The same tag at
  another commit counts as another release, and asks the owner while the first grant is live. The releases left
  are counted again in the transaction that gives the grant, so two requests cannot both take the last one.
- **What the rule does not cover asks the owner**, with the passkey, as if there were no rule. If the
  rule, the count or an earlier request cannot be read, or GitHub cannot say where the commit is, the request
  is refused.
- **The owner learns of a release from a notification, which can fail.** It names the repository, the tag and the
  commit when the grant is given, not the changelog, and nobody waits for it: the agent can publish before the
  owner reads it. If no channel takes it, it is not sent again. The audit log then has `notify_failed`, and
  History has the request either way.
- **Stopping the rule stops what is not done yet.** Pausing, removing, editing or replacing it, or a stop for review,
  ends the release grants that it gave. A tag, a signed manifest or a published release stays, and anyone who
  has a signed object can keep it.
- **Only the passkey saves, edits or enables it.** An approver device cannot, also not by replacing one. An approval
  and an edit both set the number left from then on: nothing carries over, and a release that had its grant gets no
  other.
- **A changed key can be accepted without a new request.** The rule names no release, so after a change of the
  signing key, the App or the agent's key the owner can enable it again on its own page. Somebody who can edit
  the signing item can therefore bring the owner to accept a key of theirs for all the releases left. The page
  shows the old and the new fingerprint of the signing key, and the owner has to compare the new one.

**A rule for calls of `warden launch` covers a type of call, not one call.** It matches the action,
the place and the job, node or variable, and never the query values, headers or body. This is
riskier than approving each call, where the owner sees the exact bytes:

- A rule to deploy a job lets the agent change everything in it: image, commands, mounts and
  privileges. Where Nomad allows privileged jobs, that can be control of its hosts. The agent can
  also stop the job that way.
- A rule for a list with a `filter` lets the agent read stored values that the broker withholds from
  the answer, such as a password in a job's environment or the secret ID of a node: it asks again
  and again whether a value starts with some text. Even a list that returns only the HTTP status
  tells this, as a filter can be made to fail on a match. Only the daily limit of the rule bounds
  it, and 100000 questions a day are enough to read many values. So such a
  list is an action of its own with a red warning, and a rule for the plain list, marked
  Read-only, does not cover it.
- A rule to plan a job lets the agent confirm a guess of a value stored in that job, also a secret:
  the answer says whether a group of the job differs from the stored one. Each plan tests one guess
  of a whole group, so this finds a value from a short list, not a random one. The plan has a red
  warning too, and is not marked Read-only.
- A rule to run commands, read logs or restart allocations reaches every job in every namespace that
  the management token reaches. The broker does not look up the namespace of an ID, so the rule and
  its page name none. Most of these can also act in another region than the call names, and then the
  rule names no region either. The page of a single approval says that Nomad does not check the
  namespace of such a call.
- A rule for a call that warden does not know allows whatever that method and path can do with
  any query and body.
- The project and the repository of a rule are what the launcher says. The agent's key can register a
  launch under any of its own launcher policies, so a rule for one repository does not
  prove that the call comes from a checkout of it. The agent cannot name one without a policy.
- A call that names no region counts as one for the region `global`. Nomad takes it for the region of
  the server that it reaches. The two are the same only because the cluster [must use the region
  `global`](proxy-operation.md#nomad-management-exchange), which the broker does not check. In
  a cluster with another region, a page that says `global` can stand for a call in that region.

The review says in red what the first four allow, and nothing refuses the choice. The agent chooses the bytes
that decide the type, so a call that Nomad could read in another way than warden is never matched
to a rule for a known action. That rests on how Nomad 2.1.1 reads a call: check it again before
Nomad is upgraded. A rule stops for review when the address, the credentials, the TLS
settings or the launcher policy change. Pausing or removing it stops its calls that are under way,
which cannot undo what Nomad already received. So does a new key for the agent, which is what the
owner sets when the old one may have been copied: it ends every call that a rule approved for the
old key, in the transaction that replaces the key. A call that the owner approved once, without a
rule, keeps its record, but its launch belongs to the old key, so nothing of it is sent while the
agent has another.

**Calls that such a rule approves do not count against the agent's request limits,** which
protect the owner from being rung: nobody is rung. So a compromised agent can use a rule as fast as
the broker answers, and the owner sees it in Access, History and the audit log only. Three things
bound it:

- One rule approves 100000 calls a UTC day (`WARDEN_LAUNCH_MAX_CALLS_PER_DAY`). This bounds the disk
  and is not a safeguard against misuse. A call that is sent and answered took about 12 KB of the
  database in a test, the audit log and indexes included, so one rule can add about 1.2 GB a day.
  Nothing deletes that. At the limit its calls fail until 00:00 UTC, without a look at the
  target, and warden tries once a day to notify the owner (`launch_call_limit_reached` and
  `launch_call_limit_notified`). The refused calls are not recorded one by one. Several rules have a
  limit each.
- An agent holds at most 40 calls and 12 MiB of the 128 and 16 MiB the broker has room for, so it
  cannot stop those of other agents by itself. Two agents with very large calls can, or four with
  small ones.
- The rule is charged before the secret backend is read, and the charge stays whatever becomes of
  the call. A call that no rule covers takes a place among the agent's requests at that point. To
  find the rule takes at most two lookups by index, for a refused call too, and only the rules of
  the agent that asks are looked at, so an answer tells nothing about those of others.

A call that finds its rule in need of review, or stopped meanwhile, asks the owner and counts
as a request.

**A [rule for the calls of a launcher](launchers.md#always-approving-a-kind-of-call) trusts whoever holds the launcher's
key.** The owner sees the one call that the rule is saved with, and none after that:

- **The session, the project and, except on GitHub, the repository are the app's word.** With a stolen key, someone can
  register a launch for the session and project of any saved rule and use it. So a narrow reach keeps an honest
  launcher's other sessions out, and not a thief of its key. What bounds a thief is what each rule allows, and the
  enrolment. Removing the app ends all of its rules' effect.
- A rule for SSH allows any command and input, one for a service any query, headers and body for one method and path,
  one for signing any commit, one for pushing any content on branches with its prefixes, including the removal of commits
  and what the workflows of the repository do with a push, and one for GitHub every call that needs its permissions.
  The broker keeps a digest of what was sent, which does not say what it was.
- No rule is saved with a call of which the launcher gave a part only by its size and SHA-256. The broker refuses that
  also if the form is forged, and any reach that the review does not offer.
- A rule for one session or one repository rests on the enrolment as it was when the owner saved it. A wider one also
  covers what the operator enrols later, and a permission that is withdrawn and given again.
- **An approver device can save such a rule**, with its signed approval of a call, for the session, the repository or
  the project of that call. So whoever has its key, unlocked, and a way through an approval screen, can make standing
  access out of a call that the device is shown. It cannot save a rule for all sessions, turn on again a rule that was
  paused or needs review, or save one that [shares a call](approver-devices.md#rules-that-share-a-call) with such a
  rule. It can save again a rule that was removed. An end date holds no device back: it can replace a rule that is on
  by the same one without an end date, save a wider one with no end, or save either after the end date has passed.
  The comparison is of calls, not of what they do. Pausing a rule for one session leaves the key free to save a rule
  for another session of the same repository, and a hostile launcher can open one when it likes. Pausing a push rule
  does not keep the key from saving a rule for `contents: write` through the GitHub API, which changes branches too.
  It gets no rule from a call that it cannot show whole. The signature covers the text with the line that says what
  the rule lets through, and the scope, and the broker makes the rule from its own state, not from what the app sends: a change of either refuses the
  decision. The rule and the approval are one commit, and the owner is notified. The rule that would be saved is
  compared with the stopped ones when the scopes are offered and again in that commit, and not the call that waits, as
  the launcher chooses that. Removing the device does not end the rules that it saved.
- The end of the role suspends the rules of an app and does not end them. Removing a passkey ends no rule that it
  saved, as for agents: after a compromise, the owner has to look through the rules.
- Such calls ring nobody and count against the daily limit of the rule, and against the limit on lookups before it. One
  session that calls in a loop can use up the 1,024 lookups of its app in 15 minutes, which stops the other
  sessions of that app and nobody else.

A grant cap bounds one grant. Reapplying can also refresh per-grant daily
budgets. Request rate limits and rule end dates limit repeated issuance.
A standing rule for shell access, signing or sensitive GitHub permissions
can have lasting consequences even when each grant is short. The owner can
choose any cap up to 365 days, or up to the operator's limit on a secret. The
default is 15 minutes and the review page warns above one hour. A stolen grant,
or an SSH certificate that warden cannot recall, then works for that long.

An enabled rule authorizes repeated access for its bound agent key or enrolled device. The
maximum grant duration limits each grant, and the rule's lifetime limits how
long the agent can reapply. An attacker who can authenticate as that agent can keep
asking for matching access until the rule expires, the owner pauses it, the agent gets
another key, or the agent is revoked. A rule that stays enabled indefinitely is a durable
authorization for its scope.

**A rule for an agent with a bearer key is riskier than one for a signing key.** The agent
sends its key with every call, so whoever reads one call, the Keychain or `WARDEN_AGENT_KEY`
has the key itself. From a device of the owner's Tailscale login, the copy then gets everything
that the rules allow, with no prompt on the phone. Before, a copied bearer key could only use live
grants and ask. The owner decides: the review, the rule's card and each version warn in red
that the agent uses a plain token, for as long as that is the agent's key. So does a request for
the next releases of a repository, which saves a rule without a review. A signing key in
hardware avoids this risk. [What to do after a copy](github-app.md#if-a-plain-token-was-copied)
says what outlives the token.

A rule is bound to one key. For a bearer key the rule keeps a fingerprint: a SHA-256, with a
label of its own, of the hash that the broker stores. The key has 256 random bits, so nobody can
find it from the fingerprint, which the API does not accept as a key. Pages and rules hold the
fingerprint and never the stored hash. When a key changes, the database itself stops the agent's
rules for review and their grants end. That includes a move from a bearer key to a signing key.

The owner verifies the exact destination, agent key, effective permissions
and window limits in a one-use passkey ceremony on the approval listener.
The broker verifies the requesting key and destination policy. For GitHub
it checks the App installation, repository names and IDs and permission levels.
The agent's goal and session label supply context for History. Scope changes
detected by the broker can stop a rule and require review. That review reads the
destination again and lists what changed. The passkey covers the old and the new
values, and a destination that changes again before the passkey is refused. A rule
stores a digest of settings such as SSH host keys, not the settings, so the page
cannot show the old ones. It shows the current host key fingerprints, or an API's
header format, allowed methods and path and pinned CA fingerprints, never the
secret. For a release it shows the signing key fingerprint, tagger name and email,
manifest file pattern and namespace and release App ID, and for GitHub access the
App ID and installation ID. The owner has to compare them with the real server, API,
item or App before accepting: someone who can edit the item chooses what the page
shows. For a Nomad secret the page only names the settings that can have changed.
A rule for one release that stopped with the agent's key can be enabled for the new key
without reading GitHub again, and an installation rule without reading its App
again. The page says so. Issuance still compares the exact release facts or the
App, so a rule that no longer matches gives no grant.

The grant, rule version and history entry are recorded together. The broker
refuses the grant if it cannot record the authorization in the audit log.
Pausing or deleting a rule ends its grants using the durable revocation path.
The GitHub bearer token lifetime and the repository's own push and merge rules
still apply. See [the owner controls](github-app.md#automatic-approvals).

## Phone-approved releases

An agent can ask the owner to approve one release: a tag at a commit of a repository. The
broker holds the repository's signing key and a GitHub App, so the agent never holds either.
This section covers the request, the approval and the tag, manifest and publish steps.
The owner can also approve the next releases of a repository ahead. A [rule](#automatic-approvals) then
takes the place of the owner's look at each one: the broker still asks GitHub for the facts below, and
nobody reads them before the grant is given. The grant and its steps are the same.

- **The owner approves what GitHub says, not what the agent says.** The broker asks GitHub for
  the commit, its place on the default branch, the tag and the changelog before the owner is
  asked, and again as the owner decides. The page shows those facts, with the agent's text
  escaped, control characters as escapes and the changelog cut at 16 KiB with a note. The
  commit's title is made to follow the rules for a goal: other spaces become plain ones, and
  what a goal may not hold is left out. A request
  for a tag that exists on another commit or under another
  key is refused before it is made. The default branch's head is read from its own ref
  (`refs/heads/<branch>`) and compared with the commit by commit id. Nothing GitHub said is quoted in an error, a log line or an
  audit entry.
- **Code that was never merged can be released, if the owner approves it.** Up to 0.36.0 the broker
  refused a commit off the default branch, so whatever protects that branch, such as a required
  review, also protected releases. Now the owner alone does. An agent that can push any branch can
  ask to release code nobody reviewed, signed with the release key. In a public repository the commit can
  even come from a stranger's fork, because GitHub answers for a fork's commits under the original
  repository. The page says in red that the code was not merged, the passkey approves that fact with
  the rest, and the grant and a saved rule carry it. A commit that shares no history with the
  default branch counts as not merged: GitHub answers `404` when asked to compare the two, after it
  gave both commits. If GitHub gives any other answer that does not say where the commit is, the
  request is refused. An owner who misses the warning has nothing else behind it but the tag ruleset
  and the repository's own release workflow, which can still refuse such a commit.
- **A tag can have any name git accepts.** The name reaches GitHub's API as separate, encoded path
  segments, links on the page percent-encoded, and file names only through a form of letters,
  digits, `.`, `_`, `+` and `-` that starts with neither a dash nor a dot. Names with hidden or blank
  characters are refused, and the page says when a name has characters outside ASCII, some of which look
  like others. A tag ruleset for `v*` does not cover other names: [give it the patterns you
  use](github-app.md#the-release-app). A name can hold text that a shell runs. warden puts it in no command:
  the message about a tag that GitHub refused leaves it out, and [the owner's
  steps](github-app.md#when-github-refuses-the-tag) read it from the signed object, never from the agent.
  Residual: an agent can still talk an owner into a command of its own, and a workflow that a tag starts
  must [handle the name as data](github-app.md#the-release-app).
- **The grant is bound to the key and the App.** It holds a digest of the facts and the key; a
  step is refused once what the broker reads no longer matches it.
- **The tag is the one that was signed.** The broker builds the tag object, signs it in the `git`
  namespace and computes the id Git will give it, before GitHub is asked. It creates the ref
  only if GitHub made an object with that id; any other answer is refused with no ref, and the
  step stays used. The read-only checks (the tag does not exist, git can hold it beside those that do,
  and a commit approved on the
  default branch is still there) run before the claim, so a refusal there costs the owner nothing. When
  GitHub refuses the ref itself, the signed object stays on GitHub with no name, and the message gives its
  id, so that the owner can [create the ref](github-app.md#when-github-refuses-the-tag). Anyone else who
  may create tags can do that too: it is the tag the owner approved, at the approved commit. The signing
  code is kept apart from commit signing: they share no key and no code but a unit error.
- **Time-bounded and passkey-approved.** The CLI asks for one day by default. The owner can
  edit the duration. Further access after expiry needs a new approval.
- **A step is claimed once.** Each step is claimed in one database statement before it is done,
  and a claim is never given back, so a repeat, a concurrent call or a retry after a failure does
  not do it twice, and a step that fails stays used. The claim also checks that the grant is not
  revoked or ended and covers the step, and the grant is checked again once the step's
  `release_step_started` entry is written, so a revocation while the broker prepares a step
  stops it. If that entry cannot be written, the step stops there and stays used.
- **The steps of a grant run one at a time.** A call for a grant under which another step still
  runs is refused with nothing used, so the end of one step cannot end the grant under another. The
  broker keeps this in memory: after a restart, no step runs.
- **A step has a limited time.** The broker claims a step at most 15 seconds after the call came,
  and calls GitHub for it at most 30 seconds after the claim. The call that publishes takes at most
  12 of them, so that the reads after it, described below, still fit. A step it cannot claim in time is
  refused with nothing used. One that runs out of time after the claim ends as one that GitHub did
  not confirm, except a publish that was not sent yet: it ends as `release_step_failed`, which says
  that GitHub was not changed. So the answer reaches a client that waits as long as
  [the protocol](agent-protocol.md#release-grants-kindrelease) says, and a client that gave up
  early does not have a step start behind its back.
- **Every claimed step has an outcome in the log.** It is `release_tag_created`,
  `release_manifest_signed`, `release_published`, `release_published_changed`,
  `release_publish_unconfirmed`, or `release_step_failed` with the reason, for a step that was not
  done, was done in part or whose result could not be recorded. None of them is throttled.
  `release_refused` is not an outcome: it is a call that did not claim the step, such as a repeat,
  and beyond 30 a minute per agent such calls are only counted. (Up to 0.27.0 it was also the entry
  of a claimed step that failed.)
- **An internal error of the broker does not lose the outcome.** Each step runs on a task of its own,
  watched from another. If that task dies after the claim, the broker records
  `release_publish_unconfirmed` for a publish, which tells the owner, and `release_step_failed` for a
  tag or a manifest. A release already recorded as published gets `release_published_changed` instead,
  as it was not compared with what was checked. The agent is told that the step may have taken effect
  and not to call again.
- **A stop of the broker during a step leaves its start.** The claim and the
  `release_step_started` entry are written before GitHub is changed. A `release_step_started`
  entry with none of the outcomes above after it, for the same grant and step, means that the broker
  stopped before it recorded the outcome, that neither its database nor its log took the outcome, or
  that the outcome still waits in the database for a log that does not take it. `warden-server
  doctor` fails while entries wait there. A clean stop waits for a
  running step, but for 10 s at most, and a step can take 45 s. The restarted broker refuses a
  repeat of the step and says that it may not have finished. The release on GitHub shows what was
  done.
- **A publish that was cut is reported at the next start.** The database keeps whether each claimed
  publish has its outcome, and whether the owner is still to be told of it. When the broker starts,
  and nothing left in the start can fail, it takes the publishes without an outcome, whatever became
  of their grant. It records `release_publish_unconfirmed`, or `release_published_changed` for a
  release that was recorded as published and not yet compared, and tells the owner. The broker does not read the release from GitHub again: the owner is told to check
  it. A claimed tag or manifest step that was cut leaves only its start, as above: neither makes
  anything public. Residual: a crash after the broker learned how the publish went and before the
  database has it makes the next start record a more alarming outcome than the true one, such as "could
  not be compared" for a release that was as checked. If what is stored of the grant cannot be read,
  the broker records an `error` entry for the cut publish, which names the grant, and tells the owner
  to check the release of that grant.
- **The notice about a release is kept until a channel takes it.** This is the notice of
  `release_publish_unconfirmed` and `release_published_changed`, after a publish or at a start. The
  database keeps it with the outcome, so a stop just after it was sent repeats it rather than losing
  it. One that no channel took, as when the network is not up yet after a power loss, is sent again
  at the next start and an hour after the last try, for as long as it takes, without a second
  outcome. Each is sent on its own, so one that is slow or fails holds back no other. While the
  server's clock is unusable there is no hourly retry: a running server tries each once at most, and
  again as soon as the clock is repaired. A start tries each whatever the clock says. Only the first
  failure gets an `error` entry; the later ones are in the server's log. What is kept is used only if
  it names the grant it is kept for, a reason the broker knows, and the repository and tag that the
  grant was approved for. Otherwise the owner gets a notice that names the grant, says whether the
  broker cannot read what it kept or finds another release in it than in the grant, and repeats
  nothing else. Residual: an outcome that the database could not store gets one try, and the next
  start reports that publish as one that was cut.
- **The audit log cannot hold back the outcome of a step.** The start is written before GitHub is
  changed, whatever that takes, and a publish whose time is over by then is not sent. Afterwards the
  outcome of every step is stored in the database, and the log then gets 2 s to take it: the
  comparison, the owner's notice and the answer go on, and the entry waits for a log that takes it.
  A step whose entry waits like that ended as done, and the agent is told so: nothing is lost, and
  the grants page warns the owner while an entry waits. Only if the database cannot store the entry
  does it go straight to the log, also for 2 s at most. If neither takes it, the agent is told that
  the step was done and not recorded.
- **The approve-finish re-check calls GitHub before the passkey assertion.** It mints a release
  App token and reads the commit and the tag. Only someone holding the approval token who has
  started a ceremony reaches it. It is not rate-limited. Accepted: the approval token is the
  owner's, and what it costs is calls on the owner's App.
- **The broker signs only a manifest that passes fixed rules.** The agent builds the manifest and
  the broker signs what it sent, so the rules are the guard: the grant's file name, lines of a
  lowercase SHA-256 digest and a name, plain file names that carry the approved version as a
  component or image references tagged with it, no duplicates, 64 KiB at most. So a manifest
  signed for a full version such as `1.2.3` cannot list another version's files. A short or plain one
  does not hold that well: `1`, for the tag `v1`, is also a component of `warden-9.9.9-1.x86_64.rpm`, and
  `nightly` names no version at all, so such a manifest can list the files of any night. Its own file name
  and the owner's approval are then all that tie it to the release. The signed bytes name neither the
  tag nor the repository, and that format is what existing verifiers check, so the binding is
  through the names only: a name carrying `1.2.3` is also accepted when it continues with a
  pre-release suffix (`-rc.1`), which the name rule cannot tell from a platform or package
  release suffix (`-1.x86_64`), and the repository is told apart only by its release key.
  Two tags can also have the same version in file names, such as `v1.2.3` and `1.2.3`, or `cli/v1.2.0` and
  `cli-v1.2.0`: the names then do not tell their manifests apart, and each needs its own approval.
  Verifiers fetch the manifest from the release they want. The signature is in the namespace the owner's item
  names, which tag signatures (`git`) and commit signatures never share. The broker cannot know
  whether a digest is the digest of the right artifact: the owner approved the release, and the
  verifier trusts the key, so the digests are the agent's claim, as with any build the agent runs.
  Error messages name the rule and never quote the manifest. It does not check build
  attestations: what catches a manifest of someone else's archives is the attestation check that
  [Verifying a release](verifying-releases.md) describes, and the same check in the Homebrew tap,
  which is to be in place before the first release signed through warden.
- **Publish needs the signed tag in place.** GitHub lets a draft exist for a tag that does not,
  and publishing it makes GitHub create an unsigned lightweight tag at whatever commit the draft
  names. So before the claim the broker requires the tag step to have been done (when the grant has
  one) and reads the tag from GitHub: it must be an annotated tag on the approved commit whose
  signature verifies with the release key. Anything else refuses the call.
- **Publish releases what the broker attached.** When the grant has a manifest step, the broker
  publishes only if the draft still holds the manifest and its signature with the digests it
  recorded when it uploaded them, so a file replaced after signing (by anyone with write access to
  the draft) is not published under the owner's approval. GitHub's digest is compared as reported;
  if it reports none the call is refused. These checks, and that the release is a draft, run
  before the claim. The files other than those two are not checked: the manifest lists them, and
  the digests in it are the agent's claim, as above.
- **Residual: a write between the checks and the publish.** GitHub has no conditional publish, so
  anyone with write access to the draft, the agent's routine token included, can replace one of
  the two files, or delete the tag, after the checks and before the publish (GitHub then creates
  an unsigned lightweight tag). The broker cannot prevent this. It narrows it to detection: it
  sets the release's tag name to the approved tag in the publish itself. It does not name the
  approved commit there: GitHub refuses a target whose workflow files differ from the default
  branch's to an App without the `workflows` permission, which the release App must not have. It then compares the release's tag name, the two files the release was
  published with, as GitHub lists them, and the tag object, with what it checked. When they differ it records
  `release_published_changed`, tells the owner and refuses the call, though the release stays
  published. Such a release fails verification rather than passing it, so the cost is a burned
  version, as for the early publish below.
- **A publish without a usable answer is looked up.** GitHub can publish the release and the answer
  still be lost, cut or unreadable. After any such error the broker reads the release again by its
  id, up to 5 times over 15 seconds, longer than GitHub works on one request. If it is public, the
  broker records it, compares it and tells the owner of a difference, as above. If GitHub refused
  the publish (`401`, `403`, `422` or `429`) and the release is a draft, or the last read still shows
  a draft, the call says that it was not published. If the broker cannot tell, or the step's time is over, it records `release_publish_unconfirmed`, tells the owner and has the agent
  not call again. Residual: a publish that GitHub completes after the last read is not noticed.
- **Step calls refused before the claim are not rate-limited.** Each one mints a release App
  token and makes a few GitHub reads before it is refused (a tag that exists, a commit that
  moved, no draft, a swapped file). Only an agent holding an active release grant reaches them, so they cost
  calls on the owner's App and nothing else. Accepted, as for the approve-finish re-check.
- **The broker holds the release App's token and never hands it out.** It creates the tag,
  attaches the manifest and publishes the draft itself, so an agent that cannot hold the token
  cannot create a second tag with it. The token is narrowed to the one repository, with
  `contents` write and `metadata` read only. The agent names only the repository and the tag;
  the broker finds the agent's active grant for them, and a call that matches none is refused.
  The tag ruleset should list this App as its only bypass actor (see
  [the release App](github-app.md#the-release-app)). The server does not check the ruleset.
  `warden-server doctor --check-github` does, when the operator runs it, except for the bypass
  list, which GitHub does not show to the App.
  A release App with the App id or the private key of an agents' App is refused, and so are
  releases while the id or key of an agents' App item cannot be read to compare. This stops
  releases only: agents' tokens are still issued from the agents' App, so where it is on the
  ruleset's bypass list the owner must take it off. Items that name one App by its numeric id
  and by its client id, with two of its keys, are not detected.
- **Accepted: the agent's routine token can publish a draft early.** The broker's publish step
  refuses until the manifest it signed is on the draft, but that guards the broker's step only.
  The agent's [GitHub token](#github-tokens) has `contents` write, so the agent can publish or
  edit a draft release itself, and so lose that version's manifest: GitHub releases are
  immutable, so a published release can never gain one. This costs a version, not the integrity
  of a release, because the Homebrew tap refuses a release without a valid manifest and release
  integrity rests on the signed manifest, not on who can press publish. Decided by the owner
  on 2026-11-10 and accepted.
- **Residual risk until agents run as a separate user (#186): open.** Agents run as the owner
  and can read the owner's `gh` token, which has administrator rights on the repositories. With
  it an agent can edit the tag ruleset, or create a tag through the administrator role,
  without a phone approval. What holds against that: the release key lives only in the broker,
  and the key that signed releases before warden did is off `docs/release-signers` and the tap's
  copy since 2026-12-23. No signature that today's lists trust can be made without an approval, and
  a tag or release made through the administrator role fails verification against them. The risk is
  recorded in the
  [security assessment](security-assessment.md#ranked-risks).
- **Reruns.** For releases after 0.27.0, warden's own release workflow never moves a version's
  image tag once it is set, so a rerun cannot leave a signed manifest on the draft that names
  another image. A rerun that
  replaces the draft's files removes the manifest from the draft, and the grant
  has used its manifest step. The agent asks for a new release grant for the same tag and
  commit, which covers the steps left. Approving it ends the earlier grant for the same agent,
  repository and tag in the same transaction, and writes a `grant_revoked` entry for each, so a
  release never has two active grants. The entries come first: if the grants to end are no
  longer the recorded ones when the transaction runs, the approval is refused and changes
  nothing. Nothing weakens the one-claim rule to avoid this.

## What an agent can learn about what warden covers

`warden list` and `warden prime` ask the broker two questions: `GET /v1/offers`, what this
agent may ask for, and `GET /v1/offers/repository/{owner}/{name}`, what warden offers for
one repository. Both take an enrolled agent's key like every agent call, under the same body
limit and Funnel refusal. Neither asks the owner anything or gives any access.

What it exposes, and why that is accepted:

- **Any agent key gets the names and, by default, the destinations of what warden covers**:
  for each SSH target its name, users, mode, host and port (a relay target's
  too, although the agent never connects there); for each API secret its name, origin,
  methods and path prefix; whether a GitHub App is configured; whether commit signing and
  releases are available; and the shared maximum duration. An agent on the owner's host can
  already see the network and its own SSH configuration, so hiding addresses by default
  protects little, and the listing grants nothing. A copied agent key gets
  the same list ([risk 9](security-assessment.md#ranked-risks)).
- **Any agent key also gets, for each [Tailscale target](1password-items.md#tailscale-target), the
  tailnet's name and every scope and tag of its parent identity**, with the time warden read them. They
  say what kinds of calls are worth asking for, and the tags can hint at how the tailnet is divided. They
  give no access: each call still needs an approval, and Tailscale enforces the scopes.
- **Nothing secret is in it.** The listing types have no field for a host key, a relay
  credential, a secret value or a private key, so none can reach the response by accident.
  Commit signing is answered from whether a key is configured, without reading it. Releases
  are answered from item summaries, so the list names no repository and reads no release key.
- **The owner decides which SSH targets and API secrets are listed, item by item**, with the `list` field
  ([1Password items](1password-items.md), [local backend](local-backend.md)): `name` leaves
  out the host and port or origin, `hidden` leaves the item out. Without the field an item is
  listed in full. A 1Password item with any other value, or that fails validation, is left
  out of the list: one bad item must not take the broker down, and its `list` value cannot be
  trusted. The local backend refuses such a file, like any other bad setting.
  A Tailscale target has no such field: a valid one is always listed, in full.
- **`hidden` hides the listing, not the item's existence.** The broker already answers
  `unknown target` or `unknown API secret` to a request for a name that does not exist, so an
  agent can test a guess, one call at a time. `list` decides listing only, never access: an
  agent that knows a hidden item's name can still ask for it, and the owner still decides.
- **The repository question answers one guess at a time and never enumerates.** The agent
  names a repository and the broker says whether the agent App's installation covers it,
  whether commit signing is available, and whether a release signing key names it with a
  release App configured for its owner. When a signing key matches, the broker reads
  and validates all release App keys, and reads every agents' App key to compare with them,
  without minting a release token. The server never asks GitHub for the installation's list of
  repositories, and no route lists the repositories warden covers. Only the operator's
  `warden-server doctor --check-github` asks for that list, and prints up to ten names on the
  broker's host. The answer is the same for every agent.
- **Neither route is audited.** They decide no access, create no request and notify no one,
  and the audit log records decisions and grants. The server log records each call with the
  agent's name, and the repository for the second. An agent that calls them often leaves only
  those lines.

What it costs:

- **An uncached repository question reads keys with no grant.** To answer, the broker reads
  the agent App's private key, signs a JWT and mints an installation token at GitHub, which it
  drops unused, and reads the release signing items, keys included, as a release step does.
  None of it leaves the broker. Answers are kept in memory for 5 minutes per repository name, ignoring case,
  up to 256 of them; an answer the broker could not tell is not kept.
- **An offers listing that is not kept reads every target and API secret item.** On 1Password,
  `GET /v1/offers` lists the vault's items once and reads the body of each target and API
  secret item, its secret value or relay credential included, which the broker drops unused.
  The answer is the same for every agent, so the broker keeps it in memory: for a minute from
  the start of the read, or until 5 seconds after its end if that is later, and only for those
  5 seconds when a part or all of it could not be read.
  Calls at the same time share one read, and an agent that hangs up does not cause another. So
  however many agents ask, and however often, about one read a minute reaches Connect, or one
  every 5 seconds while something cannot be read. No call is refused for asking too often.
  While the server's clock is unusable nothing is kept, and each call reads, one at a time.
- **An item the owner hides or removes can stay listed for up to a minute.** Only the listing
  is kept: each request, approval and use reads the policy itself, so a removed item stops
  working at once. The kept answer holds what the listing shows and no secret. How long an
  answer takes can tell an agent that some agent listed the offers within the last minute.
- **Each agent may ask 60 uncached repository questions an hour.** Each one spends the agent
  App's rate limit at GitHub, which every agent shares, so past the limit the broker answers
  `429` before it reads a key or calls GitHub. Kept answers cost nothing. The limit is apart from
  the 60 tokens an hour per agent, so questions never use up an agent's tokens. It is counted in
  memory, so a restart of the broker resets it, and a fixed hour lets an agent ask up to twice
  the limit around the end of one. The question is still not audited; the server log shows who
  asked and who was refused.
- **The shared cache can show that someone asked.** It is shared by every agent, so a quick
  answer can tell an agent that some agent asked about that repository in the last 5
  minutes. The impact is low: the answer is the same for every agent, and the timing says
  neither which agent asked nor why.

## The agent hook

`warden hook check` looks at a shell command an agent is about to run and answers, by the
`[hook]` settings, when it goes around warden: a use of SSH or an API that warden covers,
the owner's SSH key, a secret store, a token warden holds, or the owner's GitHub login
([Agent hooks](agent-usage.md#agent-hooks)). `warden hook session-start` starts each session
with what warden offers. The Claude Code plugin, which `warden setup claude` installs, wires
both to Claude Code's hooks.

**It catches honest mistakes, and it is not a security boundary.** An agent that means to
go around it can:

- **Change what it checks.** The hook runs as the agent's own OS user, which can edit the
  CLI's `config.toml` and set every case to `off`, rewrite or delete the offers cache,
  point a checkout's git configuration at another helper, or uninstall the plugin.
- **Hide the command.** The check reads the command's text. A command built at run time,
  encoded, or run through a script file the agent wrote, passes unseen.
- **Use another tool.** The hook sees only the Bash tool. Reading a file such as
  `~/.netrc`, fetching a page or calling an MCP server goes past it.

The broker's own checks enforce owner approval and the scope of each grant.

What it must not do, and how it is kept from it:

- **Leak a command.** Commands carry tokens. Its messages name only the host, origin or
  tool a case is about, never the rest of the command, and it logs nothing.
- **Slow every command or fail the session.** It makes no network call, reads only small
  local files, a bounded number of them, and exits 0 whatever happens. A missing `warden`, or one from 0.9.0 to 0.15.0 that
  does not know `hook`, makes the hook command fail, which Claude Code shows as a hook error
  without stopping the session or the tool call. A `warden` older than 0.9.0 exits 2, which
  Claude Code reads as a block, so it refuses every Bash call until it is upgraded.
- **Refuse warden's own access.** An SSH config that uses a grant's agent passes when the
  socket is in the directory the CLI uses now, or is exactly one that the record of a grant
  still valid names, such as a grant made before an upgrade. Records are read only from a
  directory that belongs to the user and that no other user can write to.
- **Teach a way around a denial.** Every answer points to `warden request` with an honest
  goal, or to the owner.

**The plugin comes from this repository on GitHub.** `warden setup claude` pins the
marketplace to the release tag of the installed CLI's version, so the hooks are those of
that release, and release tags cannot be replaced. It leaves a plugin that follows a local
folder as it is, unless given `--github`. An upgrade removes the old plugin before it
installs the new one: if it fails in between, new sessions have no hooks until it is run
again, and its error says so. Claude Code does not check the tag's
signature, so a compromised repository or GitHub account could change what the hooks run
for a release made after it, as it could change the CLI itself
([risk 12](security-assessment.md#ranked-risks)). The plugin's hooks run only `warden`
commands.

**It can also come from Homebrew's package**
([how](agent-usage.md#the-plugin-from-homebrew)). Then it is in the CLI's archive, under the
same checksum, attestation and signed manifest. If that folder goes missing, new sessions
have no hooks, and open ones may run commands unchecked: the hooks fail open, as they do when
`warden` is missing. A plugin loaded from a checkout is as trustworthy as whoever can write
there: an agent confined to that checkout could change the hooks that run outside it.

## The local secret backend

`WARDEN_SECRET_BACKEND=local` reads targets, API secrets and the SSH CA key from
files on warden's host ([guide](local-backend.md)). It exists for setups without
1Password, and **1Password stays the recommended backend**. The rest of this page
describes 1Password; this section says what changes.

What is lost, and cannot be regained by any setting:

- **The vault's separation from the host. A compromised host gets the secrets.**
  With 1Password, the secrets rest elsewhere, and a compromise of the host reaches
  them through a token that can be revoked. With local files, they rest on the host:
  an attacker with root, or with warden's user, reads every credential warden holds,
  all at once, whether or not any agent ever asked for it. The only recovery is to
  rotate each one on its service.
- **Backups and disks hold the secrets**, unless they are encrypted some other way.
- **There is no read-only token boundary.** warden's Connect token cannot change the
  policy; nothing comparable stands in front of the policy file. Owning it by root
  and mounting it and the secrets read-only stops a compromised warden *process*
  from changing what it hands out or where secrets go, but not a compromised host,
  and warden cannot verify that it was done beyond the file's owner and mode.
- **No record of edits.** 1Password keeps item history and usage reports. warden
  audits its own refusals, not who changed a file. While the files are unusable, every
  read is refused, so beyond 10 `error` entries a minute the refusals are counted in
  `local_backend_errors_held`, written once a minute, and callers cannot fill the log.
  A count still held when the server stops is written at shutdown; one lost to a crash
  costs at most the last minute or two of counts.
- **Policy and secret are two reads.** With 1Password both come from one read of one
  item. Here, a change touching both files is two steps, and a call can fall between
  them: an old credential could go to a new destination. Writing a new secret under
  a new file name, then replacing the policy atomically, avoids it
  ([how](local-backend.md#rotating-a-secret)).
- **A file can be read while it is being written.** A 1Password item is read whole.
  A policy file ends with `[end_of_policy]` and a SHA-256 of the bytes before the
  digest line, checked on the bytes read, so a read cut short or mixing two versions
  is refused and audited, and can never yield a wider policy. That fails closed for as
  long as the file stays so: replacing it by a rename
  ([`warden-server seal-policy`](local-backend.md#editing-the-file)) avoids the
  refusals. The digest is an integrity check against accidents, with no key: **anyone
  who can write the file can seal it**. Sealing a mix would make it valid, so the
  command will not seal a file in place whose digest does not match until a person
  has been shown what it allows and passes `--accept-unverified`. That guards against
  a mistake and is no boundary: deleting the digest line, or copying the file and
  sealing with `--from`, skips it. Sealing is a person's decision, and the digest
  detects torn writes, not tampering. The file's owner and mode are what stand against an
  attacker. A secret file has no digest: one cut short is sent as what it is, to the
  destination its entry allows.
- **Single-file mounts go stale, so they are refused.** A file mounted alone stays on
  the old inode after a rename on the host, which would ignore a revocation. Moving
  the old file aside first leaves it with one name, so nothing about the file shows
  it. warden therefore refuses, at every read, a policy or secret file that is the
  root of a mount, as the kernel reports through `statx` (Linux 5.8 or later; where
  the kernel or a sandbox cannot say, every file is refused and the backend does not
  work). A file with no name left, or a second name, is refused
  as well. What this does not see is a mount of the directory that is itself out of
  date, or a copy made at start, as below.
- **Secrets from systemd credentials are copied at start**, so rotating or removing
  one takes a restart. Removing the entry from the policy still applies at once.

What holds, because the same code runs:

- **Validation is as strict as for 1Password items**, through the same validators,
  and stricter in places: an optional setting set blank is refused, where a 1Password
  field takes its default. At startup the whole policy and every secret it names are
  checked, and the server refuses to start on any problem, which 1Password items are
  not.
- **Fresh reads.** Nothing access depends on is cached: a policy edit, a removed entry or
  a removed secret applies at the next request. Only what `warden list` shows can be up to
  a minute old. Destination digests work as before, so an edit
  invalidates a grant it no longer matches, but does not stop a proxied call already
  in flight. A certificate already issued behaves as described above.
- **Fail closed, and audited.** A file that is invalid, unreadable, ambiguous or too
  open refuses the request and writes an `error` event to the audit log, without
  quoting any value. If the audit log cannot be written, the request is still refused.
- **No following of links, no gap between check and use.** Each read walks from `/`
  with `O_NOFOLLOW`, one component at a time, and checks owner and mode on what it
  opened. A secret must be a private regular file with one name, in a private
  directory, so a file reachable under wider permissions is refused. An entry names
  only a file in the secrets directory, so a policy edit cannot point a credential at
  another file on the host. Permissions are the file system's: anyone who passes them
  (root, warden's user) reads the secret. ACLs are not examined; if the file system
  has them, keep them off this directory. A read of a file that a process with those
  rights is changing at that moment may see part of it, which fails validation or is
  sent as is, so write secrets by creating a new file.
- **Secrets stay in wiped memory** and out of logs, errors, the audit log and doctor's
  output, as far as for 1Password. The same limits apply: a password passed to the SSH
  library is a copy warden cannot wipe, and the kernel's page cache and the host's swap
  are outside warden's control. Systemd credentials do not swap.

warden does not generate the SSH CA key with this backend. It would need write access
to the directory holding the secrets, and a volume that failed to mount would silently
yield a new CA. `ssh-keygen` does it in one command.

## warden's files on disk

The broker writes no file. It only reads those that the operator gives it, such as [secrets in
files](configuration.md#secrets-in-files), [the relay's host
key](configuration.md#the-relays-host-key), the files for the connection to PostgreSQL and those of
[the local backend](#the-local-secret-backend), which has stricter rules of its own.

It refuses to start with a secret file or a relay key that other users can access. The relay's key
must also belong to root or to warden's user, and its group must not be able to write it: whoever
replaces it can pose as the relay. It may be reached through a symbolic link, as Kubernetes mounts
secrets. The checks are of the file that is opened. The links and directories on the way to it are
not checked.

This does not cover:

- **Anyone with warden's uid or with root.** That includes root on the host, and any
  other container running as uid 65532 with the same files mounted. The default user
  of many distroless images has that uid, so do not share the files.
- **Encryption.** The files are in clear on disk. Protecting a stolen disk or backup
  is the host's job.
- **Copies.** A backup is as private as where it is put and how it is made.
- **Changes while warden runs.** A secret file and the relay's key are read once, at start. warden
  does not notice that one was loosened afterwards. `warden-server doctor` reports it, and the next
  start is refused.
- **A file system that misreports modes or owners.** warden relies on the mode and
  owner the file system reports. A network or shared file system that reports one and
  enforces another is outside what warden can see.

## Deployment assumptions

warden's guarantees depend on its environment being set up as follows.

- **Publishing through Tailscale.** One of the two Docker deployments below or,
  with less isolation, the systemd service after them.
  In every case, only Tailscale Serve (or a reverse proxy that Serve targets)
  may reach the listeners: anything that can reach a listener directly can
  forge `Tailscale-User-Login`. (Signed agent requests do not rely on the
  header, but the approval UI and bearer-key agents do.)
- **Tailscale Services (recommended).** The host, which must carry a tag
  identity, publishes the approval UI and the agent API as separate Services
  (`tailscale serve --service=svc:<name>`); each has its own MagicDNS name,
  so the relying party is the approval Service's name and is not shared.
  The listeners are bound to warden's address on a network that holds
  warden alone (and its reverse proxy, if any), never to `0.0.0.0`, and no
  port is published. Unlike the sidecar, every process on the host and
  every container with host networking can connect to the listeners and
  forge the header, so the whole host is inside the trust boundary: it runs
  nothing untrusted and no host-network container, and local access to the
  listeners can be limited to tailscaled (see
  [deployment.md](deployment.md#who-can-reach-the-listeners)). The Docker
  Engine is 28 or later, which stops other LAN machines from routing to
  unpublished container ports. Network access is a grant
  with `dst: svc:<name>`; an application capability reaches warden (or a
  gateway in front of it) only when its grant targets the host (`tag:` or IP
  alias), because `app` capabilities on a `svc:` destination are not
  forwarded. Serve strips a client-supplied `Tailscale-App-Capabilities`. A
  device without a grant cannot resolve a Service name, so the agent's
  machine cannot see the approval Service. Publishing the SSH relay as a
  Service has not been tested.
- **Tailscale sidecar (alternative).** warden runs in the network namespace
  of a dedicated Tailscale node (`--network container:<sidecar>`) with both
  listeners on loopback (the defaults), and the node exposes the API and
  approval UI through Tailscale Serve and, for relay targets, the SSH relay
  port as a Serve TCP forward (granted to the agent machines only). No other
  container can reach warden. Binding a listener to `0.0.0.0` or running
  warden on a shared bridge network breaks this. The WebAuthn relying party
  is the node's name, so it is not shared with other services. Nothing is
  published on the LAN.
- **systemd service (no container for warden; not the recommended setup, and
    not yet tested on a clean host).** warden runs on the host under a dedicated
    user, with the sandbox of `deploy/systemd/warden.service`, and the host's
    Tailscale Services publish its listeners from loopback. As in the Services
    layout, every process on the host can connect to the listeners and forge the
    header, so the whole host is inside the trust boundary. Further:
    - Other machines cannot reach loopback as long as `route_localnet` stays 0
        on every interface; this replaces the Docker Engine 28 requirement. A local
        process can also bind a listener's port while warden is stopped, and receive
        what Serve forwards; in a container, it cannot bind warden's address.
    - warden shares the host's filesystem (read-only) and network stack. Code
        running in warden can read world-readable files on the host and connect to
        other services on its loopback, which the image and its network do not
        allow. `NoExecPaths` limits the programs it can start, and it can open no
        Unix socket.
    - The Connect token is readable by root and the `warden` user, not by the
        `docker` group, and is not in the process environment
        (`LoadCredential`).
    - Egress is limited by address but not by port (`IPAddressAllow`), and only
        if the kernel supports the filter; the service starts without it otherwise.
        The filter also covers tailnet addresses.
    - Releases after v0.9.0 attach an attested, signed static binary for the operator
        to verify, in place of the image's digest. It links musl where the image's links
        glibc. An operator who builds from a release tag instead has no attestation, and
        trusts that build.
    - 1Password publishes Connect only as a container, so it still runs in one, on
        this host or another. Either way it cannot reach this host's loopback.
        Connect on another host must be reached over the tailnet or TLS.
    - SSH relay targets are not supported.

    [deployment-systemd.md](deployment-systemd.md) compares each guarantee.
- **The CLI's `.deb` and `.rpm` are checked like its archives.** From v0.10.0 a release
  attaches them, holding the same binary as the CLI's archive, attested and listed in
  the signed manifest. They are not signed with a package key and come from no
  repository, so the package manager checks nothing about where they came from: the
  [release checks](verifying-releases.md) are what cover them, and nothing updates them.
  They are made and checked in one job, which
  [Verifying a release](verifying-releases.md#not-covered-yet) lists as not covered yet.
- **The Homebrew tap decides what `brew upgrade` installs.** The formula in
  [caldrin-dev/homebrew-tap](https://github.com/caldrin-dev/homebrew-tap) pins the CLI's
  release archives by SHA-256, and Homebrew refuses any other download. Whoever can
  change that formula chooses the binary. Once a release is published, a workflow in
  the tap opens a bump pull request with auto-merge on, using a token that can write
  to the tap only and that only the tap's `main` can use. warden holds no secret of
  the tap's. The maintainer's agent starts that workflow right after publishing, with
  an `actions:write` token from warden on a grant it asks for at release time;
  otherwise its hourly schedule does, which GitHub can delay by hours. Starting it
  gives no way to change the formula: the workflow runs only from `main`, whatever
  ref is named, and only `main` can reach the token's environment. Whoever holds such
  a token can also cancel, rerun or disable the tap's workflows and delete their
  runs, logs and artifacts. That can delay or block a bump, but not change what one
  installs, since the required checks still decide what merges. Publishing the release is the maintainer's
  decision; the bump needs no other. The tap's required checks refuse a formula whose
  checksums are not in the release's signed manifest, checked with `main`'s script
  and the tap's own copy of the release keys, or that goes back to an older release.
  Those checks run the scripts and keys of the commit the change is based on, never
  the change's own. Any change but a formula bump, including a second formula file,
  merges only if the maintainer signed each of its commits, which the token's commits
  through the API cannot be. So whoever steals the token can open pull requests but
  can merge only a bump to a release the maintainer signed. The token cannot change
  the tap's workflows. A compromised maintainer account, or the maintainer's commit key, can
  change the tap, as it can a release.
- **Operator commands run as the broker's user, with its secrets.**
  `warden-server doctor` reads the vault with the Connect token, loads the keys and
  every SSH target and API secret item, relay credentials and secret values
  included, drops them, and prints no secret; with `--send-test-notification` it sends a
  fixed text that holds no request data and no approval link. With `--check-github` it signs
  in to GitHub as each App and mints installation tokens that only read, which it never prints
  and revokes after use, also when its time for GitHub is up. One that GitHub does not show to be
  as asked is revoked unused. If the run is killed or GitHub does not answer, such a token can stay
  valid for up to an hour, in no one's hands. `warden-server agent
  add` prints a bearer key once, alone on stdout, and sends the instructions for
  the agent's machine to stderr, so that a pipe takes the key and a log of the
  instructions does not. Shell history, terminal scrollback and logs on that host
  are the operator's to protect.
- **Phone-only approval port.** The tailnet policy grants the approval UI port
  to the owner's phone only, never to a machine an agent runs on. An
  agent that is prompt-injected must not be able to put an approval prompt in
  front of the owner on the machine it controls. warden checks only that the
  caller is the owner; this separation is enforced by the tailnet policy, and
  the policy should have tests that assert it.
- **Connect read-only and isolated.** The Connect server serves only the
  `Warden` vault, which holds only warden's items, and the token is
  read-only. Connect runs on a network of its own that warden joins, so
  warden can reach Connect but Connect cannot reach warden's listeners (a
  compromised Connect could otherwise forge `Tailscale-User-Login`). Its
  egress is limited to the account's 1Password servers.
- **Hardened container.** Run as the image's non-root user, with all
  capabilities dropped, a read-only root filesystem and no data volume. No port is
  published. Egress is limited to what warden needs: Connect, the notifiers, the origins of the
  API secrets (proxy mode) and the addresses of the relay targets (relay
  mode). The image is pinned by a digest whose build attestation was
  verified. Build attestations do not protect against a compromise of GitHub
  or of an account that can change the repository, because those can produce
  a new one. From the release after v0.8.1 a manifest signed off GitHub covers
  that case ([Verifying a release](verifying-releases.md)), if the operator
  kept a copy of the maintainer's public key from before the compromise. The systemd service has its own equivalents, listed above.
- **Targets trust the CA, per target.** Each target host must trust the SSH
  CA only for its own target name. With OpenSSH: `TrustedUserCAKeys
  /etc/ssh/warden_ca.pub` and `AuthorizedPrincipalsFile
  /etc/ssh/auth_principals/%u`, the file holding one line
  `warden:<target>:<user>` per allowed user. A host that only reads
  `authorized_keys` (for example the Home Assistant SSH add-on) uses
  `cert-authority,principals="warden:<target>:<user>" ssh-ed25519 AAAA…`.
  The property "an approval is valid only on the approved target" depends on
  this configuration: a host that accepted any principal from the CA, or
  listed another target's principal, would accept certificates approved for
  other targets. A target that cannot be set up this way is outside this
  release.
- **Backups.** PostgreSQL holds the broker's whole state, the audience and the audit log.
  Losing the database loses the history, requests, grants, enrolled passkeys and agents.
  Passkeys and agents are enrolled again, and key-signed agents log in again, because the new
  database has a new audience. Migrations are one-way, so PostgreSQL is backed up (with warden
  stopped) before every upgrade. The relay's host key is in the operator's secret store.
- **One primary.** After a failover, the old primary is stopped or cut off before a broker
  uses the new one ([how to make sure](deployment.md#after-a-database-failover)).
- **A copy of the audit log elsewhere.** The audit log is a hash chain; `warden-server audit verify` detects an edited,
  reordered or removed entry, but whoever can rewrite its tables, such as an
  administrator of the database, can rewrite the chain and the last entry recorded. Only
  a backup or an export shows that, so keep them somewhere the server and the database's
  administrators cannot modify.
