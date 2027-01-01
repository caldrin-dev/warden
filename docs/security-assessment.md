# Security assessment

**2027-01-01, release 0.49.0.** `warden launch` runs the stock AWS CLI,
which gets a placeholder and no AWS key. A profile names the target, so a
wrong profile asks for another enrolled role, which the approval page shows.
Whoever can write to the AWS CLI's folder controls what the tool asks for,
not what is approved.

S3 calls are told apart by their query and headers, and a call that is not
exactly one known operation is refused. An upload is shown in red because it
can also set who may read the object. The approval page shows the headers
that decide most about an upload or a copy, such as its source and who may
read the object, each on its own.

Asking ahead saves a rule for every call of one operation in one region,
whatever the calls send. A rule for an operation that the catalog lacks
allows all that the role may do with it. Checking what can be asked for now
reads the target's policy in the secret backend, with no limit on checks.
No risk ratings changed.

**2027-01-01, adding an AWS target to a pinned catalog.** `stage-catalog --extend` now adds an AWS target while approvals stay
in force. Before, the first one needed `--replace`, and so the end of every grant and rule. Reviewed: that a target with a field for
native controllers is refused, as what a controller may do can name a target before it is there, and that warden refuses a
controller's operation on a target without `service`; that no call, rule or permission asked for ahead can be approved for a
target that the catalog lacks, and that a rule is bound to the item, the issuer's URL, the role, the regions and `whole_role`;
that the catalog has an issuer or gets it in the same document, and never gets one that brings an older target to life; and that the preview names
the account, the role, the regions and the operations that get the whole role. The operator could already make this
change with `--replace`, and a new target still gives nobody access, so no rating changes. See [the threat
model](threat-model.md#adding-to-the-catalog).

**2026-12-31, an agent asks ahead for calls to AWS.** An approval saves a rule for every call of one operation in one region,
whatever the calls send. Reviewed: that the agent sends names only, and that warden finds the account, the role, what limits the
calls and their warnings from the target and its catalog, as for a real call; that the approval is refused if the target
changed since the page was made; that the rule matches a real call only if both come out the same, which a test
compares for operations of every protocol; that an operation that AWS takes without a credential, or that
warden cannot tell from another, cannot be asked for; that only an agent with a launcher policy for the target learns
whether an operation can be asked for; that the offers show the account and the role only if the owner lets them; and that the notification, the pending
list and History say when the calls would have the whole role. New points: **the check, which has no limit, now reads the policy of
such a target in the secret backend each time**, where it read only the database before; and a rule for an operation that the
catalog lacks allows all that the role may do with it. Tested against a fake of AWS. No rating changes.

**2026-12-31, `warden launch` runs the stock AWS CLI.** The tool gets a placeholder for a key, so its own signature opens
nothing. Reviewed: that the launcher reads only the region and the service from that signature, removes it with its date,
token and hash, and refuses a call without one or one with a signature in the query; that the framing of an upload is
undone or the call refused, never passed on; that the broker decides from the bytes it is given and trusts neither; that
the sandbox adds only reads: of the folder of the AWS CLI, of one configuration file without a secret, and of the metadata of
the folders above; that a folder that holds the checkout, warden's configuration or the home folder, also as the system names
it, is refused; that a call with an unknown outcome is not sent again; that an answer that was withheld is not taken for a call that
was not sent; and that starting warden by the name of a tool runs only a tool that the operator enrolled, and that a name
that starts with `warden`, in any case, is none.
New points: **the session names the account's role by a profile, so a wrong profile asks for another enrolled role**, which the
approval page shows; and whoever can write to the AWS CLI's folder controls what the tool asks for, not what is approved. The
parser of what the tool sends has a fuzz target. Tested against a fake of AWS, and no call was made at AWS. No rating
changes.

**2027-01-01, release 0.48.0.** The broker checks that the worker ID
in Nomad's answer matches the approved UUID before returning any fields.
Existing `read_nodes` rules grant no access to that view. Check running
allocations separately before maintenance. A scheduling change alone
cannot tell you that the worker is idle.

For AWS, the broker checks the target again after login. The approved
call can still return a secret to the session. Grant only the operations
whose answers the session may see. An unreadable launch rule now goes
into review and approves nothing. An earlier broker may refuse to start
with such a rule, which limits rollback after saving new rules.
No risk ratings changed.

**2026-12-31, the broker sends approved calls of a launch to AWS.** Each call logs in for itself with the session policy
that the owner read, is signed by warden as the bytes that were approved, and is sent once. Reviewed: that the call is
classified again from its bytes and the target is read again right before the login and before the call is sent; that a
caller's own signature or credential is refused; that an operation that AWS takes unsigned gets no login; that the
credential is in the memory of that one call, and is in no log, error or audit entry; that an answer that
repeats the token, the secret key or the signature is withheld and noted in the audit log, and that the ID of the key is
replaced; that a rule is used only while the target is as it was when the rule was saved, and stays in review once warden saw
it change, also if it was paused; and that a rule for calls that cannot be read approves nothing and keeps nothing else from
working. New points: **a session gets AWS's whole answer, with any secret in it**; the
credential works at AWS for 15 minutes, also after its call was revoked; the adapter wipes its copy of the credential, but
the HTTP client frees the headers that hold the token and the signature without wiping them; and warden sees a change of a
target only at the next proposed call or when a paused rule is resumed. A change and a change back that no call saw is
accepted for now, as the target is then what the owner approved. Signatures were compared
with AWS's published example and with botocore's. The broker's code was tested against a fake and has made no call at AWS. No rating changes.

**2026-12-31, named Nomad worker.** A caller with
`read_node_status` for one UUID can learn when that worker accepts work,
its reported health and its CPU and memory capacity. Changes over time can
reveal maintenance windows. Grant the view only for the required worker
and interval. It does not include addresses or arbitrary metadata.
Enabling scheduling can start pending workloads. A drain can interrupt
work, and cancelling a drain leaves the worker ineligible.

**2026-12-31, release 0.47.0, per-agent request limits.** Only the schema owner changes the
stored policy. The higher default increases the possible notification load
and secret backend work, especially when agents cancel and reissue sets.
Five sets can wait at once. Automatic GitHub checks keep a separate counter.
An approved Cloudflare call consumes its rule allowance before issuer access.

**2026-12-31, warden logs in to AWS without a stored key.** The broker signs a pass with its own issuer and exchanges
it at STS (`AssumeRoleWithWebIdentity`) for a credential of 15 minutes, narrowed by the session policy of the operation. The
IAM user's access key in 1Password is retired: no code reads it, and doctor asks for its deletion, also once it left the
catalog. For that, doctor lists the titles and tags of the vault's items with the Connect token it has. Reviewed: that the
pass is for STS alone, names one target and one role, and lives for 60 seconds; that the target and the issuer that signs
for it come from one read, and an approval is bound to the issuer's URL, the role, the regions, the operations that need no
session policy and the fields of the native controller; that a catalog that cannot be used is refused, at the broker's
start and by `stage-catalog --replace`, with the item and the field where warden can name them and without any credential; that a refused login, or a credential that is not temporary or lasts longer than asked, sends nothing to the
service; that nothing AWS said except its status, and no pass or credential, reaches a log, an error or an answer; and that
no setting sends the login anywhere but to AWS. New points: **the issuer's key, and whoever can change its published
files, now also open the role of every AWS target**; a role whose trust policy lacks the subject condition is open to the
passes of every target; and AWS has no call that ends a session early. One long-lived secret less to steal. The broker's
code was tested against a fake. What the fake assumes of AWS (the claims of the pass, the trust policy, the session
policy and each refusal) was tested against AWS on 2026-12-31 with a script that sends the same request and a throwaway
key. The broker's own code has not yet logged in at AWS. No rating changes.

**2026-12-31, release 0.46.0, Cloudflare streaming.** A live agent launch credential is required.
Only a bounded manifest enters approval. It binds the length, whole digest and
ordered block digests to the destination and operation. The broker consumes the
approval before sending any data and withholds an invalid block. This protects
integrity, but the owner cannot inspect the contents in the approval page.
Each concurrent upload can use up to 5 GiB plus authentication tags on the
launcher's disk. Two broker slots bound concurrent transfers. A timeout can
leave the outcome unknown. Cleanup still has a durable intent and token expiry.

**2026-12-31, a launch of an agent can have a credential.** From launch protocol 3 on, an agent authenticates only the
registration of its launch, and [the credential](agent-protocol.md#the-credential-of-an-agents-launch) that this gives makes the
other calls. It can be replayed while the launch lives, which a signature cannot, and it makes the calls of one launch, where
the key makes those of every launch and of the whole agent API. The agent can still close such a launch by its key or
device, which only ends access. Each call reads the policy, the enrolment and the key
again, and what the owner decides does not change. For a launch that a trusted device registered, each call also needs the
capability that Serve sets for that device, by the same check as the registration, so a copied credential is of no use
elsewhere and removing the capability in the tailnet policy still stops the calls. Only what ends access, closing the launch
and giving up a call, takes the credential alone. Replacing an agent's key closes the launches that the earlier key registered,
and the sweep closes those whose lease is over, so that neither the old key nor a clock that is set back makes a credential work
again. The record of the credential, never the caller, says whether it is of an agent or
an app. New points: a credential that is copied from an agent with a key works from any peer that reaches the agent API; and a
launch can be renewed without end, while no page of the owner ends a single one. [The threat
model](threat-model.md#approval-binding) lists what does. It needs migration 0028 with the broker stopped. No rating changes.

**2026-12-31, asking for releases that a rule allows no longer uses up the agent's limits.** An agent that asks, among
several permissions, for the next releases that a rule allows by what is stored of it gets the place in its limits back
once the broker compared the rule with the release policy, if the rule allows them or a request for the repository waits.
Reviewed: that the place is taken before the backend is read; that it is kept if that read fails, and whenever another
permission of the set is checked against its policy, whether that is then refused, approved by a rule or found to wait
already; and that an answer of `allowed` still gives nothing, as each release is checked again. New points: an agent with
such a rule can repeat that read of 1Password without end, also after the policy changed while a request waits, though
not more at once than its limits allow; and such a set is refused while 1Password is down or the agent is at its limits,
also if a request waits. No rating changes.

**2026-12-30, a launcher can read its own rules and requests, and stop its rules.** An app with the role `launcher` can
list the rules that the owner saved for its calls and the requests of all its launches, and pause or remove such a rule, by
its own key. Reviewed: that each read and each write goes by the ID of the app, so that nothing of an agent, of another app
or of an earlier app of the same name is told or changed, and one of those cannot be told from none; that the lists hold no
query, header, body, command or commit; that a launch's credential and an app without the role get neither; that no route
resumes, edits or adds a rule; that an app changes only an enabled rule, which the write itself checks: one that the owner
paused or that needs review stays, as its removal would let an approver device save a rule for the same calls again without
the passkey; that the audit log names the app that stopped a rule; and that an app has at most two lists and two stops
under way at once. New points: **whoever steals a launcher's key can read** what its rules allow without asking and what
every session of the app asked for, with the labels, repositories, paths, targets and users, and how each call was
decided; it can stop the app's enabled rules, which cuts the calls that they approved and has the owner asked again; and
it can remove an enabled rule before the owner pauses it, which an approver device can then save again with the owner's
approval of a call. Warden marks a rule as needing review only at the next call that the rule covers, so after a
changed destination or enrolment the app can remove the still enabled rule first; an approver device can then save a
rule for the new destination without the passkey, which still needs the owner's own device signature on a statement
that holds that destination. It gains no access by any of this. A rule or a request that a damaged database holds keeps
the app from its lists, and not the owner from theirs. No rating changes.

**2026-12-31, release 0.45.0.** Review covers the Cloudflare project and upload limits,
public catalog discovery without issuer reads, and the launch approval changes below.
An initial stream snapshot now precedes timer and notification processing.

**2026-12-30, Wrangler projects and uploads.** A selected project may include sensitive visible
files. Staging checks opened paths and link counts and bounds depth, entries and bytes.
The larger signed routes are restricted to Cloudflare uploads, share two processing slots,
and retain the complete request for review under the existing approval memory budget.

**2026-12-30, an approval of a launcher's call can cover the next identical one.** When the command behind a call stops
waiting, an approval for one time becomes a pass: the same call from the same session goes through once, within 10
minutes of the answer. Reviewed: that the pass is compared by a digest of all that the owner is shown of what the call
does, but for the pack of a push, which may be another one for the same branch and commits, and for a fetch, whose pass
covers any one fetch of the repository; that
the call that uses it is checked as any other, and against the enrolment and the destination of the answered one; that a
call that is not shown in full gives none; that the passkey and a device's signature are bound to whether the owner was
told that the command had left; that a revocation, the launcher's cancel, the end of the launch, a removal and a
restart, by any clock, end it; and that revoking the answered request also stops the call that used the pass, before it is
sent or while it is, when what was already sent may still take effect. New point: whoever controls the session within
those minutes chooses when the approved call happens. No rating changes.

**2026-12-30, the approval screen of a launcher is sent what its launches ask for.** An app that is both can read a stream of
the calls of its own launches that wait, with the statement that the broker signs, and acknowledge them. Reviewed: that a
stream has no call of another app, of an agent or of `warden launch`, and that an acknowledgement of one is refused as if it
did not exist; that a launch's credential and an app without the role get no stream, and that an open one is sent nothing
more once the role is over, and ends within 15 seconds if its reader takes what it is sent (one that takes nothing keeps its
place, one of the two, until the connection ends); that an acknowledgement approves, denies and prolongs nothing; and that an app holds at most two
streams, which keep nothing for a reader that stands still, read the database at most about once a second, and are told of
at most 256 ends that the app did not acknowledge, but always of every call that waits. The app could already read each of
these calls by its ID, which it got as their launcher. An acknowledgement within 10 seconds also [takes the
notification](approver-devices.md#who-notifies-the-owner) of the call, so an app that shows nothing can hide one of its own
launches' calls until it expires, without gaining access. **Whoever steals the key of such an app can do the same**, and by
holding both streams also keep the calls from the app itself. The owner is then not notified of them. They stay on
**Pending**, are in **History** after, and the audit log says that they were acknowledged, unless a crash or a database failure
right then left that out. The page on which the owner gives an app its second role says that it can do this. An app that
had both roles before the upgrade can do it without a new approval, and no page told the owner: [Upgrading from
0.44.0](upgrading.md#upgrading-from-0440) says so. Reviewed: that only the app's own
calls can be taken; that the owner is notified at once without an open stream or the role, and of a call with less than a
minute left; that an acknowledgement is all that stops a later notification, and only while the app has the role; and that a
database failure at a notification loses none. No rating changes.

**2026-12-30, release 0.44.0.** Since 0.43.0, the owner can approve the next releases of a repository ahead. The assessment below covers it. No rule exists until the owner approves one with the passkey, so the upgrade itself gives no access. It has no migration and keeps state version 15. Once an agent has asked for releases ahead, 0.43.0 cannot read what is stored, and going back means restoring a backup. See [Upgrading from 0.43.0](upgrading.md#upgrading-from-0430). No rating changes.

**2026-12-30, the next releases of a repository can be approved ahead.** An agent can ask for the next 1 to 20
releases of a repository until an end date, before there is a tag or a commit. Approving that saves a rule, which
then approves ordinary release requests. **This is the first time that a release is made without the owner seeing
its version, commit or changelog.** Reviewed: that only the passkey saves, edits or enables such a rule, which the
broker checks where it describes the request for an approver device, where the device approves it and where the rule
is stored; that the number and the end are the ones that the passkey was asked for; that the agent's key, the release
policy and the replaced rule are the ones that the page showed; that the page warns of an agent with a plain token,
whose copy could make the releases too; that the rule covers only
commits on the default branch, a tag that is not in place and the release policy that the owner saw; that it gives
no grant for a tag and commit for which the agent ever had one, from anything; that the releases left are counted
again in the transaction that gives the grant; and that a rule, a count or an earlier request that cannot be read
refuses the release. New points: a compromised agent, or whoever has its key, can release any commit of the default
branch under any free tag until the number or the time is used up, and what it can get onto that branch as well; the
broker does not know whether CI passed; the owner learns of each release from a notification that nobody waits for
and that can fail; removing the rule recalls nothing that was signed or published; after a change of the signing key
or the App the owner can enable the rule again on its page, without a new request, so a swapped key that is accepted
there signs all the releases left; and to find earlier grants the broker searches the stored requests without an
index, so a release request that reaches such a rule takes longer as they grow. Risks 1, 2 and 9 grow for a
repository with such a rule, and risk 12 for a project that is released this way. No rule exists until the owner
approves one, and no rating changes. See [the threat model](threat-model.md#automatic-approvals).

**2026-12-30, release 0.43.0.** The Cloudflare issuer can grant lasting account access. Each dispatched request uses a scoped child. Deletion can take time to propagate and an unknown token ID leaves expiry as the fallback. The upgrade requires a stopped backup, state version 15 and the catalog change in migration 0024. See [Cloudflare](cloudflare.md).

**2026-12-29, an approver device can save a rule for a launcher's calls.** The signed decision that approves a launcher's
call can save a rule too, for its session, its repository or its project. Until now only the passkey saved one. Reviewed:
that the statement lists only scopes whose line is in the text, that the signature covers the text and the scope, that
the rule is made from the broker's state and compared again in the transaction that saves it with the approval, that all
sessions has no scope, and that no device turns a stopped rule on again or saves one that has a call in common with a
stopped rule of the app, whatever call it is saved with. New points: a stolen or misused device key can make standing
access, with no end, from a call that it is shown, up to the whole project; an end date holds it back in nothing, as it
can save the same rule or a wider one without one, also after the end date has passed; it can save again a rule that was
removed, but not one that is paused; and removing the device leaves those rules on. The owner is notified of each rule
saved, and pauses or removes it on **Access**. No rating changes.

**2026-12-29, release 0.42.0.** Since 0.41.0, the owner can save rules that approve the calls of a launcher, and a
launcher can ask beforehand what they cover. The two assessments below cover both, and the third covers the standby
that a scheduler can stage before it replaces a broker, which the stopped upgrade does not use. No rule exists for
an app until the owner saves one, so the upgrade itself gives no access. It needs migration 0022 with the broker
stopped. That takes the state version from 13 to 14, so 0.41.0 refuses the database, and going back means restoring
the backup. See [Upgrading from 0.41.0](upgrading.md#upgrading-from-0410). No rating changes.

**2026-12-29, a launcher can check ahead what a rule covers.** `POST /v1/launch/check` says of up to 20 calls whether a rule
of this app would approve them now, and `without_rule` on `POST /v1/launch/create` has a call refused when none does. Both
decide with the code that decides on a call, so a check says no more than asking would: the ID of a rule of the same app,
and the same `403` for a project of another app as for one that does not exist. It changes no rule, takes no use of one and
stores nothing of the calls. Its reads of the secret backend count among the lookups of the app, and one app has at most 2
checks under way at once. New point: a check rings nobody and is in the server's log only, not in the audit log, so a
stolen launcher key can look for what the rules of its app allow and only that log shows it. A call that a rule approves
rings nobody either, but it is in the audit log. No rating changes.

**2026-12-29.** Cloudflare adds an administrative issuer, a persistent queue of token IDs and a trusted Node runtime. Unknown issuance outcomes rely on the requested expiry. Automatic permissions include every query and body on a matching path. See [Cloudflare](cloudflare.md).

**2026-12-29, a rule can approve the calls of a launcher.** The owner can save an automatic approval rule with the
approval of a launcher's call. **This is the first time that a launcher gets access without the owner being asked.** A rule
covers one permission: GitHub rights at their exact level, fetching, pushing to the prefixes enrolled at that time, one
method and path of a service, one user on one SSH target, or signing commits. It reaches one session, one repository, one
project or all sessions of the app, and a push no further than its repository. Reviewed: what a rule matches, that the
launch, the role, the enrolment, the destination and the rule are read again in the transaction that approves, that each
approval is for one call and used once, that the passkey signs one reach and one end, and that a forged form can save
neither a reach that is not on offer nor a rule from a call of which a part was not shown. That last check was missing
from the route until this change, before any release had it. New points: nobody sees a call that a rule approves, and the
broker keeps only its digest; a rule for SSH is any command of that user, and one for signing is any commit; the session,
the project and, except on GitHub, the repository are the launcher's word, so a stolen launcher key can use every rule of
its app; a wide rule also covers what is enrolled later; the end of the role only suspends a rule, and removing a passkey
ends none that it saved; and one looping session can use up the lookups of its app for 15 minutes. The daily limit is
counted for each rule. No rating changes.

**2026-12-29, scheduler promotion.** A staged broker puts credentials in a second allocation.
Restrict that allocation and its scheduler templates like the serving one. A stale or forged
active role could start the wrong image when the lock becomes available. PostgreSQL still
excludes a second serving broker on the same primary. Staging runs no recovery or grant
processing. Readiness can go stale, so promotion repeats startup checks under the lock.

**2026-12-29, release 0.41.0.** Since 0.40.0, the launcher can ask for three
more kinds of access. The assessments below cover service calls, SSH commands
and commit signatures. Review existing project entries before upgrading.
The diagnostic connection limit changes resource use only. The broker's
pool, lease and database privileges are unchanged. No rating changes.

**2026-12-29, a launcher can have a commit signed.** `POST /v1/launch/create` takes one commit object, for the commit
signing key of the broker. **This is the first time that a launcher can use a key that signs.** These bound it: the project
has to be enrolled to sign commits; the owner approves each signature, once, and reads first the message, the author and
warden's own notes on the commit, such as a merge or a committer for whom the key does not sign. The tree, the parents,
the dates, every other header, the whole commit and the fingerprint of the key are under **Details**, which the owner
opens. The broker signs only what parses strictly as a commit, by the rules for agents, so no tag and no
manifest of a release, also if the launcher hid what it is and the owner approved it; and the bytes, the key and the enrolment
are compared before the approval is spent, and the key once more by the signer. The audit log has the signature, as
`launch_commit_signed`, before the app gets it. New points: the signature is valid in any repository, cannot be taken
back, and looks like one for an agent or a delegate; the broker does not know what the commit changes, and the page says
so; the author, the committer and the message are the launcher's; and a commit that is not shown is its claim, in red, and
needs the passkey. The daily limit is counted for each app. No rating changes.

**2026-12-29, a launcher can run a command over SSH.** `POST /v1/launch/create` takes one command for an SSH target of the
backend and a user. **This is the first time that a launcher can make the broker run a command.** An approved one can do
all that its user can do on that target, and nothing that the broker knows bounds it further. These bound what can be
asked and approved: the project has to be enrolled for the target and the user, and `root` is refused; the owner sees the
whole command, up to 32 KiB, with the target, the user and the address from the broker's own configuration, and always that
it can modify files and services; the approval is for one command, once, and ends after 5 minutes; and a target with
another address or other host keys is not used. The broker compares it when the owner approves, before the approval is
spent, before it logs in and right before the command starts. A certificate for it is made for a key of this one use, and
names the app by a hash and the operation as its grant ID, so that the target's log leads to the audit log, which has the
exit status and never the command. New points: an input that the launcher gave only as size and SHA-256 is its claim, in
red, and needs the passkey, as it can decide what the command does; the app gets the output, and with it any secret that
the user can read there; ending a call only closes the connection: it undoes nothing, and the command itself can go on
running on the target, as the approval page, **Access** and the message after a revocation say; and a command whose end the broker did not see is never run again. The daily limit is counted for each app. An app has 2
commands running at once and all apps have 4, so that at the default of 16 the agents keep 12 relayed sessions, and running
commands take no room from the other calls of apps. No rating changes.

**2026-12-29, a launcher can call a service.** `POST /v1/launch/create` takes a call to one of the API secrets of the
backend, by its name. **This is the first time that a launcher can use a credential that is not GitHub's.** The project
has to be enrolled for the service, the method and a prefix of the path, and the owner approves each call: the service,
the address that it has in the broker's configuration, the method, path, query, each header and the body. The credential
goes to that address alone, and a service that changed is not called: the broker compares it when the owner approves,
before the approval is spent and right before the call is sent. The app can set the headers that an agent can: not the
one that carries the credential, and none that changes where the request goes. The credential is taken out of the answer by the rules for
the calls of agents. New points: what the call does is known by its method alone, so one marked `Read-only` can change
something at a service that lets a read do that, and the page says so; a body that the launcher gave only as size and
SHA-256 is its claim, in red, and needs the passkey; a service that sends the credential back in a form that the broker
does not know could give it to the app, as to an agent; a call that is cut may have been carried out, and is never sent
again, so one that broke off is said not to have been sent only if there was no connection to the service; and the app can set
headers that a service may obey, such as `cookie` or one to act as someone else, which the page shows whole. The daily limit is counted for each app, and the places are shared with the API calls of agents. No rating changes.

**2026-12-29, release 0.40.0: launchers get access.** Reviewed the changes since 0.39.0. The entries
below, down to the one for release 0.39.0, are part of this release. A trusted app with the role `launcher`
can now ask for GitHub calls, git fetches and git pushes, and have each sent once after the owner approves
it. That holds also for an app that was enrolled on 0.39.0. An installation without such an app gets no new
way to access from this. The operator can also take API secrets out of a pinned catalog. No rating changes.

The upgrade needs migration 0021 with the broker stopped. It takes the state version from 12 to 13, so
0.39.0 refuses the migrated database, and the new broker refuses one without it. Going back means restoring
the backup, which undoes what was ended since: see the [upgrade
guide](upgrading.md#upgrading-from-0390).

**2026-12-29, removing API secrets from a pinned catalog.** The offline catalog operator has a third change,
`stage-catalog --remove`, beside `--replace` and `--extend`. It takes API secrets out while the broker is stopped,
ends the saved rules and live grants that name them and records each ending in the audit log. It refuses while
anything else in force names one, or while a row that could name one cannot be read. It only ends access: it adds
no entry and changes none. The removed items are never read. See [the threat
model](threat-model.md#removing-from-the-catalog). No rating changes.

**2026-12-29, a launcher can push with git.** `POST /v1/launch/create` takes two more kinds of call: the list of branches
before a push, and a push of one branch. **This is the first time that a launcher can push commits**, to
branches with an enrolled prefix and after an approval for each push. The owner approves the branch, the old and the new
commit and the size and SHA-256 of the pack, and is told that the content of the commits is not shown. The broker derives
all of this from the bytes before it spends the approval, and asks GitHub, before it sends the pack, that the branch
is not the default one, not protected, has no rule and is still at the old commit. New points: a person can approve commits that they did
not look at, and an approver device is enough for that; a push can remove commits from its branch, and starts the
repository's workflows for a push, which run what it contains; the list of branches uses a token that may write, for
one request that only reads; a push that is cut may have been done, and is never sent again. The limits on
places, room and time are those of a fetch. No rating changes.

**2026-12-29, a launcher can fetch with git.** `POST /v1/launch/create` takes a second kind of call, one request of a git
fetch, for a repository that the project is enrolled to fetch from. The owner approves a request that reads the
repository without seeing what it asks for, and the page says so. The broker binds the approval to the SHA-256 of the
bytes and checks, before it spends it, that they only read. New points: git's answer streams to the app for as long as
the app reads, at most until the approval's 5 minutes are over; everything that ends a call cuts it within about a
second, and a cut answer ends in an error, which only HTTP/1.1 can show, so a fetch
over an older version is refused before the approval is spent; the start of an answer that was passed on before a cut stays with the app. The
token is searched for in the stream, plain and in base64, before each part is passed on. A slow reader holds one of the
app's 4 places, and no database connection; two apps can take the 8 places of all apps that way for up to 5 minutes.
A fetch is recorded as completed once its last byte was handed to the connection, which does not say that the app read
it. No rating changes.

**2026-12-28, an approved call of a launcher is sent.** `POST /v1/launch/use/{operation}` takes the exact bytes of a
call that the owner approved and sends it once. **This is the first time that a launcher gets access.** The broker
derives the whole call from the bytes and refuses any difference from what was shown, spends the approval in one
transaction that reads the launch, the role, the enrolment and the limit again, mints a GitHub token for the enrolled
repository and exactly the approved permissions, and never gives it to the app. New points: GitHub's answer, with
whatever the call reads, goes to the app; the backend is read a few times after the approval is spent, bounded by 60
uses of one app an hour, 20 seconds a read and the approval's 5 minutes, not by the app's lookup limit; a use whose
outcome nobody knows is said to be so, but nothing stops an app from asking for the same call again, which the owner
then has to judge. Removing the approver device or passkey that approved a launcher's call ends an unused approval,
which it does not do for agents.
[What a launcher can make the broker send](threat-model.md#actors-and-trust) says what bounds it. No rating
changes.

**2026-12-28, the uses of a launcher's call.** The database can now keep when an approved call of a launcher was used
and for which limit, and the broker can spend such an approval, once, for the exact bytes that the launcher will hand
over. In the transaction that spends it, the broker reads again the launch, the app's role, what the project may ask for
and the limit, which is that of an agent, counted for each app. A refusal leaves the approval as it is. The route
that does this came after, in the entry above. The state version rises to 13, by migration 0021, and
going back means restoring the backup. No rating changes.

**2026-12-28, the owner decides a launcher's call.** The call of a trusted app with the role `launcher` can now be
approved: with the passkey on its page, or on an approver device for a call whose body the device can show in full. It is
one call, once: no window and no rule, good for 5 minutes, and sooner over when its launch ends, the owner revokes it, the
launcher withdraws it or the broker restarts. The transaction that approves reads again the launch, the app's role, the
enrolment and the GitHub App. What sends an approved call came after, in the entries above. New
points: the query and a shown body now pass through the approval page and the approval screen app, which can read them; a
body that the launcher gave only as size and hash is its claim until the call is sent, and for a GraphQL call so are the
permissions, which History and Access show as claimed for every GraphQL call; withdrawing an enrolment leaves an
approval already given on Access, but nothing is sent for it, and removing the approver device ends it. What the launcher wrote stands only under labels ending in
`(from the launcher)`. An enrolled approver device's key now approves this kind too. Tested in the
broker's tests with a software passkey and device; no phone's app has been tested. See [the threat
model](threat-model.md#actors-and-trust). No rating changes.

**2026-12-28, a launcher asks for a call.** The credential of an app's launch can now ask the owner for one GitHub call
that the project is enrolled for, see where it stands and withdraw it. Approval came in the entry above.
What is new is that whoever holds a credential can have the owner notified: one launch has at most 8 calls that wait, and
one app asks for at most 128 in a minute and, as each new call is a lookup, 1,024 in 15 minutes, shared with its
registrations. That is still about 98,000 notifications a day, and no cap on them is built yet: risk 13. A call outside
the enrolment is refused with nobody asked, and counted in the audit log. A
call is found by the app and the generation of the credential, and any other is answered as unknown. A call ends with its
launch, when its launcher stops asking about it, and when the broker restarts. Withdrawing one works without
the audit log and a usable clock, as it only ends something.

**2026-12-28, a missing grant for the launches of trusted apps.** The documented grants of 0.39.0 did not let the
service role change the column `is_open` of `proxy_launches`, which the broker does when it ends a launch of a
trusted app. On a database set up with them the whole transaction failed, so no launch of an app was ever ended, also
after its lease was over. Once an app with the role `launcher` had registered one, the owner could remove neither the
app nor that role, and could not give the role again after it ran out. After 512 launches the app could register no
more. The app stayed trusted until its role ran out. A launch still counted only while its lease went on and the app
held the role, and no call that gives access takes its credential in that version, so no access followed from it.
Installations without such an app are not affected. The documents now give the grant on that one column and nothing
wider, and `warden-server doctor` checks it.
Tests now run the broker as the documented role, on a new and on an upgraded database: before, they ran as an
administrator, which hid this. No rating changes. A database of 0.39.0 needs [one
statement](upgrading.md#if-you-already-run-0390).

**2026-12-28, release 0.39.0: Tailscale and trusted apps.** Reviewed the changes since 0.38.0. The
entries below, down to the one for release 0.38.0, are part of this release. An agent can now ask for calls
to Tailscale's API, and the owner can trust an app by its key, as a launcher or as an approval screen.
A phone that the owner enrolled can approve ordinary requests, so one more key gives access. The new
secret in the vault is the key of warden's issuer. Calls to Tailscale, which the entry below on sending
one says were tested against a fake of the API only, have since been rehearsed on a real tailnet. No
phone's app has been tested with approver devices. The dependencies got routine updates, and `subtle`,
which was already in the tree, became a direct one. Risks 1, 8, 9, 10 and 11 are touched, and no rating
changes.

The upgrade needs migrations 0012 to 0020 with the broker stopped. They take the state version from 4 to
12, so 0.38.0 refuses the migrated database, and the new broker refuses one without them. Going back means
restoring the backup, which undoes what was ended since: see the [upgrade
guide](upgrading.md#going-back-to-0380).

**2026-12-28, a launcher's call among the requests.** The broker can store, list and name one call that a
trusted app with the role `launcher` asks for. **No route creates one yet, so no access follows from it in this
version**, and it could not be approved: the broker holds no bytes to send. Its request is the app's and no
agent's: the database keeps the app's ID where an agent's name stands, in a form that no agent can have, so no
agent can read, withdraw or use it, also not one with the app's name. The database refuses a call without an
app, and anything but a call with one, for a body that it can read. The audit entry of the request has the app's
ID beside its name, which a later app can have. It keeps the method, path, permissions
and repository, and the SHA-256 of the call's bytes, never the query or the body. The request limits are those
of agents and do not count such a call. No rating changes. The state version rises to 12, by migration 0020,
and going back means restoring the backup. See [the threat model](threat-model.md#actors-and-trust).

**2026-12-28, launches of trusted apps.** An app with the role `launcher` can now register a launch for a
project that the operator enrolled, renew its lease and close it. Registering returns a credential of 32 random
bytes, once, of which only the SHA-256 is stored. Whoever holds it can renew and close that one launch until the
lease ends, at most 15 minutes after the last renewal. The answer also names the origin of each service and the host and port of
each SSH target that the project is enrolled for, and for a project that may sign commits the name, email address and public key of
the commit signer, and no secret. The private key is read for that, and wiped inside the secret backend. **No access follows from it in this version**, as no call
that gives any takes the credential. An app has at most 256 live launches, and registers at most 1,024 in 15
minutes, closed ones included. What registrations have the secret backend read is [bounded
too](threat-model.md#actors-and-trust), also for those that fail or are given up. A renewal within 60 seconds of the last changes nothing and writes no entry, so
whoever has a credential cannot fill the audit log with it. Closing a launch that is closed already answers at
once, without the broker's write lock, so it cannot delay approvals or revocations. The audit log has two new events,
`launch_registered` and `launch_renewed`. An app's launch is named by the app's ID, so an app that later gets
the name of a removed one shares no launch with it. It counts only while its lease goes on, the app is trusted
and the app holds the role, which is checked in the transaction that approves or sends a call. A call of an app
is approved only for a launch that is in the records. Removing an app or its role closes its launches
and ends their calls in the same transaction, also when the audit log cannot be written. The broker's sweep closes the
launches of an app whose role ran out, and those of any app whose lease is over, 64 at a time, also those that asked for nothing. If the owner
gives the role again before the next sweep, the transaction that stores the new role first closes every launch of
the app that is not closed yet, also one whose lease is over: if the clock ran ahead, such a lease goes on once
it is corrected. So no launch, and no call approved for one, counts again after a time without the role. That
transaction has at most 512 launches to close, as an app with that many can register no other. A role that is
given again before it ends goes on, and so do its launches. No rating changes. The state version rises to 11, by migration 0019, and going back
means restoring the backup.

**2026-12-28, enrolling what a launcher may ask for.** The operator can store, for a trusted app with the role
`launcher`, the projects and permissions that it may ask for. Only a command on the server does, as the schema
owner: the service role can read the list and not change it. **No access follows from it in this version**: it is
read when a launch is registered and at each renewal, and neither gives any. A list with entries is refused for an app that does
not have the role now. An empty one is accepted for any app that is still trusted, because it only takes away: a
list that was left when a role ended would count again when the owner approves the role again. The table is the
one with the policies of `warden launch`. A row is of an agent or of an app, which the database checks, and that
of an app opens nothing for an agent. No rating changes. The audit log has a new event, `launcher_enrolment`,
with a digest of the list. The state version rises to 10, by migration 0018, and going back means restoring the
backup. See [the threat model](threat-model.md#actors-and-trust).

**2026-12-28, approving on an approver device.** A phone that the owner enrolled can now approve an ordinary
request, by a signature of its own key over what it showed. Until now every approval needed the passkey or a rule.
**So one more key gives access**, and whoever controls the phone's system or ships its app can approve ordinary
requests: the app can show one thing and sign another. A release, trusting an app, enrolling another phone and a
sensitive GitHub permission keep the passkey. The app that carries the signature cannot approve: with its key a
thief reads the requests whose ID they know, denies them, and holds a signature for up to 30 seconds. A phone can save a rule, by
approving a permission that was asked for ahead. The rule outlives the phone, so the owner is notified, and
**Approver devices** and `approver-device remove` list such rules until they are stopped. This is part of risk
1, whose rating does not change: no phone can approve until the owner enrolls one with the passkey, and the
receipt key is off by default. It was tested with a software key, not yet with a phone's app. The audit log has a new event,
`device_decision`, with the signed message. Migration 0017 lets a rule, a call and History name a phone. See
[the threat model](threat-model.md#approval-binding).


**2026-12-28, adding the issuer and tailnets to a pinned catalog.** The offline catalog operator can add
warden's issuer and Tailscale targets, as well as Nomad management targets, while existing approvals remain valid.
Existing entries must be unchanged, names and credential fields must be new, and an issuer is refused where a
Tailscale target already waits for one, because approvals for that target would start to work. As for every kind, the
revision covers which item and field hold a key and not the key, so the preview and the commit show the ID of
the issuer's key for the operator to compare. The operator could
already make these changes by replacing the policy, so no rating changes. See [the threat
model](threat-model.md#adding-to-the-catalog).

**2026-12-27, enrolling an approver device.** An app with the role `approval_screen` can now carry the
enrolment of an [approver device](approver-devices.md), and list and remove those that it enrolled. This is
the first thing that the role allows. The owner types the code that the approver device shows and confirms
with the passkey, so an app that swaps a key on the way enrols nothing. This
change alone let no approver device approve: the entry above did. What is enrolled matters: risk 1 includes an approver device that was compromised when it was
enrolled, whose key outlives cleaning it until the owner removes it. The owner gets a notification of each
enrolment. The receipt key is now used, to sign the answer that says so: whoever has it can make an approver
device believe that it is enrolled, and gets no access. An app with the role can keep others from enrolling,
by filling the four places. No rating changes. The audit log has two new events, `approver_device_enrolled`
and `approver_device_removed`. The state version rises to 8, and going back means restoring the backup. See
[the threat model](threat-model.md#approval-binding).

**2026-12-27, sending a Tailscale call.** An agent can ask for a call to a tailnet that the owner set up as a
target. For each approved call the broker signs in as the parent, makes a child identity with exactly the
scopes and tags of that call, sends the call with the child's token and deletes the child. What is new is that
a broker that cannot delete a child leaves a token that works for up to an hour, with the scopes and tags of
that one call. Only the broker had it, and it is not stored. The broker tries again within ten minutes, usually after one, and
History and doctor show it. A call that warden does not know gets nearly the whole ceiling, and its page says so
in red. An auth key or an invite link in an answer goes to the agent and outlives the call. If a tool logs in
with a credential of its own, the call has no token of warden's, and its page says in red that the session can
receive a real token that warden does not limit. This is part
of risks 1, 8 and 10, whose ratings do not change: the owner decides each call or type of call, and chooses
the parent's scopes. The state version rises to 7, so 0.38.0 refuses the database, and going back means
restoring the backup. It was tested against a fake of Tailscale's API, not yet against the service. See
[the threat model](threat-model.md#calls-to-tailscale).

**2026-12-27, the Tailscale target.** warden can sign in to a tailnet as a standing parent identity,
by a pass of its own issuer, and reads every ten minutes what that identity may give a call. No agent can ask
for a call yet. With a target set up, whoever has the issuer's key, or can change its published files,
can do in the tailnet what the parent can, and make identities there: risks 10 and 11 include it, with no change of
rating, as the owner chooses the parent's scopes. Tokens and passes stay in memory and out of logs and errors, and
an answer of Tailscale is never repeated in either. The passes go to `api.tailscale.com` alone: no setting names
another host. Any enrolled agent can [list each tailnet's name](threat-model.md#what-an-agent-can-learn-about-what-warden-covers)
and the scopes and tags of its parent, which adds to what a copied agent key shows (risk 9) and gives no access.

**2026-12-27, trusting an app.** An agent can ask the owner to [trust an app](trusted-apps.md), by the
app's own key, as a launcher or as an approval screen, until a date. Warden keeps the key and the role. The
app can sign one call, which reads its own roles, under the same checks as an agent's signed call, and it is
refused wherever an agent is expected. Nothing uses the roles yet, so no access follows from an approval in
this version. What is new is that an agent
can propose an app under a harmless name, and an owner who approves without comparing the key would trust
whoever holds it. The page has a red warning of what the role allows, before anything that the agent
wrote, and the whole fingerprint of the key. Only the passkey can approve it, one app and one role at a time:
no rule and no request for several permissions can. The agent proves that it can sign with the key, for this broker,
app and role. The owner sees every app with its whole key, and removes an app or a role, with the owner login
and no passkey, or on the server. That only ends access. It works while the clock or the audit log does not,
and the key of a removed app is never trusted again. The audit log has two new events, `trusted_app_enabled`
and `trusted_app_removed`. This is part of risk 1, whose rating does
not change. The state version rises to 6, so 0.38.0 refuses the database, and going back means restoring
the backup. See [the threat model](threat-model.md#approval-binding).

**2026-12-27, warden's own issuer.** warden can hold a signing identity that other services trust by
federation, in one 1Password item. This adds the item, the command
that writes the issuer's two public files, and doctor's check of what is published. The key is one more secret
in the vault, so risks 10 and 11 now include it: whoever has it can pose as warden to every service that trusts
the issuer. Whoever can change the published files can do the same without the key, which is a new way in outside
warden. No service trusts the issuer until the owner sets one up, so no rating changes. warden refuses a
key that a Nomad target or a GitHub App also has, and the deployment guide says to give nobody standing write
access to the files. Migration 0013 lets the catalog hold the item. It changes no row.

**2026-12-27, calls that were never sent.** When warden's own login to Nomad, or what it sets up
for a call, fails before the call is sent, warden now records that the call was never sent, and says
so to the owner and the agent, instead of that it may have been carried out. The approval stays
spent, so asking again takes a new decision or a saved rule. A call of which warden cannot tell
whether it was sent still reads as one that may have been carried out, and so does one whose record
cannot be written. Nothing more is allowed, and no rating changes. The state version rises to 5, so
0.38.0 refuses the database, and going back means restoring the backup.

**2026-12-27, release 0.38.0: asking ahead.** Reviewed the changes since 0.37.0. The entries
below, down to the one for release 0.37.0, are part of this release. An agent can now check what it
is allowed, ask for several permissions on one page, and ask for calls of `warden launch` before it
makes them. Nothing is allowed that the owner could not allow before, but more can be decided at
once and ahead of any call, so more depends on the owner reading the page. An approval page now keeps
its buttons hidden while one of its warnings is out of sight, also on a small screen or in large
text, which helps against risk 1. The audit log has a new event, `permission_approved`. The
dependencies are those of 0.37.0. Risks 1, 9 and 13 are touched, and no rating changes.

The upgrade needs migration 0011 with the broker stopped. It sets state version 4 last, so 0.37.0
refuses the migrated database, and the new broker refuses one without the migration. Going back means
restoring the backup, which undoes what was ended since, as for 0.37.0: the [upgrade
guide](upgrading.md#going-back-to-0370) says to end it again before traffic is opened.

**2026-12-27, asking ahead for calls of `warden launch`.** An agent can ask for a type of call to
Nomad before it makes one. Approving saves an ordinary rule for that type of call, which ends after the
approved time or, if the owner chooses always, has no end. It allows nothing that the owner could not
already allow with **Always approve…** on a call. What is new is that an agent can propose such a rule with
no call to look at, so the owner decides on the type of call alone. The page has the warnings of
the review of a rule. This is part of risks 1 and 9, whose ratings do not change. The state version
rises to 4, so 0.37.0 refuses the database, and going back means restoring the backup.

**2026-12-27, asking for several permissions at once.** A new signed route,
`POST /v1/permissions/request`, makes up to 20 ordinary requests with one notification, and the
owner decides them on one page with one passkey. The passkey is bound to a digest of every request
and of what was shown and chosen for it, and the decision is one commit or nothing. The requests of
a set take one place in the agent's limits, so an agent can have 20 times as many waiting, and cause up to 20
times as many reads of the secret backend if each names another target or secret. More
depends on the owner reading a longer page: a dangerous permission can stand among harmless ones.
Each has its own card and warnings, and nothing is chosen beforehand. This is part of risk 1, and
the longer list of waiting requests of risk 13. Their ratings do not change. See [the threat model](threat-model.md#approval-binding).

**2026-12-27, checking permissions ahead.** A new signed, read-only route,
`POST /v1/permissions/check`, tells an agent which of up to 20 permissions its own grants,
rules and pending requests give now. It reads no secret backend, notifies nobody and changes
nothing but the nonce of the signed call. An agent learns nothing it could not learn by
asking. Like the other calls that only read warden's state, it has no rate limit. No ranked
risk changes.

**2026-12-26, release 0.37.0: one approval path.** Reviewed the changes since 0.36.0. The entries
below, down to the one for release 0.36.0, are part of this release. Every kind of request that asks
the owner now goes through the same checks, approval page and passkey, and warden leaves to the owner several choices
that it used to refuse. So more depends on the owner reading the page, on the limits that the owner
sets (`extra_permissions`, `methods` and rulesets on GitHub) and on the rules that the owner saves.
Risks 1, 2 and 9 name this, and their ratings do not change.

The upgrade needs migration 0010 with the broker stopped. It sets a new state version last, in one
statement, so 0.36.0 refuses the migrated database, and the new broker refuses one without the
migration. Going back means restoring the backup, which makes live again the access and the agent keys
that were ended since, also a key that was replaced because it leaked. The [upgrade
guide](upgrading.md#going-back-to-0360) says to end them again before traffic is opened. The migration
deletes the old saved rules for `warden launch`, and no saved rule or live grant gets wider in what it
holds. But a plain GitHub token now carries all that its live grant holds, also for a grant approved
before the upgrade.

A new key for an agent now also ends, for good, the calls of `warden launch` that its rules had
approved. The launcher's errors and the approval page say what warden withholds from Nomad's answers,
and disclose nothing more of them.

**2026-12-26, rules for types of operations.** The owner can always approve a type of call of
`warden launch`, such as deploying one job or running commands, whatever its arguments. The
rules of 0.36.0 ended after at most a day and 100 uses; these last as long as the owner chooses.
Within such a rule, a compromised agent (risk 9 for a copied key) acts on Nomad with no prompt, and a rule for exec, logs or another call by ID reaches
every namespace. A rule for a list with a filter lets it find out stored secrets that the broker
withholds, so a rule for the plain list does not cover one. A rule to plan a job lets it confirm a
guess of a value stored in that job. The review says so in red, and so does every page that shows
such a call. A call that could be read in two ways never matches
a rule for a known action, a changed destination or launcher policy stops the rule, and
removing it stops its running calls. The calls that a rule approves do not count against the agent's
request limits, only against 100000 a day per rule, which bounds the disk (about 1.2 GB a day) and
not misuse: secrets can be searched for through a filter that much faster. No rule exists until the
owner signs it, so the ratings do not change. See [the threat model](threat-model.md#automatic-approvals).

**2026-12-26, one GitHub client.** Calls to GitHub share one HTTP client, with the same
TLS, redirect, proxy and time limits, that keeps idle connections for 30 seconds. It holds
no credential: each request carries its own. No rating changes.

**2026-12-26, the owner decides GitHub permissions.** warden no longer keeps sensitive
permissions out of the default, nor asks for an operator's setting before agents may request
them. Risks 1 and 2 grow. When the App's item has no `extra_permissions`, an agent can
ask for anything the App holds, administration included, and only the App's permissions on
GitHub and the owner's reading of the page stand in the way. A sensitive default is in every
new grant. An approved extra is in every token of every session of that agent, where a
session used to have to name it. An Allow all rule saved from now on reaches everything the App
holds when the item sets no limit. Ordinary pushes keep a grant with a sensitive extra in use, so
its end after 3 unused days seldom comes. What limits this: the page names each sensitive
permission in red directly under its heading, before anything that the agent can make long, and says
what it can do and that every session gets it, the notification names them first, `doctor` warns of a
sensitive default, a limit that the owner set is enforced as before, and no live grant or saved
rule widens: one for a whole installation keeps its earlier reach until the owner approves a
review that shows the wider one. See the [threat model](threat-model.md#github-tokens).

**2026-12-26, operations are ordinary requests.** An operation of `warden launch` now goes
through the same request, limits, approval page and passkey check as any other access, and the
second approval system is gone. That is less code that gives access, and
the owner sees every operation in Pending and History. What moved the other way: the method,
the path without its query, the namespace and the region of each operation are stored in the
database and its backups, and a path can hold a job name. So is the ID of the job that a body
registers or plans, so that the owner can tell two registrations apart later: the notification and
the audit log name it too. So is the HTTP status that the
provider answered, which the audit log has too. The query, the headers and the rest of the body
still stay in memory only. A broker that starts cancels what waited and revokes what was approved
and not sent. An operation now also waits as long as any other request, not five minutes, and
its launch lasts for as long as the launcher renews it, so the bytes are in memory for longer
and an old operation can still be approved. An approval is still for one exact call, which must
be sent within five minutes, and ends with the launch, the agent or the broker's run. Each agent
has a share of the calls the broker holds, so one cannot keep out the others. No rating changes.

**2026-12-26, automatic approvals for bearer keys.** The owner can now enable a rule for an
agent that uses a bearer key. Before, only a signing key or a trusted device could have one.
Risk 9 increases within the scope of such a rule: whoever copies the key, and calls from a
device of the owner's Tailscale login, gets that access again and again without a phone prompt.
The review and the rule warn in red. No rule exists until the owner signs it, the rule stops
when the agent's key changes, and revoking the agent ends its access. See [the threat
model](threat-model.md#automatic-approvals).

**2026-12-26, releases of any commit and tag name.** The broker no longer refuses to
release a commit that is not on the default branch. A branch's protection, such as a
required review, then no longer stands behind a release: the owner's reading of the page
does, with a red warning that the passkey approval includes. In a public repository the
commit can come from a stranger's fork. Tags can have any name git accepts, so the name
is checked where it becomes a path, a link or a file name, and a tag ruleset for `v*` alone
leaves other release tags open. This makes a hurried approval (risk 1) cost more. The
ratings do not change. Details are in
[the threat model](threat-model.md#phone-approved-releases).

**2026-12-26, longer automatic approvals.** A rule can give grants of more than one hour,
by the owner's choice. Risk 2 increases within the scope of such a rule: a compromised
agent machine keeps a live grant for longer. The default stays 15 minutes, the review page
warns above one hour, and pausing the rule ends its grants. A rule that stopped because its
destination changed can be enabled again for the new destination, after a review of what
changed and a passkey. See [the threat model](threat-model.md#automatic-approvals).

**2026-12-26, API methods.** An API secret whose item sets no `methods` allowed
only `GET`. It now lets an agent ask for any method except `CONNECT` and `TRACE`,
and the owner decides. This widens risk 1 for such secrets: an approval the owner
should not give can now write or delete. The page warns and names the methods, a
request that names none is still read-only, existing grants and rules gain nothing,
and a `methods` field still limits the secret. A native controller prompts no one: a
ceiling entry that names a writing method on such a secret was refused, and now lets
the call through.

**2026-12-26, how long a request waits.** A pending request now expires after 30 minutes by
default instead of 10, and the operator can choose from one minute to a day. An approval
link therefore works for longer, but it still approves nothing without the owner's passkey.
In return, the broker cancels a request two minutes after the last client that waited for it
with a long poll is gone, so the owner is less likely to approve what nobody waits for. It ends
an operation of `warden launch` at once when the launcher says that its tool hung up, and an open
page then says so and offers no approval any more. A
request that no client ever waited for that way stays until it expires. Risk 1 names this and
its rating stays. An agent at the limit on pending requests can wait longer for a free place,
which holds back only that agent: risk 13 keeps its rating. What remains is in [the threat
model](threat-model.md#accepted-residual-risks).

**2026-12-26, CI and release builds.** The release accepts a successful main
push result for the tagged commit. Without it, CI runs in the release workflow
before attestation. Neither path imports CI binaries into release builds.
Only main saves native dependency caches. Test workers verify the archive
against the digest from their own build job before extracting it.
A pull request that changes only known prose skips the Rust checks, and its CodeQL
run may take the Rust database from main's analysis of the commit it merges into.
A change to code is always checked and extracted afresh.

**2026-12-26, release artifacts.** The local demo now requires a source build.
The release no longer distributes a binary that trusts every local caller.
Workspace tests still build the demo before attestation.

**2026-12-26, release 0.36.0: no local state.** The audit log moves from a file on
the private volume to a table in the broker's database. The audience is only in the
database, the deployment marker is a setting, and the relay's host key is a secret
that the operator provides. The broker writes no file, the image has no data volume
and nothing its user can write, so a compromised process has no file to change. The
documented grants let the broker's own role add entries, not change or remove them.
Only `warden-server doctor` checks the role: `audit.access` fails when it could
change an entry or act with the rights of the schema's owner, and the server still
serves with such a role. Run doctor after the upgrade and after a change to grants.
A decision is now recorded only if the passkey that signed it is still enrolled.

What is lost is the log's independence from the database. An administrator of the
database can now rewrite the log and the last entry recorded together, without
access to the warden host. A restored older database brings back an older log, which
verifies, and with it access that was ended since. warden reports neither. Only a
backup or an `audit export` kept elsewhere shows them, to someone who compares, so
risk 15 now names the database too. The maintainer accepted this without an outside
witness for the log. Whoever can read the operator's secret store can pose as the
relay to agents, as whoever could read the volume could before. The lock that keeps a
second broker out is in the database alone, so a failover must [fence the old
primary](deployment.md#after-a-database-failover), or two brokers can act.

An entry and the record of the last one are now
stored in one transaction. The log depends on the database for room, locks and
time: risk 14 names them. A log that is refused no longer stops the server, which
then gives no access and still ends it. A change that gives access and its entries
are now committed together, so neither exists without the other. Entries about what
already happened are now limited while the log takes nothing: 1000 wait in the
database and 1000 in memory, and the rest are only counted. A crash loses those in
memory, which only the server's log then has (risk 15 is loss of evidence). Risk 14
also covers a connection to the database that dies silently in an approval: further
requests and approvals wait for about 10 minutes, until the server exits and its
supervisor starts it again, while revocations do not take that lock. The ratings do
not change.

**2026-12-25, release 0.35.0.** Binding launcher policy to a trusted device
lets any process sharing its Serve capability request operations, choose
project labels and spend matching owner-approved rules. Trust all such
processes before enabling this mode. Restrict backend access to Serve,
verify that only one machine holds the capability and revoke the device
before reassigning it. Existing device enrollment alone grants no launch.

**2026-12-25, release 0.34.0.** Reviewed the new PostgreSQL authority
records, launcher bindings, saved decisions and Nomad management
exchange. A restored database can lose revocations or restore spent
uses. Keep launches disabled during recovery. Preserve closed
generations and reconcile the latest audit trail and upstream results
before resuming approval.

An offline catalog operator can add one
Nomad management identity while existing approvals remain valid.
This requires the pinned deployment and unchanged prior entries.
Freeze Connect edits during maintenance. Database locks cannot prevent
external credential rotation after the final version check.

A saved Nomad routing probe can reveal whether
the server knows a specific node ID during the rule's lifetime. The check
does not establish whether the node is reachable. Only a bodyless GET
for that exact UUID with no query qualifies. The broker discloses no node
address or other response data beyond the HTTP status. Exec remains a
separate owner decision.

Nomad logs and exec output can contain workload
secrets. Interactive input can issue commands beyond the initial command.
Only approve access to trusted workloads with that disclosure in mind.
Ending a stream does not reverse effects or guarantee process termination.

A separately enrolled launcher key can
register generations within offline bindings and learn a target origin.
The launcher must isolate its signer and verify the local checkout.
An owner may approve one operation or a bounded deployment, on the approval page of
[an ordinary request](proxy-operation.md#a-call-is-a-request). A deployment can authorize
a registration with lasting effects and disclose selected task logs.
The database, its backups and History now hold the method, path, namespace and region of each
operation, and the ID of the job that it registers or plans: a job name is visible there.
Queries, headers and the rest of a body are not stored.
Cleanup lookups are limited to the registered revision. Deletion
requires independent approval and can race a job replacement. The
owner can see the exact request, including its untrusted payload. A
malicious proposal could persuade the owner to approve lasting changes.
Treat an unfamiliar management operation as privileged code execution.

Interactive operations authorize future messages within the displayed
limits. The initial request digest cannot describe future input. Approve
interactive input only when the operator and workload are trusted. A
disconnect stops the broker stream and cannot undo commands already sent.

A management identity requires a dedicated
Nomad signer and mTLS key. At each lookup the broker compares management
keys with the active Nomad peers it can read, including when the requested
identity is a client. This detects reuse after rotation on the next lookup.
Connect reads are separate, so a concurrent change can escape that check.
Client identities are not compared with each other. Management stays outside
controller and agent grants. A consumed owner decision lets the broker's
Nomad adapter exchange a signed assertion for a local management token.
It checks the token lifetime and revalidates the target before forwarding.
The cluster can persist changes beyond token expiry. No external launch
route is enabled by the adapter itself. Owner-approved job operations can
disclose operational metadata, including names and placement counts.
The cluster must keep credentials and sensitive text out of these fields.
Filtered plans omit warnings and changed field values.

The standalone launcher trusts an enrolled
host supervisor and dedicated signing socket. Isolate both from the tool
and from untrusted same-user programs. The local HTTPS trust root is
temporary and scoped to one tool invocation. The broker still determines
the upstream and must independently authorize the exact request and
permitted output. An interrupted write may already have taken effect.
Managed profiles also trust the pinned host controller to verify and
monitor its caller. Closing the controller channel cancels pending work
and requests a generation close. It cannot undo a dispatched operation.
Standalone interactive exec additionally trusts the enrolled client
with bounded operator input after approval. The child never inherits
the host's terminal descriptor.

**2026-12-25, release 0.33.0.** Opt-in Nomad agent targets expose full API
responses under owner-approved methods, an exact path and a set of
policies and roles. Query strings and request bodies can change. The
broker verifies the returned ACL names and lifetime. The cluster controls
what those names allow. Keep the signing key separate from health targets.

**2026-12-24, release 0.32.0.** A health target issues a fixed jobs
query with an internal, short-lived client token. Only job names, states and
counts leave the broker. Keep sensitive data out of names. Their timing and changes disclose cluster activity. Grant
approval is bound to the policy name, credential configuration and output
contract. Limit the cluster binding to listing jobs and use separate
agent identities for independent approval rules.

**2026-12-24, release 0.31.0.** Credential values remain with Connect.
The new catalog stores destinations and bindings. Startup compares the
approved digest with the catalog and binds it to the broker audience.
Database access now exposes authorization records and authentication
verifiers. Managed connections verify TLS and hostnames. The broker also
trusts public roots, so restrict outbound access to the database service.
Isolate local sockets, restrict the runtime role and disable query
parameter logging. The broker requires one writable audit volume and one
active serving process. Stop writers for policy replacement and recovery.
The [migration procedure](postgres.md) covers validation and rollback.

**2026-12-24, AWS calls.** A configured controller can use STS to perform
one role-limited operation. The issuer and session stay in the broker.
Treat the role's upstream privileges as the maximum impact of a compromised
controller. Revocation does not roll back effects at the service.

**2026-12-24, explicit GitHub operations.** A controller can use an
unclassified repository endpoint only with an exact launch-bound route
and launch-bound rights. The operator and controller must assess the
request and any returned data. Sensitive rights still require a passkey.

**2026-12-24, AWS configuration.** Doctor can now inspect a dedicated
source key in Connect. Secrets remain in wiped buffers. The broker reads
policy structure locally and does not test or grant AWS access during
this check. Restrict the source principal to the intended roles.

**2026-12-24, Nomad.** A dedicated JWT key can exercise the rights mapped
in the cluster. Limit binding rules, isolate templates and restrict egress.
The broker verifies exact ACL names and expiry. A cluster administrator
can change their meaning. No access is enabled on upgrade.

**2026-12-24, parallel CLI profiles.** Profiles separate state and require
independently enrolled key-signed identities. They reduce accidental grant
reuse. Same-user access to files and sockets still needs OS isolation.

**2026-12-24, release 0.30.0.** Operators can delegate additional services
to trusted controllers. Review the scope of every target and response before
enabling access. Profiles separate enrolled identities on the CLI, while the
host remains responsible for isolating them. Doctor can inspect GitHub Apps
and release protection on request. The PostgreSQL import is a rehearsal and
leaves the running broker on SQLite.

**2026-12-24, doctor asks GitHub on request.** `warden-server doctor --check-github` finds a GitHub App,
the agents' or the release one, that covers every repository, a missing signers entry and an
unprotected release tag, which nothing checked before. It mints read-only tokens, uses none that GitHub
does not show to be as asked, and revokes them after use, also when its 2 minutes for GitHub are up. A
run that is killed can leave one valid for up to an hour, in no log or report. Only someone who can already run commands as warden
on its host can start it. No rating changes.

**2026-12-24, the Claude Code plugin in the CLI's archive.** Homebrew now installs the plugin's
marketplace with the CLI, under the same checksum and signed manifest, so an account need not load its
hooks from a checkout that an agent may write. The hooks still catch honest mistakes only, and fail
open when the folder is missing. No rating changes.

**2026-12-23, release 0.29.0.** This release holds the changes that the entries after that of
0.28.0 describe: part of a request can be approved, GitHub grants that nobody uses end, and only the
broker's key is trusted for releases. The ratings are those of the table below.

**2026-12-23, approving part of a GitHub token request.** The owner can now leave out repositories and
permissions before approving, where the only answer to a request that asked for too much was to deny it
or approve all of it. This helps against approving something one should not (risk 1), but
only when the owner uses it, so the rating stays. It adds a choice that comes from the browser. The
broker accepts only items that were asked for, binds the choice to the page and the passkey ceremony,
and checks the grant against the request again before storing it and at each use. Leaving something
out is not a ban, and the agent can ask again: see [the threat model](threat-model.md#github-tokens).
The same now holds for the HTTP methods of an API request, not its path: each proxied call checks the
grant against the record, and an automatic rule that covers the API can still give a method that was
left out. SSH, commit signing and release requests are still approved whole.

**2026-12-23, the earlier release key is retired.** `docs/release-signers` and the Homebrew tap's
copy trust only the key that warden's broker holds. A signature that verifies against them needs a
phone approval, so whoever holds the maintainer's earlier key can no longer sign a release (risk 12).
The list at the tags up to 0.28.0 still names it. The rating stays, because the rest of that risk is
as it was.

**2026-12-23, GitHub grants that nobody uses.** A GitHub token grant now ends by itself once its
agent has left it unused for 14 days, or 3 with a sensitive permission. This shortens how long a
forgotten grant is there for a compromised agent machine (risk 2) or a copied key (risk 9). It does
not stop someone who uses the grant now and then, and the owner can turn it off, so both keep their
rating. What it does not cover is in [the threat model](threat-model.md#github-tokens).

**2026-12-23, release 0.28.0.** This release holds the changes that the entries after that of
0.27.0 describe, and smaller hardening that the [changelog](../CHANGELOG.md) lists: separate keys for
commits and releases, SSH host keys only from the grant, and integer overflow checks in release
builds. The ratings are those of the table below. It is the first release in which the image digests
pass between jobs as job outputs, and in which a version's image tag is set once by
`scripts/tag-image.sh`: that script ran in tests only before it.

**2026-12-23, notice of a database that cannot be opened.** A server that cannot open its database,
as with a full disk or a damaged file, now stays up, tries again every 15 s and notifies the owner
after 5 minutes and daily while it lasts. Before, it exited and only its log said so. It serves
nothing meanwhile. Each try repeats the checks of a start on the directories, and only the first can
create a database, so that waiting cannot end in a server without the owner's agents, passkeys and
grants. A restart still can, as before. What waiting does not help, such as a database of a later
version, still ends the server without a notice. No rating changes.

**2026-12-22, outcome of a publish.** The broker's publish step sets the
approved tag itself. When GitHub does not confirm the publish, the broker reads
the release again, so that a release that went out is recorded and compared with
what was checked. When it cannot tell, it records that and tells the owner. Every
step that was used has an outcome in the audit log, and a time limit. The
steps of one release grant run one at a time. What remains is in
[the threat model](threat-model.md#phone-approved-releases). Risk 12 keeps its
rating: this makes detection more complete and does not prevent a write between
the checks and the publish.

**2026-12-22, token calls and relay reconnections.** GitHub token calls under a live
grant are now counted per agent before the App's item is read, those the device cache
answers included, so one agent key can no longer make the broker read it without a limit
(risk 13, rating unchanged). The policy is still read at each use. The relay also paces
connections that do not log in, per address and overall: beyond a burst, new ones wait for
their turn. This bounds how much input from peers without a grant reaches the SSH library. A flaw there
that takes a single connection is not affected. No rating changes.

**2026-12-22, second audit pass.** A change to the
[GitHub rules file](github-app.md#file-managed-approvals) now ends access even while the
audit log is stalled, as every other way of ending access does, and expiry no longer
waits for it either. Proxied answers that say they are partial are refused, so that
redaction sees whole answers (risk 8). A relay session that ends while it is being set
up always cuts its connection to the target. A login refused by the limit on sessions is
now in the audit log. What the daily limits count is stated exactly in
[the threat model](threat-model.md#proxy-mode-residual-risks). No rating changes.

**2026-12-22, notice of a refused or unavailable audit log.** The owner is now notified when
warden refuses an audit log that was cut, replaced or changed, and when it could not check or
write the log for 5 minutes, as with a full disk: when it begins and daily while it lasts, also
by a server that does not start because of it. Before, both showed only as failing requests and
in the server's log. Neither is sent more than once an hour while the database can store when
the owner was last told, however often the server is restarted. If it cannot, a server that does
not start stays up for up to an hour after a notice, so that its own exits do not repeat it. That
limit does not hold against something that stops the server during that hour and starts it again,
such as a monitor that restarts it because its health check fails: each start can then send the
notice again. Risk 15 keeps its rating: the notice makes such a change harder to miss, but
whoever controls the host can still
[stop the server or change the database too](threat-model.md#what-the-audit-log-can-miss).

**2026-12-22, number of unverified bodies.** The broker now reads at most 32
bodies at once with one agent's key before their signatures are verified, so
that small slow bodies sent with one key cannot hold all of the agent API's
connections. The connection cap still has no share per agent or address; what
remains is in [the threat model](threat-model.md#authentication-of-callers).
Risk 13 is updated and its rating stays: the change bounds one way to take up
the listener, not every one.

**2026-12-22, signed requests before verification.** The broker finds the
agent of a signed request by the public key in its signature, not by the name
it claims. A caller without an enrolled public key is refused before its body
is read, and the answer no longer tells whether an agent name exists. Bodies
sent with one agent's key may take at most a quarter of the 32 MiB read before
verification. What remains for a peer that has an agent's public key is in
[the threat model](threat-model.md#authentication-of-callers). Risk 13 is
updated and its rating stays.

**2026-12-22, offers listing.** The broker keeps the answer of
`GET /v1/offers` for a minute, or 5 seconds when something could not be
read, and shares it between agents. An agent key can no longer make it read
every target and API secret item as often as it likes (risk 13, rating
unchanged). Requests, approvals and uses still read the policy each time.

**2026-12-22, proxy checks prepared for 0.28.0.** Reviewed the rules for proxied
calls and redaction. Paths no longer pass with malformed, control or non-UTF-8
escapes, and refused headers are recognised in any punctuation. Responses are also
searched as UTF-16 and UTF-32, and one that declares a charset redaction cannot read
is refused. What remains: a service that answers in such a charset without declaring
it, and a server that maps lookalike characters to ASCII or trims spaces in paths.
An item these rules make invalid stops a broker on the local backend from starting,
so run the new version's doctor first. This change has no database migration.

**2026-12-22, audit log cuts.** Risk 15 is lower for cuts. The database now keeps the
number and hash of the log's last entry, and the server and the commands that write to the
log refuse one without it, so a log cut at the end of an entry is no longer accepted after
a restart, and waiting entries are not written to it. Whoever can change both the database
and the log is not stopped, and
[some cuts are still accepted](threat-model.md#what-the-audit-log-can-miss). Each entry now
also takes a database write. If that write alone fails, the entry stands and an error is
logged. The new `audit accept` command gives up missing entries on purpose: it runs only on
the host, needs the missing entry's number and records it. No agent or web route reaches it.

**2026-12-22, repository questions and refused mints.** Each agent now has
an hourly limit on the questions about repositories that make the broker
call GitHub, so one agent key can no longer spend the App's shared rate
limit that way (F25 fixed, risk 13). A mint GitHub refuses can cost one more
GitHub call, which reads what the installation holds. It stays inside the
hourly limit on tokens. The owner is now told of a release published unlike
it was checked even when the audit log cannot be written.

**2026-12-22, release workflow.** Each platform's image digest reaches the
job that tags the image as a job output, not as an artifact another job
could replace. Once set, a version's image tag is not moved by a rerun,
before or after the release is published, for versions whose tag includes
this change. Signing requires GitHub to hold the same
tag object that was verified. Risk 12 is updated and its rating stays.

**2026-12-22, unusable server clock.** While the clock cannot be read as a date,
nothing is requested, approved or used, and ending access still works, from the
owner's pages too: they say what is wrong and list what can be ended. A release
request over an agent's limits no longer reads the secret backend. No rating changes.

**2026-12-22, bundled SQLite 3.54.1.** The broker and the demo move from
SQLite 3.51.3 to 3.54.1, which fixes RUSTSEC-2026-0459. The exemption is
gone and finding F23 is closed. The database schema does not change.

**2026-12-19, release 0.27.0.** The broker compares the App
registration and installation and rechecks the selected permissions on
approval. The public references add names and levels to display. They
cannot supply missing App or installation authority. Unavailability may
prevent checking a lower rank. A future permission can become requestable
under an existing request-all policy and can fall under an existing
installation-wide Allow all rule. Admin requires an explicit extra.
A new name is treated as sensitive and excluded from defaults and
controller use. An issued token can outlive a change to GitHub settings.
This release changes no database schema. Check the live account,
installation and agent policy before relying on an existing rule.

**2026-12-18, release 0.26.0.** Reviewed both migrations since 0.24.0.
An upgrade enrolls no controller. The operator must provision the controller
and set its ceiling separately. A controller can exercise all operations
inside its operator ceiling without an additional passkey. The narrowest
safe starting point is one repository, metadata reads and no standing
rules in the controller. Git branch policy remains subject to changes at
the remote between validation and dispatch. Remote branch protections
must apply to the App. Revocation stops new use and interrupts streams.
An accepted write or a detached remote process may survive. A compromised
controller host can misrepresent the requesting process.

**2026-12-16, installation settings prepared for 0.25.0.** A file writer can interrupt
installation approvals and propose changes. Observed reductions persist
across restarts and revoke the rule's grants. Passkey review binds increases
to the agent key, account, installation and requested permissions. A host
administrator can still replace broker state. Issued tokens can outlive a cut.

**2026-12-16, installation approvals.** An installation-wide Allow all rule delegates
future GitHub permission and repository additions to the installation's
administrators. A compromised agent could exercise them immediately.
Use selected permissions and limit the installation to necessary repositories.
Pause and revoke stops new grants under that rule. Tokens already issued
can remain valid for an hour.

**2026-12-16, scheduled reads.** An enabled rule can repeatedly issue
read-only tokens for private review data. It binds the repository name and ID,
agent identity, App, read profile and time limits. The broker separates these
grants from manual renewals and ordinary token selection. Pause stops future
issuance. Tokens already issued remain usable through their GitHub expiry.

**2026-12-12, trusted device tokens.** Reuse extends the time a broker
memory disclosure could expose installation tokens. The broker keeps up
to 256 in volatile secret storage, rechecks grants on delivery and sweeps
near-expiry tokens. The device CLI still writes no tokens to disk. The
hourly limit still applies to every new mint attempt.

**2026-12-12, release 0.22.0.** Reviewed agent and release App selection,
repository discovery and grant checks across owner changes.

**Release App routing.** A broker or vault compromise now
exposes release authority across configured owners. Limit each App to
publishing repositories. A malformed mapping blocks all owners. A missing
route blocks the affected owner. Grants still bind the release App ID and
repository signing policy, and each step checks both.

**2026-12-12, multiple GitHub accounts.** Adding installations increases
the impact of broker or vault compromise and the number of items read
during discovery. A bad key can interrupt minting for all accounts.
Use separate private Apps with selected repositories. Separate brokers
are still needed for separate trust levels. The broker checks the account
as well as the repository ID before handing out a token.

**2026-12-12, release 0.21.0.** Reviewed device authentication, remembered
permissions and dependency updates. A trusted device can reuse a remembered
permission while the screen is locked. Remove the rule and revoke its grants
if the device is compromised. Disable the device in tailnet policy as well.
The relay now verifies RSA host keys with RustCrypto `rsa` 0.10.0. The
RUSTSEC-2023-0071 exception is gone. The GitHub Apps still sign through AWS-LC.

**2026-12-11, dependency age.** The shorter three-day waiting period leaves
less time to catch a broken or compromised release. CI and the release workflow
check both Cargo lockfiles, including transitive updates.

**2026-12-11, device authentication.** Enrolment extends trust
to the Serve proxy, the tailnet policy administrators and every process on
the selected device. Direct access to the backend would allow impersonation.
Keep this disabled on shared hosts. Restrict each source and review the
response data of any standing GET. Device mode skips the disk token cache,
but a leaked GitHub token remains usable for up to one hour. See the
[deployment checks](trusted-devices.md#before-enabling).

**2026-12-11, remembered permissions.** Risks 1, 2 and 9 now extend to
shells, API calls, signing and sensitive GitHub permissions. A compromised
agent key or enrolled device can obtain fresh grants with new daily budgets, even after the
owner revokes a single grant. The passkey review binds an exact scope and
shows the duration and optional end date. Remove the rule to stop reissue.
A changed goal alone does not prompt again. Review restored rules before
agents reconnect.

**Release 0.20.0.** This release adds automatic
GitHub approvals and request History, corrects local revocation handling,
and updates the dependencies described below.

**2026-12-11, P-521 and ECDSA updates.** The workspace and fuzz lockfiles
select the patched releases for RUSTSEC-2026-0662. This addresses dependency
risk 6. Both lockfiles also replace the yanked Serde packages with an
unyanked release that meets the dependency age requirement.
See [RustSec's affected API and key rotation guidance](https://rustsec.org/advisories/RUSTSEC-2026-0662.html).

**2026-12-11, automatic GitHub approvals.** Risks 1, 2 and 9 increase within
the scope of any enabled rule: an agent or a holder of its signing key can ask
repeatedly without a phone prompt. The reviewed rule binds the key, repository
ID and name, App installation, exact permissions and duration. A short grant
window does not limit how many times a valid rule can be used. The owner can
pause a rule and end its grants in one action. The GitHub token expiry still
applies. See [the threat model](threat-model.md#automatic-approvals).

**2026-12-03, release 0.19.0.** This release changes
owner-approved grant durations and updates passkey verification and dependencies.
The workspace and fuzz builds use the patched URL parser for RUSTSEC-2026-0592
and the same patched Curve25519 series across SSH certificate issuance, agent
keys, signing and the relay for RUSTSEC-2026-0620. They also use the upstream
`pin-project-lite` soundness fix. These changes address dependency risk 6.

Reviewed the WebAuthn 0.6.2 upgrade. The verifier replaces OpenSSL with
RustCrypto through `crypto-glue`, changing the dependencies covered by risk 6.
The compatibility suite drives approvals through the broker with credentials
enrolled on WebAuthn 0.5.5 and checks refusal of invalid assertions.

Reviewed the move to owner-selected durations through
365 days for every grant type. The changes to risks 1, 2, 5 and 9 are below.

**On 2026-11-20, checked for release 0.18.1 at `main` commit `4caff71`: each change since 0.14.0 that moves a risk has its update below (GitHub token permissions, sensitive permissions, requested extras, the agent hook and plugin, the revoking instructions, in 0.17.0 one GitHub grant per set of extras with extras only when named, and in 0.18.0 the sensitive permission `actions_variables`, named `variables` in 0.18.0 and renamed in 0.18.1 with no change of risk); the CLI's token cache keyed by permission set, the relay's recorded stop reason, the `chrono` advisory ignore, the release instructions and the dependency updates move none. The last full review covered release 0.14.0, at `main` commit `a34bc79`. The
release adds `warden list` and `warden prime`, and the audit log's limits (both below).
The review for 0.13.0 (2026-11-12, at `a401590`) covered repository-scoped GitHub grants
(risks 1 and 2, F24) and the manifest signed through the broker (risk 12, below). The
review for 0.12.0 checked the ranked risks and findings against the changes
since 0.11.0: phone-approved releases (risks 1, 2 and 12). An agent can ask the owner to
approve one release, bound to a repository, a tag and a commit and checked against what
GitHub says; the broker then makes the tag, signs and attaches the manifest and publishes
the draft with release keys and a release App that it alone holds, one grant per release.
The accepted gap is that the agent's routine GitHub token can still publish a draft early,
which costs that version its manifest and not the integrity of a release (see
[Phone-approved releases](threat-model.md#phone-approved-releases)). The release is also
the first with the token renewal notice, a dependency update for RUSTSEC-2026-0486, and the
`warden setup` path fix, which move no risk. It ships OpenSSL 3.5.9, which five Low
advisories of 2026-11-10 affect, fixed in a 3.5.10 not yet released; they concern AES-GCM-SIV,
CMS and QUIC, which warden does not reach (it links OpenSSL only through webauthn-rs), and the
pin moves when 3.5.10 is out (#228). It did not repeat the full reading of the
documents against the code. Updated on the same day, for the next release, with `warden list`
and `warden prime` ([#246](https://github.com/caldrin-dev/warden/issues/246)): any agent key
can now list the targets and API secrets the owner has not hidden, with their addresses by
default, and ask whether warden covers a repository it names (risks 9 and 13, F25). See
[What an agent can learn about what warden covers](threat-model.md#what-an-agent-can-learn-about-what-warden-covers).
Updated on 2026-11-14 for the audit log's limits ([#265](https://github.com/caldrin-dev/warden/issues/265)):
proxied calls have a daily limit per API grant, and the entries of calls refused before they
start are limited. This adds risk 14 and F26 to F29 and moves the audit log rewrite to risk 15.
Updated the same day for the size of audit entries ([#273](https://github.com/caldrin-dev/warden/issues/273)):
every refusal reason and error message in an entry is cut to 512 bytes as the log writes it,
except the note that quotes an entry written late, which the threat model lists (risk 14).
Updated the same day for the permissions of GitHub tokens ([#276](https://github.com/caldrin-dev/warden/issues/276)):
the owner can configure a default set wider than the four that were fixed, held by each grant, shown on
the approval page and bound into its digest, with the sensitive permissions kept out of the default. This moves
risk 1: a GitHub token grant now allows what the owner's default allows, not always the four (see
[GitHub tokens](threat-model.md#github-tokens)).
Updated on 2026-11-15 ([#308](https://github.com/caldrin-dev/warden/issues/308)): the hard ceiling is
replaced by sensitive permissions, refused in the default and allowed in `extra_permissions`.
This moves risks 1 and 2 from the code's list to the owner's allowlist.
Updated the same day for requested permissions ([#282](https://github.com/caldrin-dev/warden/issues/282)):
an agent can now name extras from that allowlist with `--extra-permissions`, the owner sees and approves
each on the phone, a grant with a sensitive extra lasts 1 hour at most, and a mint can only narrow the
grant's set. This makes risk 1 depend on the allowlist and on the goal the owner reads.
Updated the same day for the agent hook and the Claude Code plugin ([#199](https://github.com/caldrin-dev/warden/issues/199)):
`warden hook check` flags shell commands that go around warden, and `warden setup claude`
installs a plugin, pinned to the CLI's release tag, that runs it. This adds risk 16: the hook
catches mistakes and is not a boundary, and the plugin comes from this repository (risk 12).
Its `owner-github` signal, added the same day, reads git's configuration files and the first
`gh` on the hook's `PATH`, as regular files of 64 KiB at most, without running either: risk 16 stands.
Updated the same day for the agent instructions on revoking: an agent now reuses a live grant
instead of asking again, its own when the goal covers the work and another session's only when it
cannot do harm and has the same target, user or repository; it revokes right after use only the
grants that can do harm (SSH as root or a user that can run `sudo`, API grants that change
something, unfinished release grants, sensitive GitHub permissions) and lets the window bound the
others. Asking the owner for the same everyday grant several times a session wore down the
attention each approval needs, so risk 1 (approving by reflex) is meant to go down. Risk 2 moves
the other way: everyday grants now stay live until their window ends, between tasks and across
sessions on purpose. That is up to 30 days by default for commit signing (90 at most) and for a
GitHub token grant, the long-lived cases its damage column names.
Updated on 2026-11-17 for one GitHub grant per permission set (warden-dqs): an agent can hold,
on one repository, grants with different extras, and approving one no longer ends the others.
A token now carries an extra permission only when the request names it; a plain mint gets the
owner's current default, limited to what the grant holds, from the least privileged grant
covering the repository. Risk 2 goes down: until now, while an extra was granted, every session
of the agent got it in every token without asking. It also goes up a little: a superseded grant
stays live until it is revoked or ends, where approving used to end it; a sensitive grant still
lasts 1 hour at most. Naming is not a boundary between sessions, which share one agent
([GitHub tokens](threat-model.md#github-tokens)).
Updated on 2026-11-20 for the `actions_variables` permission (warden-rrq.9; 0.18.0 named it `variables`, which is not GitHub's key, and 0.18.1 renames it, warden-rrq.10, with no change of risk): it is sensitive, so only the
owner's `extra_permissions` can hold it, an agent has to name it, and its grant lasts 1 hour at
most. `actions_variables:write` sets a repository Actions variable that a workflow can expand in a `run:`
step, which runs with the repository's secrets, or in `runs-on`, with no pull request review, and the
value outlives the grant: the family of `environments`. No risk changes rating; risk 1 (approving by
reflex) is why it is not an everyday permission.**

**This is the project's own assessment. It is not an independent review, audit
or penetration test.** warden has not had one. The people and tools that wrote
warden also wrote this, so read it as a statement of what the project knows, not
as proof that nothing else is wrong.

**How it was done.** A coding agent, working for the maintainer, read the
documents against the source and looked at the project's alerts. Nothing was run
against a live deployment, the dependencies were read only where this page says
so, and no attack was attempted.

**When it is updated.** When a change moves a risk below (see
[`AGENTS.md`](../AGENTS.md)), and at the latest with each minor release. Change
the date at the top and say what the new version covers.

The [threat model](threat-model.md) says what warden protects and which risks are
accepted, and the [assurance case](assurance-case.md) gives the reasoning and the
code. To report a problem, see [`SECURITY.md`](../SECURITY.md).

## Ranked risks

Most important first, by how likely each one looks and how much damage it would
do. The ratings are judgement, not measurement. warden is young, with few users
and no incident history to learn from.

| # | Problem | Likelihood | Damage | What limits it | What you can do |
|---|---|---|---|---|---|
| 1 | **The owner approves something they should not**: a persuasive goal from a prompt-injected agent, or a reflex tap after many requests. | High | High: whatever the grant allows for the duration the owner approves, up to 365 days. A GitHub token covers one repository of its grant, which the owner approves by name, with the permissions the owner configured (the four write and read ones unless changed) and any extras the agent asked for and the owner approved: whatever the App holds, administration and workflows included, unless the owner set `extra_permissions`. It can still open issues (and, to be assumed, comment) on public repositories, installed or not (F22, F24). A release grant lets the broker sign and create one tag at one commit, sign a manifest of whatever the agent hashed, and publish a draft, all as the owner approved them on the phone. A rule for the next releases does that for up to 20 releases that the owner has not seen, of any commit on the default branch | The scope is shown, read-only is the default, and the page shows the requested duration and lets the owner edit it before approving. A session label and a link are shown as the agent's claim, and a link only to hosts the owner listed. The fingerprint is shown as words, easier to compare, with the same 48 bits. A request that its agent stopped waiting for is cancelled after two minutes. warden cannot judge a goal. | Read the scope. Choose short durations and least-privileged accounts. Deny what you did not expect. |
| 2 | **A compromised agent machine uses a live grant**, for another task or for an attacker ([#49](https://github.com/caldrin-dev/warden/issues/49)). | High, if agents read untrusted content | Medium to high: bounded by the grant. A commit signing grant signs whatever the agent commits, with no prompt, for its whole window, and those commits show as verified. **A GitHub token is a credential the agent holds**: it works from anywhere for an hour, for one repository, and neither revoking the grant nor its expiry recalls it (up to an hour past the grant's end), so a stolen one cannot be stopped but by suspending the App | Short windows, scope, audit. Secrets and credentials stay on the broker in proxy and relay modes. The commit signing key stays on the broker, signs only commits, and every signature is in the audit log. The GitHub App's key stays on the broker. Tokens have at most the permissions of the grant, each shown on the phone, the sensitive ones (workflows, administration, secrets, environments, webhooks, organization ones) in red. Every session of the agent gets all of them. The broker can mint them for the approved duration. Each token lasts up to an hour, and every mint is in the audit log. The release key and the release App's key stay on the broker, which creates the tag and publishes itself and gives the agent no token; each release step runs once and is audited.  | Reuse a live grant only for work its goal covers. Revoke the grants that can do harm when done, and let the window bound the rest. Separate OS users and keys for work that must not share grants. Keep code review as the check on what lands: [a signature is not a review](threat-model.md#commit-signing). Install the GitHub App only on repositories you chose, with rulesets on GitHub that require your review: [the three levels](github-app.md#the-three-levels-per-repository). |
| 3 | **A deployment mistake removes a control**: an approval port an agent machine can reach, a listener another process can reach, or Funnel left on. | Medium: the setup has many steps, and warden cannot see the tailnet policy | High: the header can be forged. With it, an attacker can read the history and pending requests, deny and revoke, replace a request's approval link so that the owner's page fails, and show an agent's approval prompt to the owner on the wrong device. It still takes a passkey, or an approver device, to approve. | `doctor` checks what it can, and [says what it cannot](configuration.md#checking-a-setup). The agent API and the approval listener refuse Funnel. | Follow [Deployment](deployment.md). Do the by-hand checks `doctor` lists. Test the tailnet policy. |
| 4 | **A certificate target accepts more than it should**: it trusts the CA for any principal. | Medium: a per-host setting that is easy to get wrong | High: an approval for one target works on others | Principals name the target. | [Set targets up](ssh-targets.md) for their own principal only, and test that another target's certificate is refused. |
| 5 | **Certificate access outlives its revocation, and its window** ([#35](https://github.com/caldrin-dev/warden/issues/35)). New logins work until the certificate expires. A login already open is not ended by revoking, by expiry, or by removing the CA. | Medium | Medium to high: new logins until certificate expiry, up to 365 days from approval. An open session or a process it left running can continue after expiry | The owner chooses the duration that limits new logins. The ephemeral key exists only in memory. Nothing in warden reaches an open session. Relay mode ends sessions. | Use relay mode where a session must be ended. In an emergency, [remove the CA and end the sessions on each target](assurance-case.md#the-ssh-ca-key). |
| 6 | **A vulnerability in a dependency that handles untrusted input**: `russh` on the relay (before login too), `axum` and `hyper`, and `webauthn-rs` with its RustCrypto backend. `rsa` is a pre-release through `russh`. | Medium | High, up to the broker: the broker can read the whole vault | Tailnet policy in front of every port. `cargo deny` nightly, Dependabot, memory-safe code. The relay can be left off. | Keep up with releases. Narrow who reaches each port. Leave the relay off if you can. |
| 7 | **A bug in warden's own parsing or policy checks**: proxy rules, redaction, signature checks, the framing around P-256 verification, the CLI's `ssh-agent` client. Fuzzing is young and covers only part of this (not the CLI's `ssh-agent` client; the relay's SSH input is [`russh`'s to parse](assurance-case.md#ssh-input-before-login), risk 6), and coverage says which lines ran, not that their results were checked ([#97](https://github.com/caldrin-dev/warden/issues/97)). | Medium | Medium to high | Unit and integration tests, a scheduled fuzz job that also checks path escapes, refused header families and charsets, Rust's memory safety, typed input. | Report what you find. |
| 8 | **The API origin handles the secret badly**, or a response leaks it in a form redaction does not catch. | Medium, depending on the API | Medium | Redaction, in UTF-16 and UTF-32 too; no compressed or partial responses and none that declare a charset redaction cannot read; exact origin. [The real control is the destination rule](threat-model.md#proxy-mode-residual-risks). | Give secrets the least scope the service offers. |
| 9 | **An agent's key is copied**: a bearer key, or a signing key kept in a file. It can use the agent's live API grants, within their scope and with the answers: writes too, if a live grant allows them. It can also list and revoke the agent's grants, list and cancel its requests, collect an approved API grant, sign commits under a live commit signing grant, mint GitHub tokens under a live GitHub token grant, list the targets and API secrets the owner has not hidden, with their addresses by default, and ask for more. It cannot approve anything, or use a live SSH grant without that grant's ephemeral key. | Low to medium: a bearer key is on the machine, or in its environment | Medium to high: bounded by what is live or later approved, up to 365 days per grant, and the owner sees nothing new unless it asks for something. What an automatic approval rule for that agent allows, it gets without asking the owner, for a bearer key too | A bearer key works only with the owner's login. A signing key has no such check, only the tailnet policy. A key in hardware cannot be copied. Calls are audited under the agent's name. | Use a hardware key where the machine has one. Keep API grants short and read-only. `warden-server agent revoke` as soon as you suspect a copy. |
| 10 | **The warden host is compromised.** | Low to medium, depending on what else runs there | Critical: every secret in the vault, and the ability to issue grants. With the [local backend](local-backend.md), the secrets are on the host itself, with no read-only token boundary | Non-root, distroless, no capabilities, restricted egress, and an image with nothing its user can write. | Treat the host like your most sensitive target, and run nothing else untrusted on it. |
| 11 | **The vault or the Connect token leaks**, or Connect's traffic is read on a network that is not private. | Low | Critical: the same secrets | A token limited to one vault; isolated network. warden [refuses plain `http`](configuration.md#plain-http) to a host that is not clearly local or private, unless the owner opts in. | A read-only token for one vault. Connect on its own network, or over the tailnet or TLS. |
| 12 | **The release pipeline or a maintainer account is compromised.** warden has one maintainer. | Low | Critical for those who upgrade | Signed commits, protected branch, pinned actions, attestations, and from 0.9.0 a manifest the maintainer signs off GitHub. Nothing enforces that signing step. The server builds only after the CLI, its packages and the image are attested. Older releases also built the demo last. That ordering covers nothing earlier: `ci` and the image build run all the workspace's build scripts before or alongside the CLI's build, and the packages are checked in the job that makes them ([not covered yet](verifying-releases.md#not-covered-yet)). After 0.27.0 the image digests pass between jobs as job outputs, so no other job can swap them. The packages are not signed with a package key, so only these checks cover them. From 2026-11-08 a Homebrew tap installs the CLI. A published release's bump merges by itself once the tap's CI has checked its checksums against the signed manifest. The token that opens it can write to the tap only, and any change to the tap but such a bump needs the maintainer's signed commits. The commit signing key refuses tags and must not sign releases. 0.10.0 is the first release to run these jobs on a real tag. Releases made through the broker's release steps rest on a key that lives only in the broker and a phone approval, which a rule for the next releases gives ahead, for releases nobody has seen yet, but **two things stay open**: the agent's routine GitHub token can publish a draft early and so cost a version (accepted, [threat model](threat-model.md#phone-approved-releases)), and until agents run as a separate user ([#186](https://github.com/caldrin-dev/warden/issues/186)) they can read the owner's `gh` token, which has administrator rights, and change a tag ruleset or make a tag without an approval. From 0.13.0 the manifest is signed through `warden release sign-manifest` with a key that lives only in the broker, listed in `docs/release-signers` under the identity `warden-release`. The maintainer's earlier key is off that list since 2026-12-23, so a release signed with it fails verification against today's list. | Pin the image by digest and [verify the release](verifying-releases.md), packages included. |
| 13 | **An enrolled agent or a trusted app floods the owner**: many requests and notifications, and disk use (risk 14). See F3 below. | Low: needs an enrolled key, or a launcher's key or a credential of its launch | Medium: bounded at 3,600 notifications an hour per agent by default, which still makes risk 1 somewhat more likely. A launcher is bounded far higher: 128 notifications in a minute and 1,024 in 15 minutes per app, and no cap on them is built yet. A call of it that you approve is sent once, so read each as you would an agent's | Dedupe per target or scope, and [per-agent limits](configuration.md#request-limits). Commit signing has a daily limit per grant and GitHub tokens an hourly limit of 60 per agent, and refusals beyond 30 a minute are counted, not recorded one by one, so none of them fills the audit log's disk or uses up the GitHub App's rate limit through mints. Asking whether warden covers a repository mints a token at GitHub for each repository not asked about in the last 5 minutes, and has its own limit of 60 such questions an hour per agent (F25). Listing pending requests or offers notifies nobody; `GET /v1/offers` reads every target and API secret item, secret values included, about once a minute for all agents together, or every 5 seconds while something cannot be read, however often it is called. Waiting long-polls are capped per agent, bodies read before their signature is checked share one budget, of which one agent's key gets at most a quarter and may have at most 32 bodies being read at once, and each listener caps its connections, so that agents cannot stall the approval UI ([threat model](threat-model.md#authentication-of-callers)). Revoking the agent stops it, and removing the app or its role stops a launcher. | `warden-server agent revoke`, or remove the app. Lower the limits if you see this. |
| 14 | **The database's disk fills, its write lock stalls or it stops answering, so the audit log takes no entry and access stops for every agent.** The log is a table in the broker's database. It is append-only and never rotated, and warden fails closed when it cannot be written, so anything that writes entries without a bound ends there. See F26 to F29 below and [the threat model](threat-model.md#what-the-audit-log-can-miss). | Low: every source of entries has a bound that does not depend on who asks. Proxied calls and relay sessions need an enrolled key and a phone-approved grant. Refused relay logins need no key, so any peer that reaches the relay port can ask for them. Those are bounded at 10 entries a minute overall, 5 a minute per address (per /64 network for IPv6), plus one summary a minute: about 5 MB a day, whoever asks and from however many addresses. The pre-authentication limiter and the SSH library's delay slow such a peer further, but the rating does not rely on them. The bound keeps the log's growth to a rate the owner can watch; it does not remove the need to watch the disk | High: no request, approval, proxied call or session can start until the disk has room or the database answers again. Revoking and the other ways of ending access do not wait for the log, but they need a database that takes writes: with a full disk or a stalled lock they fail with an error and have to be made again. A connection to the database that dies silently in an approval holds up further requests and approvals for about 10 minutes, until the server exits and its supervisor starts it again, but not revocations | Proxied calls and relay sessions have a daily limit per grant (10000 and 1000 by default), each entry has a size bound (a proxied call's outcome is cut to 512 bytes, its URL and method too, a relay session's command to 200 characters, and refusal reasons and error messages to 512 bytes (with the one exception the threat model lists)), and the entries of proxied calls refused before they start (30 a minute per agent), relay sessions refused after login (30 a minute per grant) and relay logins refused (5 a minute per address, 10 overall) are counted beyond that. Commit signing, GitHub token and release refusals and local backend errors are limited separately. The most each can write a day, from 2 MB for a relay grant to 67 MB for an agent's refused calls, is in [the threat model](threat-model.md#what-the-audit-log-can-miss). | Watch the disk and the audit log's growth, and alert before it fills. Revoking the agent stops its entries. |
| 15 | **The audit log is rewritten** by someone who controls the host, or by an administrator of the database, who needs no access to the host. | Low | Medium: loss of evidence | The hash chain catches partial edits. The database also keeps the last entry in another table, so warden refuses a log that was cut or replaced, also after a restart. The documented grants give the broker's role no right to change or remove an entry. None of this stops someone who changes [both tables, or restores an older database](threat-model.md#what-the-audit-log-can-miss). | Keep backups, or regular `audit export` files, somewhere neither the server nor the database's administrators can modify. |
| 16 | **The agent hook is taken for a boundary**, or an agent goes around it: it runs as the agent's user, which can edit its `[hook]` settings and offers cache or remove the plugin, it reads only the command's text, which can be obfuscated, and it sees only the Bash tool ([#199](https://github.com/caldrin-dev/warden/issues/199)). | Medium, for an agent that means to | Low: no control relies on it, and the agent still holds no secret or key, so going around it reaches only what the agent could already reach | Messages name only the host, origin or tool, never the command; no network call; exits 0 whatever happens; the plugin is pinned to the CLI's release tag, which cannot be replaced, and runs only `warden` commands ([threat model](threat-model.md#the-agent-hook)). Claude Code does not check the tag's signature (risk 12). | Treat it as a reminder for honest agents. Keep the agent from holding credentials of its own, which is what warden is for. |

## Findings of this review

What reading the documents against the code turned up. As far as reading the code
could show, none of these is a way in, but that is not proof: F6, for one, rested
on Tailscale behaviour that was not tested. Documents that were wrong are corrected
in the same change that added this page. The others need a code change or a
decision by the maintainer, and stay open until then.

| # | Finding | State |
|---|---|---|
| F1 | **The design overstated the approval binding.** It said the passkey signs a hash of the request and window. It signs a random challenge from `webauthn-rs`, and the binding is state on the server ([`approval/passkeys.rs`](../crates/broker/src/approval/passkeys.rs)). The threat model already said so. A broker that is trusted loses nothing, but the signature alone does not prove what was approved, so the audit trail cannot be checked that way either. | Document corrected. A signature over the request was [considered and not planned](design/passkey-binding.md). |
| F2 | **The design said a CA rotation procedure was documented. It was not.** | [Added](assurance-case.md#the-ssh-ca-key). Not yet run against a live deployment. |
| F3 | **Nothing limits how many requests an agent makes.** Dedupe is per target, and per secret and scope for API requests, so an agent can vary the path prefix, or cancel and ask again, and each new request notifies the owner. The `requests` table and audit log also grow without limit. No document mentioned it. | Fixed in [#113](https://github.com/caldrin-dev/warden/issues/113): [per-agent limits](configuration.md#request-limits), with what remains in the [threat model](threat-model.md#accepted-residual-risks). |
| F4 | **A certificate's `cert_issued` entry can be missing.** The approval is committed and audited first, then the issue entry is written; if that write fails, it is logged and the grant stands (`approve_finish` in [`approval/decision.rs`](../crates/broker/src/approval/decision.rs)). The design says each issue is audited. The `approved` entry names the grant, so the loss is small. | Fixed in [#114](https://github.com/caldrin-dev/warden/issues/114): the entry is written with the approval, and the certificate is not given out if it cannot be. |
| F5 | **Making an enrollment code is not audited**, though enrolling a passkey with one is. Only someone on the host can make one. | Fixed in [#114](https://github.com/caldrin-dev/warden/issues/114): `enrollment_code_created`, and no code without it. |
| F4a | **Ending access depended on the audit log.** Found while fixing F4. A revocation needed its entry written first, and writing the log could hold up other changes. | Changed on purpose: stopping access matters more than recording it. The entry waits in the database and reaches the log once it works, and the owner is warned until then. See [the threat model](threat-model.md#what-the-audit-log-can-miss). |
| F4b | **A proxied call or relay session did not check its grant again after recording its start.** A grant that ended during that write could still be used. | Fixed: both check again before anything goes out. |
| F6 | **The approval listener has no Funnel check.** Unlike the agent API, it relies on Funnel requests not carrying `Tailscale-User-Login`, as Tailscale documents. That was not tested here. Adding `refuse_funnel` to that router would make this independent of Tailscale's behaviour. | Fixed in [#115](https://github.com/caldrin-dev/warden/issues/115): the approval router refuses Funnel requests as the agent API does. |
| F7 | **`WARDEN_OP_CONNECT_URL` and the notifier URLs accept plain `http`.** This is deliberate for Connect on an isolated network, and for a local Home Assistant, but it was not written down as a choice. The approval link in a notification is useless without the owner's identity and a passkey. | Fixed in [#115](https://github.com/caldrin-dev/warden/issues/115): plain `http` is [refused](configuration.md#plain-http) unless the URL shows a local or private host or the owner opts in for that variable. |
| F8 | **The threat model said the broker holds the CA key in memory.** It reads the key at each approval and drops it after signing. Still true: anyone in control of the process can fetch it with the token. | Document corrected. |
| F9 | **The protocol said the owner may approve a *shorter* window.** The owner can approve a longer duration than requested, up to 365 days. The agent reads `not_after` from the approval. | Document corrected. |
| F10 | **Open alerts at this date**, checked again on 2026-11-07. Five Scorecard alerts about project practices (CII badge, code review, maintained, vulnerabilities and branch protection), tracked under [#93](https://github.com/caldrin-dev/warden/issues/93). No CodeQL or Dependabot alert is open. | Open under #93. |
| F11 | **The reason on `deny.toml`'s `RUSTSEC-2026-0387` exemption is out of date.** It says "only Ed25519 is used", but P-256 signatures are verified through that code. Verification handles no secret, so the exemption still seems right. | Resolved by [#118](https://github.com/caldrin-dev/warden/pull/118), which removed `crypto-bigint` 0.5 and that exemption. |
| F12 | **`subtle` is listed in `[workspace.dependencies]`, and no crate uses it directly.** True up to 0.27.0. | Fixed: removed, and CI now refuses an unused dependency. |
| F13 | **The documents said a copied bearer key can only create requests.** `proxy_call`, `list_grants` and `revoke_grant` in [`api.rs`](../crates/broker/src/api.rs) take the same `AuthedAgent` as creating a request, so any copied agent key can use the agent's live API grants and manage its grants. | Documents corrected, and the risk re-rated (risk 9). The code does what it should: a key is the agent. |
| F14 | **The documents treated a certificate's expiry as the end of access.** `sshd` checks a certificate when it authenticates, and not afterwards. On a throwaway OpenSSH 10.3 server on 2026-11-01, a session outlived its certificate's expiry, and outlived removing the CA with a reload, while new logins were refused in both cases. On OpenSSH 9.2 in a Debian 12 container, `usermod --expiredate 1` refused new logins and did not end an open session, and with `UsePAM yes`, `passwd -l` and `usermod -L` did not stop certificate logins at all. warden sees none of it. | Documents corrected, and risk 5 re-rated. [#35](https://github.com/caldrin-dev/warden/issues/35) covers what to do about it. |
| F15 | **Certificate logins are not in the audit log.** They go straight to the target, so warden records the issue and not the use. The target's `sshd` logs each login with the certificate's key id, `warden:<agent>:<grant id>`. Interactive input to a relay session is not recorded either. | Documents corrected. Ship the targets' logs if you need this trail. |
| F16 | **warden does not check the length of a pinned RSA host key.** An earlier draft of the [assurance case](assurance-case.md#key-lengths) said `ssh-key` refuses one under 2048 bits. That check exists only in a conversion this path does not use. It affects only keys the owner pins. | Documented. Refusing one at parse time would need a code change. |
| F17 | **The Pending page lets the owner's login do more without a passkey.** Found in review of [#145](https://github.com/caldrin-dev/warden/pull/145). With that login alone, someone can see pending requests, deny them, and keep replacing a request's approval link, so every page the owner opens fails before the passkey finishes. Where an agent has browser tools next to a usable passkey, the login can also raise a real prompt, and only the owner's attention stops it. | [Documented in the threat model](threat-model.md). It still takes a passkey to approve, and passkey prompts are limited per request. See risk 3. Not tested on a real phone. |
| F18 | **Commit signing had not reached this page or the design.** [#153](https://github.com/caldrin-dev/warden/pull/153) documented it in the threat model, but the ranked risks still said no grant lasts past 4 hours, and the design listed only the three access modes. | Corrected in the 0.10.0 review: risks 1, 2, 9, 12 and 13, and the design's opening. |
| F19 | **The CLI's `.deb` and `.rpm` had not reached the threat model.** [#165](https://github.com/caldrin-dev/warden/pull/165) documented them in the usage and verification guides only. | Corrected in the 0.10.0 review: [the threat model](threat-model.md) says what covers them. |
| F20 | **GitHub tokens break the rule that an agent never holds a credential**, which this page, the README and the assurance case relied on. The token is a bearer secret for an hour, covers every repository of the App's installation, and a revoked grant does not recall it. | Documented in [the threat model](threat-model.md#github-tokens) and [GitHub tokens for agents](github-app.md), and risks 1, 2 and 9 changed. The owner's setup on GitHub, not warden, bounds what a token can do. Checked against real GitHub on 2026-11-09: see F21 and F22. |
| F21 | **The deployment guide's egress rules left out `api.github.com`.** Found on 2026-11-09 by the first mint against real GitHub, from a broker whose egress was locked as the guide says: every mint failed with `503`. | Corrected: [the deployment guide](deployment.md#lock-wardens-egress) and [GitHub tokens for agents](github-app.md) say the broker needs it. |
| F22 | **A token can post on public repositories the App is not installed on.** Found on 2026-11-09: a token opened an issue on a public repository of the App owner's account outside the installation, since that takes only read access and an installation token can read public repositories. Other accounts' repositories were not tried. The documents said a token covers the installation's repositories. Since grants are scoped to repositories, see F24: it measured only a public repository the App is installed on, so F22 stays to be assumed for scoped tokens. | Documented in [the threat model](threat-model.md#github-tokens) and [GitHub tokens for agents](github-app.md#what-an-agent-gets). warden cannot narrow it. |
| F23 | **The SQLite that `sqlx` bundled was affected by RUSTSEC-2026-0459.** SQLite before 3.54.0 can return uninitialised memory when it opens a database with a crafted `-wal` file. It was exempted in `deny.toml` ([#198](https://github.com/caldrin-dev/warden/pull/198)) while `sqlx` accepted only `libsqlite3-sys` below 0.38. | Closed by [#197](https://github.com/caldrin-dev/warden/issues/197): `sqlx` 0.9.1 accepts `libsqlite3-sys` 0.40.0, which bundles SQLite 3.54.1. The exemption is removed. |
| F24 | **A GitHub token covered every repository of the App's installation.** Closed by repository-scoped grants ([#230](https://github.com/caldrin-dev/warden/issues/230), [#234](https://github.com/caldrin-dev/warden/issues/234)): a token is asked of GitHub for one repository id. Measured on real GitHub on 2026-11-11: a token for repository A got 403 creating a branch, opening a pull request, commenting or editing issues on B, and 404 reading a private B, but could still open a new issue on a public repository the App is installed on. That is the only public-repository case measured for scoped tokens; F22 still applies to be assumed (issues, and presumably comments, on public repositories the App is not installed on, anyone's). | Documented in [the threat model](threat-model.md#github-tokens) and [GitHub tokens for agents](github-app.md#what-an-agent-gets). What remains: the owner approving the wrong repository, issues, and presumably comments, on public repositories installed or not (F22, untested for scoped tokens), and a token valid for up to an hour per repository after a revocation. warden cannot narrow the first two further. |
| F25 | **Asking whether warden covers a repository spent the agent App's rate limit at GitHub, unlimited and unaudited.** Found in review of [#246](https://github.com/caldrin-dev/warden/issues/246). `GET /v1/offers/repository/{owner}/{name}` needs only an agent key, and each question no kept answer covered minted an installation token at GitHub that the broker dropped. Nothing limited those questions, and the App's rate limit is shared by every agent, so they could delay or fail real mints. The shared cache also lets an agent tell from timing that some agent asked about a repository recently; the answer is the same for every agent. | Fixed in [#254](https://github.com/caldrin-dev/warden/issues/254): each agent may ask 60 uncached questions an hour, apart from its limit on tokens, and names that differ only in case share one answer. The call is still not audited, and the timing remains, both [accepted](threat-model.md#what-an-agent-can-learn-about-what-warden-covers). The server log records each call with the agent's name. |
| F26 | **A loop of proxied calls, or of calls refused before they start, could fill the audit log's disk.** Found in review of the audit log's limits. Each call that was sent wrote two entries, and each call refused by the policy, a changed secret or a limit wrote one, with no bound on how many in a day. One live API grant was enough, a read-only one included, and an agent that loops refused calls needs no grant at all. The log is never rotated, and a log that cannot be written stops every agent. | Fixed in 0.14.0 by [#265](https://github.com/caldrin-dev/warden/issues/265), [#268](https://github.com/caldrin-dev/warden/pull/268) (the shared limiter) and [#271](https://github.com/caldrin-dev/warden/pull/271): a [daily limit of calls per API grant](configuration.md#optional) (`WARDEN_PROXY_MAX_CALLS_PER_DAY`, 10000 by default), and 30 entries a minute per agent for refused calls, the rest counted in `proxy_calls_refused_held`. A refusal quoting an agent's header name was first recorded whole, up to 64 KiB an entry; the outcome is now cut to 512 bytes, and the worst entry is about 1.5 KB. The sizes and the most proxied calls can grow the log in a day are in [the threat model](threat-model.md#what-the-audit-log-can-miss). |
| F27 | **Any peer that could reach the relay port could fill the audit log's disk, with no enrolled key.** Found in review of the audit log's limits, in `main` at `189a041`. The relay wrote a `relay_login_refused` entry for every connection that offered a key and failed to log in. Nothing limited how many, except the pre-authentication limiter and the SSH library's one second delay after a failed login. The log is never rotated, and a log that cannot be written stops every request, approval, proxied call and session, for every agent. An agent with a relay grant could also loop short sessions, which wrote `relay_session_started` and `relay_session_ended` each time, or sessions refused after login, which wrote `relay_session_refused`. | Fixed in 0.14.0 by [#268](https://github.com/caldrin-dev/warden/pull/268) (the shared limiter) and [#272](https://github.com/caldrin-dev/warden/pull/272): refused logins are limited to 5 entries a minute per address (per /64 network for IPv6) and 10 overall, the rest counted in one `relay_logins_refused_held` entry a minute; sessions refused after login to 30 a minute per grant, counted in `relay_sessions_refused_held`; started sessions to 1000 a day per grant (`WARDEN_RELAY_MAX_SESSIONS_PER_DAY`). The most each can write a day is in [the threat model](threat-model.md#what-the-audit-log-can-miss). On earlier versions, keep the relay port reachable only from the peers that need it, and watch the audit log's size. |
| F28 | **While the local backend's policy file or an entry was refused, every read wrote an `error` entry.** `GET /v1/offers` made three reads and wrote up to three, and nothing limited how many in a day. A broken file and a caller that keeps asking filled the audit log the same way as F26. | Fixed in 0.14.0 by [#270](https://github.com/caldrin-dev/warden/pull/270): 10 `error` entries a minute for the backend overall, plus one `local_backend_errors_held` summary a minute. |
| F29 | **Opening the audit log verified the whole file while holding its exclusive lock.** A `warden-server` admin command that opens the log, such as `agent revoke`, on a large log held the lock past the 5 seconds the running server waits for it, so the server's appends failed and so did everything that gives access until the command finished. Memory use equalled the file's size. | Fixed in 0.14.0 by [#269](https://github.com/caldrin-dev/warden/pull/269): the command verifies the log up to its last complete line without the lock, one line at a time, then takes the lock only to check what was appended since and to repair a torn tail. If the verified part changed, it refuses to open the log. |

## What this assessment did not do

- Test a live deployment (the OpenSSH behaviour above was tried on throwaway
  servers only), including the [systemd service](deployment-systemd.md),
  which is itself not yet tested on a clean host, or the procedures for
  [replacing credentials](assurance-case.md#7-replacing-credentials).
- Review the dependencies, beyond the algorithm lists quoted in the
  [assurance case](assurance-case.md#6-cryptography).
- Review Tailscale, 1Password Connect, or how browsers and authenticators
  implement passkeys. warden relies on all of them.
- Check what dependencies log above the default level.
- Check every line of the relay's flow control and teardown against the design.
  The claims there were spot-checked, and rest on the relay's tests.
- For 0.10.0, and still not done at 0.14.0: sign a commit through a live broker and
  check it on a real GitHub account, install the `.deb` and `.rpm` on a clean host, or test the release binary's
  name resolution on a tailnet. The commit signing, label, link, pending list and
  fingerprint changes were checked against their threat model sections and tests, not
  against a deployment.
- For GitHub tokens: check what a ruleset does to a token, or run `warden setup github`
  and the `gh` wrapper on a real agent machine. On 2026-11-09 a token minted from a real
  App, with its key in a concealed 1Password field read through Connect, matched the
  permissions asked for in every operation tried (a branch, a commit, a pull request and an issue worked; a workflow
  file and a repository setting were refused), and `git push` through `warden
  git-credential` worked. The cache and the wrapper were checked against a fake GitHub and
  the code's tests, and the [threat model](threat-model.md#github-tokens) section against
  the code.
