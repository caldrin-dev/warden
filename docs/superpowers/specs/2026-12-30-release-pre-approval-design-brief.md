# Approve the next releases of a repository ahead of time

## What changes

You can approve, once and with your passkey, the next N releases of one repository until an end date, before any version or commit exists. An agent then tags, signs and publishes each release when it is ready, without waiting for you. It is built on what warden has: a permission asked ahead that saves an ordinary rule, as for Nomad.

## The evidence

- A release approval today names one tag at one commit, and the commit exists only after the release pull request merges, so the approval is always last-minute.
- Warden already has a rule for releases, but it binds the exact tag and commit, so it cannot pre-approve anything.
- Permissions asked ahead already save ordinary rules with an end date, which you pause or remove on the page of saved rules. Only the count of releases is new.

## Your decisions

Nothing is open. You asked for the implementation on 2026-12-30.

What you already decided:

- A number of releases in a time window, for one repository (owner's decision).
- Reuse the ask-ahead and rule mechanism, no new kind of approval (owner's decision).

My calls, which you can override:

- **[call]** The rule covers only commits on the default branch. Any other commit asks you as today.
- **[call]** The number is from 1 to 20, and an end date is required.
- **[call]** The agent asks with `warden request release <repo> --next 2 --for 7d`, then releases with the same commands as today.
- **[call]** Your phone is told at each release, with the tag, the commit and how many releases are left. A failed notice does not stop the release.
- **[call]** After a failed step, such as a signing script that fails, you are asked as today. The rule never signs a second manifest for one release, and the retry does not use up another release.
- **[call]** Changing the rule sets the releases left from then on and stops a release in progress under it.
- **[call]** What the rule does not cover (count spent, end passed, rule paused) becomes an ordinary request to you, not a refusal.
- **[call]** Offering the same choice on the page of a normal release approval is left out for now.

## What it costs

- You no longer read the version, commit or changelog before those releases ship. Whoever controls the agent can release whatever it gets onto the default branch, signed with the project's key, and a signed release cannot be recalled.
- About four pull requests (protocol and rule, approval page, command line, documents and threat model), then a release and a broker upgrade.
- It only helps where releases go through warden. On your Mac they are off warden for now, so bringing them back is a separate step, already tracked.

## Details

[Full details](2026-12-30-release-pre-approval-design.html)
