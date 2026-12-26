# One approval path for every warden request

## What changes

Nomad calls become ordinary warden requests, with the same notification, Pending list, approval page, History and "Always approve…" as everything else. The separate Nomad page and rule system are deleted. Where warden refused or hid something because it seemed unwise, it now warns you and does what you choose (owner's decision).

## The evidence

- Pending and History read one table, and Nomad calls are stored in another. That is why you get the notification and nothing else.
- Nomad rules end after at most 24 hours and 100 uses, can't be paused or edited, and don't exist for writes, deletes or exec.
- A call that a saved Nomad rule approves still uses one of the agent's 10 new requests per 10 minutes.

## Your decisions

- **Approve this design?** I recommend yes: it removes a whole system instead of hiding the difference, and Tailscale can then use the same path.

What you already decided:

- Every Nomad action can be always approved, with a red warning on the dangerous ones (owner's decision).
- Requests wait 30 minutes instead of 10. An agent can withdraw one, and warden cancels it when the agent stops listening (owner's decision).
- Warden informs and enforces, and never decides for you. This is now a rule in the repository (owner's decision).

My calls, which you can override:

- **[call]** "Stopped listening" means two minutes without the agent waiting. You can change the 30 minutes in the settings.
- **[call]** On each Nomad approval you choose what the agent gets back: **Filtered**, the default, or **Full response**, with a warning that it can contain secrets.
- **[call]** Nomad rules have no use counter. Like other rules, they last until you remove them or until an end date.
- **[call]** Rules of every kind lose the one-hour limit per grant. Fifteen minutes stays the default, and the page warns above an hour.
- **[call]** If warden restarts while a Nomad call is waiting, that request is cancelled and the agent asks again. The call's content can hold secrets, so it is never stored.
- **[call]** Calls approved by a rule get their own limit: 10,000 a day per rule, which you can change.

Two cases still can't be always approved, because warden can't enforce a rule there: requests you approve only in part, and any request before a passkey is enrolled. The page will say why. Agents that use a plain token can have rules, with a red warning that whoever copies the token gets what the rule allows.

## What it costs

- Six pull requests, then one release and one broker upgrade with a short stop. Nothing is released halfway.
- If an agent's command is killed, its request now disappears, even if you were about to approve it. The agent asks again.
- Nomad rules you saved are dropped at the upgrade. They last at most 24 hours anyway.
- A forgotten rule can repeat a delete or a command for as long as it exists. Warnings, end dates, pause and History are the protection.

## Details

[Full details](2026-12-26-one-approval-path-design.html)
