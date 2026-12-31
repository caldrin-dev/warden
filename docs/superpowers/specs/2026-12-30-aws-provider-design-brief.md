# The aws command through warden, with no stored AWS secret

## What changes

A session runs the stock `aws` command through `warden launch`, and you approve each call once or save a rule, as for Nomad. Warden makes the call with a credential that AWS itself limits to that call's actions, and that never leaves the broker. No AWS access key exists anywhere: AWS trusts the signing key that Tailscale already trusts.

## The evidence

Checked against AWS's documentation on 2026-12-30, not yet against a live account:

- AWS gives a role's credential for a pass signed by warden's issuer, with no AWS key, and narrows it to a policy sent with each request.
- AWS publishes which permissions each API operation needs: 19,583 of 20,362 operations. Warden can name a call without a hand-written table.
- The shortest AWS credential lives 15 minutes, and one credential cannot be revoked alone.

## Your decisions

Nothing is open. The first task of the plan is a live test in your AWS account, and it can reopen a point.

What you already decided:

- Warden makes each call itself now. A credential handed to the session, for Terraform and large S3 transfers, comes later as a separate mode (owner's decision).

My calls, which you can override:

- **[call]** The stored AWS access key is retired. The adapter for native controllers logs in the keyless way too.
- **[call]** One role per target, and the role is the ceiling.
- **[call]** A credential allows the call's actions on every resource the role reaches, not on one instance or bucket. An approval once is still bound to the exact request. A rule covers the operation on anything the role reaches, and says so. You narrow resources in the role.
- **[call]** A call that warden cannot name or narrow is sent with the whole role, with the strongest red warning, as for Tailscale.
- **[call]** Services that act with the caller's rights afterwards, such as CloudFormation: you list their operations on the target, and they are sent with the whole role, in red.
- **[call]** Answers come back whole. The page says in red when a call returns a secret, runs code or changes permissions.
- **[call]** The launch file gives `aws` a fixed `--cli-read-timeout 0`, so a call can wait for you over a minute.
- **[call]** The first version covers every AWS service, the commercial regions only.

## What it costs

- About nine pull requests, one of which changes the launch protocol so that a call carries its host. Then a release and a broker upgrade. You set up once: one identity provider and one role per target in AWS, and the regions on each target's item.
- The issuer's key becomes worth more: whoever gets it, or can change its public files, gets every target's whole role.
- Not covered: request bodies over 1 MiB, writing a result to a file (it goes to standard output), Terraform and scripts, `aws s3 presign`, `aws eks get-token`, `aws ssm start-session`.

## Details

[Full details](2026-12-30-aws-provider-design.html)
