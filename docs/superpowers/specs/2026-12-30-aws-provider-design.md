# AWS as a provider, with no stored AWS secret

Bead: warden-rrq.3.6, under warden-rrq.3. Replaces the plan of 2026-11-16 (warden-rrq.3.2 to 3.5).

## Intent

A session runs the stock `aws` command through `warden launch` and never holds, sees
or thinks about a credential. The owner approves each call once or saves a rule, as for
Nomad, Tailscale and Cloudflare. Warden holds no AWS secret either: AWS trusts the
issuer that Tailscale already trusts, and each approved call gets a credential of its
own that AWS itself limits to that call's actions.

Why now: agents drive a build machine in AWS, and today that takes the owner's own
long-lived login in `~/.aws`, which every session on the machine can use without
approval.

## Goals

- `warden launch --target build -- aws ec2 describe-instances` works with the stock AWS
  CLI v2 and no AWS configuration on the machine.
- No AWS access key anywhere: not in 1Password, not in the broker, not on the agent's
  machine.
- One credential per approved call, limited by an AWS session policy to the actions of
  that call, used once by the broker and never returned.
- The approval page says in words what the call can do, for every AWS service whose
  operations AWS documents, without a hand-written table per service.
- A call that warden cannot name, or cannot narrow, can still be approved, with a red
  warning that says what it is sent with.
- Rules and asking ahead work as for the other providers.

## Non-goals

- Handing a credential to the session (for Terraform, `aws s3 sync`, SDK scripts). The
  owner decided on 2026-12-30 that this comes later, as a separate mode that is
  approved explicitly. It gets one bead and no design here.
- Request bodies over the 1 MiB limit of the launch protocol, and so large S3
  transfers.
- Partitions other than commercial `aws` (no GovCloud, no China).
- Features that sign on the agent's machine and send nothing: `aws s3 presign`,
  `aws eks get-token`, `aws rds generate-db-auth-token`. They need a real credential.
- `aws ssm start-session` and other calls that need a second program or a websocket.
- Narrowing a session policy to one resource (one instance, one bucket). The first
  version narrows by action only. See [Resources](#resources).

## Anti-goals

- A fallback to a stored key when the keyless login fails. The call is not sent.
- Refusing, hiding or capping a call because it looks unwise. Warden warns and
  enforces what the owner chose.
- A table of AWS operations that is written or corrected by hand.

## What AWS does, as checked on 2026-12-30

Checked against AWS's documentation and published files, not yet against a live
account. The first task of the plan is a live test of the points marked **(test)**.

- `sts:AssumeRoleWithWebIdentity` is an unsigned call: it takes a JWT and needs no AWS
  credential. AWS fetches the issuer's `/.well-known/openid-configuration` and JWKS
  from a public HTTPS URL without a port. A path is allowed. RS256 is accepted. No
  certificate thumbprint is needed for a host with a public certificate.
- It takes an inline session policy of at most 2,048 characters. Warden's own limit
  for a policy stays 1,800, as `PolicyDocument` has it. The session can do
  only what both the role and that policy allow.
- The shortest session is 900 seconds. **No call revokes one session.** A role's
  sessions can be denied together by a policy on the role, which takes minutes.
- The token can carry `https://aws.amazon.com/source_identity`,
  `https://aws.amazon.com/roles` (the role asked for must be in the list),
  `https://aws.amazon.com/role_session_name` and `https://aws.amazon.com/session_duration`.
  The role's trust policy can pin `<issuer>:aud`, `<issuer>:sub` and
  `sts:SourceIdentity`, and must allow `sts:SetSourceIdentity` for the first claim.
  **(test)**
- AWS publishes a machine-readable Service Reference. For each service it lists the
  operations, the IAM actions that each operation may need (`AuthorizedActions`), and
  for each action whether it writes, lists, tags or manages permissions. On
  2026-12-30 it gave actions for 19,583 of 20,362 operations in 358 of 477 services.
  It leaves out permissions that a service uses on the caller's behalf later, as
  CloudFormation does when it creates a stack.
- botocore's service models (Apache-2.0) give, for each service, the endpoint prefix,
  the signing name, the wire protocols and how an operation is told on the wire: the
  `Action` form field (query, ec2), the `X-Amz-Target` header (json), the path
  `/service/<name>/operation/<op>` (rpc-v2-cbor), or method and path template
  (rest-json, rest-xml). A service can list several protocols, and older tools send
  another one than new tools do.
- The AWS CLI v2 honours `HTTPS_PROXY` and `AWS_CA_BUNDLE`, and refuses to start
  without a credential. Its read timeout of 60 seconds is changed only by the flag
  `--cli-read-timeout`, not by the environment or the config file. Since 2.38 its
  `aws s3` commands use a second HTTP client (CRT) unless the config says
  `preferred_transfer_client = classic`. Since 2.23 uploads carry a checksum in a
  chunked trailer unless `AWS_REQUEST_CHECKSUM_CALCULATION=when_required`. **(test)**

## Approaches

1. **Warden makes each call itself** (chosen for now). The launcher takes the tool's
   request, the broker names it, the owner or a rule approves it, the broker gets a
   credential for that call and sends it. Nothing secret reaches the session, and
   every call is seen. It costs the limits under Non-goals, which are limits of the
   launch path and not of AWS.
2. **Warden hands the session a short-lived, restricted credential.** Everything
   works, but the session holds a real credential for at least 15 minutes and warden
   sees the grant, not the calls. This was the November design.
3. **The first now, the second later** as a separate, explicitly approved mode. The
   owner chose this on 2026-12-30.

For warden's own login to AWS, three ways were weighed. The issuer with
`AssumeRoleWithWebIdentity` stores nothing, reuses what exists and takes a session
policy per call. IAM Roles Anywhere needs a certificate and a private key on the
broker and takes no session policy per call. An IAM user's access key in 1Password is
what the code has today: a long-lived secret. The issuer wins on every point but one:
its public files must be reachable from the internet, which they already are for
Tailscale.

## Design

### The login

The issuer's item, its two public files and its doctor check are unchanged. Its code
gains passes with further claims, which `Issuer::pass` cannot make today. A pass for
AWS has:

| Claim | Value |
|---|---|
| `aud` | `sts.amazonaws.com` |
| `sub` | `warden:aws:<target name>` |
| `https://aws.amazon.com/roles` | the one role ARN of the target |
| `https://aws.amazon.com/source_identity` | `warden-<request id>` |
| `https://aws.amazon.com/role_session_name` | `warden-<request id>` |
| `https://aws.amazon.com/session_duration` | 900 |

The owner sets up once in the AWS account: an IAM OIDC provider for the issuer's URL
with the audience above, and one role per target whose trust policy allows
`sts:AssumeRoleWithWebIdentity` and `sts:SetSourceIdentity` to that provider when
`aud` and `sub` are exactly these. The role's own policy is the ceiling: everything a
session may ever be given through this target. `docs/aws.md` has both documents ready
to paste, with the issuer and the target name as the only blanks.

The `warden:aws` item, with its access key, is retired. The adapter of the native
controllers (`upstream/aws.rs`) logs in with a pass too, so no code reads the key. Its
calls keep the two values that `native-controller.md` documents: the verified session
as source identity and the request's fingerprint as session name. Its region, which
the key item gave, is the first of the target's `regions`.
Doctor reports a `warden:aws` item that still exists as an error that says to delete
the item and the IAM user. The catalog keeps the kind, because released migrations
are not edited.

### The AWS target

The `warden:aws-target` item, one per role, holds no secret:

| Field | Meaning |
|---|---|
| title | The target's name |
| `role_arn` | The role, in the commercial partition |
| `regions` | Required. The regions that calls may go to, separated by spaces. The first is the tool's default |
| `whole_role` | Optional lines of `service:Operation` that are sent without a session policy. See [What a call is](#what-a-call-is) |
| `list`, `description` | As for other targets |

The fields that only the native controller reads (`service`, `custom`, `policy`,
`return_body`, `max_window`, `sensitive`) keep their meaning there and mean nothing
to a launch. A target item of an earlier version has no `regions` and is invalid
until the owner adds them: `upgrading.md` says so, and doctor names the item.

What an approval is bound to, the target's destination, is a digest of the item, the
issuer's URL, the role, the regions and the operations of `whole_role`, sorted. It replaces the one that hashed the key.

A launcher is enrolled for the target with the fixed origin `https://amazonaws.com`,
which stands for every AWS host that the target's regions allow.

Doctor logs in for each target with a session policy that allows only
`sts:GetCallerIdentity`, makes that call, and reports the account and the role. A
failure names the step: the public files, the provider, the trust policy.

### What a call is

The tool sends its request through the launcher's proxy to the real AWS host name.
**A call of a launch has no host today:** the launcher serves one name, drops the
`host` header, and neither the request that it sends the broker nor the digest that an
approval binds has one. So this design changes the launch protocol, in a pull request
of its own before the classifier:

- The launcher's listener accepts a `CONNECT` to any host under `amazonaws.com` for an
  AWS target, and answers each with a certificate for that name under the launch's own
  authority.
- The request to the broker, and the broker's own request type, gain a `host` field
  that only an AWS launch may set. It is part of the digest, so an approval once binds
  the host with the bytes. A broker or a launcher of an earlier version refuses the
  other's AWS calls and nothing else.

The broker names the call from four things:

1. **The host.** It must be `<prefix>.<region>.amazonaws.com` with a region of the
   target, or the exact host of a global service in the catalog (`iam.amazonaws.com`,
   `sts.amazonaws.com`, `route53.amazonaws.com` and the like). The prefix gives the
   service. Any other host is refused before the owner is asked, and the answer names
   the host. This includes S3's bucket-in-the-host-name form: the launcher's config
   makes the CLI use the path form. A prefix that the catalog does not have is
   refused too: warden would not know the name to sign for, and will not take it from
   the session.
2. **The operation,** found as the service's protocols say: the `Action` field, the
   `X-Amz-Target` header, the rpc-v2-cbor path, or the method and path template. Every
   protocol that the service's model lists is accepted.
3. **The actions,** from the Service Reference: every action in the operation's
   `AuthorizedActions`, including the conditional ones such as `iam:PassRole` for
   `ec2:RunInstances`.
4. **The danger,** from the action's properties and a short curated list, as
   [the next section](#what-the-owner-is-told) says.

`Provider` gains `Aws { account, role, region }`, and a permission names the service
and the operation. A rule matches the target, the region, the service and the
operation, and says that it covers any resource the role can reach.

**The catalog** is one generated file in `crates/proto/src/aws/`, as Cloudflare's
`routes.tsv` is: for each service its prefix, signing name, protocols and global host,
and for each operation its wire name or method and template, its actions and their
properties. `scripts/` gains the generator, which reads a botocore release and a dated
copy of the Service Reference, both named by version and SHA-256 in the script. A test
fails when the file is not what the generator writes from the pinned inputs. It covers
every service from the first release.

**Three kinds of call are sent with the whole role,** which means without a session
policy, and each says so in red on the page and in its rule:

- an operation of a known service that the catalog does not have. Its permission and
  its rule name the service and the operation's name on the wire, where the protocol
  has one (`Action`, `X-Amz-Target`, the rpc-v2-cbor path), and the method and exact
  path otherwise. A request of such a protocol without that name is refused;
- an operation whose actions the Service Reference does not give, or whose session
  policy would not fit 1,800 characters. The policy always keeps its `Deny`: it is
  never shortened to fit;
- an operation that the target lists in `whole_role`. This is for services that act
  with the caller's rights afterwards, such as CloudFormation, where a narrow policy
  makes the call succeed and its work fail. The owner writes that list, and warden
  shows it.

### Resources

The session policy of the first version is `Allow` for the call's actions on every
resource and `Deny` for every other action, as the adapter writes today. It does not
name the instance or the bucket, because turning a request's fields into ARNs needs
knowledge of each service. So an approval once is bound to the exact bytes of the
request, as for every launch call, and AWS enforces the actions. A rule covers the
operation on anything the role reaches, and its page says that. The owner narrows
resources where it counts: in the role. A later bead adds named resources for the
operations where it matters first (EC2 instances, S3 buckets).

### A call, from approval to the end

For each approved call, inside the supervised dispatch that the other providers use:

1. Sign a pass and call `AssumeRoleWithWebIdentity` in the call's region (`us-east-1`
   for a global service), with the session policy. Check the answer as the adapter
   does today: a temporary key, an expiry within 16 minutes.
2. Sign the request with SigV4 for the catalog's signing name and the call's region.
   What the tool said of the region and the service in its own signature is only
   compared: a difference refuses the call.
3. Send it once. Return the answer. Drop the credential.

- If step 1 fails, nothing was sent, and the request ends as **not sent: the provider
  refused warden's own login**, the outcome that Tailscale added.
- The broker never retries step 3. An unknown outcome says so, as for the other
  providers.
- The credential stays valid at AWS for up to 15 minutes and cannot be revoked alone.
  It never leaves the broker's memory, it is a `secrecy` type, and an answer that
  echoes any part of it stops the exchange, as today.
- There is nothing to delete and no sweep: AWS keeps no identity per call. CloudTrail
  shows each call under the session name and source identity `warden-<request id>`.
- No credential is kept for a second call. A rule changes nothing here.

### What the owner is told

The page names the account, the role, the region, the service and the operation, lists
the actions that the credential allows, and shows the request's fields, as for
Cloudflare. The warning comes from the Service Reference's properties and from one
curated list, in this order:

| Group | From | Warning |
|---|---|---|
| Sent with the whole role | the three kinds above | Red, the strongest: AWS limits this call only by the role |
| Permissions and credentials | `IsPermissionManagement`, and every operation of `iam`, `sts`, `sso`, `organizations` that writes | Red: it can create access that lives outside warden |
| Returns a secret | curated: reading a secret or parameter, decrypting, creating a key pair or access key, registry and repository tokens, `sts:AssumeRole*` | Red: the session receives it |
| Runs code | curated: `ssm:SendCommand`, Lambda code and invocation, starting instances or tasks, CodeBuild | Red: it can run anything the target machine or function may do |
| Changes | `IsWrite` | Marked as a change. Red when the operation deletes |
| Reads | the rest | Marked Read-only. Object and log reads say that they return data |

The curated list is one file with its reason per line. A call in two groups shows
both warnings.

### Answers

Answers are returned whole, within the launch path's size limits, with the status and
these headers: every one whose name starts with `x-amz`, and `Content-Type`,
`Content-Length`, `Content-Range`, `Content-Encoding`, `Content-Disposition`,
`Accept-Ranges`, `ETag`, `Last-Modified`, `Cache-Control`, `Expires`, `Location` and
`Retry-After`. AWS services return part of their results in headers, so the fixed
lists of the launcher and of the broker gain this rule for an AWS launch. The session's tool needs them, and filtering would need a
model of every answer.

### What the session does

```sh
warden launch --target build --goal 'Find the build machine' -- aws ec2 describe-instances
warden check aws build ec2:DescribeInstances --region eu-west-1 --for 8h
warden request aws build ec2:StartInstances --region eu-west-1 --for 8h --goal '…'
```

The tool is the stock AWS CLI v2, enrolled by its path in `launch.toml`. The launcher:

- sets `HTTPS_PROXY`, `AWS_CA_BUNDLE`, `AWS_DEFAULT_REGION` to the target's first
  region, placeholder values for `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`,
  `AWS_EC2_METADATA_DISABLED=true`, `AWS_PAGER` empty, `AWS_MAX_ATTEMPTS=1` and
  `AWS_REQUEST_CHECKSUM_CALCULATION=when_required`;
- writes a config file next to the certificate and names it in `AWS_CONFIG_FILE`: the
  classic S3 transfer client and the path form of S3 addresses. The shared credentials
  file is `/dev/null`;
- removes `Authorization`, `X-Amz-Date`, `X-Amz-Security-Token` and
  `X-Amz-Content-Sha256` from every request before it is bound and shown, after
  reading the region and the service from the signature. A real key that a session
  puts in the environment is dropped the same way;
- undoes a chunked upload body, or refuses one that it cannot undo;
- lets the tool read its own installation folder, since the CLI is a folder of files,
  as Wrangler's runtime is. The tool can write no file, as today: results go to
  standard output (`aws s3 cp s3://bucket/key -`), and a file goes in with `--input`.
  Commands that only write to a path, such as `aws lambda invoke … out.json`, fail.

A tool entry in `launch.toml` gains optional fixed arguments, which the launcher puts
before the session's own. The operator sets `--cli-read-timeout 0` there for `aws`, so
that a call can wait for the owner longer than 60 seconds. Without it the CLI gives up
after a minute and the request ends as a caller timeout.

`warden prime` and `warden list` show the target, its regions and how to ask.

### Fail closed

- An unreadable item or an issuer whose public files differ: no AWS request is
  accepted, and doctor says why.
- A change of the target's role, regions or `whole_role`, or of the issuer, puts the
  target's rules in review, as for the other providers.
- A catalog that the build cannot verify fails the build, not the call.
- Revoking an approved call that was not sent ends it. One in flight is cut. Its
  credential cannot be ended at AWS, and the record says so.

## Constraints

- No pass, key or session token in a log, an audit entry, an error or an answer.
- Tests fake STS and the services at the HTTP level. No test calls AWS or waits on
  time. The live test of the first task is manual and is described in the pull request.
- The classifier parses untrusted input and gets a fuzz target.
- The generated catalog is data, not a source file of 800 lines: the generator, the
  classifier per protocol, the words and the curated list are separate files.
- The AWS SigV4 crates are already dependencies. No AWS SDK client is added.
- Docs in the same pull requests: a new `docs/aws.md`, `1password-items.md`,
  `native-controller.md`, `configuration.md`, `deployment.md`, `agent-usage.md`,
  `agent-protocol.md`, `proxy-operation.md`, `interfaces.md`, `threat-model.md`,
  `assurance-case.md`, `security-assessment.md`, `upgrading.md` and the changelog.

## New risks, for the threat model

- The issuer's key now also signs for AWS. A leak, or a change of the public files,
  gives every target's whole role until the key is replaced.
- A credential lives 15 minutes at AWS, in the broker's memory for about a second. A
  broker whose memory is read gives the actions of the calls of the last 15 minutes.
- A call sent with the whole role is limited by the role alone.
- The Service Reference can be wrong or late. A missing action makes AWS refuse the
  call, which is safe. An operation that does more than its actions say is limited by
  the session policy all the same.
- A rule covers every resource the role reaches.
- A session policy does not stop a resource policy elsewhere from trusting the role's
  session. The explicit deny that the adapter writes covers other actions, not other
  resources.

## Left to the builder

- The file format of the catalog and how the generator stores its pinned inputs.
- The names of the permissions and the exact words of each warning, within the groups
  above and the design language.
- How method and path templates are matched, and how S3's operations that differ only
  by query string are told apart.
- The list of global hosts, from botocore's endpoint data.
- The split into pull requests. A natural order: the live test and the CLI under the
  launcher's sandbox; the host in the launch protocol; the login and the native controller's move to it, with doctor;
  the catalog and its generator; the classifier and its words; the dispatch; the
  launcher and the command line; S3 through the path form; the docs and the threat
  model.
