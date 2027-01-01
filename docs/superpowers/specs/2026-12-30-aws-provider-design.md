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

Checked against AWS's documentation and published files. The points marked **(test)**
were then tested: the CLI's on 2026-12-31 without an account, the login's the same day
against AWS. Both sections follow.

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

## Tested on 2026-12-31, without an AWS account

aws-cli 2.43.7 (the official macOS build, arm64, macOS 27.3) against
`scripts/aws-live-test.py cli`: a local TLS-intercepting proxy with canned answers, one
request per connection, and a certificate shaped as the launcher's `tls.rs` makes it. The
environment and the config file are those of
[What the session does](#what-the-session-does), region `eu-west-1`, and no other
variable but the launcher's shared ones. Nothing here was seen from AWS itself. The
points under [Not observed](#not-observed) are open.

### What contradicts the design

- **Observed: after a read timeout, `aws s3 cp` and `aws s3 rm` exit 0 and print no
  error,** although no answer came. Seen for an upload from standard input and from a
  file, a download and a delete. The CLI's debug log shows its own failure
  handler crash (`'NoneType' object has no attribute 'get'`). `aws s3api`, `aws s3 ls` and
  `aws ec2` exit 255 with `Read timeout on endpoint URL`. A closed connection, a refused
  `CONNECT` and an HTTP 500 are reported properly (exit 1 or 255). The design says "Without
  it the CLI gives up after a minute and the request ends as a caller timeout". It should
  say that `--cli-read-timeout 0` is required for `aws`, not advice, and that the launcher
  itself exits with an error when a call of the launch ended as a caller timeout.
- **Observed: the last `--cli-read-timeout` wins.** `aws --cli-read-timeout 0 ec2
  describe-regions --cli-read-timeout 5` gives up after 5 seconds. Fixed arguments that
  come before the session's own do not hold against it. The design should have the launcher
  refuse the flag in the session's arguments, or rely on its own exit status as above.
- **Observed: the CLI does not start with only its installation folder added to the
  sandbox** (exit 255, no output). It also needs `file-read-metadata` on each folder above
  the installation folder, as `node.rs` gives Wrangler's runtime. The design should say so.
- **Observed: the CLI ignores a config file that it may not read, without an error,** and
  then puts the bucket in the host name. The profile allows only the certificate and the
  input by name, so the config file needs a rule of its own. The design should say so.
- **Observed: `AWS_REQUEST_CHECKSUM_CALCULATION=when_required` does not stop every chunked
  body.** `--checksum-algorithm`, on `aws s3 cp` or `aws s3api put-object`, brings
  `Transfer-Encoding: chunked` and `Content-Encoding: aws-chunked` with a trailer back. The
  launcher refuses `transfer-encoding` as a reserved header today (read in
  `supervisor/http.rs`, not run), before it could undo the body. The design's "undoes a
  chunked upload body, or refuses one" stands, but needs a change there.
- **Observed: `aws s3 cp s3://bucket/key -` fails (`'ContentLength'`, exit 1) when the
  answer to its `HEAD` has only the headers that the launcher passes on today**
  (`content-type`, `etag`, `retry-after`). With the object's real `Content-Length` added it
  works, and it needs neither `ETag` nor `Last-Modified`. The design should have the broker
  and the launcher pass on `content-length` for a `HEAD`.
- **Observed: one `aws s3 cp` is several calls.** A download is `HeadObject` then
  `GetObject`. Over 8 MiB, a download is one `GetObject` per 8 MiB (`Range`, `If-Match`), and
  an upload is `CreateMultipartUpload`, one `UploadPart` per 8 MiB, sent at the same time and
  not in order, then `CompleteMultipartUpload`. The design should say that each is a call to
  approve, and what that means for an approval once.
- **Observed: a 2 MiB upload is one `PutObject` with the whole body.** The launcher's limit
  for a body is 1 MiB (`MAX` in `launch/broker.rs`, read, not run), so it would refuse this
  and every full multipart part. The design should state the limit for S3, or raise it.
- **Observed: a command that writes its result to a path fails after its call was sent.**
  `aws lambda invoke … out.json` sent `POST /2015-03-31/functions/x/invocations`, then
  exited 255 with `Operation not permitted`. The design says that such commands "fail". It
  should say that the call has been made by then, and that a retry makes it twice.

### What holds

- Observed: with the placeholder credentials, every command sent its request. All accepted
  the canned answer but `route53` and `cloudfront`, for which the proxy had none. Without a credential it exits 253 (`NoCredentials`) and sends nothing. The
  CLI accepts the launcher's certificate shape, without an authority key identifier, over
  TLS 1.3.
- Observed: `CONNECT <host>:443` carries one header, `Host: <host>:443`. The request inside
  has `Host: <host>`.
- Observed: the region and the service are in the signature's scope, as
  `Credential=<key id>/<date>/<region>/<service>/aws4_request`:

  | Command | Host | Scope | Named on the wire by |
  |---|---|---|---|
  | `ec2 describe-regions` | `ec2.eu-west-1.amazonaws.com` | `eu-west-1/ec2` | `Action=DescribeRegions&Version=2016-11-15` |
  | `sts get-caller-identity` | `sts.eu-west-1.amazonaws.com` | `eu-west-1/sts` | form body |
  | `iam list-users` | `iam.amazonaws.com` | `us-east-1/iam` | form body |
  | `route53 list-hosted-zones` | `route53.amazonaws.com` | `us-east-1/route53` | `GET /2013-04-01/hostedzone` |
  | `cloudfront list-distributions` | `cloudfront.amazonaws.com` | `us-east-1/cloudfront` | `GET /2020-05-31/distribution` |
  | `dynamodb list-tables` | `dynamodb.eu-west-1.amazonaws.com` | `eu-west-1/dynamodb` | `X-Amz-Target: DynamoDB_20120810.ListTables` |
  | `cloudwatch list-metrics` | `monitoring.eu-west-1.amazonaws.com` | `eu-west-1/monitoring` | `X-Amz-Target: GraniteServiceVersion20100801.ListMetrics` |
  | `lambda list-functions` | `lambda.eu-west-1.amazonaws.com` | `eu-west-1/lambda` | `GET /2015-03-31/functions` |
  | `s3api list-buckets` | `s3.eu-west-1.amazonaws.com` | `eu-west-1/s3` | `GET /` |

- Observed: the CLI takes `AWS_DEFAULT_REGION` as given, for the host and the scope, and
  `--region` overrides it. A global service (IAM, Route 53, CloudFront) is signed for
  `us-east-1` whatever the region: the check of the signature against the host must expect
  that. Without a region, `ec2` exits 253 (`NoRegion`) and `s3api list-buckets` goes to
  `s3.amazonaws.com`, signed for `us-east-1`.
- Observed: the headers of every request are `Host`, `Accept-Encoding: identity`,
  `User-Agent`, `X-Amz-Date`, `Authorization`, `amz-sdk-invocation-id` and
  `amz-sdk-request: attempt=1; max=1`. A form or JSON body adds `Content-Type` and
  `Content-Length`. S3 adds `X-Amz-Content-SHA256`, which the other services here do not send, a
  `PUT` with a body adds `Expect: 100-continue`, and a `GetObject` adds
  `x-amz-checksum-mode: ENABLED`. `cloudwatch` adds `x-amzn-query-mode: true`. There is no
  `X-Amz-Security-Token`. The `User-Agent` names the command (`md/command#ec2.describe-regions`)
  and the machine's OS version.
- Observed: with `when_required`, the uploads of 5 bytes, 2 MiB and 9 MiB are plain bodies
  with a `Content-Length` and the body's own SHA-256. Without it each has
  `Transfer-Encoding: chunked`, `Content-Encoding: aws-chunked`,
  `X-Amz-Content-SHA256: STREAMING-UNSIGNED-PAYLOAD-TRAILER`,
  `x-amz-decoded-content-length` and a trailer inside the body
  (`x-amz-checksum-crc64nvme:<value>`), not an HTTP trailer. `s3api delete-objects` sends
  its checksum as a plain header, with `when_required` too.
- Observed: both settings take effect from `AWS_CONFIG_FILE`, each on its own.
  `addressing_style = path` gives `s3.<region>.amazonaws.com/<bucket>/<key>`, and without it
  the host is `<bucket>.s3.<region>.amazonaws.com`. Without
  `preferred_transfer_client = classic` a download used the CRT client, which obeyed the
  proxy and the certificate here. Under the sandbox it used the classic one without being
  told to.
- Observed: with an answer after 70 seconds and no flag, `ec2` gives up after 61 seconds,
  with one request sent. `--cli-read-timeout 0` waits it out, before or after the
  subcommand, for `ec2` and `s3 cp`. `cli_read_timeout` and `read_timeout` in the config file
  do nothing. With `AWS_MAX_ATTEMPTS` unset the CLI sends the call three times.
- Observed: under the launcher's `PROFILE` plus read access to the installation folder, to
  the config file and to the metadata of the folders above the installation folder, every
  command tested works: the table's `ec2`, `sts`, `iam`, `dynamodb`, `cloudwatch`, `lambda`
  and `s3api list-buckets`, `s3 cp` both ways up to 9 MiB, `s3 rm` and `s3api put-object`. A
  file named as the launcher's input can be uploaded with `s3 cp <file>` and with `--body`.
- Observed: what that profile still denies, with no effect on those commands. The process
  is `sandbox-exec` and then `aws`, so some lines may be of the first:
  - `file-read-metadata`: `/etc`, `/var`, `/System/Volumes/Data`,
    `/System/Cryptexes/OS`, `/System/Cryptexes/Rosetta`
  - `file-read-data`: `/dev/dtracehelper`,
    `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld`
  - `mach-lookup`: `com.apple.system.notification_center`,
    `com.apple.system.opendirectoryd.libinfo`
  - `network-bind` `local:*:0`, `system-info` `vfs.disk-space`

  `/tmp` joins them only without the classic client. The log shows no `process-fork` and no
  file under `HOME`. With
  `HOME=/dev/null` its cache folder fails to open, which only the debug log mentions.

### Not observed

- The launcher and the broker themselves with `aws`: the profile was read from `launch.rs`
  and applied with `sandbox-exec`, without the launcher's own start.
- An Intel Mac, another version of the CLI, or one installed another way, such as Homebrew's,
  which is a Python program with its files elsewhere.
- Commands that stream (`logs tail`, `s3api select-object-content`), `s3 sync` and `s3 mv`.

## Tested on 2026-12-31, against AWS

`scripts/aws-live-test.py run` and `cloudtrail`, against a real account in the commercial
partition: a throwaway RS256 key, its two public files in a public S3 bucket as the issuer
(`https://<bucket>.s3.<region>.amazonaws.com`, no thumbprint given), an IAM OIDC provider
for that URL with the audience `sts.amazonaws.com`, and a role with the AWS managed policy
`ReadOnlyAccess` whose trust policy is the one of [The login](#the-login). Warden's own
issuer key was not used. All of it was deleted after the test.

Every point of the design held:

| Pass and request | AWS's answer |
|---|---|
| All four claims, a session policy for `ec2:DescribeRegions` | accepted: the session name and the source identity are the claims' values, and the credential ends in 900 seconds |
| That credential, `ec2:DescribeRegions` | HTTP 200 |
| That credential, `ec2:DescribeInstances`, which the role allows and the session policy does not | HTTP 403 `UnauthorizedOperation` |
| `roles` names another role only | refused, `InvalidIdentityToken`: "The target role ARN is not present in the roles claim of the identity token" |
| `roles` absent | accepted |
| `source_identity` absent | accepted, with no source identity |
| `role_session_name` differs from the request's `RoleSessionName` | refused, `ValidationError`: "RoleSessionName does not match the role_session_name claim in the identity token" |
| `role_session_name` absent | accepted |
| `session_duration` 900, and `DurationSeconds=3600` in the request | accepted, and the credential ends in 900 seconds: the claim wins |
| `session_duration` absent, no `DurationSeconds` | accepted, 3,600 seconds |
| `sub` of another target | refused, `AccessDenied` |
| `aud` of another service | refused, `InvalidIdentityToken` |
| A pass that lives 60 seconds | accepted |
| A role whose trust policy lacks `sts:SetSourceIdentity`, pass with `source_identity` | refused, `AccessDenied` |
| The same role, pass without `source_identity` | accepted |

- Observed: the login took 0.33 seconds at the median and 0.35 at most, over 13 calls from
  one machine to the regional endpoint.
- Observed: a role and an identity provider could be used 5 minutes after they were made.
  A shorter delay was not tried.
- Observed: `AccessDenied` does not say whether the subject, the audience condition or the
  missing `sts:SetSourceIdentity` was the cause. Doctor can therefore name the candidates,
  not the one.
- Observed: 17 minutes later, CloudTrail's event history had both EC2 calls, the refused
  one too. Each names the user as the session name, the identity as
  `arn:aws:sts::<account>:assumed-role/warden-live-test/<session name>` and, in
  `sessionContext.sourceIdentity`, the source identity of the pass. So `warden-<request
  id>` in a trail leads back to one request of warden's record.

Not observed: another partition, an issuer URL with a path, a role with a permissions
boundary, and an account under a service control policy that touches STS.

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
   `route53.amazonaws.com`, `cloudfront.amazonaws.com` and the like). A service is
   global only if botocore has no endpoint of any region for it. A service that has one
   can have a host without a region too (`s3.amazonaws.com`, `sdb.amazonaws.com`,
   `sts.amazonaws.com`): that is its host in `us-east-1`, which the target must then
   have among its regions. AWS Health is such a service, because it has an endpoint in
   `us-east-2`: a call to `global.health.amazonaws.com` or to
   `health.us-east-1.amazonaws.com` needs `us-east-1`. The prefix gives the service.
   Any other host is refused before the owner is asked, and the answer names the host.
   This includes S3's bucket-in-the-host-name form: the launcher's config makes the CLI
   use the path form. A prefix that the catalog does not have is
   refused too: warden would not know the name to sign for, and will not take it from
   the session. So is a service that takes a bearer token instead of a signature, such
   as `codecatalyst`.
2. **The operation,** found as the service's protocols say: the `Action` field, the
   `X-Amz-Target` header, the rpc-v2-cbor path, or the method and path template. Every
   protocol that the service's model lists is accepted. The `Version` of a query call
   is part of what is approved, because another version can do something else by the
   same name. A path with an escaped slash is refused if it would name another known
   operation with the slash as a separator. The slash of an ARN is none, where the
   template asks for an ARN.
3. **The actions,** from the Service Reference: every action in the operation's
   `AuthorizedActions`, including the conditional ones such as `iam:PassRole` for
   `ec2:RunInstances`.
4. **The danger,** from the action's properties and a short curated list, as
   [the next section](#what-the-owner-is-told) says.

`Provider` gains `Aws { account, role, region }`, and a permission names the service
and the operation. A rule matches the target, the region, the service and the
operation, what limits the credential and the kinds of warning that the call had when
the rule was saved, and says that it covers any resource the role can reach.

**The catalog** is one generated file in `crates/proto/src/aws/`, as Cloudflare's
`routes.tsv` is: for each service its prefix, signing name, protocols, the host that is
signed for `us-east-1`, whether it is global and whether it takes a bearer token, and
for each operation its wire name or method and template, its actions and their
properties, whether its answer has anything that botocore marks as sensitive, and
whether botocore says that it needs no signature.
`scripts/` gains the generator, which reads a botocore release and a dated copy of the
Service Reference, both named by version and SHA-256 in the script. A test
fails when the file is not what the generator writes from the pinned inputs. It covers
every service from the first release.

**Three kinds of call are sent with the whole role,** which means without a session
policy, and each says so in red on the page and in its rule:

- an operation of a known service that the catalog does not have, or not in the
  protocol of the request. Its permission and its rule name the service and the
  operation's name on the wire, where the protocol has one (`Action`, `X-Amz-Target`,
  the rpc-v2-cbor path). Otherwise they name the method, the exact path and the names
  of the query's fields, sorted and without their values, such as
  `PUT /2031-01-01/new?acl`: they can decide what the call does. Such a name longer than
  1,024 bytes is refused, and so is a request of a protocol with names that has none. So
  is a call to S3 that is not exactly one operation of the catalog, because there the
  query and a few headers decide what the call does;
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
  It never leaves the broker's memory but to AWS. The adapter's own copy is wiped after
  the call. The headers of the call also hold the token and the signature, and the HTTP
  client frees those without wiping them. An answer that echoes the token, the secret
  key or the signature stops the exchange, and the audit log says why. The ID of the
  key is taken out of an answer.
- There is nothing to delete and no sweep: AWS keeps no identity per call. CloudTrail
  shows each call under the session name and source identity `warden-<request id>`.
- No credential is kept for a second call. A rule changes nothing here.

### What the owner is told

The page names the account, the role, the region, the service and the operation, lists
the actions that the credential allows, and shows the request's fields, as for
Cloudflare. A global service has every region: the one that its calls are signed for
limits nothing. The warning comes from the Service Reference's properties, from what
botocore's models mark as sensitive, and from one curated list, in this order:

| Group | From | Warning |
|---|---|---|
| Taken without a signature | `authtype: none` or `smithy.api#noAuth` in botocore's model, such as `sts:AssumeRoleWithWebIdentity` and most of what an app calls in `cognito-idp` | Red, the strongest, in place of the next one and of the list of allowed actions: neither the role nor warden limits it |
| Sent with the whole role | the three kinds above | Red: AWS limits this call only by the role |
| Permissions and credentials | `IsPermissionManagement`, `iam:PassRole`, every operation of `iam`, `sts`, `sso`, `organizations` that writes, and curated: grants of access that AWS marks only as writes, such as `eks:AssociateAccessPolicy` | Red: it can create access that lives outside warden |
| Returns a secret | AWS's own models first: any field of the answer that they mark as sensitive. Then curated: reading a secret or parameter, decrypting, creating a key pair or access key, registry and repository tokens, `sts:AssumeRole*` | Red: the session receives it |
| Runs code | curated: `ssm:SendCommand`, Lambda code and invocation, starting instances or tasks, CodeBuild | Red: it can run anything the target machine or function may do |
| Changes | `IsWrite`, or a name that starts with a verb that changes or runs something, such as `Create` or `Execute` | Marked as a change. Red when the operation deletes |
| Reads | the rest | Marked as a read that returns data from the account to the session |

The group of secrets is derived from AWS's models first and from the list second.
Neither is complete: AWS leaves many fields unmarked that can hold a secret, such as
the arguments of a job, and the list is written by hand. Therefore **a read is never
worded as harmless: it returns data from the account to the session**.

The curated list is one file with its reason per line. Where an operation is also
marked, the reason of the list is shown. A call in two groups shows both warnings.
A test fails for an operation whose name looks like it returns a credential and that is
neither in the list nor in a second file, which says why it returns none. So a new
catalog cannot add one unseen. The second file answers only for the name: it does not
take away what the models mark.

### Answers

Answers are returned whole, within the launch path's size limits, with the status and
these headers: every one whose name starts with `x-amz`, and `Content-Type`,
`Content-Length`, `Content-Range`, `Content-Encoding`, `Content-Disposition`,
`Accept-Ranges`, `ETag`, `Last-Modified`, `Cache-Control`, `Expires`, `Location` and
`Retry-After`. AWS services return part of their results in headers, so the fixed
lists of the launcher and of the broker gain this rule for an AWS launch. The session's tool needs them, and filtering would need a
model of every answer. The answer to a `HEAD` carries the object's real
`Content-Length`: `aws s3 cp` fails without it.

### What the session does

```sh
warden launch --target build --goal 'Find the build machine' -- aws ec2 describe-instances
warden check aws build ec2:DescribeInstances --region eu-west-1 --for 8h
warden request aws build ec2:StartInstances --region eu-west-1 --for 8h --goal '…'
```

**Which target (added 2026-12-31, the owner's idea).** A session uses `aws` as it
would anywhere, and `--target` is optional. An AWS request does not name its account:
the host has only the service and the region, and the account comes from the
credential. So the launcher takes the target from the CLI's own way of naming one:

1. `--target <name>`, when given.
2. Otherwise the profile of the command: `--profile <name>` in its arguments, or
   `AWS_PROFILE` in the session's environment. The target is the AWS target of that
   name among those that `launch.toml` lists.
3. Otherwise the only AWS target that `launch.toml` lists.

The launcher exits 64 and names the AWS targets when the profile names none of them,
when there are several and nothing names one, or when `--target` and the profile
differ. It removes `--profile` and `AWS_PROFILE` before the tool starts, because the
config file it writes has one profile only. The owner sees the chosen target on every
approval, as today: the choice is shown, never trusted.

**Plain `aws` [call].** `warden` started under the name of an enrolled tool, through a
link named `aws`, runs `warden launch -- aws <arguments>`. The goal that the owner
reads comes from `WARDEN_GOAL` in the session's environment, and the launcher exits 64
with that name when it is not set: a call without a reason is not sent. `warden setup
launch-links <folder>` writes one link for each enrolled tool, and the session puts
that folder first on its `PATH`. Scripts and other tools still cannot be started by
the tool itself, as today.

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
after a minute and the request ends as a caller timeout. The CLI obeys the last such
flag, so a session's own `--cli-read-timeout` wins over the operator's. The launcher
does not refuse it: the session only shortens its own wait.

The launcher exits with an error whenever a call of the launch ended as a caller
timeout, whatever the tool's own exit status. `aws s3 cp` and `aws s3 rm` exit 0 after
a read timeout, and the session must not take that for success.

What the tests of 2026-12-31 add to the list above:

- The sandbox gives the tool read access to its installation folder, to the metadata of
  each folder above it, and to the generated config file by name. Without the last the
  CLI ignores the file silently.
- `AWS_REQUEST_CHECKSUM_CALCULATION=when_required` does not stop every chunked body: a
  session's `--checksum-algorithm` brings one back. The launcher's HTTP reader accepts
  `Transfer-Encoding: chunked` for an AWS launch, undoes it and the `aws-chunked`
  trailer, and answers `Expect: 100-continue`.
- One `aws s3 cp` is several calls, each one to approve: `HeadObject` then `GetObject`
  for a download, and over 8 MiB one call per 8 MiB. The launch path's body limit is
  1 MiB, so a larger upload is refused, and `docs/aws.md` says so.
- A command that writes its result to a path fails after its call was sent, so a retry
  makes the call twice. `docs/aws.md` warns of it.
- The signature's scope of a call to a global host (IAM, Route 53, CloudFront) is
  `us-east-1` whatever the target's regions. STS is regional. CloudWatch's host prefix
  and signing name are `monitoring`.
- `AWS_MAX_ATTEMPTS=1` is required, not advice: without it the CLI sends a call three
  times.

`warden prime` and `warden list` show the target, its regions and how to ask.

### Fail closed

- An unreadable item: no AWS request is accepted, and doctor says why.
- An issuer whose public files differ from the broker's key: AWS refuses the login, so
  nothing is sent, and the session is told that AWS refused warden's login. Doctor names
  the cause. The broker does not fetch the files for a call.
- A change of the target's role, regions or `whole_role`, or of the issuer, puts the
  target's rules in review, as for the other providers. The broker compares at each
  proposed call, and when the owner resumes a paused rule. A change and a change back
  between two of those is not noticed.
- A rule that this version cannot read approves nothing and is put in review. It keeps
  neither the broker from starting nor any other rule from working.
- A catalog that the build cannot verify fails the build, not the call.
- Revoking an approved call that was not sent ends it. One in flight is cut, and its
  outcome is unknown. Its credential cannot be ended at AWS, which `docs/aws.md` says.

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
