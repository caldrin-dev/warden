# AWS

warden logs in to an AWS role without an AWS secret. It signs a pass, a token that lives for
60 seconds, with [its own issuer](1password-items.md#issuer), and exchanges it at AWS's Security
Token Service (STS) for a credential that lasts 15 minutes. The credential is limited to what the
role and a session policy for the operation both allow. It stays in the broker's memory and is
dropped after the operation.

An agent uses it with [the stock AWS CLI under `warden launch`](#use-the-aws-cli), and a [native
controller](native-controller.md#aws) with operations of its own.

You set up two things in the AWS account, once: an identity provider, and a role for each target.
The examples use the issuer `https://issuer.example.org`, the account `123456789012`, the target
`build` and the role `warden-build`. Replace each with your own.

## Before you start

You need [warden's issuer](1password-items.md#issuer), with its two files published. AWS reads them
from the internet, over HTTPS, with a certificate that browsers trust and on the standard port, so an
issuer whose URL names a port does not work here. Doctor's check `issuer.files` must pass.

## 1. The identity provider

In IAM, add an identity provider of the type **OpenID Connect**:

| Setting | Value |
| --- | --- |
| Provider URL | The issuer's URL, exactly as the `issuer` field has it: `https://issuer.example.org` |
| Audience | `sts.amazonaws.com` |

An account needs one, whatever the number of roles.

## 2. The role

Create a role with this trust policy. The identity provider is named by the issuer's URL without
`https://`, also in the two conditions. If the URL has a path, keep it.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::123456789012:oidc-provider/issuer.example.org"
      },
      "Action": ["sts:AssumeRoleWithWebIdentity", "sts:SetSourceIdentity"],
      "Condition": {
        "StringEquals": {
          "issuer.example.org:aud": "sts.amazonaws.com",
          "issuer.example.org:sub": "warden:aws:build"
        }
      }
    }
  ]
}
```

- **Keep both conditions, and `StringEquals`.** The subject is `warden:aws:` and the target's name. Without
  that condition, the passes for every other target of warden open this role too.
- `sts:SetSourceIdentity` lets warden record in CloudTrail for whom it logged in.

Then give the role its permissions. **They are the ceiling**: the most that anything can do through this
target, and what whoever [poses as warden](threat-model.md) could do. Use one role for each
task, and grant it no more than the task needs.

## 3. The target

Create an item tagged `warden:aws-target`, titled `build`. It holds no secret.

| Field | Value |
| --- | --- |
| `role_arn` | `arn:aws:iam::123456789012:role/warden-build` |
| `regions` | `eu-west-1` |
| `max_window` | `1h` |

[AWS target](1password-items.md#aws-target) lists every field, with those that a native controller needs.
Then [add it to the catalog](postgres.md#adding-to-a-pinned-catalog) with `warden-server stage-catalog --from FILE
--extend OLD_DIGEST`, while the broker is stopped. Your grants, rules and pending requests for access stay. The
catalog needs the issuer already, or the same document adds it.

`--extend` refuses a target with `service`, `custom`, `policy` or `return_body`, the fields for a native controller,
whatever they say. It also refuses an issuer and any target that needs one where the catalog has an AWS or Tailscale target and no issuer.
For those, use [`--replace`](postgres.md#replacing-policy), which first needs everything that is in force to be ended.

## 4. Check it

Run `warden-server doctor`. For each target, its check `aws.login` logs in to the role with a session that
can only ask whose it is, asks that, and reports the account and the role. If AWS refuses the login, compare in
this order:

1. **The public files:** `issuer.files` passes.
2. **The identity provider:** its URL is the issuer's, without a slash at the end, and its audience is
   `sts.amazonaws.com`.
3. **The trust policy:** the provider's ARN, and a subject that ends with the item's title.
4. **The clock of the broker's host:** a pass says when it was signed and lives for 60 seconds, so AWS refuses it if
   the clock is wrong.

A call of a launch does not check the public files. If they differ from the broker's key, AWS refuses the login: nothing is
sent, the session is told that AWS refused warden's login, and doctor names the cause.

For any other failure, the check says which step it was and the status that AWS gave: no answer from the STS host, an answer
to the login without a usable credential, or a refusal to say whose session it is. If the targets cannot be read, it
names the item to correct, which can be another one with a key: the issuer's key is compared with those.

## Use the AWS CLI

This works on macOS, like every `warden launch`. [Enroll the launcher](postgres.md#trusted-launchers) for the target `build`
with the origin `https://amazonaws.com`, and add the target and the tool to [`launch.toml`](agent-usage.md#standalone-launcher):

```toml
target = "build"

[tools]
aws = { path = "/opt/aws-cli/aws", args = ["--cli-read-timeout", "0"] }
```

A tool is a path, or a path with `args` that always come first. **`--cli-read-timeout 0` lets the CLI wait for your
approval**: without it, it gives up after 60 seconds. The path is the program itself, not a link to it. The tool can read the
whole folder of that program, so keep only the AWS CLI there, where the agent cannot write. A folder that holds the checkout,
your home folder or warden's configuration is refused.

An agent then runs, in the root of the checkout:

```sh
warden launch --goal 'Find the stopped instances' -- \
  aws --profile build ec2 describe-instances --region eu-west-1
```

**The profile is the name of the target.** It comes from `--profile` or `AWS_PROFILE`, and no profile of the AWS CLI is read.
With one enrolled AWS target it can be left out. With several and no name, or with a name that is none of them, the
command exits 64 and lists them, also those with `list=hidden`. If the broker does not answer which targets are of AWS and the
command does not name one of the checkout, nothing is started. A tool that is not named `aws` in `launch.toml` goes to the
target of `--target`, or else to the `target` of `launch.toml`. If that one is of AWS, a profile names another for it in the same
way, but beside `--target` a profile with another name is refused. Without `--region`, a call goes to the first region of the
target if `warden list` shows its regions. If it does not, name the region.

**For plain `aws`**, make a folder and have `warden setup launch-links <folder>` put a link to warden in it for each tool of
`launch.toml`. Put the folder first on the agent's `PATH`, and set `WARDEN_GOAL` to what the session is for:

```sh
export WARDEN_GOAL='Find the stopped instances'
aws ec2 describe-instances --region eu-west-1
```

Without `WARDEN_GOAL` the command exits 64. The setup replaces only links to warden: anything else of that name in the folder
stays, and the setup fails.

What to know about it:

- **The tool gets no credential.** It signs with the placeholder `warden-placeholder`. The launcher reads the region and the
  service from that signature and removes it. A call without a signature is refused, and so is a presigned URL.
- **One command can be several calls**, and each needs an approval or a rule. The CLI asks for a long list page by page, and
  each page is a call: `--max-items` or `--no-paginate` makes fewer, and a rule covers them all.
- **Give the command no time limit.** It waits for you for up to 30 minutes, and once it stops, the request is over. A
  `--cli-read-timeout` in the command counts instead of the one in `launch.toml`, so leave it out.
- **A call sends and returns at most 1 MiB.** A larger upload is refused before you are asked. A larger answer is withheld
  after the call was sent, and the command says so and fails: ask for less, such as a smaller page with `--page-size`.
- **S3 has limits of its own.** Some `aws s3` commands work and some do not: see [S3](#s3).
- **The command can write no file.** One that saves to a path fails, after its call was sent. Print the output and redirect it.
- **A command that makes no call fails**, because the launch was not used: `aws --version`, `aws configure`, `aws help` and
  `aws s3 presign`, whose URL is signed with the placeholder and opens nothing. Run the first three with the AWS CLI itself.
- **Nothing is sent twice.** The CLI's own retries are off. If a call was or may have been sent and its outcome is unknown, or its answer was
  withheld, the command says which and why, and fails: check at AWS before you repeat a call that changes something.
- **Long work can ask first.** See [Ask for calls ahead](#ask-for-calls-ahead).

### Ask for calls ahead

An agent can ask before long work, so that its calls do not wait for you:

```sh
warden check aws build ec2:DescribeInstances --region eu-west-1 --for 8h
warden request aws build ec2:DescribeInstances --region eu-west-1 --for 8h --goal "Watch the build hosts tonight"
```

`check` asks nobody and says whether a rule allows the calls already. `request` asks you, and your approval saves a rule for
every call of that operation in that region, whatever it sends. The page says what the page of a real call says, except for
the body, which nobody knows yet.

- **The agent sends names only.** The broker reads the target and finds out what the credential will allow and what the call
  can do, as it does for a real call. If the target changes after that, such as its `whole_role`, the rule stops and the next
  call asks you.
- **The service is named as in IAM**, such as `ec2`, or by the start of its host names. If the name means several services that
  have the operation, the command exits 64 and names them: pick one with `--endpoint`.
- **The operation is named as in AWS's API**, such as `DescribeInstances`. For the name of the CLI's command, such as
  `describe-instances`, the command exits 64 and says the right one.
- **The region** is the first of the target without `--region`. Another than those of the target exits 64 and names them. A
  service without regions, such as IAM, is asked for in any region of the target.
- **An operation that warden does not know** can be asked for by the name that the page of its call gives. For a REST service
  that is the method, the path and the names of the query fields, such as `'lambda:GET /2031-01-01/new?a&b'`. The command says
  that it would be sent with the whole role. Any other name exits 64: make the call, and decide on it then.
- **An operation that AWS takes without a credential cannot be asked for**, as no rule can cover it. You are asked for each
  call when it is made.
- **An operation of S3 is asked for by the name that AWS has for it now.** For an older one, such as `s3:GetBucketLifecycle`, the
  command exits 64 and names the one to ask for. It also exits 64 for the calls of S3 that warden [refuses](#s3). Where S3
  and S3 Control share a name, such as `s3:CreateBucket`, it means the one of S3.
- **The line of the request**, in the notification, the pending list and History, says when calls would be sent with the whole role.
  It says "up to the whole role" when warden cannot read the target, and in History for a request that was not approved, as
  warden keeps what limits the calls only with an approval.

## What you are told of a call

**The page of a call** names the operation, such as `ec2:StopInstances`, the account, the role and the
region, or "every region" for a global service such as IAM. It shows the request and the actions that the credential for the
call allows. Above all that, it says what the call can do. Each line that applies is there, the worst first:

| The call | What the page says |
| --- | --- |
| Needs no signature, such as `sts:AssumeRoleWithWebIdentity` or most sign-in calls of Cognito user pools | In red: AWS takes this call without a credential. Neither the role nor warden limits it, so the page names no allowed actions |
| Is sent with the whole role | In red: AWS limits this call only by the role, and why |
| Can give access, or send data of a bucket elsewhere | In red: what it gives or sends, or that it can give access that lives outside warden and that warden cannot end |
| Returns a secret | In red: what it returns, or that its answer has fields that AWS marks as sensitive |
| Runs code | In red: what it runs |
| Changes something | That it changes something in the account. In red if it deletes, or if it can have something deleted later or for good, such as a lifecycle rule of S3. If warden cannot tell, that it can change something |
| Does none of these | That it reads data from the account and returns it to the session |

- **The body is there to read, marked as the agent's.** A form is one line for each field, such as `UserName = nightly`, and
  other text is as it was sent. Of a body that is compressed or no text, the page gives only the size. It shows the first
  1,000 bytes and says when there are more. Headers that tools do not send with every call are above the body, also up to 1,000
  bytes. Before these, those that decide most, such as what a call to S3 copies and who may read the object, are each shown on
  their own, with the first 200 bytes of the value, so none can hide another. Technical details has all of the request.
- **A read is never called harmless.** Which answers hold a secret comes from what AWS marks and from a list that is
  written by hand. Neither is complete.
- **A call is sent with the whole role** when warden does not know the operation, when AWS does not say which actions it
  needs or these do not fit in a session policy, or when the target lists it in `whole_role`. Then only the role's own
  permissions limit it. List an operation by the name that its page has: an older name of AWS, such as `s3:GetBucketLifecycle`,
  matches nothing there.
- **The allowed actions apply to anything that the role can reach.** The session policy names no instance or bucket. What the
  call names is in its body or path, and an approval once is for exactly those bytes.
- **A call that warden does not know** has the name that the tool sent. Without one, it has the method, the path and the
  names of the query's fields, such as `PUT /2031-01-01/new?a&b`. A call to S3 that warden does not know is refused.

**A rule** covers one operation, in one region, with one target, and so one account and role. For a global service it covers
the whole account. It covers every such call, whatever else the call says: on any instance, with any values. Where a service
has several versions or generations of an operation, as EC2, IAM and API Gateway have, it covers all of them, and its page
says so. A rule for a call that warden does not know covers that exact name only.

A rule also holds what limits the credential, which is the exact list of actions or the reason for the whole role, and the
kinds of warning that the call had. If one of these differs for a later call, for example because a new version of warden knows
more about the operation or because you changed `whole_role`, the rule does not cover it and warden asks you.

A change of the target puts its rules in review, also paused ones. If you change a target and change it back before any call
to it is proposed, warden does not notice, and its rules stand: the target is then what you approved.

## S3

In S3, one method and path can be several operations: `GET /build-artifacts/key` reads an object and
`GET /build-artifacts/key?acl` reads who may use it. Warden tells them apart by the exact fields of the query and by headers
such as `x-amz-copy-source`. **A call that is not exactly one operation that warden knows is refused** before you are asked,
and never sent with the whole role instead. So is a query with a field that the operation does not have.

**These commands of `aws s3` work** under `warden launch`:

- `ls`, `rm`, `mb`, `rb` and `website`.
- `cp`, `mv` and `sync` from a bucket to a bucket.
- `cp` of one file of less than 1 MiB to a bucket. Name the file with `--input`, and by its absolute path in the command:
  `warden launch --goal '…' --input one.txt -- aws s3 cp "$PWD/one.txt" s3://<bucket>/one.txt`.
- `cp` of an object of up to 1 MiB to standard output: `aws s3 cp s3://<bucket>/one.txt -`.

**These do not**, because the command can write no file and read only the one of `--input`: `cp`, `mv` and `sync` from a bucket to
a file or folder, which can fail after their calls were sent, and `cp --recursive`, `mv` and `sync` from a folder. Do not use `cp -` to
upload: standard input is empty, and so would the object be: the launcher refuses that command.

**One command is often several calls**, and each needs your approval or a rule that covers it:

| Command | Calls |
| --- | --- |
| `aws s3 ls` | `ListBuckets` |
| `aws s3 ls s3://<bucket>` | `ListObjectsV2`, once for each page |
| `aws s3 cp` of a file to a bucket | `PutObject` |
| `aws s3 cp` from a bucket | `HeadObject`, then `GetObject` |
| `aws s3 cp` between buckets | `HeadObject`, then `CopyObject`. Over 5 GiB, the most that S3 copies in one call: `HeadObject`, `GetObjectTagging`, `CreateMultipartUpload`, `UploadPartCopy` for each part of up to 5 GiB and `CompleteMultipartUpload` |
| `aws s3 mv` | Those of `cp`, then `DeleteObject` if it moves from a bucket |
| `aws s3 rm` | `DeleteObject` |
| `aws s3 sync`, and `cp`, `mv` or `rm` with `--recursive` | `ListObjectsV2` for each side that is a bucket, then the calls for each object, without `HeadObject` unless it copies an object over 5 GiB |
| `aws s3 mb`, `aws s3 rb` | `CreateBucket`, `DeleteBucket`. With `--force`, `rb` deletes each object first |

The commands of `aws s3api` have the name of their call: `get-object-acl` is `GetObjectAcl`. Each is one call, but one that lists,
such as `list-objects-v2`, makes one for each page.

- **A call sends and returns at most 1 MiB**, so an upload of a larger file fails, and needs another way for now. The launcher has
  the CLI send a file of up to 5 GiB in one call, which is refused before you are asked, so that no unfinished upload stays in the
  bucket. Copies between buckets have no such limit, because the object does not pass through warden. An object over 1 MiB that you
  allow the CLI to read is withheld after the call.
- **The bucket must be in the path**, as in `s3.eu-west-1.amazonaws.com/build-artifacts/key`. A host with the bucket in its name is refused.
- **A key is everything after the bucket, as it is.** Only a key with `.` or `..` as a whole part between slashes is refused:
  the URL would be rewritten before it is sent, and name another object than the page does.
- **The source of a copy** must be `<bucket>/<key>`, with `?versionId=<id>` after it or not. The same buckets are refused there, and
  so is a key with `.` or `..` as a whole part.
- **Refused too:** presigned URLs, S3 Control, directory buckets (S3 Express) and `RenameObject`, which only they have, access points,
  also of Outposts, Object Lambda and accelerated buckets, and buckets with a name that S3 no longer allows, such as one with capital letters.
- **Objects encrypted with a KMS key may need `whole_role`.** The credential allows only the actions that AWS lists for the operation,
  and those of KMS are not among them. If AWS refuses such a call, list the operation there, such as `s3:GetObject`.
- **Two more calls may be refused or answered differently**, for the same reason. A copy of an object with tags or annotations may
  need actions that AWS does not list for `CopyObject`. `HeadObject` of a key that does not exist may answer 403 and not 404,
  because the credential does not allow `s3:ListBucket`.
- **An upload is shown in red** because the same call can also set who may read the object, which can be everyone. The request on
  the page shows whether it does, in a header such as `x-amz-acl`.

## What CloudTrail shows

| | A call of a launch | A native controller's operation | Doctor |
| --- | --- | --- | --- |
| Source identity | `warden-` and the ID of the request | The verified session's UUID | `warden-doctor` |
| Role session name | The same | The fingerprint of the request | `warden-doctor` |

## Ending access

Revoking an operation in warden stops one that was not sent. **No call to AWS ends a session that exists**:
it ends 15 minutes after its login. To cut a role off at once, take the statement out of its trust policy, which stops new
logins, and use **Revoke active sessions** on the role in IAM.
