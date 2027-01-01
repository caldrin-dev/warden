# AWS

warden logs in to an AWS role without an AWS secret. It signs a pass, a token that lives for
60 seconds, with [its own issuer](1password-items.md#issuer), and exchanges it at AWS's Security
Token Service (STS) for a credential that lasts 15 minutes. The credential is limited to what the
role and a session policy for the operation both allow. It stays in the broker's memory and is
dropped after the operation.

Only [native controllers](native-controller.md#aws) can use AWS so far. `warden launch` cannot.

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
Then add it to the [catalog](postgres.md#catalog) with `warden-server stage-catalog --from FILE --replace
OLD_DIGEST`, while the broker is stopped. `--extend` does not add an AWS target.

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

## What you are told of a call

This is what an approval page and a rule will say once `warden launch` can call AWS.

**The page of a call** names the operation, such as `ec2:StopInstances`, the account, the role and the
region, or "every region" for a global service such as IAM. It shows the request and the actions that the credential for the
call allows. Above all that, it says what the call can do. Each line that applies is there, the worst first:

| The call | What the page says |
| --- | --- |
| Needs no signature, such as `sts:AssumeRoleWithWebIdentity` or most sign-in calls of Cognito user pools | In red: AWS takes this call without a credential. Neither the role nor warden limits it, so the page names no allowed actions |
| Is sent with the whole role | In red: AWS limits this call only by the role, and why |
| Can give access | In red: what it gives, or that it can give access that lives outside warden and that warden cannot end |
| Returns a secret | In red: what it returns, or that its answer has fields that AWS marks as sensitive |
| Runs code | In red: what it runs |
| Changes something | That it changes something in the account. In red if it deletes. If warden cannot tell, that it can change something |
| Does none of these | That it reads data from the account and returns it to the session |

- **The body is there to read, marked as the agent's.** A form is one line for each field, such as `UserName = nightly`, and
  other text is as it was sent. Of a body that is compressed or no text, the page gives only the size. It shows the first
  1,000 bytes and says when there are more. Headers that tools do not send with every call are above the body. Technical
  details has all of the request.
- **A read is never called harmless.** Which answers hold a secret comes from what AWS marks and from a list that is
  written by hand. Neither is complete.
- **A call is sent with the whole role** when warden does not know the operation, when AWS does not say which actions it
  needs or these do not fit in a session policy, or when the target lists it in `whole_role`. Then only the role's own
  permissions limit it.
- **The allowed actions apply to anything that the role can reach.** The session policy names no instance or bucket. What the
  call names is in its body or path, and an approval once is for exactly those bytes.
- **A call that warden does not know** has the name that the tool sent. Without one, it has the method, the path and the
  names of the query's fields, such as `PUT /bucket/?acl`.

**A rule** covers one operation, in one region, with one target, and so one account and role. For a global service it covers
the whole account. It covers every such call, whatever else the call says: on any instance, with any values. Where a service
has several versions or generations of an operation, as EC2, IAM and API Gateway have, it covers all of them, and its page
says so. A rule for a call that warden does not know covers that exact name only.

A rule also holds what limits the credential, which is the exact list of actions or the reason for the whole role, and the
kinds of warning that the call had. If one of these differs for a later call, for example because a new version of warden knows
more about the operation or because you changed `whole_role`, the rule does not cover it and warden asks you.

A change of the target puts its rules in review, also paused ones. If you change a target and change it back before any call
to it is proposed, warden does not notice, and its rules stand: the target is then what you approved.

## What CloudTrail shows

| | A call of a launch | A native controller's operation | Doctor |
| --- | --- | --- | --- |
| Source identity | `warden-` and the ID of the request | The verified session's UUID | `warden-doctor` |
| Role session name | The same | The fingerprint of the request | `warden-doctor` |

## Ending access

Revoking an operation in warden stops one that was not sent. **No call to AWS ends a session that exists**:
it ends 15 minutes after its login. To cut a role off at once, take the statement out of its trust policy, which stops new
logins, and use **Revoke active sessions** on the role in IAM.
