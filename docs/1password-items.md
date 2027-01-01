# 1Password item conventions

Use a `warden:cloudflare` item with a concealed `credential` and a pinned `account`. Optional `zones` and `permissions` are policy fields. See [Cloudflare](cloudflare.md).

This is the legacy input format for `warden-server stage-catalog`. The examples
below describe the old vault layout for migrations. For new installations use
[the PostgreSQL catalog](postgres.md). Keep only credential values in Connect.
Bind slots to exact vault, item and field IDs. Editing a title, tag, note or URL
in 1Password does not edit live policy.

**Remove an entry from the catalog before you archive or delete its item.** The broker does not start while
an item of a pinned entry is archived or deleted. For an API secret, see [Removing from a pinned
catalog](postgres.md#removing-from-a-pinned-catalog), which also works when the item is gone already.

## Legacy discovery

- The vault is named by `WARDEN_OP_VAULT` (default `Warden`). Keep it for
  warden's items only. Exactly one vault the token can see may have that name:
  with several, warden refuses every request.
- Items are matched by **tag**. An item that Connect reports as archived or
  deleted counts as absent. A state that Connect does not document refuses every
  request that reads items with that item's tag. The `connect.items` check of
  `warden-server doctor` says how many archived or deleted items with a warden tag
  were ignored.
- Fields are matched by **label** (case-sensitive).
- The Connect token needs read access to this vault only, and nothing more.

How to create the vault, the Connect server and its token is in
[Deployment](deployment.md#3-1password). 1Password is the recommended backend;
[local files](local-backend.md) are a weaker alternative with the same rules.

A missing or malformed field makes the request fail with an error naming the
item and the field. A required field never falls back to a default.
`warden-server doctor` finds such items before an agent does: its `connect.items`
check validates SSH, API, Nomad and AWS items.

## SSH target

Tag: `warden:ssh-target`. The item title is the target name and must match
`^[a-z0-9][a-z0-9-]{0,31}$`. Two tagged items with the same title are an
error.

| Field label  | Value |
|--------------|-------|
| `address`    | `host` or `host:port`; the port defaults to 22. Write IPv6 as `[addr]` or `[addr]:port`. |
| `mode`       | `cert` or `relay`. |
| `users`      | Comma-separated Unix accounts that may be requested, each matching `^[a-z_][a-z0-9_-]{0,31}$`. |
| `host_keys`  | One or more OpenSSH public key lines (`ssh-ed25519 AAAA...`), newline-separated. Any key algorithm is accepted: these are the target's host keys. warden does not check an RSA key's length, so pin one of at least 2048 bits. They are pinned: there is no trust on first use. Required for both modes; for relay targets the onward connection negotiates only the algorithms of these keys. |
| `private_key` | Relay targets only: the private key warden logs in to the target with. See below. |
| `password`    | Relay targets only: the password warden logs in to the target with. See below. |
| `list`        | Optional: `full` (the default), `name` or `hidden`. `list` decides what `warden list` shows and nothing else: an item with any value, `hidden` included, can still be requested. `full` shows the item, what may be requested (users and mode) and where it points (host and port), `name` shows the same without where it points, `hidden` shows nothing. Absent or blank means `full`. Values are lower case; anything else is listed as `hidden`. |

### Relay targets

A target with mode `relay` is reached through warden: the agent connects to
warden, and warden logs in to the target with a credential that never leaves
it. The item holds that credential in **exactly one** of two fields:

- `private_key`: an **unencrypted Ed25519** private key (the only key type
  warden handles privately; it holds no RSA or NIST-curve private key), in
  OpenSSH (`-----BEGIN OPENSSH PRIVATE KEY-----`) or PKCS#8
  (`-----BEGIN PRIVATE KEY-----`) PEM format. RSA and ECDSA keys are
  refused (warden performs no RSA or NIST-curve private-key operation): use
  a password for a target that cannot accept an Ed25519 key.
  Passphrase-protected keys are refused too.
- `password`: the account's password, at least one character that is not a space, used verbatim
  (surrounding spaces included). The Server category's built-in `password`
  field can hold it.

A field that is absent or empty counts as not set. A relay item with neither
field, or with both, is unusable; so is a `cert` item with either field set,
so that a credential is never left on an item that does not use it. Errors
name the item and the field but never quote the value.

Every read of the item (at request, at approval and at session start)
reads and validates the credential, so a bad one fails the request up front,
but only a session start uses it: the session takes it from the same read as
the rest of the item, holds it zeroized, drops it right after logging in to
the target, and never logs it, returns it to the agent or writes it to the
audit log.

Example (category Server, tag `warden:ssh-target`, title `switch-01`):

```
address     switch-01.example.com:2222
mode        relay
users       admin
host_keys   ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ... root@switch-01
password    ••••••••••••
```

Example (category Server, tag `warden:ssh-target`, title `web-01`):

```
address     web-01.example.com
mode        cert
users       build-agent
host_keys   ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... root@web-01
list        name
```

How to set up the target host itself is in [SSH targets](ssh-targets.md).

## API secret

Tag: `warden:api-secret`. The item title is the secret name and must match
`^[a-z0-9][a-z0-9-]{0,31}$`. Two tagged items with the same title are an
error. Use the 1Password **API Credential** category: its built-in
`credential` field holds the secret; add the other fields as custom fields.

The secret is only ever sent to **one origin: the item's website**. warden
uses the item's primary website (or its first one, if none is marked
primary). It must be exactly `https://host` or `https://host:port`, with no
path, query, fragment, user name or password. There is no default: an item
without a website is unusable. Only someone who can edit the item in
1Password can change where the secret may go.

| Field label   | Required | Value |
|---------------|----------|-------|
| `credential`  | yes      | The secret, at least 12 printable ASCII characters. Leading and trailing whitespace is ignored. |
| `header`      | no       | Header that carries the secret. Default `Authorization`. Connection and framing headers (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `TE`, `Trailer`, `Upgrade`, `Proxy-*`) are refused, whatever punctuation they are spelled with (`Proxy_Token`). |
| `format`      | no       | Header value, with `{{secret}}` exactly once where the secret goes. Default `Bearer {{secret}}`. The rest must be printable ASCII. |
| `methods`     | no       | Comma-separated HTTP methods, uppercase (`GET, POST`): your limit, the most any request can be granted. Without it, a request can ask for any method except `CONNECT` and `TRACE`, and you decide on the approval page. A [native controller](native-controller.md) asks no one: its ceiling decides. |
| `path_prefix` | no       | Only paths under this prefix may be called. The widest any request can be granted. Must start with `/`; no `?`, `#`, `\`, spaces, `//`, `.` or `..` segments, encoded dots, slashes, backslashes, `;` or `%`; other `%XX` escapes must decode to UTF-8 without control characters. Default `/`. |
| `ca_pem`      | no       | One or more PEM CA certificates (`-----BEGIN CERTIFICATE-----`). When set, the server certificate must chain to one of them and the system roots are not used. |
| `list`        | no       | `full` (the default), `name` or `hidden`. `list` decides what `warden list` shows and nothing else: an item with any value, `hidden` included, can still be requested. `full` shows the item, what may be requested (methods and path prefix) and where it points (the origin), `name` shows the same without where it points, `hidden` shows nothing. Absent or blank means `full`. Values are lower case; anything else is listed as `hidden`. |

An optional field that is absent or blank takes its default. A required
field that is absent, blank or malformed makes the item unusable, with an
error naming the item and the field; the error never quotes the value.

The secret value is read from 1Password only when a call is made, held in
memory that is wiped after use, and never logged, returned to the agent or
written to the audit log.

Example (category API Credential, tag `warden:api-secret`, title
`home-api`):

```
website      https://home.example.com
credential   ••••••••••••••••
methods      GET, POST
path_prefix  /api/
list         name
```

This lets an approved agent call `GET` and `POST` on
`https://home.example.com/api/…`, with the header
`Authorization: Bearer <credential>` added by warden.

What the item sets is the **ceiling**: an agent's request can only narrow it. A
request without `--methods` gets the item's methods that are `GET` or `HEAD` (here
`GET`, so read-only), and is refused if there are none. On an item without
`methods`, it gets `GET`. To write, the agent names the methods
(`--methods POST`), which must be in the item's list when it has one, and may name
a narrower `--path` under the item's prefix. Set `methods` to keep a secret from
ever being used to write; without it, the approval page, which warns when a request
can modify, is the only barrier. A [native controller](native-controller.md) shows no
page and prompts no one: a ceiling entry that names a write method on such an item is
used as written, so the ceiling is the only barrier. `CONNECT` is refused because warden
cannot see the calls inside it, and `TRACE` because it echoes the secret back.

A `max_window` field, which earlier versions read, is ignored on SSH targets and
API secrets.

## AWS target

An IAM role that warden can log in to, without a stored AWS key: it signs a pass with its
[issuer](#issuer), which AWS exchanges for a credential of 15 minutes. [AWS](aws.md) has the identity
provider and the role's trust policy, ready to paste. A target without a usable issuer fails the item check.

Each `warden:aws-target` item names one target in its title. Use letters
a to z, digits and hyphens, starting with a letter or digit, up to 32
characters. The role's trust policy names that title. Do not put another Warden tag on the item. It holds
no secret, and a field that is not in this table refuses it.

**An item tagged `warden:aws` held an IAM user's access key in 0.45.0 and earlier: delete the item and its IAM
user.** warden never reads the key. A catalog that has the item is refused, so the broker does not start with it. After
you take it out of the catalog, `connect.items` in `warden-server doctor` fails for as long as the item is in the vault.

| Field | Meaning |
| --- | --- |
| `role_arn` | Exact commercial IAM role ARN including its path. |
| `regions` | Required. The commercial regions that calls may go to, 1 to 16, with one space between them, such as `eu-west-1 us-east-1`. A native controller calls the first. A global service, such as IAM, needs no region here. The host without a region of any other service, such as `s3.amazonaws.com`, is in `us-east-1`. |
| `whole_role` | Optional. The operations that are to be sent without a session policy, limited by the role alone, 1 to 64, one on each line or with spaces between them, such as `cloudformation:CreateStack`. Two that differ only by case are the same, and refused. A change of the list ends the approvals for the target. It is for [the calls of a launch](aws.md#what-you-are-told-of-a-call): a native controller's operation always has a session policy. |
| `max_window` | One of `15m`, `30m`, `1h`, `4h`, `1d`, `7d`, `30d`. |
| `policy` | Optional IAM session policy. Leave absent to select the role without a preset restriction. A blank policy is invalid. |
| `custom` | Only `allow` opts into custom requests. |
| `return_body` | Defaults to `no`. Set `yes` only if callers may read the service output, including secrets or newly issued credentials. |
| `service` | For native operations only. Regional endpoint prefix and signing name such as `ec2`. Requires `custom=allow` and no preset policy. |
| `sensitive` | For native controllers only: it changes nothing for the calls of a launch. Set `yes` to force sensitive approval. Omitting the policy, using `Allow` with `NotAction`, or allowing anything beyond `sts:GetCallerIdentity` and `ec2:DescribeInstances` always counts as sensitive. |
| `list` | Optional `full`, `name` or `hidden`. With `name`, agents do not see the account, the role and the regions, and with `hidden` they do not see the target. An agent that is enrolled to launch there can still name it. |
| `description` | Optional single line of up to 500 bytes. |

Policies use [IAM grammar](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html)
with version `2012-10-17`. Use one statement or an array. Action names
are data, including ones added after the broker was built. Warden checks
structure and rejects duplicate keys, principal fields, hidden characters
and ambiguous input. Use strings for fractional condition values. The
input limit is 10,240 bytes and the compact form must fit 1,800 characters.
Validation does not establish what the role or a resource policy permits.

`stage-catalog --extend` [adds a target to a pinned catalog](postgres.md#adding-to-a-pinned-catalog) if it has none of
`service`, `custom`, `policy` and `return_body`, which are for native controllers. With any of them, use `--replace`.

To enable [native AWS calls](native-controller.md#aws), configure
a service and an explicit controller ceiling. Without a service the role
cannot be used by a native controller. The regional endpoint is
`https://<service>.<region>.amazonaws.com`. Keep the target specific to a
single task and review the role's permissions independently.

## Nomad target

Create one item per [controller target](native-controller.md#nomad) tagged
only `warden:nomad`. Give each cluster its own signing key and client
identity. Do not store an ACL token in this item. Static `token` items
are rejected, including those created during development.

| Field | Meaning |
| --- | --- |
| `origin` | Canonical HTTPS origin without path, such as `https://scheduler.example.org:4646`. |
| `ca_pem` | Dedicated PEM trust roots for the Nomad server. |
| `identity_pem` | Concealed client certificate chain and private key in PEM format. |
| `auth_method` | Name of the cluster's JWT auth method. |
| `audience` | Exact audience for this target, unique across trust domains. |
| `jwt_key` | Concealed dedicated RSA private key in unencrypted PEM form, at least 2048 bits. Never reuse a GitHub or release key. |
| `mode` | `job` for one job, `api` for controller ACL requests, `agent-api` for [agent grants](agent-usage.md#nomad-api-grants), `health` for a [filtered agent read](agent-usage.md#nomad-workload-counts), or `management` for an isolated broker identity. |
| `health_policy` | Required only in health mode. One policy name of 1–128 ASCII letters, digits, underscores or hyphens. Bind only `list-jobs` on the intended namespaces. |
| `namespace`, `job` | Required in job mode and forbidden in all other modes. |
| `return_body` | Required as `yes` for agent-api. Optional in api mode, which returns only status by default. Omit in management mode. Other modes refuse `yes`. |

Management mode reserves a broker-only identity. Doctor checks its fields
and compares its public keys, audience and auth method name with every
other active Nomad item in the catalog. Give it a unique title, a dedicated
RSA signer and a separate mTLS key in Warden's dedicated vault. Neither key
may serve either role in another Nomad item. Warden repeats these checks
when resolving client credentials. An unreadable Nomad peer prevents
resolution. Doctor reports both sides of a conflict. A matching API secret
title is ambiguous.
Doctor performs no login. Agent grants and controller permissions cannot
select this identity. Leave it unenrolled until the owner approval path is
available. For management alone, restrict the JWT method to this signer,
issuer `warden`, RS256 and the dedicated audience. Map the scalar claim
`authority` to `authority`. The only binding must select
`value.authority == "management"` with `BindType` of `management`. Require
local tokens and a maximum TTL of two minutes. The following client-token
setup applies only to the other modes.

Give agent-api its own key, audience and auth method. The signed assertion
includes the list `rights` and one scalar claim per entry at its zero-based
position. For instance, `policy:build,role:runner` produces `policy_0` with
value `build` and `role_1` with value `runner`. Nomad can map these claims
to templated binding names. Only map names the signer is trusted to select.
The broker rejects a missing or additional policy or role at login.

Use lowercase letters, digits and hyphens for the title, auth method,
namespace and job, starting with a letter or digit, up to 32 characters.
Configure the [JWT auth method](https://developer.hashicorp.com/nomad/api-docs/acl/auth-methods)
with the matching RSA public key, RS256, issuer `warden`, the exact
audience, local tokens and a short lifetime such as two minutes.
Map the list claim `rights` to `rights`. Configure one
[binding rule](https://developer.hashicorp.com/nomad/api-docs/acl/binding-rules)
for each permitted policy or role, for example a selector
`"role:runner" in list.rights` binding role `runner`. Do not issue
management tokens. Grant only the intended
[namespace capabilities](https://developer.hashicorp.com/nomad/docs/secure/acl/policies).
Doctor checks the item locally. It cannot inspect cluster-side mappings.

For example, these are the auth method fields for the `scheduler`
audience. Supply the actual **public** key in PEM format. Keep the
private key in Connect.

```json
{
  "Name": "native",
  "Type": "JWT",
  "TokenLocality": "local",
  "MaxTokenTTL": "2m",
  "Config": {
    "JWTValidationPubKeys": ["<public key PEM>"],
    "BoundAudiences": ["scheduler"],
    "BoundIssuer": ["warden"],
    "SigningAlgs": ["RS256"],
    "ListClaimMappings": {"rights": "rights"}
  }
}
```

A binding rule for one existing role looks like this. For a policy, use
`policy` in both the selector prefix and `BindType`.

```json
{
  "AuthMethod": "native",
  "Selector": "\"role:runner\" in list.rights",
  "BindType": "role",
  "BindName": "runner"
}
```

## Issuer

warden's own signing identity. A service that trusts it, by OpenID Connect
federation, accepts a *pass* that warden signs for one call and that lives 60
seconds, so warden needs no stored credential of that service.

Tag one item `warden:issuer`. Only one item in the vault may carry this tag, and none is
needed without such a service.

| Field | Meaning |
| --- | --- |
| `issuer` | The `https` URL that services know the issuer by, such as `https://issuer.example.org`. It may have a path. No user, query, fragment or slash at the end, and written exactly as it is given to those services. |
| `jwt_key` | Concealed RSA private key in unencrypted PEM form, at least 2048 bits. Use it for nothing else. |

The key must differ from both keys of every [Nomad target](#nomad-target) and from
the key of every GitHub App. If one is the same, or cannot be read to compare, warden refuses the
issuer, and `connect.items` in `warden-server doctor` names the field.

As with any item that cannot be used, **the broker then does not start**: an issuer item that is
refused, for its key, a field or because there are two, stops SSH, Nomad, GitHub and the rest at the
next start, and `stage-catalog` refuses it too. A broker that runs goes on. So run doctor after you
change the item, and before you restart.

To add the item to a catalog that is pinned already, export the catalog, add the item's entry and run
`warden-server stage-catalog --from FILE --extend OLD_DIGEST` while the broker is stopped: see [Adding to a
pinned catalog](postgres.md#adding-to-a-pinned-catalog). Your grants, rules and pending requests for access stay. Add
the issuer before any Tailscale or [AWS target](#aws-target), or with the first one: `--extend` refuses it after that, and
you need `--replace`.

Services verify a pass with two public files under the issuer's URL. `warden-server
issuer files` writes them from this item, and you publish them: see [Publish the issuer's
files](deployment.md#publish-the-issuers-files), also for how to replace the key.

## Tailscale target

A tailnet whose API warden can call, without a stored Tailscale key. warden signs a pass with
its [issuer](#issuer), which Tailscale exchanges for a token of a standing *parent* identity.
Tailscale enforces that nothing warden makes from the parent holds more than the parent does, so the
parent's scopes and tags are the *ceiling*: the most that any call can be given.

Each call that you approve is sent with an identity of its own, which holds only what that call needs and is
deleted after it: see [How a call to Tailscale is
sent](proxy-operation.md#how-a-call-to-tailscale-is-sent). Agents make them
with [`warden launch`](agent-usage.md#tailscales-api), once a [launcher is
enrolled](postgres.md#trusted-launchers) for the target.

Tag one item per tailnet `warden:tailscale`. Its title is the target's name. The item holds no
secret, and a field that is not in this table refuses it. As with the issuer, an item that is refused stops
the whole broker at its next start, so run doctor before you restart. An identity that Tailscale
refuses does not.

| Field | Meaning |
| --- | --- |
| `tailnet` | The tailnet's name or ID, such as `example.ts.net`: 1 to 253 letters, digits, dots and hyphens, and not dots alone. |
| `parent` | The client ID of the parent identity: 1 to 128 letters, digits and hyphens. |
| `description` | Optional note of one line, at most 256 bytes. |

The calls always go to `https://api.tailscale.com`, and no field changes that: another host could use the
passes that warden sends it at the real service. There is no `list` field either: every enrolled agent
[sees the tailnet's name and the ceiling](threat-model.md#what-an-agent-can-learn-about-what-warden-covers).

To set it up:

1. Set up the [issuer](#issuer) and [publish its files](deployment.md#publish-the-issuers-files).
   Tailscale must be able to read them.
2. In Tailscale's admin console, create a federated identity (**Trust credentials**, OpenID
   Connect, a custom issuer), with:
   - as issuer, the URL in the `issuer` field, exactly as it is there;
   - as subject, `warden:tailscale:parent`, without a wildcard;
   - as scopes, `federated_keys` with write, with which warden makes and deletes the identity of each call, and
     every scope that a call may need. **Choose them one by one, never `all` or `all:read`**:
     each holds `federated_keys` too, so warden leaves both out of what it gives to a call that it does
     not know, and doctor warns of them;
   - as tags, those that a call may need. The scopes `auth_keys` and `devices:core` need at least
     one. **List each tag itself**: Tailscale also lets an auth key have a tag that one of these tags
     *owns* in the tailnet's policy, but warden counts only the tags listed here.
3. Put its client ID in the item's `parent` field. warden expects the audience that Tailscale sets by
   itself, `api.tailscale.com/<client ID>`, so do not set another.
4. Add the item to the approved catalog, with its item ID and these fields: see [Adding to a pinned
   catalog](postgres.md#adding-to-a-pinned-catalog). Your grants and rules stay.
5. Run `warden-server doctor`. Its check `tailscale.parent` signs in and says what the ceiling is.

warden reads the ceiling when it starts and every ten minutes. When a read fails, it keeps the last one, with
its time, and tries again after a minute. `warden list` says when the ceiling was read once that is more than
20 minutes ago, and `ceiling not read yet` as long as no read has worked, such as without a usable issuer:
doctor says why. Tailscale enforces the real one at each call, whatever
warden last read. To take a scope away from every call, take it from the parent.

Before you remove the item or change its tailnet, run doctor: warden deletes what [a call
left](threat-model.md#calls-to-tailscale) only in a tailnet that is still a target.

warden must reach `api.tailscale.com` on port 443. If you limit its egress as [the deployment
guide](deployment.md) shows, allow it.

## Commit signing key

Tag: `warden:commit-signing`. Optional: with no such item, commit signing is off. More
than one is an error. An SSH Key item holding an unencrypted `ssh-ed25519` key in the
field with id `private_key`, used for nothing else: warden refuses the SSH CA key and any
[release signing key](#release-signing-key) here, and refuses to sign while a release signing
key cannot be read to compare.
warden reads it for each signature and approval page, and each time a [launcher](launchers.md#registering) registers a
launch of a project that may sign commits. It never gives it out. Replacing it ends every grant made
for the old key: see [rotating the key](threat-model.md#rotating-the-commit-signing-key).

Two optional text fields say whose commits the key signs. Warden tells them, with the public key, to a
[launcher](launchers.md#registering) whose project may sign commits, which puts them in git's configuration.
They are matched by label (case-sensitive, each label once) and have the names and rules of a
[release signing key](#release-signing-key)'s:

| Field | Rule |
|---|---|
| `tagger_name` | The name on the commits: 1 to 100 characters on one line, without `<` or `>`, control characters, or leading or trailing whitespace. |
| `tagger_email` | The email on those commits: an address that contains an `@`, with no whitespace, `<`, `>` or control characters, no leading or trailing whitespace, and at most 254 characters. Use one that the account with the public key has. |

**Without both, or with one that breaks a rule, signing works all the same.** Only launchers are not told who signs, and
the server's log says which item and field is the reason, never what it holds. With a
[pinned catalog](postgres.md#replacing-policy) warden uses the two fields that the catalog has, so replace it after
you add them.

## GitHub App

Tag: `warden:github-app`. Optional. Without an item GitHub tokens are off.
The local backend cannot hold these items. Set one text field `owner` per
item to the GitHub login of the account that owns the repositories. A single
legacy item can omit it. Multiple items must all specify distinct owners
(case-insensitive) and distinct installation IDs. Empty, malformed or duplicate
owner fields disable routing. A bad App key prevents minting for every account.
Each item has three other required fields, matched by label (case-sensitive,
each label once).
`app_id` (the App's id), `installation_id` (a positive number) and `private_key` (the
App's RSA private key as PEM, PKCS#1 or PKCS#8, unencrypted, at least 2048 bits). Add them in
1Password as custom fields, text for the two ids and concealed for the key; the item's category
does not matter. Two optional fields each take a comma-separated list
of `name:level` pairs. Levels are `read`, `write` or `admin` where offered.
A set holds at most 128 unique names including `metadata:read`.
`default_permissions` applies to ordinary requests. If missing, it means
`contents:write,issues:write,metadata:read,pull_requests:write`.
`extra_permissions` limits what an agent may ask for beyond that. **If missing,
there is no limit**: an agent may ask for anything that the App's installation
holds, and you decide on each request. Set it to `metadata:read` to allow no
extras. Both fields take sensitive permissions, and `doctor` warns of one in
the default. An empty, repeated or malformed field disables tokens for that App.
`warden-server doctor` checks the field structure. The broker checks
availability with GitHub when the rights are used. See
[Permissions](github-app.md#permissions) and [Sensitive permissions](github-app.md#sensitive-permissions). warden
reads the item for each approval page and token, and never gives the key out. Changing
the App or installation ends every grant made for the old one; replacing only the key
does not.

## Release signing key

Tag: `warden:release-signing`. Optional: with no such item, there are no release keys. One
item per repository; the local backend cannot hold one. warden loads these items to sign the
tags and manifests of [releases](agent-usage.md#releases) that you approve, and uses them for
nothing else, except to check that the commit signing key is a different key. Fields are
matched by label (case-sensitive, each label once); add them in 1Password as custom text
fields. The item's category does not matter, but an SSH Key item is the simplest: it already has
a field for the key, which 1Password can generate.

| Field | Rule |
|---|---|
| `private_key` | Required. An unencrypted `ssh-ed25519` key, as OpenSSH or PKCS#8 PEM: the SSH Key item's own private key field (its id is `private_key`), or a custom concealed field with this label. An item may have both if they hold the same key; with two different keys, or one that cannot be read, it is refused. It must be a key of its own: warden refuses one that is also the commit signing key, the SSH CA key or another repository's release key. |
| `repository` | Required. `owner/name`: the owner is letters, digits and dashes (at most 39 characters, starting with a letter or digit), the name is letters, digits, dots, underscores and dashes (at most 100, not `.` or `..`). Compared ignoring case. Two items for the same repository are an error. |
| `tagger_name` | Required. The name on the tags this key signs: 1 to 100 characters on one line, without `<` or `>`, control characters, or leading or trailing whitespace. |
| `tagger_email` | Required. The email on those tags: an address that contains an `@`, with no whitespace, `<`, `>` or control characters, no leading or trailing whitespace, and at most 254 characters. |
| `manifest` | Optional. The file name of the signed checksums file the repository publishes, with `{version}` exactly once, such as `example-repo-{version}-SHA256SUMS`: letters, digits, dots, underscores, plus signs and dashes around it, no path separator, at most 200 characters. `{version}` is `1.2.3` for the tag `v1.2.3`, and `cli-v1.2.0` for `cli/v1.2.0` ([how it is made](agent-usage.md#releases)). |
| `manifest_namespace` | Required with `manifest`, and an error without it: the `ssh-keygen -Y` namespace the manifest is signed in, `^[a-z0-9][a-z0-9-]{0,63}$`, except `git`, which is reserved for tag signatures so that a manifest's signature can never be taken for a tag's. |
| `publish` | Optional: `true` or `false` (the default). Whether warden may publish the draft release itself. Set it to `false` for a repository whose own workflow publishes. |

Example (tag `warden:release-signing`, title `release-example-repo`):

```
private_key          -----BEGIN OPENSSH PRIVATE KEY-----
                     ...
                     -----END OPENSSH PRIVATE KEY-----
repository           example-owner/example-repo
tagger_name          Example Release Bot
tagger_email         releases@example.com
manifest             example-repo-{version}-SHA256SUMS
manifest_namespace   example-repo-release
publish              false
```

One unusable item fails every release key, because which repository it was meant for cannot be
trusted. The same goes for a commit signing key or SSH CA key that exists but cannot be read,
since nothing then says the release keys are different keys; with no release item at all
there is nothing to compare, so neither is checked here (the `commit-signing` and `ssh-ca`
doctor checks cover them). warden never gives the private
key out. `warden-server doctor` shows the result in its `release-signing` check.

## Release GitHub App

Tag: `warden:github-release-app`. Optional: with no such item, there is no release App. The
local backend cannot hold one. A second GitHub App, apart from
the one in [GitHub App](#github-app), for [releases](agent-usage.md#releases). warden mints
its tokens only inside the broker and hands them to no one. It has no installation in the item:
the broker finds the App's installation on the repository when it needs it. The App's setup on
GitHub is in [The release App](github-app.md#the-release-app). The broker checks every tagged item before selecting one.
An invalid item blocks all releases.

It must be another App than every one in [GitHub App](#github-app), whichever owner each serves:
agents' tokens would otherwise come from the App that may bypass your tag ruleset. warden refuses
all releases when a release App has the same `app_id` or the same private key as an agents' App, or
when the `app_id` or `private_key` of an agents' App item cannot be read to compare. That refuses
releases only: agents' tokens keep being issued from that App, so take the agents' App off the
ruleset's bypass list and list a second App there instead. warden asks GitHub nothing for this, so it cannot
tell when one item holds the App's numeric id and the other its client id, each with a different
private key of that App. Use the same kind of id in both items.

| Field | Rule |
|---|---|
| `owner` | GitHub account login. Required and unique (ignoring case) with multiple release Apps. A single item without this field serves all owners. A named item serves only that owner. |
| `app_id` | Required. The App's id: 1 to 64 letters, digits, dots, underscores and dashes. |
| `private_key` | Required. The App's RSA private key as PEM, PKCS#1 or PKCS#8, unencrypted, at least 2048 bits. |

Example (tag `warden:github-release-app`, title `release-app`):

```
app_id        123456
private_key   -----BEGIN PRIVATE KEY-----
              ...
              -----END PRIVATE KEY-----
```

warden never gives the key out. `warden-server doctor` shows the result in its `release-app`
check.

## SSH CA

Tag: `warden:ssh-ca`. Exactly one item in the vault carries this tag; zero or
more than one is an error.

The item is a 1Password **SSH Key** item. warden reads the private key from
the field whose id is `private_key`, in OpenSSH or PKCS#8 PEM format. The key
must be an **unencrypted Ed25519** key. RSA, ECDSA and passphrase-protected
keys are rejected.

Example (category SSH Key, tag `warden:ssh-ca`, title `warden-ssh-ca`):

```
private key   -----BEGIN OPENSSH PRIVATE KEY-----
              ...
              -----END OPENSSH PRIVATE KEY-----
```

Publish the matching public key to the certificate targets (the item's
`public key` field, or `ssh-keygen -y`). Each target must accept the CA only
for its own principal, `warden:<target>:<user>`, where `<target>` is the
target item's title; [SSH targets](ssh-targets.md) shows how. Without that
mapping an approval for one target would be usable on every host that
trusts the CA.

To create the item with the 1Password CLI, see
[Deployment](deployment.md#3-1password).
