# /// script
# requires-python = ">=3.12"
# dependencies = ["botocore==1.45.8", "cryptography==51.0.1"]
# ///
"""Test by hand what the AWS provider's design assumes. Nothing here ships.

It never reads warden's own issuer key: `issuer` makes a throwaway one. Keep every
key, certificate and recording outside the repository. No secret is printed.

  uv run scripts/aws-live-test.py issuer DIR ISSUER_URL --key KEY [--account ID]
      Write a throwaway key and the two public files to publish at ISSUER_URL, and
      print what to create in the AWS account.
  uv run scripts/aws-live-test.py run KEY ISSUER_URL ROLE_ARN REGION [--dry-run]
      Log in at STS and make two EC2 calls. Print what AWS did.
  uv run scripts/aws-live-test.py cloudtrail KEY ISSUER_URL ROLE_ARN REGION SESSION
      Print who CloudTrail says made the calls of a `run`, 15 minutes later.
  uv run scripts/aws-live-test.py proxy DIR [--delay SECONDS] [--drop]
      A TLS-intercepting proxy that records requests and answers them itself. It
      never contacts AWS.
  uv run scripts/aws-live-test.py cli DIR [--sandbox] [--case NAME] [--set K=V] …
      Run the installed aws command against that proxy, as the launcher would.
"""
import argparse
import base64
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
AUDIENCE = "sts.amazonaws.com"
SUBJECT = "warden:aws:live-test"
CLAIM = "https://aws.amazon.com/"
FORM = "application/x-www-form-urlencoded; charset=utf-8"


def outside_repository(text):
    path = Path(text).resolve()
    if path.is_relative_to(ROOT):
        raise argparse.ArgumentTypeError("must be outside the repository")
    return path


def issuer_url(text):
    url = urllib.parse.urlsplit(text)
    if url.scheme != "https" or not url.hostname or url.netloc != url.hostname:
        raise argparse.ArgumentTypeError("must be https, with no port and no user")
    if url.query or url.fragment or text.endswith("/"):
        raise argparse.ArgumentTypeError("must have no query, fragment or final slash")
    return text


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


# --- The throwaway issuer -------------------------------------------------------------


def jwk(key):
    numbers = key.public_key().public_numbers()
    e, n = (b64url(v.to_bytes((v.bit_length() + 7) // 8)) for v in (numbers.e, numbers.n))
    thumbprint = json.dumps({"e": e, "kty": "RSA", "n": n}, separators=(",", ":"))
    kid = b64url(hashlib.sha256(thumbprint.encode()).digest())
    return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": n, "e": e}


def trust_policy(account, issuer, actions):
    name = issuer.removeprefix("https://")
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Federated": f"arn:aws:iam::{account}:oidc-provider/{name}"},
                "Action": actions,
                "Condition": {"StringEquals": {f"{name}:aud": AUDIENCE, f"{name}:sub": SUBJECT}},
            }
        ],
    }


def issuer_command(args):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    # O_EXCL: never replace a key, nor write through a link.
    with os.fdopen(os.open(args.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        file.write(pem)
    public = args.dir / ".well-known"
    public.mkdir(parents=True, exist_ok=True)
    discovery = {
        "issuer": args.issuer,
        "jwks_uri": f"{args.issuer}/.well-known/jwks.json",
        "response_types_supported": ["id_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }
    (public / "openid-configuration").write_text(json.dumps(discovery) + "\n")
    (public / "jwks.json").write_text(json.dumps({"keys": [jwk(key)]}) + "\n")
    both = ["sts:AssumeRoleWithWebIdentity", "sts:SetSourceIdentity"]
    print(f"Publish {public} at {args.issuer}/.well-known/, both files as application/json.\n")
    print("IAM identity provider: type OpenID Connect")
    print(f"  provider URL  {args.issuer}\n  audience      {AUDIENCE}\n")
    print("Role warden-live-test, with the AWS managed policy ReadOnlyAccess and this trust:")
    print(json.dumps(trust_policy(args.account, args.issuer, both), indent=2))
    print("\nOptional role warden-live-test-no-source, with no policy and this trust:")
    print(json.dumps(trust_policy(args.account, args.issuer, both[0]), indent=2))


# --- The login against a real account ---------------------------------------------------


class Login:
    """Signs passes with the throwaway key and exchanges them at STS."""

    def __init__(self, args):
        self.key = serialization.load_pem_private_key(args.key.read_bytes(), None)
        self.issuer, self.role, self.region = args.issuer, args.role, args.region
        self.host = f"sts.{self.region}.amazonaws.com"

    def claims(self, session, life=300, **changes):
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "sub": SUBJECT,
            "aud": AUDIENCE,
            "iat": now,
            "nbf": now,
            "exp": now + life,
            "jti": secrets.token_hex(16),
            CLAIM + "roles": [self.role],
            CLAIM + "source_identity": session,
            CLAIM + "role_session_name": session,
            CLAIM + "session_duration": 900,
        }
        for name, value in changes.items():
            name = name if name in claims else CLAIM + name
            if value is None:
                del claims[name]
            else:
                claims[name] = value
        return claims

    def sign(self, claims):
        header = {"alg": "RS256", "typ": "JWT", "kid": jwk(self.key)["kid"]}
        text = ".".join(b64url(json.dumps(part).encode()) for part in (header, claims))
        signature = self.key.sign(text.encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{text}.{b64url(signature)}"

    def form(self, claims, session, actions, duration=None, role=None):
        form = {
            "Action": "AssumeRoleWithWebIdentity",
            "Version": "2011-06-15",
            "RoleArn": role or self.role,
            "RoleSessionName": session,
            "WebIdentityToken": self.sign(claims),
        }
        if actions:
            form["Policy"] = json.dumps(session_policy(actions), separators=(",", ":"))
        if duration:
            form["DurationSeconds"] = str(duration)
        return form

    def exchange(self, form):
        started = time.monotonic()
        status, body = post(f"https://{self.host}/", urllib.parse.urlencode(form).encode(), {})
        took = time.monotonic() - started
        return Answer(status, body.replace(form["WebIdentityToken"], "PASS-REDACTED"), took)


def session_policy(actions):
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": actions, "Resource": "*"},
            {"Effect": "Deny", "NotAction": actions, "Resource": "*"},
        ],
    }


class Answer:
    """What STS said, with its credential kept out of `str` and `repr`."""

    def __init__(self, status, body, took):
        self.ok, self.took = status == 200, took
        self.found = {}
        try:
            for node in ET.fromstring(body).iter():
                self.found[node.tag.rpartition("}")[2]] = (node.text or "").strip()
        except ET.ParseError:
            self.found = {"Code": f"HTTP {status}", "Message": "not XML"}

    def life(self):
        """Seconds until the credential ends, from now."""
        end = datetime.datetime.fromisoformat(self.found["Expiration"])
        return round((end - datetime.datetime.now(datetime.UTC)).total_seconds())

    def credentials(self):
        return Credentials(*(self.found[n] for n in ("AccessKeyId", "SecretAccessKey", "SessionToken")))

    def __str__(self):
        if not self.ok:
            return f"refused: {self.found.get('Code')}: {self.found.get('Message')}"
        arn = self.found.get("Arn", "").rpartition("/")[2]
        source = self.found.get("SourceIdentity", "none")
        return f"accepted: session {arn}, source identity {source}, ends in {self.life()} s"


def post(url, body, headers):
    request = urllib.request.Request(url, body, {"Content-Type": FORM, **headers})
    # Straight to AWS: no proxy of this machine sees the pass or the credential.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=30) as answer:
            return answer.status, answer.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(errors="replace")


def signed(credentials, region, service, body, headers):
    url = f"https://{service}.{region}.amazonaws.com/"
    request = AWSRequest("POST", url, data=body, headers={"Content-Type": FORM, **headers})
    SigV4Auth(credentials, service, region).add_auth(request)
    return post(url, body.encode(), dict(request.headers))


def ec2(credentials, region, action):
    status, body = signed(credentials, region, "ec2", f"Action={action}&Version=2016-11-15", {})
    code = re.search(r"<Code>([^<]+)</Code>", body)
    return f"HTTP {status}{' ' + code[1] if code else ''}"


def run_command(args):
    login = Login(args)
    session = f"warden-live-{secrets.token_hex(4)}"
    if args.dry_run:
        claims = login.claims(session)
        form = login.form(claims, session, ["ec2:DescribeRegions"])
        head, body, _ = form["WebIdentityToken"].split(".")
        parts = [json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))) for p in (head, body)]
        form["WebIdentityToken"] = {"header": parts[0], "claims": parts[1], "signature": "<redacted>"}
        print(f"POST https://{login.host}/\nContent-Type: {FORM}\n\n{json.dumps(form, indent=2)}")
        return
    with urllib.request.urlopen(f"{args.issuer}/.well-known/jwks.json", timeout=30) as answer:
        if jwk(login.key) not in json.load(answer)["keys"]:
            sys.exit("the published jwks.json does not list this key")

    other = args.role + "-other"
    rows, times = [], []

    def attempt(name, expected, form):
        answer = login.exchange(form)
        times.append(answer.took)
        rows.append((name, expected, str(answer)))
        return answer

    def variant(name, expected, asked=session, actions=None, duration=None, role=None, **changes):
        claims = login.claims(session, **changes)
        return attempt(name, expected, login.form(claims, asked, actions, duration, role))

    first = variant("all claims, session policy", "accepted, 900 s", actions=["ec2:DescribeRegions"])
    if first.ok:
        credentials = first.credentials()
        rows.append(("  ec2:DescribeRegions", "HTTP 200", ec2(credentials, args.region, "DescribeRegions")))
        rows.append(
            ("  ec2:DescribeInstances", "UnauthorizedOperation", ec2(credentials, args.region, "DescribeInstances"))
        )
    variant("roles: another role only", "refused", roles=[other])
    variant("roles: absent", "accepted", roles=None)
    variant("source_identity: absent", "accepted, none", source_identity=None)
    variant("role_session_name: other than asked", "refused", asked=session + "-x")
    variant("role_session_name: absent", "accepted", role_session_name=None)
    variant("session_duration 900, 3600 asked", "refused or 900 s", duration=3600)
    variant("session_duration: absent, none asked", "accepted, 3600 s", session_duration=None)
    variant("sub of another target", "refused", sub="warden:aws:other")
    variant("aud of another service", "refused", aud="other.example.org")
    variant("pass of 60 seconds", "accepted", life=60)
    if args.role_without_source_identity:
        role = args.role_without_source_identity
        variant("trust lacks sts:SetSourceIdentity", "refused", role=role, roles=[role])
        variant("  same role, no such claim", "accepted", role=role, roles=[role], source_identity=None)
    widths = [max(len(row[n]) for row in rows) for n in (0, 1)]
    for name, expected, seen in rows:
        print(f"{name:{widths[0]}}  {expected:{widths[1]}}  {seen}")
    print(f"\nSTS: median {statistics.median(times):.3f} s, max {max(times):.3f} s, {len(times)} calls")
    print(f"In 15 minutes: cloudtrail … {session}")


def cloudtrail_command(args):
    login = Login(args)
    own = f"warden-live-{secrets.token_hex(4)}"
    answer = login.exchange(login.form(login.claims(own), own, ["cloudtrail:LookupEvents"]))
    if not answer.ok:
        sys.exit(str(answer))
    lookup = {"LookupAttributes": [{"AttributeKey": "Username", "AttributeValue": args.session}]}
    headers = {
        "Content-Type": "application/x-amz-json-1.1",
        "X-Amz-Target": "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents",
    }
    status, body = signed(answer.credentials(), args.region, "cloudtrail", json.dumps(lookup), headers)
    if status != 200:
        sys.exit(f"HTTP {status}: {body}")
    for event in json.loads(body)["Events"]:
        detail = json.loads(event["CloudTrailEvent"])
        who = detail.get("userIdentity", {})
        source = who.get("sessionContext", {}).get("sourceIdentity")
        print(event["EventName"], event["Username"], who.get("arn"), "source identity:", source)


# --- The recording proxy ----------------------------------------------------------------


def certificates():
    """An authority and what makes a certificate for a host, as `crates/cli/src/launch/tls.rs` makes them."""

    def name(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    def build(subject, key, issuer):
        return (
            x509.CertificateBuilder()
            .subject_name(name(subject))
            .issuer_name(name(issuer))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime(1975, 1, 1))
            .not_valid_after(datetime.datetime(4096, 1, 1))
        )

    root = ec.generate_private_key(ec.SECP256R1())
    authority = build("warden launch CA", root, "warden launch CA")
    usage = dict.fromkeys(
        ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
         "key_agreement", "crl_sign", "encipher_only", "decipher_only"), False)
    authority = (
        authority.add_extension(x509.KeyUsage(key_cert_sign=True, **usage), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root.public_key()), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(root, hashes.SHA256())
    )

    def leaf(host):
        key = ec.generate_private_key(ec.SECP256R1())
        names = [x509.DNSName(host), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        builder = build("rcgen self signed cert", key, "warden launch CA")
        # Like the launcher's, it has no authority key identifier.
        cert = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
        return cert.sign(root, hashes.SHA256()), key

    return authority, leaf


class Proxy:
    """Answers one request per connection, as the launcher does."""

    def __init__(self, directory, delay=0, drop=False, only=None):
        self.dir, self.delay, self.drop, self.only = directory, delay, drop, only
        directory.mkdir(parents=True, exist_ok=True)
        self.record = directory / "requests.jsonl"
        self.trust = directory / "ca.pem"
        authority, self.leaf = certificates()
        self.trust.write_bytes(authority.public_bytes(serialization.Encoding.PEM))
        self.contexts, self.lock = {}, threading.Lock()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]

    def serve(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.guard, args=(client,), daemon=True).start()

    def guard(self, client):
        try:
            with client:
                self.tunnel(client)
        except (OSError, ValueError) as error:
            self.write({"error": f"{type(error).__name__}: {error}"})

    def write(self, entry):
        with self.lock, self.record.open("a") as file:
            file.write(json.dumps({"at": round(time.time(), 3), **entry}) + "\n")

    def context(self, host):
        with self.lock:
            if host not in self.contexts:
                cert, key = self.leaf(host)
                pem = self.dir / f"{host}.pem"
                pem.touch(mode=0o600)
                pem.write_bytes(
                    key.private_bytes(
                        serialization.Encoding.PEM,
                        serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption(),
                    )
                    + cert.public_bytes(serialization.Encoding.PEM)
                )
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(pem)
                self.contexts[host] = context
            return self.contexts[host]

    def tunnel(self, client):
        file = client.makefile("rb")
        method, target, headers = head(file)
        host, _, port = target.partition(":")
        if method != "CONNECT" or port != "443" or not host.endswith(".amazonaws.com"):
            self.write({"refused": f"{method} {target}", "headers": headers})
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        client.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        with self.context(host).wrap_socket(client, server_side=True) as stream:
            self.exchange(stream, host, headers)

    def exchange(self, stream, connected, connect_headers):
        file = stream.makefile("rb")
        method, path, headers = head(file)
        found = {name.lower(): value for name, value in headers}
        if found.get("expect", "").lower() == "100-continue":
            stream.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
        chunked = found.get("transfer-encoding", "").lower() == "chunked"
        body = unchunk(file) if chunked else file.read(int(found.get("content-length", 0)))
        entry = {
            "connect": connected,
            "connect_headers": connect_headers,
            "tls": stream.version(),
            "method": method,
            "path": path,
            "headers": headers,
            "body_length": len(body),
            "body_start": body[:200].decode("latin-1"),
            "transfer_chunked": chunked,
        }
        if "aws-chunked" in found.get("content-encoding", ""):
            entry["aws_chunked"] = True
            entry["aws_trailer"] = body[body.rfind(b"\r\n0") + 2 :][:300].decode("latin-1")
        self.write(entry)
        time.sleep(self.delay)
        if self.drop:
            return
        status, kind, answer, extra = canned(connected, method, path, found)
        answered = {"Content-Type": kind, "Content-Length": len(answer), **extra}
        if self.only is not None:
            # An answer with a body always has its length: the connection needs it.
            length = method != "HEAD" and "content-length"
            answered = {k: v for k, v in answered.items() if k.lower() in {*self.only, length}}
        lines = [f"HTTP/1.1 {status} X", "Connection: close"]
        lines += [f"{name}: {value}" for name, value in answered.items()]
        stream.sendall("\r\n".join(lines).encode() + b"\r\n\r\n" + answer)


def head(file):
    line = file.readline(65537).decode("latin-1").split()
    if len(line) != 3:
        raise ValueError("no request line")
    headers = []
    while (raw := file.readline(65537)) not in (b"\r\n", b"\n", b""):
        name, _, value = raw.decode("latin-1").partition(":")
        headers.append((name, value.strip()))
    return line[0], line[1], headers


def unchunk(file):
    body = b""
    while size := int(file.readline().split(b";")[0], 16):
        body += file.read(size)
        file.readline()
    while file.readline() not in (b"\r\n", b"\n", b""):
        pass
    return body


OBJECT = b"hello from the object\n"
BIG = b"0123456789abcdef" * (9 << 16)  # over 8 MiB, so the CLI fetches it in ranges


def canned(host, method, path, headers):
    """Status, content type, body and further headers of an answer to an aws command."""
    if ".s3." in host:  # the bucket is in the host name
        host, path = host.partition(".")[2], f"/{host.partition('.')[0]}{path}"
    service = host.split(".")[0]
    query = urllib.parse.urlsplit(path).query
    xml = "text/xml"
    if service == "ec2":
        region = "<item><regionName>eu-west-1</regionName><regionEndpoint>ec2.eu-west-1.amazonaws.com</regionEndpoint></item>"
        return 200, xml, (
            '<DescribeRegionsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">'
            f"<requestId>r</requestId><regionInfo>{region}</regionInfo></DescribeRegionsResponse>"
        ).encode(), {}
    if service == "sts":
        return 200, xml, (
            '<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>'
            "<Arn>arn:aws:iam::123456789012:user/x</Arn><UserId>x</UserId><Account>123456789012</Account>"
            "</GetCallerIdentityResult></GetCallerIdentityResponse>"
        ).encode(), {}
    if service == "iam":
        return 200, xml, (
            '<ListUsersResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListUsersResult><Users/>'
            "<IsTruncated>false</IsTruncated></ListUsersResult></ListUsersResponse>"
        ).encode(), {}
    if service != "s3":
        cbor = "smithy-protocol" in headers
        return 200, "application/cbor" if cbor else headers.get("content-type", "application/json"), (
            b"\xa0" if cbor else b"{}"
        ), {"smithy-protocol": "rpc-v2-cbor"} if cbor else {}
    etag = {"ETag": '"5d41402abc4b2a76b9719d911017c592"'}
    if path.split("?")[0] == "/":
        return 200, "application/xml", (
            b'<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>x</ID></Owner>'
            b"<Buckets><Bucket><Name>bucket</Name><CreationDate>2026-01-01T00:00:00.000Z</CreationDate></Bucket>"
            b"</Buckets></ListAllMyBucketsResult>"
        ), {}
    if method == "POST" and "uploadId" in query:
        return 200, "application/xml", (
            b'<CompleteMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Bucket>bucket</Bucket>'
            b'<Key>key</Key><ETag>"x-1"</ETag></CompleteMultipartUploadResult>'
        ), {}
    if method == "POST":
        return 200, "application/xml", (
            b'<InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Bucket>bucket</Bucket>'
            b"<Key>key</Key><UploadId>upload</UploadId></InitiateMultipartUploadResult>"
        ), {}
    if method == "PUT":
        return 200, "application/xml", b"", etag
    if method == "DELETE":
        return 204, "application/xml", b"", {}
    modified = {"Last-Modified": "Thu, 01 Jan 2026 00:00:00 GMT", "Accept-Ranges": "bytes"}
    whole = BIG if path.endswith("/big") else OBJECT
    if method == "HEAD":
        return 200, "text/plain", b"", {**etag, **modified, "Content-Length": len(whole)}
    if wanted := re.fullmatch(r"bytes=(\d+)-(\d*)", headers.get("range", "")):
        first, last = int(wanted[1]), min(int(wanted[2] or len(whole)), len(whole) - 1)
        span = {"Content-Range": f"bytes {first}-{last}/{len(whole)}"}
        return 206, "text/plain", whole[first : last + 1], {**etag, **modified, **span}
    return 200, "text/plain", whole, {**etag, **modified}


def proxy_command(args):
    proxy = Proxy(args.dir, args.delay, args.drop, args.only_headers)
    print(f"HTTPS_PROXY=http://127.0.0.1:{proxy.port}\nAWS_CA_BUNDLE={proxy.trust}")
    print(f"recording to {proxy.record}", flush=True)
    try:
        proxy.serve()
    except KeyboardInterrupt:
        pass


# --- The stock CLI against it -------------------------------------------------------------

CASES = {
    "ec2": (["ec2", "describe-regions"], b""),
    "s3-list": (["s3api", "list-buckets"], b""),
    "s3-get": (["s3", "cp", "s3://bucket/key", "-"], b""),
    "s3-get-9m": (["s3", "cp", "s3://bucket/big", "-"], b""),
    "s3-put": (["s3", "cp", "-", "s3://bucket/key"], b"data\n"),
    "s3-put-2m": (["s3", "cp", "-", "s3://bucket/key"], b"0123456789abcdef" * (2 << 16)),
    "s3-put-9m": (["s3", "cp", "-", "s3://bucket/key"], b"0123456789abcdef" * (9 << 16)),
    "s3-rm": (["s3", "rm", "s3://bucket/key"], b""),
    "s3api-put": (["s3api", "put-object", "--bucket", "bucket", "--key", "key"], b""),
    "sts": (["sts", "get-caller-identity"], b""),
    "iam": (["iam", "list-users"], b""),
    "dynamodb": (["dynamodb", "list-tables"], b""),
    "cloudwatch": (["cloudwatch", "list-metrics"], b""),
    "lambda": (["lambda", "list-functions"], b""),
}

MARK = "aws-live-test"
CONFIG = """[default]
s3 =
  preferred_transfer_client = classic
  addressing_style = path
  multipart_threshold = 5368709121
  multipart_chunksize = 5368709120
"""


def environment(proxy, config):
    """What the design's "What the session does" lists, and the launcher's shared variables."""
    address = f"http://127.0.0.1:{proxy.port}"
    trust = str(proxy.trust)
    return {
        "CURL_CA_BUNDLE": trust,
        "SSL_CERT_FILE": trust,
        "REQUESTS_CA_BUNDLE": trust,
        "HTTP_PROXY": address,
        "HTTPS_PROXY": address,
        "http_proxy": address,
        "https_proxy": address,
        "AWS_CA_BUNDLE": trust,
        "AWS_DEFAULT_REGION": "eu-west-1",
        "AWS_ACCESS_KEY_ID": "warden-placeholder",
        "AWS_SECRET_ACCESS_KEY": "warden-placeholder",
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_PAGER": "",
        "AWS_MAX_ATTEMPTS": "1",
        "AWS_REQUEST_CHECKSUM_CALCULATION": "when_required",
        "AWS_CONFIG_FILE": str(config),
        "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
        "HOME": "/dev/null",
    }


def sandboxed(aws, proxy, config, rules, given):
    """The command line that starts `aws` under the launcher's profile, plus `rules`."""
    source = (ROOT / "crates/cli/src/launch.rs").read_text()
    profile = re.search(r'const PROFILE: &str = r#"(.*?)"#;', source, re.DOTALL)[1]
    # The kernel logs only what a named rule with a message refuses, not `deny default`. These
    # refuse nothing more: they come before every allow, and the last rule that matches decides.
    named = " ".join(["file*", "mach*", "process*", "network*", "ipc*", "sysctl*", "iokit*", "system*"])
    profile = profile.replace("(deny default)", f'(deny default)\n(deny {named} (with message "{MARK}"))')
    install = aws.parent
    parents = "".join(f'(allow file-read-metadata (literal "{p}"))\n' for p in install.parents)
    known = {
        "install": '(allow file-read* file-map-executable (subpath (param "INSTALL")))',
        "config": '(allow file-read* (literal (param "CONFIG")))',
        "parents": parents,
        "null": '(allow file-write* (literal "/dev/null"))',
    }
    profile += "\n".join(known.get(rule, rule) for rule in rules)
    values = {
        "CLIENT": aws,
        "TRUST": proxy.trust,
        "INPUT": given,
        "RELAY": f"localhost:{proxy.port}",
        "INSTALL": install,
        "CONFIG": config,
    }
    defined = [part for name, value in values.items() for part in ("-D", f"{name}={value}")]
    return ["/usr/bin/sandbox-exec", *defined, "-p", profile, str(aws)]


class Denials:
    """What the sandbox refuses a process, from the kernel's live log: it stores few of these."""

    def __init__(self):
        predicate = f'eventMessage CONTAINS "{MARK}"'
        self.log = subprocess.Popen(
            ["/usr/bin/log", "stream", "--style", "compact", "--predicate", predicate],
            stdout=subprocess.PIPE, text=True)
        self.log.stdout.readline()  # it has started

    def of(self, pid):
        time.sleep(3)  # the log is written behind the process
        self.log.terminate()
        shown = self.log.communicate()[0]
        return sorted(set(re.findall(rf"\({pid}\) deny\(\d+\) (.+)", shown)))


def cli_command(args):
    found = args.aws or shutil.which("aws")
    if not found:
        sys.exit("no aws command")
    aws = Path(found).resolve()
    proxy = Proxy(args.dir, args.delay, args.drop, args.only_headers)
    proxy.record.write_text("")
    threading.Thread(target=proxy.serve, daemon=True).start()
    config = args.dir / "config"
    config.write_text(args.config.read_text() if args.config else CONFIG)
    env = environment(proxy, config)
    for change in args.set:
        name, _, value = change.partition("=")
        env[name] = value
    for name in args.unset:
        env.pop(name, None)
    start = [str(aws)]
    if args.sandbox:
        start = sandboxed(aws, proxy, config, args.rule or ["install", "config", "parents"], args.input)
    chosen = {name: CASES[name] for name in args.case or CASES}
    if args.command:
        chosen = {"command": (shlex.split(args.command), b"")}
    for name, (command, data) in chosen.items():
        before = len(proxy.record.read_text().splitlines())
        log = Denials() if args.sandbox else None
        began = time.monotonic()
        process = subprocess.Popen(
            [*start, *command, *args.arg], env=env, cwd="/", start_new_session=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = process.communicate(data)
        print(f"\n=== {name}: aws {' '.join([*command, *args.arg])}")
        print(f"exit {process.returncode} after {time.monotonic() - began:.1f} s")
        print(f"stdout {out[:300]!r}\nstderr {err[-1200:].decode(errors='replace')}")
        for line in proxy.record.read_text().splitlines()[before:]:
            print("  " + (line if args.full else brief(json.loads(line))))
        if log:
            for refusal in log.of(process.pid):
                print(f"  denied: {refusal}")


def brief(entry):
    if "method" not in entry:
        return json.dumps(entry)
    found = {name.lower(): value for name, value in entry["headers"]}
    scope = re.search(r"Credential=[^,]+", found.get("authorization", ""))
    shown = {k: v for k, v in entry.items() if k in ("body_length", "aws_trailer", "transfer_chunked") and v}
    extra = {k: v for k, v in found.items() if k not in ("user-agent", "authorization", "host")}
    return f"{entry['method']} {found.get('host')} {entry['path']} {scope and scope[0]} {shown} {extra}"


def arguments():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)

    issuer = commands.add_parser("issuer", help="make a throwaway issuer")
    issuer.add_argument("dir", type=outside_repository, help="folder for the public files")
    issuer.add_argument("issuer", type=issuer_url, metavar="issuer-url")
    issuer.add_argument("--key", type=outside_repository, required=True, help="private key to create")
    issuer.add_argument("--account", default="123456789012", help="AWS account, for the documents")
    issuer.set_defaults(call=issuer_command)

    for name, call, text in (
        ("run", run_command, "test the login against a real account"),
        ("cloudtrail", cloudtrail_command, "read what CloudTrail recorded"),
    ):
        login = commands.add_parser(name, help=text)
        login.add_argument("key", type=outside_repository, metavar="key-path")
        login.add_argument("issuer", type=issuer_url, metavar="issuer-url")
        login.add_argument("role", metavar="role-arn")
        login.add_argument("region")
        login.set_defaults(call=call)
        if name == "run":
            login.add_argument("--dry-run", action="store_true", help="print the STS request, send nothing")
            login.add_argument(
                "--role-without-source-identity", metavar="ARN",
                help="also test a role whose trust policy lacks sts:SetSourceIdentity")
        else:
            login.add_argument("session", help="the session name that run printed")

    proxy = commands.add_parser("proxy", help="record requests and answer them")
    cli = commands.add_parser("cli", help="run the aws command against the proxy")
    for command, call in ((proxy, proxy_command), (cli, cli_command)):
        command.add_argument("dir", type=outside_repository, help="folder for certificates and recordings")
        command.add_argument("--delay", type=float, default=0, help="seconds before each answer")
        command.add_argument("--drop", action="store_true", help="close the connection, answer nothing")
        command.add_argument(
            "--only-headers", type=lambda text: set(text.lower().split(",")), metavar="NAMES",
            help="answer with no other header than these, separated by commas")
        command.set_defaults(call=call)
    cli.add_argument("--aws", help="the aws command, if not the one on PATH")
    cli.add_argument("--case", action="append", choices=CASES, help="run only this one, repeatable")
    cli.add_argument("--command", help="run this instead, such as 'iam list-roles'")
    cli.add_argument("--input", type=Path, default="/dev/null", help="the file of the launcher's --input")
    cli.add_argument("--set", action="append", default=[], metavar="NAME=VALUE")
    cli.add_argument("--unset", action="append", default=[], metavar="NAME")
    cli.add_argument("--config", type=Path, help="use a copy of this config file instead")
    cli.add_argument("--arg", action="append", default=[], help="further argument of aws, as --arg=--debug")
    cli.add_argument("--full", action="store_true", help="print whole recordings")
    cli.add_argument("--sandbox", action="store_true", help="run under the launcher's sandbox profile")
    cli.add_argument(
        "--rule", action="append",
        help="add to the profile: install, config, parents, null or a rule. Default: install, config, parents")
    return parser.parse_args()


if __name__ == "__main__":
    os.umask(0o077)
    parsed = arguments()
    parsed.call(parsed)
