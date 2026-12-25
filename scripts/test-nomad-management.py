# /// script
# requires-python = ">=3.12"
# dependencies = ["cryptography==51.0.1"]
# ///
"""Exercise a real, disposable Nomad server without host networking or mounts.

Run with NOMAD_LINUX pointing to the verified Nomad 2.1.1 Linux arm64 binary:
uv run scripts/test-nomad-management.py
"""

import base64
import datetime as dt
import hashlib
import io
import json
import os
import ssl
import subprocess
import tarfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path


def material():
    from ipaddress import ip_address

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    now = dt.datetime.now(dt.UTC)
    pem = serialization.Encoding.PEM
    files = {}

    def issue(name, parent=None):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(parent[0].subject if parent else subject)
            .serial_number(x509.random_serial_number())
            .public_key(key.public_key())
            .not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(minutes=10))
            .add_extension(
                x509.BasicConstraints(ca=parent is None, path_length=None), True
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    parent[1].public_key() if parent else key.public_key()
                ),
                False,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=parent is None,
                    crl_sign=parent is None,
                    encipher_only=False,
                    decipher_only=False,
                ),
                True,
            )
        )
        if name == "server":
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]),
                False,
            )
        cert = builder.sign(parent[1] if parent else key, hashes.SHA256())
        files[name + ".pem"] = cert.public_bytes(pem)
        if parent:
            files[name + ".key"] = key.private_bytes(
                pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        return cert, key

    ca = issue("ca")
    issue("server", ca)
    issue("client", ca)
    issuer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    files["issuer.pem"] = issuer.public_key().public_bytes(
        pem, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    def encode(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")

    for authority in ("management", "health"):
        claims = {
            "iss": "warden",
            "aud": "fixture",
            "sub": "agent:fixture",
            "authority": authority,
            "iat": int(now.timestamp()),
            "exp": int(now.timestamp()) + 60,
            "jti": str(uuid.uuid4()),
        }
        body = (
            encode(b'{"alg":"RS256","typ":"JWT"}')
            + b"."
            + encode(json.dumps(claims).encode())
        )
        signature = issuer.sign(body, padding.PKCS1v15(), hashes.SHA256())
        files[authority] = body + b"." + encode(signature)
    return files


def launch():
    binary = Path(os.environ["NOMAD_LINUX"]).read_bytes()
    if (
        hashlib.sha256(binary).hexdigest()
        != "032e53a329d4cb2d44c5dbce5a5fabf49f1df4a68002bb0553377f707d0804e3"
    ):
        raise SystemExit("Expected the Nomad 2.1.1 Linux arm64 release")
    docker = [
        "docker",
        "run",
        "--rm",
        "--platform=linux/arm64",
        "--network=none",
        "--log-driver=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=65534:65534",
        "--read-only",
        "--tmpfs=/tmp:rw,exec,nosuid,size=512m",
        "--workdir=/tmp",
    ]
    # The alpine Python image uses musl. Supply the glibc loader for the official binary.
    runtime = subprocess.check_output(
        docker
        + [
            "debian@sha256:a64d9dbf633e2a2503afac76be521dc25d9b5765150b30d31a3914d4ae969cab",
            "tar",
            "-chf",
            "-",
            "-C",
            "/lib/aarch64-linux-gnu",
            "ld-linux-aarch64.so.1",
            "libc.so.6",
            "libpthread.so.0",
            "libresolv.so.2",
        ]
    )
    container = f"warden-nomad-test-{uuid.uuid4().hex}"
    with subprocess.Popen(
        docker
        + [
            "--name",
            container,
            "-i",
            "python@sha256:b47659d21a60135f52f162f9a9234784dcef99bdbaf6cd57c8486bfd0eddb29d",
            "sh",
            "-ec",
            """umask 077; tar xf -; exec python -I -B -c 'import runpy; runpy.run_path("fixture.py")["guest"]()'""",
        ],
        stdin=subprocess.PIPE,
    ) as runner:
        with tarfile.open(fileobj=runner.stdin, mode="w|") as archive:
            with tarfile.open(fileobj=io.BytesIO(runtime)) as libs:
                for member in libs:
                    archive.addfile(member, libs.extractfile(member))
            entry = tarfile.TarInfo("nomad")
            entry.size = len(binary)
            entry.mode = 0o700
            archive.addfile(entry, io.BytesIO(binary))
            archive.add(Path(__file__).resolve(), "fixture.py")
            for name, data in material().items():
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                entry.mode = 0o600
                archive.addfile(entry, io.BytesIO(data))
        runner.stdin.close()
        try:
            result = runner.wait(timeout=180)
        except subprocess.TimeoutExpired:
            try:
                subprocess.run(["docker", "kill", container], check=True, timeout=10)
            finally:
                runner.kill()
            raise
        if result:
            raise SystemExit("Nomad management proof failed")


def guest():
    Path("server.hcl").write_text("""
advertise { http = "127.0.0.1" rpc = "127.0.0.1" serf = "127.0.0.1" }
tls {
  http = true
  verify_https_client = true
  ca_file = "/tmp/ca.pem"
  cert_file = "/tmp/server.pem"
  key_file = "/tmp/server.key"
}
""")
    with subprocess.Popen(
        [
            "./ld-linux-aarch64.so.1",
            "--library-path",
            "/tmp",
            "./nomad",
            "agent",
            "-server",
            "-bootstrap-expect=1",
            "-bind=127.0.0.1",
            "-data-dir=/tmp/data",
            "-acl-enabled",
            "-config=/tmp/server.hcl",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as server:
        try:
            verify(server)
        finally:
            server.kill()


def verify(server):
    client = ssl.create_default_context(cafile="ca.pem")
    client.load_cert_chain("client.pem", "client.key")

    def call(method, path, token=None, data=None, context=client):
        request = urllib.request.Request(
            "https://127.0.0.1:4646/v1/" + path, method=method
        )
        if token:
            request.add_header("X-Nomad-Token", token)
        if data is not None:
            request.add_header("Content-Type", "application/json")
            request.data = json.dumps(data).encode()
        with urllib.request.urlopen(request, context=context, timeout=3) as response:
            return json.loads(response.read() or "null")

    deadline = time.monotonic() + 20
    while True:
        try:
            if call("GET", "status/leader"):
                break
        except (OSError, urllib.error.URLError) as exc:
            if isinstance(getattr(exc, "reason", None), ssl.SSLError):
                raise
        if server.poll() is not None or time.monotonic() >= deadline:
            raise SystemExit("No Nomad leader")
        time.sleep(0.1)
    try:
        call(
            "GET", "status/leader", context=ssl.create_default_context(cafile="ca.pem")
        )
    except (ssl.SSLError, urllib.error.URLError) as exc:
        alert = exc.reason if isinstance(exc, urllib.error.URLError) else exc
        if (
            not isinstance(alert, ssl.SSLError)
            or alert.reason != "TLSV13_ALERT_CERTIFICATE_REQUIRED"
        ):
            raise
    else:
        raise SystemExit("mTLS was not enforced")
    root = call("PUT", "acl/bootstrap")["SecretID"]
    call(
        "PUT",
        "acl/auth-method",
        root,
        {
            "Name": "fixture",
            "Type": "JWT",
            "TokenLocality": "local",
            "MaxTokenTTL": "2m",
            "Config": {
                "JWTValidationPubKeys": [Path("issuer.pem").read_text()],
                "BoundAudiences": ["fixture"],
                "BoundIssuer": ["warden"],
                "SigningAlgs": ["RS256"],
                "ClaimMappings": {"authority": "authority"},
            },
        },
    )
    call(
        "PUT",
        "acl/binding-rule",
        root,
        {
            "AuthMethod": "fixture",
            "Selector": 'value.authority == "management"',
            "BindType": "management",
        },
    )

    def login(authority):
        return call(
            "POST",
            "acl/login",
            data={
                "AuthMethodName": "fixture",
                "LoginToken": Path(authority).read_text(),
            },
        )

    try:
        login("health")
    except urllib.error.HTTPError as exc:
        if exc.code != 400 or b"binding" not in exc.read():
            raise
    else:
        raise SystemExit("Non-management JWT obtained a token")
    token = login("management")
    ttl = dt.datetime.fromisoformat(
        token["ExpirationTime"]
    ) - dt.datetime.fromisoformat(token["CreateTime"])
    if (
        token["Type"] != "management"
        or token["Global"] is not False
        or not 0 < ttl.total_seconds() <= 120
        or token.get("Policies")
        or token.get("Roles")
    ):
        raise SystemExit("Unexpected token constraints")

    def protected_read(secret):
        return call("GET", "acl/tokens", secret)

    try:
        protected_read(None)
    except urllib.error.HTTPError as exc:
        if exc.code != 403:
            raise
    else:
        raise SystemExit("ACL protection missing")
    if not protected_read(token["SecretID"]):
        raise SystemExit("Cannot read management data")
    print(
        "Nomad 2.1.1: mTLS enforced, non-management claim denied, local management TTL",
        ttl,
        flush=True,
    )
    expiry = dt.datetime.fromisoformat(token["ExpirationTime"])
    while dt.datetime.now(dt.UTC) < expiry:
        time.sleep(min(1, max(0, (expiry - dt.datetime.now(dt.UTC)).total_seconds())))
    try:
        protected_read(token["SecretID"])
    except urllib.error.HTTPError as exc:
        if exc.code != 403:
            raise
    else:
        raise SystemExit("Expired token retained management access")
    print("Nomad rejected the expired token.")


if __name__ == "__main__":
    launch()
