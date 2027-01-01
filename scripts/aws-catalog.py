"""Generate the AWS catalog from a pinned botocore release and Service Reference.

Both inputs are local files, named by the constants below and refused when their
SHA-256 differs. This script never downloads anything.

1. botocore: the source archive of the release BOTOCORE, from
   https://pypi.org/project/botocore/#files. Take one at least 3 days old.
2. The AWS Service Reference has no versions and no archive. Fetch every `url` that
   the index https://servicereference.us-east-1.amazonaws.com/ lists into an empty
   directory, as <service>.json, then pack them:

       python3 -I scripts/aws-catalog.py pack <directory> <reference.tar>

   The tar depends only on the names and contents of the files. AWS changes them in
   place, so an older snapshot cannot be fetched again: keep the tar.

The reference leaves out some actions that an operation needs. Those are in
aws-catalog-additions.tsv, beside this script, on lines of

    service of botocore:Operation<tab>action<tab>where AWS says so

with the action as IAM names it. Lines that start with "#" are comments. The script fails
for a line whose operation or action AWS does not have, and for one that the reference has
by now: take that line out. Add only what AWS documents.

Then set the new constants and run, with Python 3.12 or later:

    python3 -I scripts/aws-catalog.py <botocore.tar.gz> <reference.tar>

It writes the catalog and says on stderr what it holds. Set OUTPUT_DIGEST to the
digest it prints: a test compares the file in the repository with it. Review the diff,
including removed operations and changed actions.

The file has one line for each endpoint prefix, followed by one line, starting with a
tab, for each of its operations. Fields are separated by tabs, "-" is an empty field,
and the values of a list are in order:

    prefix, signing name, IAM service, protocols, X-Amz-Target prefixes,
        name in the rpc-v2-cbor path, host that is signed for us-east-1, properties
    <tab>operation, routes ("GET /path", separated by "|"), actions
        [, X-Amz-Target prefixes[, markers[, keys]]]

A service has the property "global" if botocore has an aws-global endpoint for it and none
of a region in the partition aws, so that its host is the one for all regions. The host of
any other, such as s3.amazonaws.com or global.health.amazonaws.com, is of us-east-1.
It has "bearer" if it takes a token instead of a signature: warden cannot call it.

An action is followed by "=" and its properties, if it has any: w writes, l lists,
p manages permissions, t only tags.

Services of botocore with the same endpoint prefix cannot be told apart by their host,
so they are one service here. Actions stay those of each botocore service: an operation
that several of them have is one line, with every route of all of them, when they need
the same actions. Otherwise it has one line for each set of actions, with only the
routes of the services that need that set, and their X-Amz-Target prefixes in a field
after the actions. A request must show which line it means: the script fails when two of
the sets share a route, a target prefix, or a protocol that names the operation in another
way.

The markers of an operation are in order, with a space between them. "form" is on a line
with routes if one of its services has the query protocol, so that a form can name the
operation too. "sensitive" is on a line if botocore marks anything in the answer of one of
its services as sensitive, however deep. That is what AWS says of its own fields: an answer
without the marker can still hold a secret. "unsigned" is on a line if botocore says that
the operation needs no signature, so that AWS takes it from anyone. The script fails when
only some of the services with the operation say so.

The keys of an operation are only for S3, whose operations differ by more than their routes.
They are what botocore's model has for the operation, in order, with a space between them:
"?name" is a field of its query, and ":name" a header. One that is required has "!" after it.
The headers are those that are required, and those whose names start with the name of one that
is, such as x-amz-copy-source-range: no other header decides what a request to S3 is.
"=Operation" is on a deprecated operation whose request is also the one of Operation, which
is the name that AWS has for it now. "@other-host" is on an operation that S3 does not answer at
its usual hosts, or that is only for its directory buckets. The script fails when a request
could be two operations that have neither: one with every field and header that both need, none
that either lacks, and a value for each that suits both.

A service that botocore signs with signature version 2 is left out: warden cannot sign
for it.
"""

import collections
import gzip
import hashlib
import io
import itertools
import json
from pathlib import Path
import re
import sys
import tarfile

BOTOCORE = "1.45.8"
BOTOCORE_DIGEST = "af24fc2f48b7219ebf327d277c0f1be9bced28151f8a3635e98a5c3c8f4f48b6"
REFERENCE_DATE = "2026-12-30"
REFERENCE_DIGEST = "258e975e57851ed31b374df32d6c26c0db86e407acbcd5a72d27cf72c55da03b"
OUTPUT_DIGEST = "64c68d699246a87e58568f0e5d56bcf69347c91f009321d265ef6b144d899fe8"
OUTPUT = Path(__file__).resolve().parents[1] / "crates/proto/src/aws/catalog.tsv"
ADDITIONS = Path(__file__).with_name("aws-catalog-additions.tsv")

ROOT = f"botocore-{BOTOCORE}"
PROTOCOLS = {
    "ec2": "ec2",
    "json": "json",
    "query": "query",
    "rest-json": "rest-json",
    "rest-xml": "rest-xml",
    "smithy-rpc-v2-cbor": "cbor",
}
FLAGS = {"IsWrite": "w", "IsList": "l", "IsPermissionManagement": "p", "IsTaggingOnly": "t"}
# An endpoint of a region. The names of others, such as aws-global-fips, have no number.
REGION = re.compile(r"(fips-)?[a-z]+(-[a-z]+)+-\d+")
HOST = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)*")
NAME = re.compile(r"[A-Za-z0-9_.-]+")
ROUTE = re.compile(r"(GET|PUT|POST|PATCH|DELETE|HEAD) /[A-Za-z0-9{}/+._:@$?&=-]*")
KEY = re.compile(r"[?:][A-Za-z0-9-]+!?|=[A-Za-z0-9]+|@other-host")
ACTION = re.compile(r"[a-z0-9-]+:[A-Za-z0-9-]+")
# Operations of S3 that only directory buckets have. botocore says it only in its documentation:
# "RenameObject is only supported for objects stored in the S3 Express One Zone storage class."
OF_DIRECTORY_BUCKETS = {"RenameObject"}


def pack(folder, output):
    """Write the files of `folder` as a tar with nothing in it but names and contents."""
    with tarfile.open(output, "w", format=tarfile.USTAR_FORMAT) as archive:
        for path in sorted(Path(folder).glob("*.json"), key=lambda path: path.name):
            data = path.read_bytes()
            info = tarfile.TarInfo(path.name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


def members(data):
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            if member.isfile():
                yield member.name, archive.extractfile(member)


def read_botocore(data):
    """The latest model of each service, and the endpoints of the commercial partition."""
    models, endpoints = {}, None
    model = re.compile(
        re.escape(ROOT) + r"/botocore/data/([^/]+)/(\d{4}-\d\d-\d\d)/service-2\.json(\.gz)?"
    )
    for name, file in members(data):
        if name == f"{ROOT}/botocore/data/endpoints.json":
            partitions = json.load(file)["partitions"]
            endpoints = next(p["services"] for p in partitions if p["partition"] == "aws")
        elif found := model.fullmatch(name):
            service, version, compressed = found.groups()
            if service not in models or version > models[service][0]:
                text = file.read()
                models[service] = version, gzip.decompress(text) if compressed else text
    if endpoints is None:
        raise ValueError("botocore has no endpoints.json")
    return {name: json.loads(text) for name, (_, text) in models.items()}, endpoints


def read_additions(text):
    """The actions that the reference leaves out, by botocore's names of each operation."""
    additions = collections.defaultdict(set)
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        name, action, source = line.split("\t")
        service, operation = name.split(":")
        if not source or action in additions[service, operation]:
            raise ValueError(f"an addition without a source, or twice: {line!r}")
        additions[service, operation].add(action)
    return additions


def read_reference(data, additions):
    """The IAM service and the actions of each operation, by botocore's names, with those of
    `additions`."""
    files = [json.load(file) for _, file in members(data)]
    properties = {}
    for file in files:
        for action in file["Actions"]:
            is_set = action["Annotations"]["Properties"]
            flags = "".join(flag for name, flag in FLAGS.items() if is_set.get(name))
            properties[f"{file['Name']}:{action['Name']}"] = flags
    operations = {}
    for file in files:
        for operation in file.get("Operations", []):
            actions = set()
            for action in operation.get("AuthorizedActions", []):
                name = f"{action['Service']}:{action['Name']}"
                if name not in properties:
                    raise ValueError(f"the reference does not describe {name}")
                actions.add((name, properties[name]))
            for sdk in operation.get("SDK", []):
                key = sdk["Name"], operation["Name"]
                if key in operations:
                    raise ValueError(f"the reference has {key} twice")
                operations[key] = file["Name"], actions
    for key, names in additions.items():
        if key not in operations:
            raise ValueError(f"the reference does not have {key}, which has an addition")
        _, actions = operations[key]
        for name in names:
            if name not in properties:
                raise ValueError(f"the reference does not describe {name}")
            if (name, properties[name]) in actions:
                raise ValueError(f"the reference has {name} for {key}: take the addition out")
            actions.add((name, properties[name]))
    return operations


def global_host(prefix, endpoints):
    """The host of a service that is signed for us-east-1 whatever the tool's region, and
    whether the service has no endpoint of a region."""
    known = endpoints.get(prefix, {}).get("endpoints", {})
    endpoint = known.get("aws-global", {})
    host = endpoint.get("hostname", "")
    if endpoint.get("credentialScope", {}).get("region") == "us-east-1" and host.endswith(
        ".amazonaws.com"
    ):
        return host, not any(REGION.fullmatch(name) for name in known)
    # A regional service whose name in us-east-1 leaves the region out.
    host = known.get("us-east-1", {}).get("hostname")
    return host if host == f"{prefix}.amazonaws.com" else None, False


def signature(metadata):
    """How the calls of a service are signed: with SigV4 if any form of it is accepted."""
    ways = metadata.get("auth") or ["aws.auth#sigv4"]
    is_signed = any(way.startswith("aws.auth#sigv4") for way in ways)
    return "sigv4" if is_signed and metadata.get("signatureVersion") != "bearer" else "bearer"


def is_unsigned(details):
    """Whether AWS takes an operation without a signature. botocore says it in either way."""
    return details.get("authtype") == "none" or details.get("auth") == ["smithy.api#noAuth"]


def has_sensitive_output(model, details):
    """Whether botocore marks any shape or member of an operation's answer as sensitive."""
    shapes, seen = model["shapes"], set()
    references = [details["output"]] if "output" in details else []
    while references:
        reference = references.pop()
        name = reference["shape"]
        shape = shapes[name]
        if reference.get("sensitive") or shape.get("sensitive"):
            return True
        # A shape can hold itself.
        if name not in seen:
            seen.add(name)
            references += shape.get("members", {}).values()
            references += (shape[part] for part in ("member", "key", "value") if part in shape)
    return False


def has_other_host(operation, details, members):
    """Whether S3 answers an operation elsewhere than at the host of a region."""
    always = details.get("staticContextParams", {})
    said = {name for name, value in always.items() if value["value"]}
    return (
        operation in OF_DIRECTORY_BUCKETS
        or "hostPrefix" in details.get("endpoint", {})
        or "UseObjectLambdaEndpoint" in said
        # For a bucket it is on the operation that opens a session, which only directory buckets
        # have. The copies of objects have it too.
        or ("DisableS3ExpressSessionAuth" in said and "Key" not in members)
        # With a bucket, the kind of the bucket decides.
        or ("UseS3ExpressControlEndpoint" in said and "Bucket" not in members)
    )


def request_keys(model, operation):
    """What tells an operation of S3 from the others with its method and path."""
    details = model["operations"][operation]
    shape = model["shapes"][details["input"]["shape"]] if "input" in details else {}
    members, required = shape.get("members", {}), set(shape.get("required", []))
    keys = {"query": {}, "header": {}}
    for name, member in members.items():
        if member.get("location") in ("querystring", "header"):
            kind = "query" if member["location"] == "querystring" else "header"
            said = member["locationName"]
            keys[kind][said if kind == "query" else said.lower()] = name in required
    deciding = tuple(name for name, is_required in keys["header"].items() if is_required)
    headers = {name: must for name, must in keys["header"].items() if name.startswith(deciding)}
    found = {f"?{name}{'!' * must}" for name, must in keys["query"].items()}
    found |= {f":{name}{'!' * must}" for name, must in headers.items()}
    if details.get("deprecated"):
        found.add(f"={successor(model, operation)}")
    if has_other_host(operation, details, members):
        found.add("@other-host")
    return found


def successor(model, operation):
    """The one operation that has the request of a deprecated one."""
    http = model["operations"][operation]["http"]
    same = {
        name
        for name, details in model["operations"].items()
        if not details.get("deprecated")
        and (details["http"]["method"], details["http"]["requestUri"])
        == (http["method"], http["requestUri"])
    }
    if len(same) != 1:
        raise ValueError(f"{operation} is deprecated, and {len(same)} operations have its request")
    return same.pop()


def check_told_apart(model, keys):
    """Fail if one request can have all that two operations need and nothing that one lacks.

    A field that is written in the URI has exactly that value, and one that is required any but
    the empty one."""

    def read(operation):
        http = model["operations"][operation]["http"]
        path, _, query = http["requestUri"].partition("?")
        parts = (part.partition("=") for part in query.split("&") if part)
        literal = {f"?{name}": value for name, _, value in parts}
        own = {key for key in keys[operation] if key[0] in "?:"}
        required = {key[:-1] for key in own if key.endswith("!")}
        route = http["method"], re.sub(r"\{[^}+]*(\+?)\}", r"{\1}", path)
        return route, literal, required, literal.keys() | {key.rstrip("!") for key in own}

    def overlap(one, other):
        (route, literal, required, known), (route_2, literal_2, required_2, known_2) = one, other
        needed, needed_2 = literal.keys() | required, literal_2.keys() | required_2
        if route != route_2 or not (needed <= known_2 and needed_2 <= known):
            return False
        filled = required | required_2
        return all(
            literal.get(name, value) == value and (value or name not in filled)
            for name, value in (literal | literal_2).items()
        )

    current = [name for name in sorted(keys) if not any(key[0] in "=@" for key in keys[name])]
    shapes = [(name, read(name)) for name in current]
    for (one, shape), (other, shape_2) in itertools.combinations(shapes, 2):
        if overlap(shape, shape_2):
            raise ValueError(f"a request to S3 can be {one} and {other}")


def only(what, prefix, values):
    if len(values) > 1:
        raise ValueError(f"{prefix} has more than one {what}: {sorted(values)}")
    return next(iter(values), None)


def field(pattern, values, separator=" "):
    """A field of a line: its values, each checked, in order."""
    values = sorted(set(values) - {None})
    for value in values:
        if not pattern.fullmatch(value):
            raise ValueError(f"unexpected text: {value!r}")
    return separator.join(values) or "-"


def wire_keys(spoken, routes, targets):
    """What a request can show of the services that it may be for."""
    for route in routes:
        # The names of the parameters are not in a request.
        yield re.sub(r"\{[^}+]*(\+?)\}", r"{\1}", route)
    for target in targets:
        yield f"X-Amz-Target {target}"
    if spoken & {"query", "ec2", "cbor"}:
        yield "the operation name, in query or rpc-v2-cbor"


def operation_lines(prefix, operation, sources, keys=()):
    """The lines of one operation: one for each set of actions that its services need. Each has
    the `keys` of the operation."""
    sets = collections.defaultdict(lambda: (set(), set(), set()))
    taken = {}
    if len({"unsigned" in said for *_, said in sources}) > 1:
        raise ValueError(f"only some services of {prefix} need a signature for {operation}")
    for service, spoken, routes, targets, needed, said in sources:
        for key in wire_keys(spoken, routes, targets):
            other, theirs = taken.setdefault(key, (service, needed))
            if theirs != needed:
                raise ValueError(
                    f"{other} and {service} need different actions for {prefix} {operation}, "
                    f"and a request cannot tell them apart: {key}"
                )
        sets[needed][0].update(routes)
        sets[needed][1].update(targets)
        sets[needed][2].update({"form"} if spoken & {"query", "ec2"} else ())
        sets[needed][2].update(said)
    lines = []
    for needed, (routes, targets, markers) in sets.items():
        for action, _ in needed:
            field(ACTION, [action])
        actions = (f"{name}={flags}" if flags else name for name, flags in sorted(needed))
        fields = [
            "",
            field(NAME, [operation]),
            field(ROUTE, routes, "|"),
            " ".join(actions) or "-",
        ]
        # Where the service's own prefixes would mean more than this line.
        if len(sets) > 1 and targets:
            fields.append(field(NAME, targets))
        # Without routes, it goes without saying that a form can name it.
        if not routes:
            markers.discard("form")
        if markers:
            fields += ["-"] * (5 - len(fields)) + [field(NAME, markers)]
        if keys:
            fields += ["-"] * (6 - len(fields)) + [field(KEY, keys)]
        lines.append("\t".join(fields))
    return sorted(lines)


def service_lines(prefix, models, endpoints, reference):
    signing, iam, protocols, targets, cbor = set(), set(), set(), set(), set()
    signatures = {signature(model["metadata"]) for model in models.values()}
    host, is_global = global_host(prefix, endpoints)
    properties = {"global"} if is_global else set()
    if only("signature", prefix, signatures) == "bearer":
        properties.add("bearer")
    sources = collections.defaultdict(list)
    for name, model in models.items():
        metadata = model["metadata"]
        signing.add(metadata.get("signingName", prefix))
        spoken = {PROTOCOLS[p] for p in metadata.get("protocols") or [metadata["protocol"]]}
        protocols |= spoken
        if "json" in spoken:
            targets.add(metadata["targetPrefix"])
        if "cbor" in spoken:
            cbor.add(metadata["targetPrefix"])
        for operation, details in model["operations"].items():
            http = details["http"]
            routes = set()
            if spoken & {"rest-json", "rest-xml"}:
                routes.add(f"{http['method']} {http['requestUri']}")
            target = {metadata["targetPrefix"]} if "json" in spoken else set()
            service, needed = reference.get((name, operation), (None, set()))
            iam.add(service)
            marks = {"sensitive": has_sensitive_output(model, details)}
            marks["unsigned"] = is_unsigned(details)
            sources[operation].append(
                (name, spoken, routes, target, frozenset(needed), {m for m in marks if marks[m]})
            )
    signing = only("signing name", prefix, signing)
    iam -= {None}
    # The reference has some services twice, by the product's name and by IAM's.
    iam = signing if signing in iam or not iam else only("IAM service", prefix, iam)
    yield "\t".join(
        (
            field(HOST, [prefix]),
            field(NAME, [signing]),
            field(HOST, [iam]),
            field(HOST, protocols),
            field(NAME, targets),
            field(NAME, [only("rpc-v2-cbor name", prefix, cbor)]),
            field(HOST, [host]),
            field(HOST, properties),
        )
    )
    keys = {}
    if prefix == "s3":
        for model in models.values():
            own = {operation: request_keys(model, operation) for operation in model["operations"]}
            check_told_apart(model, own)
            keys |= own
    for operation in sorted(sources):
        yield from operation_lines(
            prefix, operation, sources[operation], keys.get(operation, ())
        )


def counted(services):
    return f"{len(services)} service{'s'[: len(services) != 1]}"


def generate(botocore, reference, additions=""):
    models, endpoints = read_botocore(botocore)
    reference = read_reference(reference, read_additions(additions))
    unsigned = sorted(
        name for name, model in models.items() if model["metadata"].get("signatureVersion") == "v2"
    )
    prefixes = collections.defaultdict(dict)
    for name, model in sorted(models.items()):
        if name in unsigned:
            continue
        prefixes[model["metadata"]["endpointPrefix"]][name] = model
    lines = [
        line
        for prefix, group in sorted(prefixes.items())
        for line in service_lines(prefix, group, endpoints, reference)
    ]
    # A line of an operation starts with an empty field, then its name.
    operations, prefix, bare = collections.Counter(), None, 0
    marked = collections.defaultdict(set)
    for line in lines:
        fields = line.split("\t")
        if fields[0]:
            prefix = fields[0]
        else:
            operations[prefix, fields[1]] += 1
            bare += fields[3] == "-"
            for marker in " ".join(fields[5:6]).replace("-", "").split():
                marked[marker].add((prefix, fields[1]))
    split = sum(count > 1 for count in operations.values())
    lacking = sorted({name for name, _ in reference} - models.keys())
    print(
        f"{len(prefixes)} endpoint prefixes of {len(models) - len(unsigned)} botocore services, "
        f"{len(operations)} operations, {bare} lines without actions\n"
        f"{split} operations have a line for each set of actions\n"
        f"{len(marked['sensitive'])} operations have an answer with something sensitive\n"
        f"{len(marked['unsigned'])} operations need no signature, "
        f"of {', '.join(sorted({name for name, _ in marked['unsigned']})) or 'none'}\n"
        f"skipped {counted(lacking)} of the reference that botocore lacks: "
        f"{', '.join(lacking) or 'none'}\n"
        f"skipped {counted(unsigned)} that {'signs' if len(unsigned) == 1 else 'sign'} "
        f"with signature version 2: {', '.join(unsigned) or 'none'}",
        file=sys.stderr,
    )
    return "\n".join(lines) + "\n"


def pinned(path, digest, name):
    data = Path(path).read_bytes()
    actual = hashlib.sha256(data).hexdigest()
    if actual != digest:
        raise SystemExit(f"Expected {name} with SHA-256 {digest}, got {actual}")
    return data


def main(arguments):
    if len(arguments) == 3 and arguments[0] == "pack":
        pack(*arguments[1:])
        return
    if len(arguments) != 2:
        raise SystemExit(__doc__)
    data = generate(
        pinned(arguments[0], BOTOCORE_DIGEST, f"botocore {BOTOCORE}"),
        pinned(arguments[1], REFERENCE_DIGEST, f"the Service Reference of {REFERENCE_DATE}"),
        ADDITIONS.read_text(),
    ).encode()
    OUTPUT.parent.mkdir(exist_ok=True)
    OUTPUT.write_bytes(data)
    print(f"{len(data)} bytes, SHA-256 {hashlib.sha256(data).hexdigest()}", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1:])
