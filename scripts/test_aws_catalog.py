"""Tests scripts/aws-catalog.py on small fixtures, never on AWS's files."""

import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "aws_catalog", Path(__file__).with_name("aws-catalog.py")
)
aws = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(aws)


def model(prefix, spoken, operations, shapes=None, **metadata):
    """A botocore service model. An operation is a name, or a name and its route. The shape
    `Answer` is the answer of each operation, and `Question` its input, where there is one."""
    shapes = shapes or {}
    parts = {"output": "Answer", "input": "Question"}
    said = {part: {"shape": name} for part, name in parts.items() if name in shapes}
    routes = {}
    for operation in operations:
        name, method, uri = operation if isinstance(operation, tuple) else (operation, "POST", "/")
        routes[name] = {"name": name, "http": {"method": method, "requestUri": uri}, **said}
    return {
        "metadata": {"endpointPrefix": prefix, "protocol": spoken[0], **metadata},
        "operations": routes,
        "shapes": shapes,
    }


def action(name, *properties):
    return {"Name": name, "Annotations": {"Properties": dict.fromkeys(properties, True)}}


def reference(name, sdk, actions, operations):
    """A Service Reference file. An operation's value lists its actions, or is None."""
    found = []
    for operation, needs in operations.items():
        entry = {"Name": operation, "SDK": [{"Name": sdk, "Method": "x", "Package": "Boto3"}]}
        if needs is not None:
            entry["AuthorizedActions"] = needs
        found.append(entry)
    return {"Name": name, "Actions": actions, "Operations": found}


def needs(service, name, **context):
    return {"Service": service, "Name": name, **({"Context": context} if context else {})}


MODELS = {
    # The older version of a service is not read.
    "ec2/2014-09-01": model("ec2", ["ec2"], ["Gone"]),
    "ec2/2016-11-15": model("ec2", ["ec2"], ["RunInstances", "DescribeInstances"]),
    "iam/2010-05-08": model("iam", ["query"], ["PutRolePolicy"]),
    "dynamodb/2012-08-10": model(
        "dynamodb", ["json"], ["GetItem"], targetPrefix="DynamoDB_20120810"
    ),
    "monitoring/2010-08-01": model(
        "monitoring",
        ["smithy-rpc-v2-cbor", "json", "query"],
        ["PutMetricData"],
        protocols=["smithy-rpc-v2-cbor", "json", "query"],
        targetPrefix="GraniteServiceVersion20100801",
    ),
    "s3/2006-03-01": model(
        "s3", ["rest-xml"], [("GetObject", "GET", "/{Bucket}/{Key+}")], signatureVersion="s3"
    ),
    # Signed with a version that warden cannot sign, so it is left out.
    "importexport/2010-06-01": model(
        "importexport", ["query"], ["GetStatus"], signatureVersion="v2"
    ),
    # Two generations that need different actions for one name, each at its route.
    "es/2015-01-01": model(
        "es", ["rest-json"], [("AssociatePackage", "POST", "/2015-01-01/packages/{PackageID}")]
    ),
    "opensearch/2021-01-01": model(
        "es", ["rest-json"], [("AssociatePackage", "POST", "/2021-01-01/packages/{PackageID}")]
    ),
    # Two generations of one service answer at the same prefix.
    # Only the first operation needs different actions, so the second one has one line.
    "ses/2010-12-01": model(
        "email", ["query"], ["SendEmail", "ListConfigurationSets"], signingName="ses"
    ),
    "sesv2/2019-09-27": model(
        "email",
        ["rest-json"],
        [
            ("SendEmail", "POST", "/v2/email/outbound-emails"),
            ("ListConfigurationSets", "POST", "/v2/email/list-configuration-sets"),
        ],
        signingName="ses",
    ),
    "proton/2020-07-20": model("proton", ["json"], ["GetRole"], targetPrefix="AwsProton20200720"),
    # It takes a token instead of a signature.
    "codecatalyst/2022-09-28": model(
        "codecatalyst",
        ["rest-json"],
        [("VerifySession", "GET", "/session")],
        signatureVersion="bearer",
    ),
    "sts/2011-06-15": model("sts", ["query"], ["GetCallerIdentity"]),
}
ENDPOINTS = {
    "partitions": [
        {"partition": "aws-cn", "services": {"ec2": {"endpoints": {"aws-global": {}}}}},
        {
            "partition": "aws",
            "services": {
                "iam": {
                    "endpoints": {
                        "aws-global": {
                            "hostname": "iam.amazonaws.com",
                            "credentialScope": {"region": "us-east-1"},
                        }
                    }
                },
                # These have regions too, so the host without one is of us-east-1.
                "sts": {
                    "endpoints": {
                        "aws-global": {
                            "hostname": "sts.amazonaws.com",
                            "credentialScope": {"region": "us-east-1"},
                        },
                        "us-east-1": {},
                    }
                },
                "s3": {"endpoints": {"us-east-1": {"hostname": "s3.amazonaws.com"}}},
                # Signed for another region, so it is not a global host.
                "proton": {
                    "endpoints": {
                        "aws-global": {
                            "hostname": "proton.us-west-2.amazonaws.com",
                            "credentialScope": {"region": "us-west-2"},
                        }
                    }
                },
            },
        },
    ]
}
REFERENCE = {
    "ec2": reference(
        "ec2",
        "ec2",
        [action("RunInstances", "IsWrite"), action("DescribeInstances", "IsList")]
        + [action("CreateTags", "IsWrite", "IsTaggingOnly")],
        {
            "RunInstances": [
                needs("ec2", "RunInstances"),
                needs("iam", "PassRole", **{"iam:PassedToService": ["ec2.amazonaws.com"]}),
                needs("ec2", "CreateTags"),
            ],
            "DescribeInstances": [needs("ec2", "DescribeInstances")],
        },
    ),
    "iam": reference(
        "iam",
        "iam",
        [action("PassRole", "IsWrite")]
        + [action("PutRolePolicy", "IsWrite", "IsPermissionManagement")],
        {"PutRolePolicy": [needs("iam", "PutRolePolicy")]},
    ),
    "dynamodb": reference(
        "dynamodb",
        "dynamodb",
        [action("GetItem", "IsDataPlane")],
        # Listed twice, under two conditions: one action.
        {"GetItem": [needs("dynamodb", "GetItem"), needs("dynamodb", "GetItem", a=["b"])]},
    ),
    "cloudwatch": reference("cloudwatch", "monitoring", [], {"PutMetricData": None}),
    "s3": reference("s3", "s3", [action("GetObject")], {"GetObject": [needs("s3", "GetObject")]}),
    "ses": {
        "Name": "ses",
        "Actions": [action("SendEmail", "IsWrite"), action("SendRawEmail", "IsWrite")],
        "Operations": [
            {
                "Name": "SendEmail",
                "SDK": [{"Name": "ses"}],
                "AuthorizedActions": [needs("ses", "SendEmail")],
            },
            {
                "Name": "SendEmail",
                "SDK": [{"Name": "sesv2"}],
                "AuthorizedActions": [needs("ses", "SendEmail"), needs("ses", "SendRawEmail")],
            },
        ],
    },
    "es": {
        "Name": "es",
        "Actions": [action("AssociatePackage", "IsWrite")],
        "Operations": [
            {
                "Name": "AssociatePackage",
                "SDK": [{"Name": "es"}],
                "AuthorizedActions": [needs("es", "AssociatePackage"), needs("iam", "PassRole")],
            },
            {
                "Name": "AssociatePackage",
                "SDK": [{"Name": "opensearch"}],
                "AuthorizedActions": [needs("es", "AssociatePackage")],
            },
        ],
    },
    "kiro": reference("kiro", "kiro-admin", [], {"Ask": None}),
}
EXPECTED = """\
codecatalyst	codecatalyst	codecatalyst	rest-json	-	-	-	bearer
	VerifySession	GET /session	-
dynamodb	dynamodb	dynamodb	json	DynamoDB_20120810	-	-	-
	GetItem	-	dynamodb:GetItem
ec2	ec2	ec2	ec2	-	-	-	-
	DescribeInstances	-	ec2:DescribeInstances=l
	RunInstances	-	ec2:CreateTags=wt ec2:RunInstances=w iam:PassRole=w
email	ses	ses	query rest-json	-	-	-	-
	ListConfigurationSets	POST /v2/email/list-configuration-sets	-	-	form
	SendEmail	-	ses:SendEmail=w
	SendEmail	POST /v2/email/outbound-emails	ses:SendEmail=w ses:SendRawEmail=w
es	es	es	rest-json	-	-	-	-
	AssociatePackage	POST /2015-01-01/packages/{PackageID}	es:AssociatePackage=w iam:PassRole=w
	AssociatePackage	POST /2021-01-01/packages/{PackageID}	es:AssociatePackage=w
iam	iam	iam	query	-	-	iam.amazonaws.com	global
	PutRolePolicy	-	iam:PutRolePolicy=wp
monitoring	monitoring	cloudwatch	cbor json query	GraniteServiceVersion20100801	GraniteServiceVersion20100801	-	-
	PutMetricData	-	-
proton	proton	proton	json	AwsProton20200720	-	-	-
	GetRole	-	-
s3	s3	s3	rest-xml	-	-	s3.amazonaws.com	-
	GetObject	GET /{Bucket}/{Key+}	s3:GetObject
sts	sts	sts	query	-	-	sts.amazonaws.com	-
	GetCallerIdentity	-	-
"""


class Catalog(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)

    def inputs(self, models=MODELS, references=REFERENCE):
        botocore = self.dir / "botocore.tar.gz"
        files = {f"{name}/service-2.json": value for name, value in models.items()}
        with tarfile.open(botocore, "w:gz") as archive:
            for name, value in {**files, "endpoints.json": ENDPOINTS}.items():
                data = json.dumps(value).encode()
                # A release holds its models plain or compressed.
                if name.startswith("iam/"):
                    name, data = f"{name}.gz", gzip.compress(data)
                info = tarfile.TarInfo(f"{aws.ROOT}/botocore/data/{name}")
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        folder = self.dir / "reference"
        folder.mkdir(exist_ok=True)
        for name, value in references.items():
            (folder / f"{name}.json").write_text(json.dumps(value))
        packed = self.dir / "reference.tar"
        aws.pack(folder, packed)
        return botocore, packed

    def generate(self, *args, additions="", **kwargs):
        errors = io.StringIO()
        inputs = (path.read_bytes() for path in self.inputs(*args, **kwargs))
        with contextlib.redirect_stderr(errors):
            text = aws.generate(*inputs, additions)
        return text, errors.getvalue()

    def test_writes_the_exact_file(self):
        text, errors = self.generate()
        self.assertEqual(text, EXPECTED)
        self.assertIn("12 operations, 5 lines without actions", errors)
        self.assertIn("2 operations have a line for each set of actions", errors)
        self.assertIn("1 service that signs with signature version 2: importexport", errors)
        self.assertIn("1 service of the reference that botocore lacks: kiro-admin", errors)

    def test_the_packed_reference_depends_only_on_the_files(self):
        _, packed = self.inputs()
        first = packed.read_bytes()
        for path in (self.dir / "reference").iterdir():
            path.touch()
            path.chmod(0o600)
        aws.pack(self.dir / "reference", packed)
        self.assertEqual(packed.read_bytes(), first)

    def test_refuses_an_input_that_is_not_the_pinned_one(self):
        botocore, packed = self.inputs()
        output = self.dir / "catalog.tsv"
        right = hashlib.sha256(botocore.read_bytes()).hexdigest()
        with mock.patch.multiple(aws, OUTPUT=output, BOTOCORE_DIGEST=right):
            with self.assertRaisesRegex(SystemExit, "Service Reference"):
                aws.main([str(botocore), str(packed)])
        with mock.patch.multiple(aws, OUTPUT=output):
            with self.assertRaisesRegex(SystemExit, "botocore"):
                aws.main([str(botocore), str(packed)])
        self.assertFalse(output.exists())

    def test_refuses_an_action_that_the_reference_does_not_describe(self):
        unknown = reference("iam", "iam", [], {"PutRolePolicy": [needs("iam", "PutRolePolicy")]})
        with self.assertRaisesRegex(ValueError, "iam:PutRolePolicy"):
            self.generate(references={"iam": unknown})

    def test_adds_the_actions_that_the_reference_leaves_out(self):
        text, _ = self.generate(additions="# Why\nec2:DescribeInstances\tiam:PassRole\tA guide\n")
        line = "\tDescribeInstances\t-\tec2:DescribeInstances=l"
        self.assertEqual(text, EXPECTED.replace(line, f"{line} iam:PassRole=w"))

    def test_refuses_an_addition_that_aws_does_not_have_or_that_is_not_needed(self):
        twice = "ec2:DescribeInstances\tiam:PassRole\tA\nec2:DescribeInstances\tiam:PassRole\tB"
        for line, why in [
            (twice, "twice"),
            ("ec2:MakeCoffee\tiam:PassRole\tA guide", "does not have .*MakeCoffee"),
            ("ec2:DescribeInstances\tec2:MakeCoffee\tA guide", "not describe ec2:MakeCoffee"),
            ("ec2:RunInstances\tiam:PassRole\tA guide", "take the addition out"),
            ("ec2:DescribeInstances\tiam:PassRole\t", "without a source"),
        ]:
            with self.subTest(line), self.assertRaisesRegex(ValueError, why):
                self.generate(additions=line)

    def test_refuses_text_that_would_break_a_line(self):
        for uri in ["/a b", "/a\tb", "/a|b", "a", "/a\n"]:
            with self.subTest(uri), self.assertRaises(ValueError):
                self.generate(
                    {"x/2020-01-01": model("x", ["rest-json"], [("Get", "GET", uri)])}, {}
                )

    def generate_pair(self, first, second):
        """Two services at one prefix whose `Get` needs different actions."""
        operations = [
            {"Name": "Get", "SDK": [{"Name": name}], "AuthorizedActions": [needs("x", needed)]}
            for name, needed in [("a", "Get"), ("b", "List")]
        ]
        references = {
            "x": {"Name": "x", "Actions": [action("Get"), action("List")], "Operations": operations}
        }
        return self.generate({"a/2020-01-01": first, "b/2020-01-01": second}, references)[0]

    def test_tells_json_generations_apart_by_their_target(self):
        first, second = (
            model("x", ["json"], ["Get"], targetPrefix=target) for target in ["X_1", "X_2"]
        )
        self.assertEqual(
            self.generate_pair(first, second),
            "x\tx\tx\tjson\tX_1 X_2\t-\t-\t-\n\tGet\t-\tx:Get\tX_1\n\tGet\t-\tx:List\tX_2\n",
        )

    def test_refuses_actions_that_differ_where_a_request_cannot_tell(self):
        def rest(uri, spoken="rest-json"):
            return model("x", [spoken], [("Get", "GET", uri)])

        def json_(target):
            return model("x", ["json"], ["Get"], targetPrefix=target)

        def named(spoken):
            return model("x", [spoken], ["Get"], targetPrefix="X")

        for first, second in [
            (rest("/a/{Id}"), rest("/a/{Name}", "rest-xml")),
            (json_("X_1"), json_("X_1")),
            (named("query"), named("query")),
            (named("query"), named("ec2")),
            (named("query"), named("smithy-rpc-v2-cbor")),
        ]:
            with self.subTest((first, second)):
                with self.assertRaisesRegex(ValueError, "a and b .* x Get"):
                    self.generate_pair(first, second)

    def test_marks_an_operation_whose_answer_has_something_sensitive(self):
        def holds(**members):
            return {"type": "structure", "members": members}

        plain, secret = {"type": "string"}, {"type": "string", "sensitive": True}
        for name, shapes, marked in [
            ("nothing", {"Answer": holds(A={"shape": "S"}), "S": plain}, False),
            ("no answer", {}, False),
            ("the input", {"Question": holds(A={"shape": "S"}), "S": secret}, False),
            ("not in the answer", {"Answer": holds(), "S": secret}, False),
            ("the answer", {"Answer": {**holds(), "sensitive": True}}, True),
            ("a shape", {"Answer": holds(A={"shape": "S"}), "S": secret}, True),
            (
                "a member",
                {"Answer": holds(A={"shape": "S", "sensitive": True}), "S": plain},
                True,
            ),
            (
                "an item of a list",
                {
                    "Answer": holds(A={"shape": "L"}),
                    "L": {"type": "list", "member": {"shape": "S"}},
                    "S": secret,
                },
                True,
            ),
            *(
                (
                    f"the {part} of a map",
                    {
                        "Answer": holds(A={"shape": "M"}),
                        "M": {"type": "map", "key": {"shape": "P"}, "value": {"shape": "P"}}
                        | {part: {"shape": "S"}},
                        "P": plain,
                        "S": secret,
                    },
                    True,
                )
                for part in ["key", "value"]
            ),
            ("a loop", {"Answer": holds(A={"shape": "Answer"})}, False),
            (
                "beside a loop",
                {"Answer": holds(A={"shape": "S"}, B={"shape": "Answer"}), "S": secret},
                True,
            ),
        ]:
            with self.subTest(name):
                service = model("x", ["query"], ["Get"], shapes)
                text, errors = self.generate({"x/2020-01-01": service}, {})
                line = "\tGet\t-\t-\t-\tsensitive" if marked else "\tGet\t-\t-"
                self.assertEqual(text.splitlines()[1], line)
                self.assertIn(f"{int(marked)} operations have an answer", errors)

    def test_an_operation_can_have_both_markers(self):
        secret = {"Answer": {"type": "structure", "members": {}, "sensitive": True}}
        text, _ = self.generate(
            {
                "a/2020-01-01": model("x", ["query"], ["Get"]),
                "b/2020-01-01": model("x", ["rest-json"], [("Get", "GET", "/a")], secret),
            },
            {},
        )
        self.assertEqual(text.splitlines()[1], "\tGet\tGET /a\t-\t-\tform sensitive")

    def generate_signed(self, *ways):
        """Services at one prefix whose `Get` says each of `ways` how it is signed."""
        models = {}
        for name, way in zip("ab", ways):
            service = model("x", ["query"], ["Get"])
            service["operations"]["Get"].update(way)
            models[f"{name}/2020-01-01"] = service
        return self.generate(models, {})

    def test_marks_an_operation_that_needs_no_signature(self):
        for way, marked in [
            ({}, False),
            ({"authtype": "none"}, True),
            ({"auth": ["smithy.api#noAuth"]}, True),
            ({"authtype": "none", "auth": ["smithy.api#noAuth"]}, True),
            ({"authtype": "v4-unsigned-body"}, False),
            ({"auth": ["aws.auth#sigv4"]}, False),
            # It takes a signature too.
            ({"auth": ["aws.auth#sigv4", "smithy.api#noAuth"]}, False),
            ({"auth": []}, False),
        ]:
            with self.subTest(way):
                text, errors = self.generate_signed(way)
                line = "\tGet\t-\t-\t-\tunsigned" if marked else "\tGet\t-\t-"
                self.assertEqual(text.splitlines()[1], line)
                self.assertIn(f"{int(marked)} operations need no signature", errors)

    def test_refuses_services_of_one_prefix_that_differ_on_the_signature_of_an_operation(self):
        with self.assertRaisesRegex(ValueError, "only some services of x need a signature"):
            self.generate_signed({}, {"authtype": "none"})

    def test_a_service_without_a_form_of_sigv4_takes_a_token(self):
        for flag, metadata in [
            ("bearer", {"signatureVersion": "v4", "auth": ["smithy.api#httpBearerAuth"]}),
            ("-", {"auth": ["aws.auth#sigv4", "smithy.api#httpBearerAuth"]}),
            ("-", {"auth": ["aws.auth#sigv4a"]}),
        ]:
            with self.subTest(metadata):
                service = model("x", ["query"], ["Get"], **metadata)
                text, _ = self.generate({"x/2020-01-01": service}, {})
                self.assertEqual(text.splitlines()[0].split("\t")[-1], flag)

    def test_a_service_with_an_endpoint_of_any_region_is_not_global(self):
        everywhere = {
            "hostname": "x.amazonaws.com",
            "credentialScope": {"region": "us-east-1"},
        }
        for others, is_global in [
            ([], True),
            # Names of botocore that are no regions.
            (["aws-global-fips", "fips-aws-global", "x", "x-fips"], True),
            (["us-east-1"], False),
            (["us-east-2"], False),
            (["fips-us-east-2"], False),
            (["ap-southeast-2"], False),
        ]:
            with self.subTest(others):
                known = {"aws-global": everywhere, **{name: {} for name in others}}
                found = aws.global_host("x", {"x": {"endpoints": known}})
                self.assertEqual(found, ("x.amazonaws.com", is_global))

    def generate_s3(self, **operations):
        """The keys of each operation of an S3 that has these: a method, a URI, the members of
        the input (a location, a name and whether it is required) and more of the model."""
        service = model("s3", ["rest-xml"], [(name, *of[:2]) for name, of in operations.items()])
        for name, (_, _, members, more) in operations.items():
            service["shapes"][f"{name}Request"] = {
                "type": "structure",
                "required": [said for _, said, required in members if required],
                "members": {
                    said: {"shape": "S", "location": location, "locationName": said}
                    for location, said, _ in members
                },
            }
            service["operations"][name].update(input={"shape": f"{name}Request"}, **more)
        text, _ = self.generate({"s3/2006-03-01": service}, {})
        lines = [line.split("\t") for line in text.splitlines()[1:]]
        return {fields[1]: fields[6] if len(fields) > 6 else None for fields in lines}

    def test_writes_the_keys_that_tell_operations_of_s3_apart(self):
        key = "/{Bucket}/{Key+}"
        found = self.generate_s3(
            PutObject=("PUT", key, [("header", "x-amz-acl", False)], {}),
            CopyObject=(
                "PUT",
                key,
                [
                    ("header", "X-Amz-Copy-Source", True),
                    ("header", "x-amz-copy-source-if-match", False),
                    ("header", "x-amz-acl", False),
                    ("uri", "Key", True),
                ],
                {},
            ),
            UploadPart=(
                "PUT",
                key,
                [("querystring", "uploadId", True), ("querystring", "partNumber", False)],
                {},
            ),
        )
        self.assertEqual(
            found,
            {
                "PutObject": None,
                "CopyObject": ":x-amz-copy-source! :x-amz-copy-source-if-match",
                "UploadPart": "?partNumber ?uploadId!",
            },
        )

    def test_says_which_operations_of_s3_have_a_new_name_or_another_host(self):
        control = {"staticContextParams": {"UseS3ExpressControlEndpoint": {"value": True}}}
        session = {"staticContextParams": {"DisableS3ExpressSessionAuth": {"value": True}}}
        bucket = [("uri", "Bucket", True)]
        found = self.generate_s3(
            GetRules=("GET", "/{Bucket}?rules", bucket, control),
            GetOldRules=("GET", "/{Bucket}?rules", bucket, {"deprecated": True}),
            ListBuckets=("GET", "/", [], {}),
            ListDirectoryBuckets=("GET", "/", [], control),
            CreateSession=("GET", "/{Bucket}?session", bucket, session),
            CopyObject=("PUT", "/{Bucket}/{Key+}", [*bucket, ("uri", "Key", True)], session),
            RenameObject=("PUT", "/{Bucket}/{Key+}?rename", bucket, {}),
            WriteAnswer=("POST", "/WriteAnswer", [], {"endpoint": {"hostPrefix": "{Route}."}}),
        )
        self.assertEqual(
            found,
            {
                "GetRules": None,
                "GetOldRules": "=GetRules",
                "ListBuckets": None,
                "ListDirectoryBuckets": "@other-host",
                "CreateSession": "@other-host",
                "CopyObject": None,
                "RenameObject": "@other-host",
                "WriteAnswer": "@other-host",
            },
        )

    def test_refuses_operations_of_s3_that_one_request_can_be(self):
        def read(uri, *members):
            return "GET", uri, [("querystring", name, required) for name, required in members], {}

        for first, second in [
            (read("/{Bucket}"), read("/{Name}")),
            (read("/{Bucket}?a", ("b", False)), read("/{Bucket}?b", ("a", False))),
            (read("/{Bucket}?a", ("b", False)), read("/{Bucket}?a")),
            # The value that one says is there for the other too.
            (read("/{Bucket}?a=2"), read("/{Bucket}", ("a", True))),
            (read("/{Bucket}?a=2"), read("/{Bucket}", ("a", False))),
            (read("/{Bucket}?a"), read("/{Bucket}", ("a", False))),
            (read("/{Bucket}", ("a", False)), read("/{Bucket}", ("a", True))),
        ]:
            with self.subTest((first, second)):
                with self.assertRaisesRegex(ValueError, "a request to S3 can be One and Two"):
                    self.generate_s3(One=first, Two=second)
        for first, second in [
            (read("/{Bucket}"), read("/{Bucket}", ("a", True))),
            (read("/{Bucket}"), read("/{Bucket}/{Key+}")),
            (read("/{Bucket}?a=1"), read("/{Bucket}?a=2")),
            # One has no value, and the other needs one.
            (read("/{Bucket}?a"), read("/{Bucket}", ("a", True))),
        ]:
            with self.subTest((first, second)):
                self.generate_s3(One=first, Two=second)

    def test_refuses_a_deprecated_operation_of_s3_without_one_successor(self):
        old = ("GET", "/{Bucket}?rules", [], {"deprecated": True})
        with self.assertRaisesRegex(ValueError, "GetOldRules is deprecated, and 0 operations"):
            self.generate_s3(GetOldRules=old)

    def test_refuses_services_of_one_prefix_that_are_not_signed_alike(self):
        models = {
            "a/2020-01-01": model("x", ["query"], ["Get"]),
            "b/2020-01-01": model("x", ["query"], ["Get"], signatureVersion="bearer"),
        }
        with self.assertRaisesRegex(ValueError, "x has more than one signature"):
            self.generate(models, {})

    def test_refuses_an_unknown_protocol(self):
        with self.assertRaisesRegex(KeyError, "morse"):
            self.generate({"x/2020-01-01": model("x", ["morse"], ["Get"])}, {})

    def test_the_catalog_in_the_repository_is_the_generated_one(self):
        self.assertEqual(hashlib.sha256(aws.OUTPUT.read_bytes()).hexdigest(), aws.OUTPUT_DIGEST)


if __name__ == "__main__":
    unittest.main()
