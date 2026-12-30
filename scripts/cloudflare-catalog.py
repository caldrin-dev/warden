"""Generate the Cloudflare route catalog from a pinned local OpenAPI file.

Download https://raw.githubusercontent.com/cloudflare/api-schemas/<REVISION>/openapi.json
then run python3 scripts/cloudflare-catalog.py openapi.json. Review the diff,
including removed and deprecated operations and changes to permission choices.
"""
import hashlib
import json
from pathlib import Path
import re
import sys

REVISION = "e4aa4bb26d48b0433245e61b439c281206375992"
DIGEST = "e87e014c413891197e7b77aed05a9dad2292df84d1279ae4896f74e380996016"
API = "https://api.cloudflare.com/client/v4"
OUTPUT = Path(__file__).resolve().parents[1] / "crates/proto/src/cloudflare/routes.tsv"


def catalog(schema):
    for path, item in sorted(schema["paths"].items()):
        servers = item.get("servers", schema["servers"])
        for method, operation in sorted(item.items()):
            if method in {"servers", "parameters"} or method.startswith("x-"):
                continue
            if method not in {"get", "put", "patch", "post", "delete", "head", "options"}:
                raise ValueError((path, method))
            if not any(s["url"] == API for s in operation.get("servers", servers)):
                continue
            for part in path.removeprefix("/").split("/"):
                if part == "{event_t}.{event_n}":
                    continue
                if not re.fullmatch(r"([a-zA-Z0-9_.:@-]+|\{[a-zA-Z0-9_-]+\}(\.png)?)", part):
                    raise ValueError(path)
            groups = operation.get("x-api-token-group", [])
            if not isinstance(groups, list) or any(
                not group or not group.isprintable() or "|" in group for group in groups
            ):
                raise ValueError(path)
            # Keep unannotated routes. Dropping one could match a broader template.
            yield "\t".join((method.upper(), path, "|".join(sorted(set(groups))) or "-"))


if __name__ == "__main__":
    data = Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise SystemExit(f"Expected Cloudflare API schema at {REVISION}")
    lines = list(catalog(json.loads(data)))
    OUTPUT.parent.mkdir(exist_ok=True)
    OUTPUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{len(lines)} operations, {sum(row.endswith(chr(9) + '-') for row in lines)} without permission metadata")
