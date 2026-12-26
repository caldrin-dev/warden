"""Refuse a warden image with a data directory, or with anything its user can write.

The broker keeps no local files, so it needs no writable path, and one in the image would
hide a write that fails on the read-only root filesystem it is meant to run with.

Reads the image's files as `docker build --output type=tar` writes them: only the entries
of a tar keep the image's owners.

Usage: image_files.py <image.tar>
Exit status: 0 when nothing is found, 1 otherwise, also when it is not warden's image.
"""

import sys
import tarfile
from pathlib import Path

# The image's user and its group: `nonroot` in the base image.
USER = 65532
BINARY = "warden-server"
DATA = "data"


def writable(entry: tarfile.TarInfo) -> bool:
    """Whether warden's user can write the entry, or give itself the right to."""
    if entry.issym():
        return False  # A link's own mode means nothing: its target has an entry.
    return (
        entry.uid == USER  # An owner can change the mode.
        or bool(entry.mode & 0o002)
        or (entry.gid == USER and bool(entry.mode & 0o020))
    )


def access_list(entry: tarfile.TarInfo) -> bool:
    """Whether the entry has an access list, which can allow more than its mode shows."""
    return any("posix_acl" in key or key.startswith("SCHILY.acl.") for key in entry.pax_headers)


def problems(image: tarfile.TarFile) -> list[str]:
    """Return what the image holds that it must not, or lacks."""
    found = []
    names = set()
    for entry in image:
        name = entry.name.removeprefix("./").strip("/")
        names.add(name)
        if name.split("/")[0] == DATA:
            found.append(f"/{name}: the image has a data directory")
        if writable(entry):
            owner = f"{entry.uid}:{entry.gid}"
            found.append(f"/{name}: warden's user can write it ({entry.mode:04o} {owner})")
        if access_list(entry):
            found.append(f"/{name}: it has an access list, which this does not read")
    if BINARY not in names:
        found.append(f"/{BINARY}: not there, so this is not warden's image")
    return found


def main() -> int:
    """Check the image named on the command line."""
    if len(sys.argv) != 2:  # noqa: PLR2004
        print("usage: image_files.py <image.tar>", file=sys.stderr)
        return 2
    with tarfile.open(Path(sys.argv[1])) as image:
        found = problems(image)
    for problem in found:
        print(f"error: {problem}", file=sys.stderr)
    if not found:
        print("ok: the image has no data directory and nothing that warden's user can write")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
