"""Unit tests for image_files.py."""

import io
import tarfile
import unittest

from image_files import USER, problems

SERVER = ("warden-server", 0o755, 0, 0)


def image(*entries: tuple[str, int, int, int], link: str | None = None) -> tarfile.TarFile:
    """Return an image of directories, each with a name, mode, user and group."""
    file = io.BytesIO()
    with tarfile.open(fileobj=file, mode="w") as tar:
        for name, mode, uid, gid in entries:
            entry = tarfile.TarInfo(name)
            entry.type = tarfile.DIRTYPE
            entry.mode, entry.uid, entry.gid = mode, uid, gid
            tar.addfile(entry)
        if link:
            entry = tarfile.TarInfo(link)
            entry.type, entry.linkname, entry.mode = tarfile.SYMTYPE, "usr/bin", 0o777
            tar.addfile(entry)
    file.seek(0)
    return tarfile.open(fileobj=file)


class ImageFilesTest(unittest.TestCase):
    """What an image may hold."""

    def test_an_image_that_warden_can_only_read(self) -> None:
        """Also with a link, whose mode is always open, and a group that can only read."""
        good = image(SERVER, ("tmp/", 0o555, 0, 0), ("etc", 0o750, 0, USER), link="bin")
        self.assertEqual(problems(good), [])

    def test_what_is_refused(self) -> None:
        """Each names the path."""
        for name, mode, uid, gid in (
            ("data/", 0o755, 0, 0),
            ("./data", 0o755, 0, 0),
            ("data/warden.marker", 0o444, 0, 0),
            ("tmp/", 0o1777, 0, 0),
            ("srv", 0o775, 0, USER),
            ("home/nonroot/", 0o700, USER, USER),
            # Its owner can make it writable.
            ("home/nonroot/", 0o500, USER, 0),
        ):
            with self.subTest(name=name, mode=oct(mode)):
                (problem,) = problems(image(SERVER, (name, mode, uid, gid)))
                self.assertIn(name.removeprefix("./").strip("/"), problem)

    def test_an_access_list(self) -> None:
        """It can give warden's user rights that the mode does not show."""
        for header in (
            "SCHILY.xattr.system.posix_acl_access",
            "SCHILY.xattr.system.posix_acl_default",
            "SCHILY.acl.access",
        ):
            with self.subTest(header=header):
                file = io.BytesIO()
                with tarfile.open(fileobj=file, mode="w", format=tarfile.PAX_FORMAT) as tar:
                    for name, headers in (("warden-server", {}), ("srv", {header: "user:x:rwx"})):
                        entry = tarfile.TarInfo(name)
                        entry.mode, entry.pax_headers = 0o755, headers
                        tar.addfile(entry)
                file.seek(0)
                with tarfile.open(fileobj=file) as archive:
                    (problem,) = problems(archive)
                self.assertIn("/srv", problem)

    def test_another_image(self) -> None:
        """An empty archive does not pass by holding nothing."""
        self.assertEqual(len(problems(image())), 1)


if __name__ == "__main__":
    unittest.main()
