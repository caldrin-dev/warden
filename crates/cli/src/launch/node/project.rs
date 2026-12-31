//! Snapshot an explicitly selected Wrangler project before the child exists.
//! Never give the sandbox the checkout path, even for a read-only tree.
use anyhow::{Result, ensure};
use rustix::fs::{Dir, Mode, OFlags, getpath, open, openat};
use std::{
    fs::{self, File},
    io::Read as _,
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
};

const FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);
const MAX_FILES: usize = 8192;
const MAX_BYTES: u64 = 64 * 1024 * 1024;

pub(in crate::launch) fn project_path(checkout: &Path, dir: &Path) -> Result<PathBuf> {
    let path = checkout.join(dir);
    let canonical = path.canonicalize()?;
    ensure!(
        path.starts_with(checkout)
            && canonical == path
            && path.is_dir()
            && !path
                .strip_prefix(checkout)?
                .components()
                .any(|c| c.as_os_str().as_encoded_bytes().starts_with(b".")),
        "expected a real project directory inside the checkout"
    );
    Ok(canonical)
}

pub(in crate::launch) fn snapshot(
    client: &Path,
    project: &Path,
) -> Result<(tempfile::TempDir, PathBuf)> {
    ensure!(
        client.canonicalize()?.ends_with(super::WRANGLER),
        "--input-dir requires Wrangler"
    );
    let dir = tempfile::Builder::new()
        .prefix("warden-build-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")?;
    let path = dir.path().to_owned();
    let source = File::from(open(project, FLAGS | OFlags::DIRECTORY, Mode::empty())?);
    let mut room = Room {
        entries: MAX_FILES,
        bytes: MAX_BYTES,
    };
    room.copy(source, project, &path, 0)?;
    Ok((dir, path))
}

struct Room {
    entries: usize,
    bytes: u64,
}

impl Room {
    fn copy(&mut self, file: File, source: &Path, dest: &Path, depth: usize) -> Result<()> {
        ensure!(
            getpath(&file)?.as_bytes() == source.as_os_str().as_encoded_bytes(),
            "Worker source changed while staging"
        );
        let meta = file.metadata()?;
        if meta.is_file() {
            ensure!(meta.nlink() == 1, "hard-linked Worker source");
            ensure!(meta.len() <= self.bytes, "Worker project exceeds 64 MiB");
            let written =
                std::io::copy(&mut file.take(self.bytes + 1), &mut File::create_new(dest)?)?;
            ensure!(written <= self.bytes, "Worker project exceeds 64 MiB");
            self.bytes -= written;
            return Ok(());
        }
        ensure!(
            meta.is_dir() && depth < 64,
            "expected a regular file or directory within 64 levels"
        );
        if depth > 0 {
            fs::create_dir(dest)?;
        }
        for entry in Dir::read_from(&file)? {
            let entry = entry?;
            let name = entry.file_name().to_str()?;
            if name.starts_with('.') {
                continue;
            }
            ensure!(self.entries > 0, "Worker project exceeds 8192 entries");
            self.entries -= 1;
            let child = File::from(openat(&file, name, FLAGS, Mode::empty())?);
            self.copy(child, &source.join(name), &dest.join(name), depth + 1)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn project_stages_imports_and_config_but_never_follows_links_or_copies_dotfiles() {
        let root = tempfile::tempdir().unwrap();
        let checkout = root.path().canonicalize().unwrap();
        assert_eq!(
            project_path(&checkout, Path::new(".")).unwrap().as_os_str(),
            checkout.as_os_str()
        );
        let tool = checkout.join(super::super::WRANGLER);
        fs::create_dir_all(tool.parent().unwrap()).unwrap();
        fs::write(&tool, "").unwrap();
        let dir = checkout.join("worker");
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/util.ts"), "export const x=1").unwrap();
        fs::write(dir.join("wrangler.toml"), "name='example'").unwrap();
        fs::write(dir.join("src/.env"), "private").unwrap();
        let outside = checkout.join("unselected");
        fs::write(&outside, "not selected").unwrap();
        let project = project_path(&checkout, Path::new("worker")).unwrap();
        let (_work, path) = snapshot(&tool, &project).unwrap();
        fs::write(dir.join("src/util.ts"), "changed").unwrap();
        assert_eq!(
            fs::read_to_string(path.join("src/util.ts")).unwrap(),
            "export const x=1"
        );
        assert!(path.join("wrangler.toml").is_file());
        assert!(!path.join("src/.env").exists());
        assert!(!path.join("unselected").exists());
        assert!(project_path(&checkout, Path::new("..")).is_err());
        assert!(snapshot(&outside, &dir).is_err());
        let link = dir.join("src/escape");
        symlink(&outside, &link).unwrap();
        assert!(snapshot(&tool, &dir).is_err());
        fs::remove_file(&link).unwrap();
        fs::hard_link(&outside, &link).unwrap();
        assert!(snapshot(&tool, &dir).is_err());
        fs::remove_file(&link).unwrap();
        File::create_new(&link)
            .unwrap()
            .set_len(MAX_BYTES + 1)
            .unwrap();
        assert!(snapshot(&tool, &dir).is_err());
    }
}
