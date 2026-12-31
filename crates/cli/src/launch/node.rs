//! Two enrolled Node entry points. Keep the socket owner in the supervised
//! process by running the CLI entry module directly instead of npm's shim.
use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
};

const CF: &str = "node_modules/cf/bin/cf";
const WRANGLER: &str = "node_modules/wrangler/wrangler-dist/cli.js";

mod project;
pub(super) use project::{project_path, snapshot};

/// Wrangler and esbuild enumerate the directory containing the entry module.
/// Only give them a private snapshot of the one enrolled input.
pub(super) fn stage(
    client: &Path,
    input: &Path,
    args: &mut [String],
) -> Result<Option<(tempfile::TempDir, PathBuf)>> {
    use rustix::fs::{Mode, OFlags, getpath, open};
    use std::{fs::File, io::Read as _};
    if !client.canonicalize()?.ends_with(WRANGLER) {
        return Ok(None);
    }
    // Pages writes .wrangler/cache even when listing projects without an input.
    let dir = tempfile::Builder::new()
        .prefix("warden-build-")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in("/private/tmp")?;
    if input == Path::new("/dev/null") {
        let path = dir.path().to_owned();
        return Ok(Some((dir, path)));
    }
    let file = File::from(open(
        input,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    ensure!(
        file.metadata()?.is_file()
            && getpath(&file)?.as_bytes() == input.as_os_str().as_encoded_bytes(),
        "Worker input changed"
    );
    let staged = dir
        .path()
        .join(input.file_name().context("missing Worker file")?);
    let mut output = File::create_new(&staged)?;
    let limit = u64::try_from(warden_broker_proto::cloudflare::MAX_UPLOAD)?;
    let size = std::io::copy(&mut file.take(limit + 1), &mut output)?;
    ensure!(size <= limit, "Worker input exceeds the launch body limit");
    let mut found = false;
    for arg in args {
        let path = Path::new(arg);
        if path == input || (!path.is_absolute() && std::env::current_dir()?.join(path) == input) {
            staged
                .to_str()
                .context("invalid Worker filename")?
                .clone_into(arg);
            found = true;
        }
    }
    ensure!(found, "pass the --input file as a Wrangler argument");
    Ok(Some((dir, staged)))
}

pub(super) fn build_directory(entry: &Path, cmd: &mut Command, profile: &mut String) -> Result<()> {
    // These SDKs use the explicit local API base URL. Wrangler also applies
    // proxy variables to unrelated traffic such as checking for updates.
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        cmd.env_remove(key);
    }
    if !entry.ends_with(WRANGLER) {
        return Ok(());
    }
    let path =
        PathBuf::from(std::env::var_os("WARDEN_LAUNCH_INPUT").context("missing Worker input")?);
    let dir = if path.is_dir() {
        &path
    } else {
        path.parent().context("missing Worker build directory")?
    };
    ensure!(
        dir.parent() == Some(Path::new("/private/tmp"))
            && dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("warden-build-"))
            && path.canonicalize()? == path,
        "invalid Worker build directory"
    );
    param(cmd, "STAGING", dir);
    cmd.current_dir(dir).env("TMPDIR", dir).env("HOME", dir);
    profile.push_str("\n(allow file-read* file-write* (subpath (param \"STAGING\")))\n");
    Ok(())
}

fn param(cmd: &mut Command, key: &str, path: &Path) {
    let mut value = OsString::from(format!("{key}="));
    value.push(path);
    cmd.arg("-D").arg(value);
}

pub(super) fn runtime(
    entry: &Path,
    cmd: &mut Command,
    profile: &mut String,
) -> Result<Option<PathBuf>> {
    let Some(suffix) = [CF, WRANGLER]
        .into_iter()
        .find(|suffix| entry.ends_with(suffix))
    else {
        return Ok(None);
    };
    let root = entry
        .ancestors()
        .nth(Path::new(suffix).components().count())
        .context("missing Cloudflare runtime directory")?;
    ensure!(
        root.parent().is_some(),
        "expected a dedicated Cloudflare runtime"
    );
    let node = root.join("bin/node").canonicalize()?;
    ensure!(node.is_file(), "missing Cloudflare Node executable");
    let modules = root.join("node_modules");
    param(cmd, "MODULES", &modules);
    profile.push_str(
        r#"
(allow file-read* file-map-executable (subpath (param "MODULES")))
(allow file-write* (literal "/dev/null"))
"#,
    );
    // Node resolves the entry path one component at a time. It needs stat,
    // never a directory listing or file contents, above node_modules.
    for (n, parent) in root.ancestors().enumerate() {
        use std::fmt::Write as _;
        let key = format!("PARENT{n}");
        param(cmd, &key, parent);
        writeln!(
            profile,
            r#"(allow file-read-metadata (literal (param "{key}")))"#
        )?;
    }
    if suffix == WRANGLER {
        let platform = if cfg!(target_arch = "aarch64") {
            "darwin-arm64"
        } else {
            "darwin-x64"
        };
        let helper = modules.join("@esbuild").join(platform).join("bin/esbuild");
        ensure!(
            helper.is_file() && helper.canonicalize()? == helper,
            "expected the bundled esbuild executable"
        );
        param(cmd, "ESBUILD", &helper);
        profile.push_str(
            r#"
; Node resolves the staged project root one ancestor at a time.
(allow file-read-metadata (literal "/private") (literal "/private/tmp"))
(allow process-fork)
(allow process-exec (literal (param "ESBUILD")))
"#,
        );
    }
    Ok(Some(node))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn wrangler_cache_is_private_and_only_the_selected_file_is_staged() {
        let checkout = tempfile::tempdir().unwrap();
        let root = checkout.path().canonicalize().unwrap();
        let client = root.join(WRANGLER);
        fs::create_dir_all(client.parent().unwrap()).unwrap();
        fs::write(&client, "").unwrap();
        let input = root.join("worker.js");
        fs::write(&input, "worker").unwrap();
        let link = root.join("link.js");
        symlink(&input, &link).unwrap();
        let (cache, path) = stage(&client, Path::new("/dev/null"), &mut [])
            .unwrap()
            .unwrap();
        assert!(path.is_dir() && !path.starts_with(&root));
        fs::create_dir(path.join(".wrangler")).unwrap();
        drop(cache);
        assert!(!path.exists());
        let mut args = [input.to_str().unwrap().to_owned()];
        let (work, snapshot) = stage(&client, &input, &mut args).unwrap().unwrap();
        fs::write(&input, "changed").unwrap();
        assert_eq!(Path::new(&args[0]), snapshot);
        assert_eq!(fs::read_to_string(snapshot).unwrap(), "worker");
        assert_eq!(fs::read_dir(work.path()).unwrap().count(), 1);
        assert!(stage(&client, &link, &mut [link.to_str().unwrap().to_owned()]).is_err());
    }
}
