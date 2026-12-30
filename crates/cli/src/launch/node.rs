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
(allow process-fork)
(allow process-exec (literal (param "ESBUILD")))
"#,
        );
    }
    Ok(Some(node))
}
