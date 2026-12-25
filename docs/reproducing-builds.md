# Reproducing a build

From the first release after v0.8.1, building warden twice from the same commit
with the same tools is meant to give the same bits. The
[repeatable build](../.github/workflows/repeatable-build.yml) workflow checks this
every night, and after a change to the build's configuration or dependencies
merges to `main`: it builds each output twice, on separate runners, from checkouts
at different paths. A pull request does not run it, so a bad change is found on
`main`, not before the merge.

v0.8.1 and earlier do not reproduce: their files carry build times, and their
archives did not exist.

## What must match

| Input | Archives (CLI, server, demo) | Image |
|---|---|---|
| Source | The tag's commit | The tag's commit |
| Rust | `rust-toolchain.toml`, an exact version | The Dockerfile's base image, by digest |
| Dependencies | `Cargo.lock` | `Cargo.lock` |
| C compiler, linker | Linux uses the Dockerfile's builder by digest. macOS uses Xcode. | The Dockerfile's base image, by digest |
| Base image | Linux uses the builder plus pinned musl packages | The Dockerfile's two digests |
| Time | The commit's, set by the script | `SOURCE_DATE_EPOCH`, the commit's |
| BuildKit | None | The version in `release.yml` |
| Paths | Need not match | Need not match |
| User name, home directory | Need not match, measured on Linux only | Not measured; the build runs in a container |
| CPU count | Need not match, measured with 2 and 3 | Not measured |

## Reproduce the image

This needs only Docker with Buildx. Create a builder with the BuildKit that
`release.yml` names:

Set `version` to the release to reproduce; releases up to 0.22.0 need
`publisher=pecheriere`.

```sh
version=0.32.1
publisher=caldrin-dev
git clone --branch "v$version" --depth 1 https://github.com/caldrin-dev/warden
cd warden
buildkit=$(sed -n 's/.*driver-opts: image=//p' .github/workflows/release.yml | head -n 1)
docker buildx create --name warden-repro --driver docker-container --driver-opt "image=$buildkit"
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) docker buildx build --builder warden-repro \
  --no-cache --platform linux/arm64 --provenance=false --sbom=false \
  --output type=oci,dest=image.tar,rewrite-timestamp=true .
```

Use `linux/amd64` on an amd64 machine. Then compare the digest of the image's
manifest with the published one for that platform:

```sh
mkdir image && tar -xf image.tar -C image
jq -r '.manifests[0].digest' image/index.json
docker buildx imagetools inspect "ghcr.io/$publisher/warden:$version" --raw \
  | jq -r '.manifests[] | select(.platform.architecture == "arm64") | .digest'
```

Compare per platform, not the digest of the tag. The published index also holds
each platform's provenance, which records when and where it was built, so the
index's own digest never repeats. The digest of the tag is the one the signed
manifest and the attestation name; the index links it to the platform digest you
checked here.

## Reproduce an archive

```sh
git clone --branch "v$version" --depth 1 https://github.com/caldrin-dev/warden
cd warden
scripts/package-binary.sh cli x86_64-unknown-linux-musl linux-amd64 dist
shasum -a 256 dist/*.tar.gz
```

Compare the result with the hash in the release's `warden-<version>-SHA256SUMS`,
if it has one, or with the archive you downloaded. Use Docker on a machine of
the target architecture for Linux. For ARM64 use `aarch64-unknown-linux-musl`
and `linux-arm64`. Replace `cli` with `server` or `demo` for those archives.
The script uses the Rust builder pinned in the Dockerfile and installs exact
versions of Debian's musl packages. On macOS use Python 3, install the Rust
toolchain with `rustup toolchain install` and use `aarch64-apple-darwin`
and `macos-arm64` for the CLI or demo. For older tags use the instructions
in that tag's checkout.

The packaging script uses `/tmp/warden-package-build` to give
native dependencies the same build paths across checkouts.
`.github/workflows/build-archives.yml` has the runner and targets of each
platform.

## Reproduce a package

The `.deb` and `.rpm` hold the CLI archive's binary, so verify or reproduce that first.
The commit's time goes in the packages, and `scripts/package-linux.sh` downloads nfpm at
a version and checksum it pins. It needs `dpkg-deb`, `rpm`, `rpm2cpio` and `cpio`.

```sh
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) \
  scripts/package-linux.sh linux-amd64 "warden-$version-linux-amd64.tar.gz" dist
```

The same archive gave identical packages on arm64 from two paths and under two host
names, and the [repeatable build](../.github/workflows/repeatable-build.yml) compares them
on GitHub's runners. `Installed-Size` and the file list come from the archive, and the RPM's
build host is pinned in `packaging/nfpm.yaml`.

## Limits

These are known limits, not gaps in the check.

- **Linux builds need the pinned packages to remain available.** A missing
  musl version stops the build. Ubuntu runner updates used to change the GCC
  version embedded in a binary even when the machine code matched.
- **macOS archives use the runner's Xcode.** A later rebuild can differ when
  Xcode changes. GitHub retains the runner details only for the life of the log.
- **A build on another machine type or a different OS can differ**, for the same
  reason. To compare, use the runner image the release used.

## What was measured

Measured on the source of version 0.8.1 plus these changes, for `linux/arm64` and
macOS arm64, on one machine, with Rust 1.99.1 and BuildKit v0.34.1. Each pair was
built without a cache in two different directories. The CLI pairs also used
different CPU counts. The Linux CLI pair also differed in user name and home
directory, each in a new Ubuntu 24.04 container, and the second image build's
source files had new times.

| Output | Before these changes | After |
|---|---|---|
| CLI binary, Linux arm64 | Differs: 415 registry paths hold the user's home | Identical |
| CLI archive, Linux arm64 | Differs: owner, times, and the binary | Identical |
| CLI binary, macOS arm64 | Identical with the same home directory; holds it in 412 paths | Identical, with no such paths |
| Image, `linux/arm64` | Differs: only the times in the config and on two layers' files. `warden-server` was already identical | Identical, in every blob |

The workflow's runs are the evidence for `linux/amd64` and for GitHub's runners.
Each pair of builds runs on two runner instances of the same runner image; GitHub
does not show whether those are on different hardware. A build on a developer's
machine was not compared with one on a runner, and a release's published digest has
not yet been compared with a rebuild, because no release has been built this way
yet.
