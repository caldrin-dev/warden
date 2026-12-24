#!/usr/bin/env bash
# Builds one binary for one target and packs it for a release, so CI and the
# release workflow build the same way. The build is repeatable: see
# docs/reproducing-builds.md, which also lists what must match.
#
# Usage: scripts/package-binary.sh <product> <rust-target> <platform> <out-dir>
#   e.g. scripts/package-binary.sh cli x86_64-unknown-linux-musl linux-amd64 dist
#
# Products and what they write in <out-dir>:
#   cli   warden-<version>-<platform>.tar.gz, the `warden` command, and in
#         claude-plugin/ the Claude Code plugin's marketplace, which the Homebrew
#         formula installs
#   demo  warden-demo-<version>-<platform>.tar.gz, the local demo, which is not
#         secure for real use and says so in its name, its files and its output
#   server  warden-server-<version>-<platform>.tar.gz, Linux only
#
# Run it on a machine of the target's architecture: it runs the binary it built.
# A Linux binary must be fully static, so it does not depend on the
# distribution's libc; a dynamic one fails the build here rather than on a user's
# machine.
#
# Files in the archive carry the time of SOURCE_DATE_EPOCH, or of the checked-out
# commit when that is not set.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ "$#" -ne 4 ] && ! [[ $# == 5 && $5 == --inside-builder ]]; then
  echo "usage: $0 <cli|demo|server> <rust-target> <platform> <out-dir>" >&2
  exit 2
fi
product=$1
target=$2
platform=$3
out_dir=$4

# The demo's archive name and notice file label it for someone who only sees
# the download.
extra_file=
plugin_files=()
case "$product" in
  cli)
    build_args=(-p warden-broker-cli)
    bin=warden
    prefix=warden
    # Named one by one, so that nothing else in a checkout can ship. A file added to
    # the plugin is added here and in .github/scripts/collect_archives.py, whose tests
    # refuse a tracked file that is missing.
    plugin_files=(
      .claude-plugin/marketplace.json
      plugins/warden/.claude-plugin/plugin.json
      plugins/warden/README.md
      plugins/warden/hooks/hooks.json
    )
    ;;
  demo)
    build_args=(-p warden-demo)
    bin=warden-demo
    prefix=warden-demo
    extra_file=crates/demo/NOT-FOR-REAL-USE.txt
    ;;
  server)
    case "$target" in
      *-linux-*) ;;
      *)
        echo "error: the server is released for Linux only, not $target" >&2
        exit 2
        ;;
    esac
    build_args=(-p warden-broker)
    bin=warden-server
    prefix=warden-server
    ;;
  *)
    echo "error: unknown product: $product" >&2
    exit 2
    ;;
esac

epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}

# warden-8le: even a runner GCC patch revision changes the ELF build ID.
# Keep Linux compilation and packaging in the pinned builder. The inner
# invocation shares the same product checks and build command with macOS.
if [[ $target == *-linux-musl && $# == 4 ]]; then
  builder=$(awk '$1 == "FROM" && $3 == "AS" && $4 == "builder" { print $2 }' Dockerfile)
  if [[ ! $builder =~ ^rust:[a-z0-9.-]+@sha256:[0-9a-f]{64}$ ]]; then
    echo "Expected one digest-pinned Rust builder in Dockerfile" >&2
    exit 1
  fi
  mkdir -p "$4"
  output=$(cd "$4" && pwd -P)

  docker image inspect "$builder" > /dev/null 2>&1 || scripts/retry.sh 120 docker pull --quiet "$builder"

  # Stream the sources, keeping the different checkout paths used by the
  # repeatability check. Only the output directory is mounted from the host.
  # Only tracked inputs. macOS tar otherwise adds ._ files beside SQL migrations.
  git ls-files -z -- Cargo.toml Cargo.lock rust-toolchain.toml crates docs/agent-instructions.md \
    .claude-plugin plugins \
    scripts/package-binary.sh scripts/retry.sh scripts/rustup-retry.sh LICENSE-APACHE LICENSE-MIT NOTICE |
    COPYFILE_DISABLE=1 tar -cf - --null -T - |
    docker run --rm -i --workdir "/build$PWD" --env "SOURCE_DATE_EPOCH=$epoch" --env GITHUB_ACTIONS \
      --mount "type=bind,src=$output,dst=/out" "$builder" bash -euc '
        tar -xf -
        musl="musl=1.2.3-1 musl-dev=1.2.3-1 musl-tools=1.2.3-1"
        # Without --error-on, a failed update only warns.
        bash scripts/retry.sh 60 apt-get update -qq --error-on=any -o Acquire::http::Timeout=20
        bash scripts/retry.sh 90 apt-get install -y --no-install-recommends --download-only \
          -o Acquire::http::Timeout=20 $musl
        apt-get install -y --no-install-recommends --no-download $musl
        bash scripts/rustup-retry.sh toolchain install
        bash scripts/rustup-retry.sh target add "$2"
        exec scripts/package-binary.sh "$1" "$2" "$3" /out --inside-builder
      ' bash "$1" "$2" "$3"
  exit 0
fi

# Without this, the binary holds the absolute paths of the checkout and of cargo's
# registry, in panic messages, and so differs by directory and user name. RUSTFLAGS
# splits on spaces, so a path holding one would turn into wrong flags.
source_dir=$PWD
cargo_home=${CARGO_HOME:-$HOME/.cargo}
case "$source_dir$cargo_home" in
  *' '*)
    echo "error: this script cannot build from a path with a space: $source_dir, $cargo_home" >&2
    exit 1
    ;;
esac
#
# Use the same build paths for native dependencies across checkouts. /tmp is
# shared, so refuse a directory another user made first.
build_dir=/tmp/warden-package-build
[ -e "$build_dir" ] || mkdir -m 0700 "$build_dir"
if [ ! -O "$build_dir" ] || [ -L "$build_dir" ]; then
  echo "error: $build_dir is not this user's own directory" >&2
  exit 1
fi
RUSTFLAGS="--remap-path-prefix=$source_dir=/warden --remap-path-prefix=$cargo_home=/cargo" \
  cargo build --config "build.build-dir='$build_dir'" \
  --release --locked "${build_args[@]}" --target "$target"
binary="target/$target/release/$bin"

case "$target" in
  *-linux-*)
    # `file` and `ldd` word a static-pie binary differently across versions;
    # the ELF headers say it directly: no interpreter, no needed libraries.
    headers="$(readelf --program-headers --dynamic --wide "$binary")"
    if grep -E 'INTERP|\(NEEDED\)' <<< "$headers"; then
      echo "error: $binary is not statically linked" >&2
      exit 1
    fi
    ;;
esac

# The demo's startup banner is in its binary. Only the demo may hold it, and the
# demo must, so a mix-up in the table above cannot ship under the wrong name.
if grep -q 'WARDEN DEMO' "$binary"; then
  if [ "$product" != demo ]; then
    echo "error: $binary contains the demo" >&2
    exit 1
  fi
elif [ "$product" = demo ]; then
  echo "error: $binary does not say that it is a demo" >&2
  exit 1
fi

# Running it also proves it starts on the machine that built it. Its reported
# version names the archive, and the release workflow has already checked the
# tag against the same workspace version.
reported="$("$binary" --version)"
version="${reported#"$bin" }"
if [ -z "$version" ] || [ "$version" = "$reported" ]; then
  echo "error: unexpected version output: $reported" >&2
  exit 1
fi

name="$prefix-$version-$platform"
mkdir -p "$out_dir"

# In Python rather than with tar, whose flags for a fixed order, owner and time
# differ between GNU tar on Linux and bsdtar on macOS. The gzip header holds no
# time or file name.
python3 -I - "$out_dir/$name.tar.gz" "$name" "$epoch" "$binary" "$extra_file" \
  ${plugin_files[@]+"${plugin_files[@]}"} <<'PACK'
import gzip
import io
import os
import sys
import tarfile

archive, name, epoch, binary, extra_file, *plugin_files = sys.argv[1:]
epoch = int(epoch)


def add(tar, arcname, mode, source=None):
    info = tarfile.TarInfo(arcname)
    info.mtime = epoch
    info.mode = mode
    if source is None:
        info.type = tarfile.DIRTYPE
        tar.addfile(info)
        return
    info.size = os.path.getsize(source)
    with open(source, "rb") as data:
        tar.addfile(info, data)


buffer = io.BytesIO()
with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
    add(tar, name, 0o755)
    add(tar, f"{name}/LICENSE-APACHE", 0o644, "LICENSE-APACHE")
    add(tar, f"{name}/LICENSE-MIT", 0o644, "LICENSE-MIT")
    add(tar, f"{name}/NOTICE", 0o644, "NOTICE")
    add(tar, f"{name}/{os.path.basename(binary)}", 0o755, binary)
    if extra_file:
        add(tar, f"{name}/{os.path.basename(extra_file)}", 0o644, extra_file)
    for file in plugin_files:
        add(tar, f"{name}/claude-plugin/{file}", 0o644, file)
with open(archive, "wb") as out:
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as packed:
        packed.write(buffer.getvalue())
PACK
echo "$out_dir/$name.tar.gz"
