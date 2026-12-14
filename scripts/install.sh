#!/bin/sh
# Copyright (c) 2026 CrowdStrike, Inc.
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

# Installs the falcon CLI on Linux or macOS from a GitHub release:
#
#   curl -fsSL https://raw.githubusercontent.com/CrowdStrike/falcon-cli/main/scripts/install.sh | sh
#
# Pass options after "sh -s --", for example "| sh -s -- --version v1.2.3".
# The script downloads the release's tar.gz for this platform, checks its
# SHA-256 against the release's checksums.txt, and installs the falcon binary
# from it. On Windows, use install.ps1.

set -eu

BINARY=falcon
INSTALL_DIR="${FALCON_INSTALL_DIR:-/usr/local/bin}"
VERSION="${FALCON_INSTALL_VERSION:-}"
BASE_URL="${FALCON_INSTALL_BASE_URL:-https://github.com/CrowdStrike/falcon-cli/releases}"
USE_SUDO=true
SUDO=
TMP_DIR=

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Installs the falcon CLI from a GitHub release after checking the download
against the release's checksums.txt.

Options:
  -v, --version VERSION   Release to install, e.g. v1.2.3 (default: latest)
  -d, --install-dir DIR   Directory to install falcon into (default: /usr/local/bin)
      --no-sudo           Never use sudo, even if DIR is not writable
  -h, --help              Show this help

Environment:
  FALCON_INSTALL_VERSION   Same as --version
  FALCON_INSTALL_DIR       Same as --install-dir
  FALCON_INSTALL_BASE_URL  Releases URL to download from
                           (default: https://github.com/CrowdStrike/falcon-cli/releases)
EOF
}

die() {
  printf 'install.sh: %s\n' "$*" >&2
  exit 1
}

warn() {
  printf 'install.sh: warning: %s\n' "$*" >&2
}

has() {
  command -v "$1" >/dev/null 2>&1
}

cleanup() {
  if [ -n "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}

parse_args() {
  while [ $# -gt 0 ]; do
    case $1 in
      -v | --version)
        [ $# -ge 2 ] || die "$1 needs a value"
        VERSION=$2
        shift
        ;;
      --version=*) VERSION=${1#*=} ;;
      -d | --install-dir)
        [ $# -ge 2 ] || die "$1 needs a value"
        INSTALL_DIR=$2
        shift
        ;;
      --install-dir=*) INSTALL_DIR=${1#*=} ;;
      --no-sudo) USE_SUDO=false ;;
      -h | --help)
        usage
        exit 0
        ;;
      *)
        usage >&2
        die "unknown option: $1"
        ;;
    esac
    shift
  done

  if [ -n "$VERSION" ]; then
    case $VERSION in
      v*) ;;
      *) VERSION="v$VERSION" ;;
    esac
    printf '%s\n' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' ||
      die "version must look like v1.2.3, got $VERSION"
  fi
  [ -n "$INSTALL_DIR" ] || die "the install directory is empty"
  BASE_URL=${BASE_URL%/}
}

check_tools() {
  has curl || has wget || die "curl or wget is required"
  has tar || die "tar is required"
  has sha256sum || has shasum || has openssl ||
    die "sha256sum, shasum or openssl is required to check the download"
}

# detect_platform sets PLATFORM to the <os>-<arch> part of the archive name.
detect_platform() {
  os=$(uname -s)
  arch=$(uname -m)

  case $os in
    Linux) os=linux ;;
    Darwin) os=macos ;;
    MINGW* | MSYS* | CYGWIN*) die "on Windows, use install.ps1 or the MSI" ;;
    *) die "no prebuilt falcon for $os; see https://github.com/CrowdStrike/falcon-cli#building-from-source" ;;
  esac

  case $arch in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=arm64 ;;
    s390x | ppc64le) ;;
    *) die "no prebuilt falcon for $os on $arch; see https://github.com/CrowdStrike/falcon-cli#building-from-source" ;;
  esac

  if [ "$os" = macos ]; then
    # A shell running under Rosetta reports x86_64 on Apple silicon.
    if [ "$arch" = x86_64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
      arch=arm64
    fi
    case $arch in
      x86_64 | arm64) ;;
      *) die "no prebuilt falcon for macOS on $arch" ;;
    esac
  fi

  PLATFORM="$os-$arch"
}

download() {
  if has curl; then
    curl -fsSL --retry 3 -o "$2" "$1"
  else
    wget -q -O "$2" "$1"
  fi
}

sha256() {
  if has sha256sum; then
    sha256sum "$1" | awk '{print $1}'
  elif has shasum; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  fi
}

# resolve_release downloads checksums.txt and sets ARCHIVE, EXPECTED_SUM and
# VERSION. Without --version it reads the latest release's checksums.txt and
# takes the version from the archive name, so the archive download below comes
# from the same release even if a newer one is published in between.
resolve_release() {
  if [ -n "$VERSION" ]; then
    release_url="$BASE_URL/download/$VERSION"
  else
    release_url="$BASE_URL/latest/download"
  fi

  sums="$TMP_DIR/checksums.txt"
  download "$release_url/checksums.txt" "$sums" ||
    die "could not download $release_url/checksums.txt"

  suffix="-$PLATFORM.tar.gz"
  if [ -n "$VERSION" ]; then
    entries=$(awk -v name="falcon-cli-${VERSION#v}$suffix" '$2 == name' "$sums")
  else
    entries=$(awk -v suffix="$suffix" \
      '$2 ~ /^falcon-cli-[0-9]+\.[0-9]+\.[0-9]+-/ && substr($2, length($2) - length(suffix) + 1) == suffix' "$sums")
  fi

  [ -n "$entries" ] || die "$release_url/checksums.txt has no falcon-cli archive for $PLATFORM"
  [ "$(printf '%s\n' "$entries" | wc -l | tr -d ' ')" = 1 ] ||
    die "$release_url/checksums.txt has more than one falcon-cli archive for $PLATFORM"

  EXPECTED_SUM=$(printf '%s\n' "$entries" | awk '{print tolower($1)}')
  ARCHIVE=$(printf '%s\n' "$entries" | awk '{print $2}')
  version=${ARCHIVE#falcon-cli-}
  VERSION="v${version%"$suffix"}"
}

# choose_sudo creates INSTALL_DIR and sets SUDO when writing to it needs root.
choose_sudo() {
  if [ "$(id -u)" -eq 0 ] || { mkdir -p "$INSTALL_DIR" 2>/dev/null && [ -w "$INSTALL_DIR" ]; }; then
    return
  fi
  [ "$USE_SUDO" = true ] ||
    die "$INSTALL_DIR is not writable; choose another directory with --install-dir"
  has sudo ||
    die "$INSTALL_DIR is not writable and sudo is not installed; choose another directory with --install-dir"
  echo "Installing into $INSTALL_DIR needs root, so this uses sudo."
  SUDO=sudo
  $SUDO mkdir -p "$INSTALL_DIR"
}

installed_version() {
  if [ -x "$INSTALL_DIR/$BINARY" ]; then
    "$INSTALL_DIR/$BINARY" version 2>/dev/null || true
  fi
}

install_binary() {
  archive="$TMP_DIR/$ARCHIVE"
  url="$BASE_URL/download/$VERSION/$ARCHIVE"
  echo "Downloading $url"
  download "$url" "$archive" || die "could not download $url"

  actual_sum=$(sha256 "$archive")
  [ "$actual_sum" = "$EXPECTED_SUM" ] ||
    die "checksum mismatch for $ARCHIVE: checksums.txt has $EXPECTED_SUM, the download is $actual_sum"
  echo "Checksum matches checksums.txt."

  tar -xzf "$archive" -C "$TMP_DIR" "$BINARY" || die "could not extract $BINARY from $ARCHIVE"
  [ -f "$TMP_DIR/$BINARY" ] || die "$ARCHIVE has no $BINARY binary"

  $SUDO install -m 0755 "$TMP_DIR/$BINARY" "$INSTALL_DIR/$BINARY"
}

check_path() {
  found=$(command -v "$BINARY" 2>/dev/null || true)
  if [ -z "$found" ]; then
    warn "$INSTALL_DIR is not on your PATH; add it, or run $INSTALL_DIR/$BINARY"
  elif [ "$found" != "$INSTALL_DIR/$BINARY" ]; then
    warn "$BINARY on your PATH is $found, which comes before $INSTALL_DIR/$BINARY"
  fi
}

main() {
  parse_args "$@"
  check_tools
  detect_platform

  trap cleanup EXIT
  trap 'exit 1' HUP INT TERM
  TMP_DIR=$(mktemp -d)

  resolve_release

  choose_sudo
  INSTALL_DIR=$(cd "$INSTALL_DIR" && pwd)

  if [ "$(installed_version)" = "${VERSION#v}" ]; then
    echo "falcon ${VERSION#v} is already installed in $INSTALL_DIR."
  else
    install_binary
    got=$(installed_version)
    [ "$got" = "${VERSION#v}" ] ||
      die "$INSTALL_DIR/$BINARY reports version '$got', expected ${VERSION#v}"
    echo "Installed falcon ${VERSION#v} to $INSTALL_DIR/$BINARY."
  fi

  check_path
}

main "$@"
