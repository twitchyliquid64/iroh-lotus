#!/bin/sh
# Installs the iroh-lotus clients from a GitHub release:
#
#   lotusfs           the filer client (ls, cat, put, mount, ...)
#   lotus-git         the git client (id, enroll, ticket, create, ls)
#   git-remote-lotus  the git remote helper for lotus:// URLs
#
# Usage:
#
#   curl -fsSL https://github.com/twitchyliquid64/iroh-lotus/releases/latest/download/install.sh | sh
#   curl -fsSL .../install.sh | sh -s -- --dir ~/.local/bin --version v0.4.2
#
# Options (or the environment variable in brackets):
#
#   --dir DIR       where to install (LOTUS_INSTALL_DIR, default ~/.local/bin)
#   --version TAG   the release to install (LOTUS_VERSION, default the release
#                   that this script is attached to, else the latest)
#
# It runs on Linux (x86_64, aarch64) and on Macs with Apple Silicon. If DIR is
# not writable (for example /usr/local/bin), it installs with sudo.

set -eu

REPO="twitchyliquid64/iroh-lotus"
# The release workflow sets this in the copy that it attaches to a release.
# Keep it on one line: the workflow matches the whole line.
RELEASE_TAG=""
BINARIES="lotusfs lotus-git git-remote-lotus"

say() {
    printf '%s\n' "$*" >&2
}

fail() {
    say "install.sh: $*"
    exit 1
}

need() {
    command -v "$1" >/dev/null 2>&1 || fail "this script needs '$1'"
}

# fetch URL FILE writes the body of URL to FILE.
fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q --https-only -O "$2" "$1"
    else
        fail "this script needs curl or wget"
    fi
}

# latest_tag prints the tag of the latest release. It follows the redirect of
# /releases/latest instead of the API, which limits unauthenticated calls.
latest_tag() {
    url="https://github.com/$REPO/releases/latest"
    if command -v curl >/dev/null 2>&1; then
        final=$(curl -fsSLI --proto '=https' -o /dev/null -w '%{url_effective}' "$url")
    else
        final=$(wget -q --https-only --max-redirect=5 -S --spider "$url" 2>&1 |
            sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r')
    fi
    tag=${final##*/}
    case "$tag" in
        v*) printf '%s\n' "$tag" ;;
        *) fail "could not find the latest release of $REPO" ;;
    esac
}

# platform prints the platform part of the archive name for this machine.
platform() {
    os=$(uname -s)
    arch=$(uname -m)
    case "$os/$arch" in
        Linux/x86_64 | Linux/amd64) echo linux-amd64 ;;
        Linux/aarch64 | Linux/arm64) echo linux-arm64 ;;
        Darwin/arm64) echo darwin-arm64 ;;
        Darwin/x86_64)
            # A shell under Rosetta reports x86_64 on an Apple Silicon Mac.
            if [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = 1 ]; then
                echo darwin-arm64
            else
                fail "Intel Macs are not supported; only Apple Silicon"
            fi
            ;;
        *) fail "no release is built for $os $arch" ;;
    esac
}

# sha256 prints the SHA-256 digest of FILE.
sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d ' ' -f 1
    else
        fail "this script needs sha256sum or shasum to verify the download"
    fi
}

main() {
    [ -n "${HOME:-}" ] || [ -n "${LOTUS_INSTALL_DIR:-}" ] ||
        fail "HOME is not set; pass --dir"
    dir=${LOTUS_INSTALL_DIR:-${HOME:-}/.local/bin}
    tag=${LOTUS_VERSION:-$RELEASE_TAG}
    while [ $# -gt 0 ]; do
        case "$1" in
            --dir) [ $# -ge 2 ] || fail "--dir needs a value"; dir=$2; shift 2 ;;
            --dir=*) dir=${1#--dir=}; shift ;;
            --version) [ $# -ge 2 ] || fail "--version needs a value"; tag=$2; shift 2 ;;
            --version=*) tag=${1#--version=}; shift ;;
            -h | --help) say "usage: install.sh [--dir DIR] [--version TAG]"; exit 0 ;;
            *) fail "unknown option: $1" ;;
        esac
    done

    need uname
    need tar
    plat=$(platform)
    [ -n "$tag" ] || tag=$(latest_tag)
    case "$tag" in v*) ;; *) tag="v$tag" ;; esac

    name="iroh-lotus-$tag-$plat"
    base="https://github.com/$REPO/releases/download/$tag"

    tmp=$(mktemp -d 2>/dev/null || mktemp -d -t iroh-lotus)
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 130' INT TERM

    say "Downloading $name"
    fetch "$base/$name.tar.gz" "$tmp/$name.tar.gz" ||
        fail "release $tag has no archive for $plat"
    fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" ||
        fail "release $tag has no SHA256SUMS"

    expected=$(awk -v f="$name.tar.gz" '$2 == f || $2 == "*"f { print $1 }' "$tmp/SHA256SUMS")
    [ -n "$expected" ] || fail "SHA256SUMS of $tag does not list $name.tar.gz"
    actual=$(sha256 "$tmp/$name.tar.gz")
    [ "$expected" = "$actual" ] || fail "checksum mismatch for $name.tar.gz"

    tar -xzf "$tmp/$name.tar.gz" -C "$tmp"

    sudo=""
    if ! mkdir -p "$dir" 2>/dev/null || [ ! -w "$dir" ]; then
        need sudo
        say "$dir is not writable; using sudo"
        sudo="sudo"
        $sudo mkdir -p "$dir"
    fi
    for bin in $BINARIES; do
        [ -f "$tmp/$name/$bin" ] || fail "$name.tar.gz has no $bin"
        $sudo install -m 0755 "$tmp/$name/$bin" "$dir/$bin"
        say "Installed $dir/$bin"
    done

    report "$dir" "$plat"
}

# report tells the user what to check and do next.
report() {
    case ":$PATH:" in
        *":$1:"*) ;;
        *)
            say ""
            say "Warning: $1 is not on your PATH. git finds git-remote-lotus only on the PATH."
            say "Add this line to your shell profile (~/.zshrc, ~/.bashrc, ...):"
            say "  export PATH=\"$1:\$PATH\""
            ;;
    esac
    command -v git >/dev/null 2>&1 ||
        say "Warning: git is not installed. lotus-git and git-remote-lotus need it."
    case "$2" in
        linux-*)
            command -v fusermount3 >/dev/null 2>&1 ||
                say "Note: 'lotusfs mount' needs fusermount3 (the fuse3 package). Other commands work without it."
            ;;
        darwin-*)
            say "Note: 'lotusfs mount' is Linux only. Other lotusfs commands work on macOS."
            ;;
    esac

    say ""
    say "Next steps:"
    say "  lotusfs id                  # the device id of this machine, for allowed_clients"
    say "  lotus-git id                # the device id of the git client"
    say "  lotusfs enroll VOLUME       # with a local lotusd: list this device yourself"
    say "  lotus-git enroll REPO"
    say "  git clone lotus://REPO      # or lotus::lotusgit1... with a ticket"
}

# All of the script is in functions, so a partial download through a pipe
# runs nothing.
main "$@"
