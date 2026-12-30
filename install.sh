#!/bin/sh
# Installs isitdns, a single file:
#
#   curl -fsSL https://raw.githubusercontent.com/bartlomiejBabij-dev/isitdns/main/install.sh | sh
#
# It goes to /usr/local/bin if you may write there, and to ~/.local/bin if not.
# Settings go in front of sh: … | BIN_DIR=~/bin VERSION=v0.1.0 sh
set -eu

fail() {
	echo "isitdns: $*" >&2
	exit 1
}

# Everything is in a function, so that half a download does nothing.
main() {
	repo=https://github.com/bartlomiejBabij-dev/isitdns
	other="see $repo#install for other ways"

	exe=
	case $(uname -s) in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	MINGW* | MSYS* | CYGWIN*) os=windows exe=.exe ;;
	*) fail "there is no ready-made program for $(uname -s), $other" ;;
	esac
	case $(uname -m) in
	x86_64 | amd64) arch=amd64 ;;
	arm64 | aarch64) arch=arm64 ;;
	armv6* | armv7* | armv8*) arch=arm ;;
	*) fail "there is no ready-made program for $(uname -m), $other" ;;
	esac
	file=isitdns-$os-$arch$exe

	case ${VERSION:-latest} in
	latest) url=$repo/releases/latest/download ;;
	*) url=$repo/releases/download/$VERSION ;;
	esac
	url=${MIRROR:-$url}

	tmp=$(mktemp -d)
	trap 'rm -f "$tmp/$file" "$tmp/checksums.txt"; rmdir "$tmp"' EXIT
	trap 'exit 1' HUP INT TERM

	echo "Downloading $file"
	download "$url/$file" "$tmp/$file"
	download "$url/checksums.txt" "$tmp/checksums.txt"

	want=$(awk -v file="$file" '$2 == file { print $1 }' "$tmp/checksums.txt")
	have=$(checksum "$tmp/$file")
	if [ -z "$want" ] || [ "$want" != "$have" ]; then
		fail "the download is damaged, its checksum is wrong"
	fi

	dir=${BIN_DIR:-}
	if [ -z "$dir" ] && [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
		dir=/usr/local/bin
	fi
	dir=${dir:-$HOME/.local/bin}
	mkdir -p "$dir"
	chmod 755 "$tmp/$file"
	mv -f "$tmp/$file" "$dir/isitdns$exe"

	version=$("$dir/isitdns$exe" --version) || fail "$dir/isitdns$exe does not run on this machine, $other"
	echo "Installed $version as $dir/isitdns$exe"
	case ":$PATH:" in
	*":$dir:"*) echo "Try it: isitdns github.com" ;;
	*)
		echo "Your shell does not look there yet. Add this line to ~/.profile or ~/.zshrc and open a new terminal:"
		echo "  export PATH=\"$dir:\$PATH\""
		;;
	esac
}

download() {
	if command -v curl >/dev/null; then
		curl -fsSL --retry 2 -o "$2" "$1" || fail "cannot download $1"
	elif command -v wget >/dev/null; then
		wget -q -O "$2" "$1" || fail "cannot download $1"
	else
		fail "this needs curl or wget"
	fi
}

checksum() {
	if command -v sha256sum >/dev/null; then
		sha256sum "$1"
	else
		shasum -a 256 "$1"
	fi | cut -d ' ' -f 1
}

main
