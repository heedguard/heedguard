#!/usr/bin/env bash
# Puts the Hugo that builds the website in a folder, for the CI: a fixed
# version, checked against the digest written here. On your own computer,
# install it as you prefer.
# Usage: tools/install-hugo.sh DIR
set -euo pipefail

version=0.173.1  # and its digests, below, from the release's checksums file
[[ $# -eq 1 && -n "$1" && "$1" != -* ]] || { echo "usage: tools/install-hugo.sh DIR" >&2; exit 2; }

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    file="hugo_${version}_linux-amd64.tar.gz"
    digest=0cc7262712d5e0da6a391c2d50d5aad54c49a7a42cb5e26c34a0ff7621eb3ab7 ;;
  Darwin-*)
    file="hugo_${version}_darwin-universal.pkg"
    digest=4b39047f7e357573c1737ad5a797af8fe0195cb81050de0d1053e668f86a99e5 ;;
  *) echo "no Hugo for $(uname -sm) here" >&2; exit 1 ;;
esac

mkdir -p "$1"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl --fail --silent --show-error --location --proto '=https' --retry 3 -o "$tmp/$file" \
  "https://github.com/gohugoio/hugo/releases/download/v$version/$file"
echo "$digest  $tmp/$file" | shasum -a 256 -c - >/dev/null || { echo "$file: wrong digest" >&2; exit 1; }
if [[ "$file" == *.pkg ]]; then
  pkgutil --expand-full "$tmp/$file" "$tmp/pkg"
  cp "$(find "$tmp/pkg" -type f -name hugo)" "$1/hugo"
else
  tar -xzf "$tmp/$file" -C "$1" hugo
fi
"$1/hugo" version
