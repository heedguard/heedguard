#!/bin/sh
# Captures each server of the corpus from its image, pinned by digest:
# /etc/os-release and its package database, as HeedGuard's own reads
# (internal/remote's catalogue) would return them over SSH.
#
#   testdata/corpus/servers/capture.sh
#
# Needs docker. Each folder's "image" file names the image; the platform is
# always linux/amd64.
set -eu
cd "$(dirname "$0")"
rpmqf='%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'
for dir in */; do
	dir=${dir%/}
	[ -f "$dir/image" ] || continue
	image=$(cat "$dir/image")
	run() { docker run --rm --platform linux/amd64 --network none --entrypoint /bin/sh "$image" -c "$1"; }
	run 'cat /etc/os-release' >"$dir/os-release"
	rm -f "$dir/dpkg" "$dir/rpm" "$dir/apk"
	if run '[ -f /var/lib/dpkg/status ]'; then
		run 'cat /var/lib/dpkg/status' >"$dir/dpkg"
	elif run '[ -f /lib/apk/db/installed ]'; then
		run 'cat /lib/apk/db/installed' >"$dir/apk"
	else
		run "rpm -qa --qf '$rpmqf'" | LC_ALL=C sort >"$dir/rpm"
	fi
	echo "$dir: $(ls "$dir" | tr '\n' ' ')"
done
