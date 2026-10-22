#!/bin/sh
# Install the AlibiTrace artifacts and profile into an existing UAC checkout.
# UAC itself is not modified: artifacts go to artifacts/alibitrace/ and the
# profile to profiles/alibitrace.yaml, like KAPE targets dropped into Targets/.
#
# usage: ./install.sh /path/to/uac
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: $0 /path/to/uac" >&2
  exit 1
fi

uac_dir=$1
if [ ! -f "$uac_dir/uac" ] || [ ! -d "$uac_dir/artifacts" ] || [ ! -d "$uac_dir/profiles" ]; then
  echo "error: $uac_dir does not look like a UAC checkout (expected uac, artifacts/, profiles/)" >&2
  exit 1
fi

here=$(cd "$(dirname "$0")" && pwd)

rm -rf "$uac_dir/artifacts/alibitrace"
cp -R "$here/artifacts/alibitrace" "$uac_dir/artifacts/alibitrace"
cp "$here/profiles/alibitrace.yaml" "$uac_dir/profiles/alibitrace.yaml"

echo "Installed AlibiTrace artifacts into $uac_dir"
echo "Collect (live system, as root):  cd \"$uac_dir\" && sudo ./uac -p alibitrace /path/to/output"
echo "Validate / offline image options: see ./uac --help (artifact/profile validation, mount point)"
