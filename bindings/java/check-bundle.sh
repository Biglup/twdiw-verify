#!/bin/bash

# Checks the bundle that the release profile of pom.xml makes for the Central Portal against the
# files that the release workflow built and checked before, .github/workflows/release.yml.
#
# The jar, the jar of the sources, the jar of the documentation and the POM in the bundle must be
# byte for byte the ones in the folder of checked files. Apart from them, the bundle may hold only
# their checksums and, when they are signed, their signatures and the checksums of those. With
# --signed, each of the four files must have its signature.
#
#   ./check-bundle.sh <bundle> <folder of checked files> <version> [--signed]

set -euo pipefail

if [ "$#" -lt 3 ] || [ "$#" -gt 4 ] || { [ "$#" -eq 4 ] && [ "$4" != --signed ]; }; then
  echo "Usage: $0 <bundle> <folder of checked files> <version> [--signed]" >&2
  exit 2
fi

bundle="$1"
checked="$2"
version="$3"
signed="${4:-}"
folder="io/biglup/twdiw-verify/$version"
files=("twdiw-verify-$version.jar" "twdiw-verify-$version-sources.jar" "twdiw-verify-$version-javadoc.jar"
       "twdiw-verify-$version.pom")

unpacked="$(mktemp -d)"
trap 'rm -rf "$unpacked"' EXIT
unzip -q "$bundle" -d "$unpacked"

for file in "${files[@]}"; do
  sha256sum "$unpacked/$folder/$file" "$checked/$file"
  cmp "$unpacked/$folder/$file" "$checked/$file"

  if [ "$signed" = --signed ] && [ ! -f "$unpacked/$folder/$file.asc" ]; then
    echo "The bundle holds no signature of $file." >&2
    exit 1
  fi
done

unexpected=0

while IFS= read -r -d '' path; do
  name="${path#"$unpacked/"}"
  known=0

  for file in "${files[@]}"; do
    case "$name" in
      "$folder/$file" | "$folder/$file".md5 | "$folder/$file".sha1 | "$folder/$file".sha256 | "$folder/$file".sha512)
        known=1 ;;
      "$folder/$file".asc | "$folder/$file".asc.md5 | "$folder/$file".asc.sha1 | "$folder/$file".asc.sha256 | "$folder/$file".asc.sha512)
        [ "$signed" = --signed ] && known=1 ;;
    esac
  done

  if [ "$known" -eq 0 ]; then
    echo "The bundle holds a file it should not: $name" >&2
    unexpected=1
  fi
done < <(find "$unpacked" -type f -print0)

if [ "$unexpected" -ne 0 ]; then
  exit 1
fi

echo "The bundle holds the files that were checked."
