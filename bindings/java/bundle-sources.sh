#!/bin/bash

# Makes the source bundle of the Java binding: one archive that builds and is tested on a machine
# that does not have the repository.
#
# In a checkout the binding compiles the C sources where they are, in the lib folder at the root
# of the repository, and its tests read the shared test data from the testdata folder there. The
# bundle carries a copy of them in a vendor folder next to pom.xml: the C sources and headers of
# the library and of the two vendored libraries with their license files, the shared test data
# and the VERSION file, laid out as in the repository. pom.xml uses the vendor folder whenever
# it is there.
#
# Only files git tracks are copied into the vendor folder, so a file has to be added to git
# before it is bundled. The same holds for the folder of the binding, which leaves out the build
# output and any file that was not added.
#
# The archive is written to target/twdiw-verify-java-<version>-sources.tar.gz, and unpacks to
# one folder, twdiw-verify-java-<version>. Nothing is left in the folder of the binding but the
# archive: the checkout gets no vendor folder, and goes on compiling the sources in lib.
#
#   ./bundle-sources.sh
#   tar -xzf target/twdiw-verify-java-0.1.0-sources.tar.gz -C /somewhere/else
#   cd /somewhere/else/twdiw-verify-java-0.1.0
#   mvn verify

set -euo pipefail

binding_folder="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root_folder="$(git -C "$binding_folder" rev-parse --show-toplevel)"
version="$(tr -d '[:space:]' < "$root_folder/VERSION")"
bundle_name="twdiw-verify-java-$version"
staging_folder="$(mktemp -d)"
bundle_folder="$staging_folder/$bundle_name"
archive="$binding_folder/target/$bundle_name-sources.tar.gz"
copied=0

trap 'rm -rf "$staging_folder"' EXIT

mkdir -p "$bundle_folder/vendor"

while IFS= read -r -d '' file; do
  if [ -f "$binding_folder/$file" ]; then
    mkdir -p "$bundle_folder/$(dirname "$file")"
    cp -p "$binding_folder/$file" "$bundle_folder/$file"
    copied=$((copied + 1))
  fi
done < <(git -C "$binding_folder" ls-files -z)

while IFS= read -r -d '' file; do
  mkdir -p "$bundle_folder/vendor/$(dirname "$file")"
  cp "$root_folder/$file" "$bundle_folder/vendor/$file"
  copied=$((copied + 1))
done < <(git -C "$root_folder" ls-files -z -- lib/include lib/src lib/external testdata VERSION)

if [ ! -f "$bundle_folder/pom.xml" ] || [ ! -f "$bundle_folder/vendor/lib/include/twdiw/simple/simple.h" ] ||
  [ ! -f "$bundle_folder/vendor/testdata/manifest.json" ]; then
  echo "The binding, the C sources or the shared test data were not found among the files git tracks." >&2
  exit 1
fi

mkdir -p "$binding_folder/target"
tar -czf "$archive" -C "$staging_folder" "$bundle_name"

echo "Bundled $copied files in $archive"
