#!/bin/bash

# Copies what a packaged crate needs from the repository into the vendor folder of the crate.
#
# In a checkout the crate compiles the C sources where they are, in the lib folder at the root
# of the repository, and its tests read the shared test data from the testdata folder there.
# cargo package takes only files inside the folder of the crate, so a packaged crate carries a
# copy of them: the C sources and headers of the library and of the two vendored libraries with
# their license files, the shared test data and the VERSION file, laid out as in the repository.
# build.rs and the tests use the vendor folder whenever it is there.
#
# Only files git tracks are copied, so a file has to be added to git before it is packaged. The
# folder is made again from nothing on every run and is never committed.
#
#   ./vendor-sources.sh
#   cargo package --allow-dirty
#   rm -rf vendor
#
# Remove the folder after packaging: while it is there a build in the checkout compiles the copy
# and not the sources in lib.
#
# The script ends by marking build.rs as changed, which makes the next cargo build compile the
# copy. cargo cannot be told to watch for a folder that does not exist yet, see build.rs. Only
# the time of the file changes, so git sees no difference.

set -euo pipefail

crate_folder="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root_folder="$(git -C "$crate_folder" rev-parse --show-toplevel)"
vendor_folder="$crate_folder/vendor"
copied=0

rm -rf "$vendor_folder"
mkdir "$vendor_folder"

while IFS= read -r -d '' file; do
  mkdir -p "$vendor_folder/$(dirname "$file")"
  cp "$root_folder/$file" "$vendor_folder/$file"
  copied=$((copied + 1))
done < <(git -C "$root_folder" ls-files -z -- lib/include lib/src lib/external testdata VERSION)

if [ ! -f "$vendor_folder/lib/include/twdiw/simple/simple.h" ] || [ ! -f "$vendor_folder/testdata/manifest.json" ]; then
  echo "The C sources or the shared test data were not found among the files git tracks." >&2
  exit 1
fi

touch "$crate_folder/build.rs"

echo "Copied $copied files to $vendor_folder"
