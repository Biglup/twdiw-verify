#!/bin/bash

# Checks the library sources against MISRA C:2012 with cppcheck and its MISRA addon.
# The script can be run from any folder. It exits with the number of violations, or with
# a failure if the check itself could not run.

script_folder="$(dirname "$(readlink -f "$0")")"

# Initialize variables with defaults
source_folder="$script_folder/../../lib"    # -s, --source
out_folder="$script_folder/.results"        # -o, --out
cppcheck_path="/usr/bin"                    # -c, --cppcheck
quiet=0                                     # -q, --quiet
output_xml=0                                # -x, --xml

function parse_command_line() {
   while [ $# -gt 0 ] ; do
    case "$1" in
      -s | --source) source_folder="$2" ;;
      -o | --out) out_folder="$2" ;;
      -c | --cppcheck) cppcheck_path="$2" ;;
      -q | --quiet) quiet=1 ;;
      -x | --xml) output_xml=1 ;;
      -*)
        echo "Unknown option: " $1
        exit 1
        ;;
    esac
    shift
  done
}

parse_command_line "$@"

# Folders given on the command line are relative to the folder of the caller.
source_folder="$(readlink -m "$source_folder")"
out_folder="$(readlink -m "$out_folder")"

# The addon configuration refers to the rule texts by a path relative to this folder.
cd "$script_folder" || exit 1

rule_texts="$script_folder/misra2012"

if [ ! -s "$rule_texts" ]; then
  echo "MISRA rule texts not found at $rule_texts. The check did not run." >&2
  exit 1
fi

cppcheck_bin="${cppcheck_path}/cppcheck"
cppcheck_misra="${cppcheck_path}/addons/misra.py"

num_cores=`getconf _NPROCESSORS_ONLN`
let num_cores--

mkdir -p "$out_folder"

cppcheck_parameters=( --inline-suppr
                      --language=c
                      -I "$source_folder/include"
                      --suppress=*:*external\*
                      
                      --addon="$script_folder/misra.json"
                      --suppressions-list="$script_folder/suppressions"
                      --cppcheck-build-dir="$out_folder"
                      "$source_folder/src")

cppcheck_out_file="$out_folder/results"
if [ $output_xml -eq 1 ]; then
  cppcheck_out_file="$out_folder/results.xml"
  cppcheck_parameters+=(--xml)
fi

cppcheck_log_file="$out_folder/log"

"$cppcheck_bin" "${cppcheck_parameters[@]}" 2> "$cppcheck_out_file" | tee "$cppcheck_log_file"
cppcheck_status=${PIPESTATUS[0]}

# A run in which cppcheck or the addon failed says nothing about compliance.
if [ $cppcheck_status -ne 0 ] || grep -q -i -E 'internal error|internalError|Failed to execute' "$cppcheck_log_file" "$cppcheck_out_file"; then
  grep -h -i -E 'internal error|internalError|Failed to execute' "$cppcheck_log_file" "$cppcheck_out_file" >&2
  echo "cppcheck or its MISRA addon failed. The check did not run." >&2
  exit 1
fi

# Count lines for broken rules
error_count=`grep '\[misra-c2012' < "$cppcheck_out_file" | wc -l`
echo `grep '\[misra-c2012' < "$cppcheck_out_file"`
if [ $quiet -eq 0 ]; then
  cat "$cppcheck_out_file"
fi
echo $error_count MISRA violations
echo $error_count > "$out_folder/error_count"

exit $error_count
