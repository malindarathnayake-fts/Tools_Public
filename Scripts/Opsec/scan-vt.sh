#!/usr/bin/env bash
# Static triage of untrusted Windows binaries from Linux/WSL. Never executes them.
#
# Usage: ./scan-vt.sh [-x] [-u] [-o OUTDIR] PATH
#   -x  unpack archives and installers one level with 7z, then scan the contents
#   -u  upload files VirusTotal has never seen (default is hash lookup only)
#   -o  output directory, which must not exist yet (default ./vt-results-TIMESTAMP)
#
# Set VT_API_KEY to query VirusTotal. Without it, no network calls are made.
# Setup: sudo apt install curl jq file binutils 7zip osslsigncode
set -uo pipefail

API=https://www.virustotal.com/api/v3
DELAY=${VT_DELAY:-16}            # The free API tier allows 4 requests per minute.
POLLS=${VT_POLLS:-40}            # Number of analysis status checks before giving up.
KEY=${VT_API_KEY:-}
upload=0 unpack=0 out=

die() { echo "error: $*" >&2; exit 1; }
usage() { sed -n '2,11s/^# \{0,1\}//p' "$0"; exit "${1:-0}"; }

while getopts 'xuo:h' opt; do
  case $opt in
    x) unpack=1 ;;
    u) upload=1 ;;
    o) out=$OPTARG ;;
    h) usage ;;
    *) usage 1 >&2 ;;
  esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] || usage 1 >&2

target=$(realpath -e -- "$1") || die "path not found: $1"
for tool in curl jq file strings sha256sum; do
  command -v "$tool" >/dev/null || die "missing tool: $tool"
done
if [ "$upload" = 1 ] && [ -z "$KEY" ]; then die "-u needs VT_API_KEY"; fi
sevenzip=$(command -v 7z || command -v 7zz || true)
if [ "$unpack" = 1 ] && [ -z "$sevenzip" ]; then die "-x needs 7z"; fi

if compgen -G '/proc/sys/fs/binfmt_misc/WSLInterop*' >/dev/null; then
  echo "warning: WSL interop is on, so an .exe started here would run on the Windows host" >&2
fi

out=$(realpath -m -- "${out:-vt-results-$(date +%Y%m%d-%H%M%S)}")
[ ! -e "$out" ] || die "output directory already exists: $out"
mkdir -p -- "$out/strings" || die "cannot create $out"
csv=$out/results.csv
body=$out/.response.json
work=$(mktemp -d) || die "cannot create a temporary directory"
trap 'rm -rf -- "$work" "$body"' EXIT

# Calls the API, writes the body to $body and prints the HTTP status code.
# The key goes through a file descriptor so it does not show up in the process list.
vt() {
  sleep "$DELAY"
  curl -sS -o "$body" -w '%{http_code}' -H @<(printf 'x-apikey: %s\n' "$KEY") "$@"
}

# Sets vt_status, malicious and suspicious for a hash.
lookup() {
  local code
  malicious='' suspicious=''
  code=$(vt "$API/files/$1")
  case $code in
    200)
      vt_status=Found
      malicious=$(jq -r '.data.attributes.last_analysis_stats.malicious // ""' "$body")
      suspicious=$(jq -r '.data.attributes.last_analysis_stats.suspicious // ""' "$body")
      ;;
    404) vt_status=Unknown ;;
    429) vt_status='Error: quota exceeded' ;;
    *) vt_status="Error: HTTP $code" ;;
  esac
}

# Uploads a file under its hash rather than its name, then waits for the analysis.
submit() {
  local f=$1 hash=$2 size url=$API/files code id i
  size=$(stat -c %s -- "$f")
  if [ "$size" -gt $((650 * 1024 * 1024)) ]; then vt_status='Error: over 650 MB'; return; fi
  if [ "$size" -gt $((32 * 1024 * 1024)) ]; then
    code=$(vt "$API/files/upload_url")
    [ "$code" = 200 ] || { vt_status="Error: upload URL HTTP $code"; return; }
    url=$(jq -r '.data' "$body")
  fi
  code=$(vt -F "file=@-;filename=$hash" "$url" <"$f")
  [ "$code" = 200 ] || { vt_status="Error: upload HTTP $code"; return; }
  id=$(jq -r '.data.id' "$body")
  vt_status=Pending
  for ((i = 0; i < POLLS; i++)); do
    code=$(vt "$API/analyses/$id")
    [ "$code" = 200 ] || { vt_status="Error: analysis HTTP $code"; return; }
    if [ "$(jq -r '.data.attributes.status' "$body")" = completed ]; then
      lookup "$hash"
      if [ "$vt_status" = Found ]; then vt_status=Uploaded; fi
      return
    fi
  done
}

# Reports only whether a signature is embedded. Validate trust on Windows.
signature() {
  local text
  command -v osslsigncode >/dev/null || { echo NotChecked; return; }
  text=$(osslsigncode verify -in "$1" 2>&1)
  case $text in
    *'No signature found'*) echo NoneEmbedded ;;
    *'Signer #0'* | *"Signer's certificate"*) echo Embedded ;;
    *) echo Unreadable ;;
  esac
}

declare -A seen_status seen_mal seen_susp
count=0

scan_file() {
  local f=$1 name=$2 type hash sig=''
  type=$(file -b -- "$f" | tr -d '\r\n')
  # Match on content as well as extension, so renamed executables are still caught.
  case $type in
    *PE32* | *MS-DOS* | *ELF* | *'Composite Document'* | *archive* | *Cabinet* | *script* | *'batch file'*) ;;
    *)
      case ${f,,} in
        *.exe | *.dll | *.sys | *.msi | *.ocx | *.ps1 | *.bat | *.cmd | *.vbs | *.js) ;;
        *) return ;;
      esac ;;
  esac

  printf 'Checking %q\n' "$name" >&2
  hash=$(sha256sum <"$f" | cut -d' ' -f1)
  [ ${#hash} -eq 64 ] || { echo "warning: could not read the file, skipped" >&2; failed=1; return; }
  case $type in *PE32* | *'Composite Document'*) sig=$(signature "$f") ;; esac

  if [ -z "${seen_status[$hash]:-}" ]; then
    vt_status=NoApiKey malicious='' suspicious=''
    if [ -n "$KEY" ]; then
      lookup "$hash"
      if [ "$vt_status" = Unknown ] && [ "$upload" = 1 ]; then submit "$f" "$hash"; fi
    fi
    seen_status[$hash]=$vt_status seen_mal[$hash]=$malicious seen_susp[$hash]=$suspicious
    # Windows binaries hold both ASCII and UTF-16 strings.
    { strings -a -n 6 <"$f"; strings -a -n 6 -e l <"$f"; } |
      grep -aoiE "(https?|ftp|wss?)://[^[:space:]\"'<>]+|\b([0-9]{1,3}\.){3}[0-9]{1,3}\b" |
      sort -u >"$out/strings/$hash.txt"
  fi

  jq -nr '$ARGS.positional | @csv' --args -- "$name" "${seen_mal[$hash]}" "${seen_susp[$hash]}" \
    "${seen_status[$hash]}" "$sig" "$type" "$hash" "https://www.virustotal.com/gui/file/$hash" >>"$csv"
  count=$((count + 1))
}

echo 'File,Malicious,Suspicious,VT,Signature,Type,SHA256,Link' >"$csv"
failed=0
n=0
while IFS= read -r -d '' f; do
  name=${f#"$target"/}
  [ "$f" != "$target" ] || name=$(basename -- "$f")
  scan_file "$f" "$name"
  if [ "$unpack" = 1 ]; then
    n=$((n + 1))
    dir=$work/$n
    mkdir -- "$dir"
    case $(file -b -- "$f") in
      *archive* | *Cabinet* | *'Composite Document'* | *PE32*)
        # An empty password stops 7z from prompting on encrypted archives.
        if "$sevenzip" x -y -p -o"$dir" -- "$f" >/dev/null 2>&1 </dev/null; then
          while IFS= read -r -d '' inner; do
            scan_file "$inner" "$name -> ${inner#"$dir"/}"
          done < <(find "$dir" -type f -print0)
        else
          printf 'warning: could not fully unpack %q\n' "$name" >&2
        fi ;;
    esac
    rm -rf -- "$dir"
  fi
done < <(find "$target" -path "$out" -prune -o -type f -print0)

echo
echo "Files checked: $count"
echo "Results:       $csv"
echo "URLs and IPs:  $out/strings/SHA256.txt"
exit "$failed"
