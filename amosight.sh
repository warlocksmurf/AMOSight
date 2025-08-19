set -euo pipefail

LAST_WINDOW="24h"
OUTDIR=""
while getopts "l:o:" opt; do
  case "$opt" in
    l) LAST_WINDOW="$OPTARG" ;;
    o) OUTDIR="$OPTARG" ;;
    *) echo "Usage: sudo bash $0 [-l <6h|24h|3d>] [-o <outdir>]" >&2; exit 1 ;;
  esac
done

TS="$(date +"%Y%m%d-%H%M%S")"
OUTDIR="${OUTDIR:-./amos_hits_${TS}}"
mkdir -p "$OUTDIR"
SUMMARY="${OUTDIR}/SUMMARY.txt"
echo -e "Hunt window: ${LAST_WINDOW}\nOutput -> ${OUTDIR}\n" > "$SUMMARY"

sanitize() { echo "$1" | /usr/bin/sed -E 's/[^A-Za-z0-9_.-]+/_/g'; }

clean_to_file() {
  local in="$1" out="$2"
  /usr/bin/grep -E '^[0-9]{4}-[0-9]{2}-[0-9]{2}[[:space:]]' "$in" > "$out" || true
}

run_query() {
  local label="$1"
  local predicate="$2"
  local safe; safe="$(sanitize "$label")"
  local tmp_raw;   tmp_raw="$(mktemp -t amos.raw.XXXXXX)"
  local tmp_clean; tmp_clean="$(mktemp -t amos.clean.XXXXXX)"
  local outfile="${OUTDIR}/${safe}.log"

  # Pull logs
  sudo log show --style compact --info --debug --last "$LAST_WINDOW" \
    --predicate "$predicate" 2>/dev/null > "$tmp_raw" || true

  # Clean & count (strict: only rows starting with a timestamp)
  clean_to_file "$tmp_raw" "$tmp_clean"
  local hits; hits="$(/usr/bin/grep -Ec '^[0-9]{4}-[0-9]{2}-[0-9]{2}[[:space:]]' "$tmp_clean" || true)"

  # Always record in SUMMARY
  {
    echo "----- ${label} -----"
    echo "Predicate: ${predicate}"
    echo "Hits: ${hits}"
    if [[ "$hits" -gt 0 ]]; then
      head -n 15 "$tmp_clean"
    else
      echo "No events in window."
    fi
    echo
  } >> "$SUMMARY"

  # Console + per-hit raw log only when hits > 0
  if [[ "$hits" -gt 0 ]]; then
    mv "$tmp_clean" "$outfile"
    rm -f "$tmp_raw"
    echo "==================== HIT ===================="
    echo "Label    : $label"
    echo "Hits     : $hits"
    echo "Log file : $outfile"
    echo "Preview  :"
    head -n 15 "$outfile"
    echo "============================================="
    echo
  else
    rm -f "$tmp_raw" "$tmp_clean"
  fi
}

echo "Hunting AMOS traces"; echo

run_query "OpenDirectory auth (DSCL)" \
'( (subsystem == "com.apple.opendirectoryd" OR process == "opendirectoryd") AND category == "auth" AND process != "xpcproxy" AND (eventMessage CONTAINS[c] "Success" OR eventMessage CONTAINS[c] "Verified") )'

run_query "system_profiler via TCC" \
'( (process == "tccd" OR subsystem == "com.apple.TCC") AND eventMessage CONTAINS[c] "system_profiler" AND (eventMessage CONTAINS[c] "TCCDProcess" OR eventMessage CONTAINS[c] "requestor" OR eventMessage CONTAINS[c] "accessor") )'

run_query "tccd sensitive kTCCService scopes" \
'( process == "tccd" AND (eventMessage CONTAINS[c] "kTCCServiceSystemPolicyAllFiles" OR eventMessage CONTAINS[c] "kTCCServiceAccessibility" OR eventMessage CONTAINS[c] "kTCCServiceScreenCapture" OR eventMessage CONTAINS[c] "kTCCServiceCamera" OR eventMessage CONTAINS[c] "kTCCServiceMicrophone") )'

run_query "Suspicious plist files on LaunchDaemons/LaunchAgents" \
'( (eventMessage CONTAINS[c] "/Library/LaunchDaemons" OR eventMessage CONTAINS[c] "/Library/LaunchAgents" OR eventMessage CONTAINS[c] "LaunchDaemons" OR eventMessage CONTAINS[c] "LaunchAgents") AND eventMessage CONTAINS[c] ".plist" )'

run_query "Backdoors (.agent/.helper)" \
'( eventMessage CONTAINS[c] "/Users/" AND (eventMessage CONTAINS[c] "/.agent" OR eventMessage CONTAINS[c] "/.helper") )'

echo "Done. SUMMARY (hits + non-hits) -> ${SUMMARY}"
