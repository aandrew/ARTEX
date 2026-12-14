#!/usr/bin/env bash
# kev-check — baked-in attribution oracle: is a fingerprinted product/version
# affected by a CVE that is KNOWN EXPLOITED IN THE WILD (CISA KEV)?
#
# This is mechanism 1 of the engagement brief: pure inference against baked
# third-party data. It sends NO traffic to any target and attempts nothing.
# The KEV catalog is baked at image build time; check its date with --stats.
#
# Usage:
#   kev-check --stats
#   kev-check --cve CVE-2022-1388
#   kev-check --product "BIG-IP"            # substring match on vendorProject/product
#   kev-check --vendor "F5"
#   kev-check --since 2026-11-01            # KEV entries added since a date (what's NEW)
#
# Output: one line per KEV match: cve | vendor / product | added | required-by | name
# Exit 0 if at least one match, 1 otherwise. Pair the output with the host's
# detected version BEFORE drawing a conclusion — KEV lists the CVE, not your build.

set -uo pipefail
KEV="${KEV_FILE:-/opt/kev/known_exploited_vulnerabilities.json}"

q() { jq -r "$@" "$KEV" 2>/dev/null; }

show() { printf '%s | %s / %s | added %s | patch-by %s | %s\n' "$1" "$2" "$3" "$4" "${5:-?}" "$6"; }

row() {
  q --arg c "$1" '.vulnerabilities[] | select(.cveID==$c) | [.cveID, .vendorProject, .product, .dateAdded, .dueDate, .vulnerabilityName] | @tsv'
}

case "${1:-}" in
  --stats)
    echo "KEV catalog: $(q '.title')  entries=$(q '.count')  released=$(q '.dateReleased')"
    ;;
  --cve)
    [[ -n "${2:-}" ]] || { echo "usage: kev-check --cve CVE-YYYY-NNNN" >&2; exit 2; }
    t=$(row "$2")
    [[ -z "$t" ]] && { echo "NOT in KEV: $2 (not in the exploited-in-the-wild catalog)"; exit 1; }
    IFS=$'\t' read -r c v p d du n <<<"$t"; show "$c" "$v" "$p" "$d" "$du" "$n"
    echo "next: confirm the host's build is in the affected range (osv.dev advisory), then report graded per the brief"
    ;;
  --product)
    [[ -n "${2:-}" ]] || { echo "usage: kev-check --product <substring>" >&2; exit 2; }
    n=$(q --arg p "$2" '[.vulnerabilities[] | select((.product // "") | ascii_downcase | contains($p|ascii_downcase))] | length')
    [[ "$n" == 0 ]] && { echo "no KEV entries match product substring: $2"; exit 1; }
    echo "KEV entries matching product '$2': $n"
    q --arg p "$2" '.vulnerabilities[] | select((.product // "") | ascii_downcase | contains($p|ascii_downcase)) | [.cveID, .vendorProject, .product, .dateAdded, .dueDate, .vulnerabilityName] | @tsv' \
      | while IFS=$'\t' read -r c v p d du nn; do show "$c" "$v" "$p" "$d" "$du" "$nn"; done
    ;;
  --vendor)
    [[ -n "${2:-}" ]] || { echo "usage: kev-check --vendor <substring>" >&2; exit 2; }
    q --arg v "$2" '.vulnerabilities[] | select((.vendorProject // "") | ascii_downcase | contains($v|ascii_downcase)) | [.cveID, .vendorProject, .product, .dateAdded, .dueDate, .vulnerabilityName] | @tsv' \
      | while IFS=$'\t' read -r c v p d du nn; do show "$c" "$v" "$p" "$d" "$du" "$nn"; done
    ;;
  --since)
    [[ -n "${2:-}" ]] || { echo "usage: kev-check --since YYYY-MM-DD" >&2; exit 2; }
    q --arg d "$2" '.vulnerabilities[] | select(.dateAdded >= $d) | [.cveID, .vendorProject, .product, .dateAdded, .dueDate, .vulnerabilityName] | @tsv' \
      | while IFS=$'\t' read -r c v p d du nn; do show "$c" "$v" "$p" "$d" "$du" "$nn"; done
    ;;
  *)
    sed -n '2,16p' "$0"; exit 2
    ;;
esac
