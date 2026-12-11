#!/usr/bin/env bash
# Manual end-to-end checks for `falcon alerts`, against live tenants.
#
#   ./test/manual/alerts.sh <read-env-file> [<write-env-file>]
#
# <read-env-file> is used for every read check. It can be a large or a
# production tenant: these checks only read.
# <write-env-file> is optional. With it, the update checks change one alert
# on that tenant and then put it back. Use a test tenant only.
#
# Each env file must set FALCON_CLIENT_ID and FALCON_CLIENT_SECRET, and can set
# FALCON_CLOUD. The script prints only PASS or FAIL and a check name, never
# alert data. Raw output stays in $WORK (printed at the end) for you to read.
#
# Environment:
#   FALCON_BIN   the binary to test (default: build ./cmd/falcon into $WORK)

set -uo pipefail

READ_ENV=${1:?usage: $0 <read-env-file> [<write-env-file>]}
WRITE_ENV=${2:-}

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/falcon-alerts-check.XXXXXX")
FAKE_HOME="$WORK/home"
mkdir -p "$FAKE_HOME"

if [[ -z "${FALCON_BIN:-}" ]]; then
	(cd "$ROOT" && go build -o "$WORK/falcon" ./cmd/falcon) || { echo "build failed"; exit 1; }
	FALCON_BIN="$WORK/falcon"
fi

pass=0
fail=0
n=0
OUT="" ERR="" CODE=0

# run executes the CLI with the credentials of env file $1 and an empty HOME,
# and keeps its stdout, stderr and exit code for the checks that follow.
run() {
	local env=$1
	shift
	n=$((n + 1))
	OUT="$WORK/$n.out"
	ERR="$WORK/$n.err"
	printf '%s\n' "$*" >"$WORK/$n.cmd"
	(
		unset FALCON_CLIENT_ID FALCON_CLIENT_SECRET FALCON_CLOUD FALCON_MEMBER_CID FALCON_PAGE_SIZE
		if [[ -n "$env" ]]; then
			set -a
			# shellcheck disable=SC1090
			source "$env"
			set +a
		fi
		HOME="$FAKE_HOME" "$FALCON_BIN" "$@"
	) >"$OUT" 2>"$ERR" </dev/null
	CODE=$?
}

# run_in is run with stdin from file $2.
run_in() {
	local env=$1 in=$2
	shift 2
	n=$((n + 1))
	OUT="$WORK/$n.out"
	ERR="$WORK/$n.err"
	printf '%s < %s\n' "$*" "$in" >"$WORK/$n.cmd"
	(
		unset FALCON_CLIENT_ID FALCON_CLIENT_SECRET FALCON_CLOUD FALCON_MEMBER_CID FALCON_PAGE_SIZE
		set -a
		# shellcheck disable=SC1090
		source "$env"
		set +a
		HOME="$FAKE_HOME" "$FALCON_BIN" "$@"
	) >"$OUT" 2>"$ERR" <"$in"
	CODE=$?
}

check() {
	local name=$1
	shift
	if "$@"; then
		pass=$((pass + 1))
		printf 'PASS  %s\n' "$name"
	else
		fail=$((fail + 1))
		printf 'FAIL  %s  (see %s/%s.*)\n' "$name" "$WORK" "$n"
	fi
}

ok() { [[ $CODE -eq 0 ]]; }
failed() { [[ $CODE -ne 0 ]]; }
out_has() { grep -qF -- "$1" "$OUT"; }
err_has() { grep -qF -- "$1" "$ERR"; }
out_lacks() { ! grep -qF -- "$1" "$OUT"; }
err_empty() { [[ ! -s "$ERR" ]]; }
rows() { tail -n +2 "$OUT" | grep -c . ; }
lines() { grep -c . "$OUT"; }
header() { head -1 "$OUT" | tr -s ' ' | sed 's/ $//'; }
json_len() { jq 'length' "$OUT" 2>/dev/null; }

echo "Binary: $FALCON_BIN"
echo "Output: $WORK"
echo

echo "== 1. Help, completion and input checks (no credentials, no API calls)"

run "" alerts --help
check "alerts --help lists the catalog products" bash -c "[[ $CODE -eq 0 ]] && grep -q 'recon-typosquatting' '$OUT' && grep -q 'aggregate --group-by product' '$OUT'"

run "" detections --help
check "detections is an alias of alerts" out_has "alerts, detections"

run "" __complete alerts list --product ""
check "--product completion is static and works without credentials" bash -c "grep -q \$'^epp\tEndpoint detections' '$OUT'"

run "" __complete alerts list --severity ""
check "--severity completion" out_has "informational"

run "" __complete alerts update x --status ""
check "update --status completion" out_has "in_progress"

for args in "--severity urgent|invalid --severity" "--status open|invalid --status" "--since 3days|invalid --since" \
	"--max-results 5|needs --all" "--limit 0|--limit must be a positive number" "--limit -3|--limit must be a positive number"; do
	flag=${args%%|*}
	want=${args#*|}
	# shellcheck disable=SC2086
	run "" alerts list $flag
	check "list $flag fails before any API call" bash -c "[[ $CODE -ne 0 ]] && grep -qF -- '$want' '$ERR' && ! head -1 '$ERR' | grep -qE 'autodiscover|oauth2|HTTP [0-9]{3}'"
done

run "" alerts list -q --output json
check "-q and --output cannot be combined" err_has "none of the others can be"

run "" alerts list --query x --after y
check "--query and --after cannot be combined" err_has "none of the others can be"

run "" alerts aggregate
check "aggregate needs --group-by" err_has 'required flag(s) "group-by" not set'

run "" alerts aggregate --group-by created_timestamp --interval fortnight
check "aggregate --interval is checked" err_has "invalid --interval"

run "" alerts update some-id
check "update with no change fails" err_has "no changes given"

run "" alerts update some-id --assign a@example.com --unassign
check "update --assign and --unassign cannot be combined" err_has "none of the others can be"

run "" alerts update some-id --comment "$(printf 'x%.0s' {1..1025})"
check "update --comment over 1024 characters fails" err_has "1024 characters"

run "" alerts update a b --status CLOSED --add-tag t1,t2 --comment hi --show-in-ui=false --dry-run
check "update --dry-run sends nothing and lists every action" bash -c "[[ $CODE -eq 0 ]] && grep -q 'Would update 2 alerts' '$OUT' && grep -q 'update_status=\"closed\"' '$OUT' && [[ \$(grep -c 'add_tag=' '$OUT') -eq 2 ]] && grep -q 'show_in_ui=\"false\"' '$OUT'"

echo
echo "== 2. Aggregate (read tenant)"

run "$READ_ENV" alerts aggregate --group-by product
check "aggregate by product" bash -c "[[ $CODE -eq 0 ]] && head -1 '$OUT' | grep -q 'product *COUNT' && [[ \$(tail -n +2 '$OUT' | grep -c .) -ge 1 ]]"
first_product=$(awk 'NR==2{print $1}' "$OUT")

run "$READ_ENV" alerts aggregate --group-by product --size 3
check "aggregate --size limits the groups" bash -c "[[ \$(tail -n +2 '$OUT' | grep -c .) -le 3 ]]"

run "$READ_ENV" alerts aggregate --group-by severity_name --product EPP --status NEW --output json
check "aggregate with shortcut flags, JSON output" bash -c "[[ $CODE -eq 0 ]] && jq -e 'type == \"array\"' '$OUT' >/dev/null"

counts=()
for sev in HIGH High high; do
	run "$READ_ENV" alerts aggregate --group-by status --severity "$sev" --output json
	counts+=("$(jq '[.[].count] | add // 0' "$OUT")")
done
check "--severity HIGH, High and high give the same count" bash -c "[[ '${counts[0]}' == '${counts[1]}' && '${counts[1]}' == '${counts[2]}' ]]"

run "$READ_ENV" alerts aggregate --group-by created_timestamp --interval DAY --since 1w
check "aggregate date histogram by day (interval in any case)" bash -c "[[ $CODE -eq 0 ]] && [[ \$(tail -n +2 '$OUT' | grep -c .) -ge 1 ]] && [[ \$(tail -n +2 '$OUT' | grep -c .) -le 9 ]]"

echo
echo "== 3. List (read tenant)"

run "$READ_ENV" alerts list
check "list: 30 rows by default" bash -c "[[ $CODE -eq 0 ]] && [[ \$(tail -n +2 '$OUT' | grep -c .) -le 30 ]]"
check "list: common columns, ID last" bash -c "[[ \"\$(head -1 '$OUT' | tr -s ' ' | sed 's/ \$//')\" == 'CREATED PRODUCT SEVERITY STATUS NAME ASSIGNED ID' ]]"
check "list: next-page hint is on stderr, not stdout" bash -c "grep -q 'Next page: --after' '$ERR' && ! grep -q 'Next page' '$OUT'"
check "list: hint prints when stderr is not a terminal" err_has "Showing"

run "$READ_ENV" alerts list --limit 5
check "list --limit 5" bash -c "[[ \$(tail -n +2 '$OUT' | grep -c .) -le 5 ]]"

for p in epp idp cwpp fcs recon-typosquatting; do
	case $p in
	epp) want="CREATED SEVERITY STATUS NAME HOST USER FILE TACTIC ASSIGNED ID" ;;
	idp) want="CREATED SEVERITY STATUS NAME SOURCE_ACCOUNT USERS TACTIC ASSIGNED ID" ;;
	cwpp) want="CREATED SEVERITY STATUS NAME CLUSTER NAMESPACE RESOURCE DETECTION_TYPE ASSIGNED ID" ;;
	fcs) want="CREATED SEVERITY STATUS NAME CLOUD CLOUD_ACCOUNT REGION EVENT ASSIGNED ID" ;;
	recon-typosquatting) want="CREATED SEVERITY STATUS NAME DOMAIN REGISTRAR RULE ASSIGNED ID" ;;
	esac
	run "$READ_ENV" alerts list --product "$p" --limit 3
	check "list --product $p: product columns" bash -c "[[ $CODE -eq 0 ]] && [[ \"\$(head -1 '$OUT' | tr -s ' ' | sed 's/ \$//')\" == '$want' ]]"
done

run "$READ_ENV" alerts list --product epp,idp --limit 3
check "two products: common columns" bash -c "[[ \"\$(head -1 '$OUT' | tr -s ' ' | sed 's/ \$//')\" == 'CREATED PRODUCT SEVERITY STATUS NAME ASSIGNED ID' ]]"

run "$READ_ENV" alerts list --product future-product --limit 3
check "unknown product is accepted, with common columns" bash -c "[[ $CODE -eq 0 ]] && head -1 '$OUT' | grep -q PRODUCT"

run "$READ_ENV" alerts list --product "${first_product:-epp}" --severity critical,HIGH --status New --since 30d --limit 10 --output json
check "list with every shortcut flag returns matching alerts" bash -c "[[ $CODE -eq 0 ]] && jq -e 'all(.[]; .product == \"${first_product:-epp}\" and (.severity_name == \"Critical\" or .severity_name == \"High\") and .status == \"new\")' '$OUT' >/dev/null"

run "$READ_ENV" alerts list --limit 20 --output json
check "hidden alerts are left out by default" bash -c "jq -e 'all(.[]; .show_in_ui == true)' '$OUT' >/dev/null"

run "$READ_ENV" alerts list --include-hidden --limit 5
check "list --include-hidden" ok

run "$READ_ENV" alerts list --limit 10 -q
check "-q prints only IDs, one per line" bash -c "[[ $CODE -eq 0 ]] && [[ \$(grep -c . '$OUT') -ge 1 ]] && ! grep -q ' ' '$OUT' && ! grep -q 'CREATED' '$OUT'"
cp "$OUT" "$WORK/ids.txt"

run "$READ_ENV" alerts list --limit 10
check "IDs in the table are not truncated" bash -c "diff <(awk 'NR>1{print \$NF}' '$OUT' | sort) <(sort '$WORK/ids.txt') >/dev/null"

run "$READ_ENV" alerts list --limit 3 --output jsonl
check "jsonl: one JSON object per line" bash -c "[[ \$(grep -c . '$OUT') -le 3 ]] && jq -e '.composite_id' '$OUT' >/dev/null"

run "$READ_ENV" alerts list --limit 3 --output csv --columns id,status
check "csv --columns" bash -c "[[ \"\$(head -1 '$OUT')\" == 'ID,STATUS' ]]"

run "$READ_ENV" alerts list --limit 3 --output toon
check "toon output" ok

run "$READ_ENV" alerts list --limit 30 --grep "${first_product:-epp}"
check "list --grep (client-side)" ok

run "$READ_ENV" alerts list --limit 10 --sort "created_timestamp|asc" --output json
check "list --sort ascending" bash -c "jq -e '[.[].created_timestamp] | . == sort' '$OUT' >/dev/null"

echo
echo "== 4. Page size"

# run unsets FALCON_PAGE_SIZE, so set it through a copy of the env file.
cp "$READ_ENV" "$WORK/env.pagesize"
echo "export FALCON_PAGE_SIZE=5" >>"$WORK/env.pagesize"
run "$WORK/env.pagesize" alerts list -q
check "FALCON_PAGE_SIZE=5" bash -c "[[ \$(grep -c . '$OUT') -eq 5 ]]"
run "$WORK/env.pagesize" alerts list -q --limit 2
check "--limit wins over FALCON_PAGE_SIZE" bash -c "[[ \$(grep -c . '$OUT') -eq 2 ]]"

mkdir -p "$FAKE_HOME/.falcon"
printf 'default:\n  page_size: 12\n' >"$FAKE_HOME/.falcon/config.yaml"
run "$READ_ENV" alerts list -q
check "page_size: 12 in the config profile" bash -c "[[ \$(grep -c . '$OUT') -eq 12 ]]"
rm -f "$FAKE_HOME/.falcon/config.yaml"

echo
echo "== 5. Pagination"

run "$READ_ENV" alerts list --since 30d --all --max-results 1500 -q
check "--all --max-results stops at the number" bash -c "[[ \$(grep -c . '$OUT') -eq 1500 ]]"
check "--max-results prints the resume token after the results" bash -c "grep -q 'Stopped at --max-results' '$ERR' && grep -q '^Next page: --after ' '$ERR'"
token=$(sed -n 's/^Next page: --after //p' "$ERR")
cp "$OUT" "$WORK/page1.txt"

if [[ -n "$token" ]]; then
	run "$READ_ENV" alerts list --since 30d --after "$token" --limit 100 -q
	check "--after continues with no overlap" bash -c "[[ \$(grep -c . '$OUT') -ge 1 ]] && [[ -z \$(comm -12 <(sort '$WORK/page1.txt') <(sort '$OUT')) ]]"
else
	check "--after continues with no overlap (no token: fewer than 1500 alerts in 30d)" true
fi

run "$READ_ENV" alerts list --limit 1 -q
single_total=$(sed -n 's/.*of about \([0-9]*\) alerts.*/\1/p' "$ERR")
if [[ "${single_total:-0}" -gt 10000 ]]; then
	n=$((n + 1))
	OUT="$WORK/$n.out" ERR="$WORK/$n.err"
	echo "alerts list --all (stopped after 15s)" >"$WORK/$n.cmd"
	(
		set -a
		# shellcheck disable=SC1090
		source "$READ_ENV"
		set +a
		HOME="$FAKE_HOME" timeout 15 "$FALCON_BIN" alerts list --all -q
	) >"$OUT" 2>"$ERR" </dev/null
	check "--all on more than 10,000 alerts warns once" bash -c "[[ \$(grep -c 'warning: --all will fetch about' '$ERR') -eq 1 ]]"
else
	check "--all large-walk warning (skipped: tenant has 10,000 alerts or fewer)" true
fi

run "$READ_ENV" alerts list --query a --limit 5
check "--query (free-text search)" bash -c "[[ $CODE -eq 0 ]] && [[ \$(tail -n +2 '$OUT' | grep -c .) -le 5 ]]"

run "$READ_ENV" alerts list --query a --all --output jsonl
check "--query --all stops at 10,000 and says so" bash -c "[[ \$(grep -c . '$OUT') -le 10000 ]] && { [[ \$(grep -c . '$OUT') -lt 10000 ]] || grep -q 'stops at 10000' '$ERR'; }"

echo
echo "== 6. Get"

run_in "$READ_ENV" "$WORK/ids.txt" alerts get -
check "get - reads IDs from stdin" bash -c "[[ $CODE -eq 0 ]] && [[ \$(tail -n +2 '$OUT' | grep -c .) -eq \$(grep -c . '$WORK/ids.txt') ]]"

one=$(head -1 "$WORK/ids.txt")
run "$READ_ENV" alerts get "$one" --output json
check "get <id> --output json has the full record" bash -c "jq -e --arg id '$one' 'length == 1 and .[0].composite_id == \$id and (.[0] | keys | length) > 30' '$OUT' >/dev/null"

run "$READ_ENV" alerts get not-a-real-id
check "get with an unknown ID warns and exits 0" bash -c "[[ $CODE -eq 0 ]] && grep -q '1 of 1 IDs did not match' '$ERR'"

run "$READ_ENV" alerts get "$one" not-a-real-id
check "get with one known and one unknown ID" bash -c "[[ $CODE -eq 0 ]] && [[ \$(tail -n +2 '$OUT' | grep -c .) -eq 1 ]] && grep -q '1 of 2 IDs' '$ERR'"

echo
echo "== 7. Errors"

printf 'export FALCON_CLIENT_ID=not-a-real-client\nexport FALCON_CLIENT_SECRET=not-a-real-secret\nexport FALCON_CLOUD=us-1\n' >"$WORK/env.bad"
run "$WORK/env.bad" alerts list --limit 1
check "bad credentials fail with exit 1" failed

if [[ -n "$WRITE_ENV" ]]; then
	echo
	echo "== 8. Update (write tenant: changes one alert, then puts it back)"

	run "$WRITE_ENV" alerts list --product epp --status new --limit 1 -q
	target=$(head -1 "$OUT")
	if [[ -z "$target" ]]; then
		run "$WRITE_ENV" alerts list --status new --limit 1 -q
		target=$(head -1 "$OUT")
	fi
	check "found a new alert to change on the write tenant" test -n "$target"

	if [[ -n "$target" ]]; then
		echo "$target" >"$WORK/target.txt"
		run "$WRITE_ENV" alerts get "$target" --output json
		cp "$OUT" "$WORK/before.json"
		tag="falcon-cli-check-$$"

		run "$WRITE_ENV" alerts update "$target" --status IN_PROGRESS --add-tag "$tag" --comment "falcon-cli check $tag" --dry-run
		check "update --dry-run against a live ID" bash -c "[[ $CODE -eq 0 ]] && grep -q 'Would update 1 alerts' '$OUT'"
		run "$WRITE_ENV" alerts get "$target" --output json
		check "dry run changed nothing" bash -c "[[ \$(jq -r '.[0].status' '$OUT') == 'new' ]]"

		run "$WRITE_ENV" alerts update "$target" --status IN_PROGRESS --add-tag "$tag" --comment "falcon-cli check $tag"
		check "update: status, tag and comment" bash -c "[[ $CODE -eq 0 ]] && grep -q 'Updated 1 of 1 alerts' '$OUT'"

		run "$WRITE_ENV" alerts get "$target" --output json
		check "the change is visible" bash -c "jq -e --arg t '$tag' '.[0].status == \"in_progress\" and (.[0].tags | index(\$t)) != null' '$OUT' >/dev/null"
		check "the comment is on the alert" bash -c "grep -q 'falcon-cli check $tag' '$OUT'"

		run "$WRITE_ENV" alerts list --filter "tags:'$tag'" --since 1y --include-hidden -q
		check "list --filter finds the alert by its new tag" bash -c "grep -qxF '$target' '$OUT'"

		run_in "$WRITE_ENV" "$WORK/target.txt" alerts update - --show-in-ui=false
		check "update - from stdin: hide the alert" bash -c "[[ $CODE -eq 0 ]] && grep -q 'Updated 1 of 1' '$OUT'"
		run "$WRITE_ENV" alerts list --filter "tags:'$tag'" --since 1y -q
		check "a hidden alert is left out of list" bash -c "! grep -qxF '$target' '$OUT'"
		run "$WRITE_ENV" alerts list --filter "tags:'$tag'" --since 1y --include-hidden -q
		check "list --include-hidden shows it" bash -c "grep -qxF '$target' '$OUT'"

		run "$WRITE_ENV" alerts update "$target" --status new --remove-tag "$tag" --show-in-ui=true
		check "put the alert back" bash -c "[[ $CODE -eq 0 ]] && grep -q 'Updated 1 of 1' '$OUT'"
		run "$WRITE_ENV" alerts get "$target" --output json
		check "status, tag and visibility are as before" bash -c "jq -e --arg t '$tag' '.[0].status == \"new\" and .[0].show_in_ui == true and ((.[0].tags // []) | index(\$t)) == null' '$OUT' >/dev/null"

		run "$WRITE_ENV" alerts update not-a-real-id --add-tag x
		check "update with an unknown ID changes nothing and warns" bash -c "[[ $CODE -eq 0 ]] && grep -q 'Updated 0 of 1' '$OUT' && grep -q '1 of 1 IDs did not match' '$ERR'"

		echo "      Changed and restored one alert. The comment 'falcon-cli check $tag' stays: the API cannot remove comments."
	fi
fi

echo
echo "$pass passed, $fail failed. Output: $WORK"
[[ $fail -eq 0 ]]
