#!/bin/bash
#
# Checks whether the Ghost public test network nodes on a seed/miner host are
# fresh and healthy. Exits 0 only when:
#   * every checked node (default: ghost-seed@1..3 and ghost-miner) is running
#     the installed geth, and that geth is the latest ghost-node release
#     (supporting both vMAJOR.MINOR.PATCH and legacy build-N-sha12 tags),
#   * all active nodes agree on seed 1's genesis hash, and
#   * seed 1's latest block is less than GHOST_CHAIN_MAX_AGE seconds old
#     (default 300s), with a GHOST_CHAIN_MAX_AGE startup grace at block 0 right
#     after a fresh genesis reset (staying at block 0 for >= GHOST_CHAIN_MAX_AGE
#     still fails).
# Prints one line per check; exits 1 on any failure.

set -uo pipefail
export LC_ALL=C PATH="${GHOST_SEED_PATH:-/usr/sbin:/usr/bin:/sbin:/bin}"

REPO="${GHOST_SEED_REPO:-https://github.com/ghostcoin-core/ghost-node}"
REPO="${REPO%/}"
GIT_REPO="${GHOST_SEED_GIT_REPO:-$REPO.git}"
CA_FILE="${GHOST_SEED_CA_FILE:-}"
GETH="${GHOST_SEED_GETH:-/opt/ghost-seed/bin/geth}"
DATA="${GHOST_SEED_DATA:-/var/lib/ghost-seed}"
MAX_AGE="${GHOST_CHAIN_MAX_AGE:-300}"
PROC="${GHOST_SEED_PROC:-/proc}"
CMD_TIMEOUT="${GHOST_SEED_CMD_TIMEOUT:-20}"
UNITS_STR="${GHOST_SEED_UNITS:-ghost-seed@1 ghost-seed@2 ghost-seed@3 ghost-miner}"

SEMVER_PART='(0|[1-9][0-9]{0,2})'
SEMVER_RE="^v${SEMVER_PART}\.${SEMVER_PART}\.${SEMVER_PART}$"
LEGACY_RE='^build-[0-9]+-([0-9a-f]{12})$'

fail=0
ok() { printf 'ok   %s\n' "$*"; }
bad() {
	printf 'FAIL %s\n' "$*"
	fail=1
}

tag_commit() {
	local raw sha
	raw=$(GIT_TERMINAL_PROMPT=0 timeout "$CMD_TIMEOUT" git ls-remote --tags "$GIT_REPO" "refs/tags/$1" "refs/tags/$1^{}" 2>/dev/null) || return 1
	sha=$(printf '%s\n' "$raw" | awk -v t="$1" '
		$2 == "refs/tags/" t "^{}" { peeled = $1 }
		$2 == "refs/tags/" t       { direct = $1 }
		END { print (peeled != "" ? peeled : direct) }
	')
	[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || return 1
	printf '%s\n' "$sha"
}

ipc_of() {
	case "$1" in
	ghost-seed@*) printf '%s/seed%s/geth.ipc\n' "$DATA" "${1#ghost-seed@}" ;;
	ghost-miner) printf '%s/miner/geth.ipc\n' "$DATA" ;;
	esac
}

curl_head_args=(
	-fsSI --proto "=https" --tlsv1.2
	--connect-timeout 20 --retry 2 --user-agent ghost-chain-fresh
)
if [ -n "$CA_FILE" ]; then
	curl_head_args+=(--cacert "$CA_FILE")
fi

loc=$(curl "${curl_head_args[@]}" "$REPO/releases/latest" 2>/dev/null |
	tr -d '\r' | sed -n 's/^[Ll]ocation:[[:space:]]*//p' | tail -n 1) || true
tag=""
if [[ "$loc" == "$REPO/releases/tag/"* ]]; then
	tag=${loc#"$REPO/releases/tag/"}
fi

expected=""
if [[ "$tag" =~ $SEMVER_RE && "$tag" != v0.0.0 ]]; then
	expected=$(tag_commit "$tag" || true)
	if [ -z "$expected" ]; then
		bad "could not resolve git commit for latest ghost-node release $tag"
	fi
elif [[ "$tag" =~ $LEGACY_RE ]]; then
	expected=${BASH_REMATCH[1]}
else
	bad "could not read the latest ghost-node release (got '$tag')"
fi

if [ -n "$expected" ]; then
	commit=$("$GETH" version 2>/dev/null </dev/null | sed -n 's/^Git Commit: *\([0-9a-f]\{40\}\)$/\1/p')
	if [[ -n "$commit" && "$commit" == "$expected"* ]]; then
		ok "installed geth $commit is the latest release $tag"
	else
		bad "installed geth commit '${commit:-unknown}' is not the latest release $tag"
	fi
fi

read -r -a check_units <<<"$UNITS_STR"
seed1_pid=""
active_units=()
for u in "${check_units[@]}"; do
	if ! systemctl is-active --quiet "$u"; then
		bad "$u is not running"
		continue
	fi
	active_units+=("$u")
	pid=$(systemctl show -p MainPID --value "$u")
	[ "$u" = ghost-seed@1 ] && seed1_pid=$pid
	exe=$(readlink "$PROC/$pid/exe" 2>/dev/null || true)
	if [ "$exe" = "$GETH" ]; then
		ok "$u runs the installed geth"
	else
		bad "$u runs '$exe', not the installed geth (restart it or run ghost-seed-update)"
	fi
done

now=$(date +%s)
gen="" num="" ts=""
read -r gen num ts <<<"$(timeout "$CMD_TIMEOUT" "$GETH" attach --exec 'var g = eth.getBlock(0); var b = eth.getBlock("latest"); g.hash + " " + b.number + " " + b.timestamp' \
	"$DATA/seed1/geth.ipc" 2>/dev/null </dev/null | tr -d '"')"

if [[ "${gen:-}" =~ ^0x[0-9a-fA-F]{64}$ ]]; then
	gen_mismatch=0
	for u in "${active_units[@]+"${active_units[@]}"}"; do
		[ "$u" = ghost-seed@1 ] && continue
		u_gen=$(timeout "$CMD_TIMEOUT" "$GETH" attach --exec 'eth.getBlock(0).hash' "$(ipc_of "$u")" 2>/dev/null </dev/null | tr -d '"')
		if ! [[ "${u_gen:-}" =~ ^0x[0-9a-fA-F]{64}$ ]]; then
			bad "could not read genesis hash from $u"
			gen_mismatch=1
		elif [ "$u_gen" != "$gen" ]; then
			bad "$u is on genesis $u_gen, not seed 1's genesis $gen"
			gen_mismatch=1
		fi
	done
	if [ "$gen_mismatch" = 0 ]; then
		ok "all active nodes share genesis ${gen:0:14}..."
	fi
fi

if [[ "${num:-}" =~ ^[0-9]+$ && "${ts:-}" =~ ^[0-9]+$ ]]; then
	if [ "$num" -eq 0 ]; then
		start_ts=""
		if [[ "$seed1_pid" =~ ^[0-9]+$ && "$seed1_pid" -gt 0 ]]; then
			start_ts=$(stat -c %Y "$PROC/$seed1_pid" 2>/dev/null || true)
		fi
		if [[ "$start_ts" =~ ^[0-9]+$ ]]; then
			uptime=$((now - start_ts))
			if [ "$uptime" -lt "$MAX_AGE" ]; then
				ok "seed 1 is at fresh genesis block 0 (started ${uptime}s ago, grace ${MAX_AGE}s)"
			else
				bad "seed 1 is still at genesis block 0 after ${uptime}s (limit ${MAX_AGE}s)"
			fi
		else
			bad "seed 1 is at genesis block 0 (could not determine uptime)"
		fi
	else
		age=$((now - ts))
		if [ "$age" -lt "$MAX_AGE" ]; then
			ok "seed 1's latest block $num is ${age}s old"
		else
			bad "seed 1's latest block $num is ${age}s old (limit ${MAX_AGE}s)"
		fi
	fi
else
	bad "could not read seed 1's latest block"
fi

exit "$fail"
