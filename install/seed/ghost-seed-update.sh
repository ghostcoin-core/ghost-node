#!/bin/bash
#
# Updates the Ghost public test network nodes on a seed/miner host (the seeds
# ghost-seed@N and the miner ghost-miner) to the latest signed ghost-node
# release, then restarts them one at a time.
#
# Reads legacy build-N-sha12 tags for migration. A new binary requires
# a numbered vMAJOR.MINOR.PATCH release at or above the installed build.
#
# Release verification:
#   * the release's install.sh must carry the release key's ed25519 signature
#     (checked with the key approved for these bytes by the offline root);
#   * the local approval checker verifies the separate, expiring offline
#     signature before the downloaded checker can be run;
#   * for vMAJOR.MINOR.PATCH releases, install.sh must pin the tag's build
#     number (MAJOR*1000000 + MINOR*1000 + PATCH) and the platform archive
#     SHA-256;
#   * ghost-verify-<platform> is downloaded and executed only when its SHA-256
#     matches the hash pinned in the signed install.sh;
#   * the archive's signature must pass both openssl and ghost-verify, and
#     SHA256SUMS must match both the archive and ghost-verify;
#   * the archive must contain only safe relative paths and a regular geth
#     executable whose `geth version` reports the release tag's commit.
# On any doubt it refuses and leaves the installed geth and running nodes alone.
#
# Rolling restart, intentional genesis resets, and non-destructive rollback:
#   * Normally (without --allow-reset), each restarted node must come back on
#     the same genesis at or above the prior network head with at least one
#     peer. If genesis changes or chaindata.old-* appears during an unattended
#     run, the updater refuses the reset and rolls back cleanly, instructing the
#     operator to re-run with --allow-reset for an intentional reset.
#   * With --allow-reset, seeds (ghost-seed@*) are restarted before the miner
#     (ghost-miner), and verify_cluster verifies every active unit is on
#     the new geth and new genesis with >= 1 peer, and (when ghost-miner is
#     active) advances to block >= 1 with a fresh head timestamp.
#   * On rollback, affected units are stopped, any newly created failed
#     chaindata is moved aside to chaindata.failed-<timestamp> (never deleted),
#     any chaindata.old-* moved aside during the run is restored to chaindata,
#     geth.previous is restored to geth, and affected units are started again.
#   * After a successful update, geth.previous is kept (overwritten on the next
#     update) so manual rollback remains available.
#
# Usage: ghost-seed-update.sh [--check] [--allow-reset]
#   --check        only report whether an update is due; change nothing
#   --allow-reset  explicitly allow an intentional testnet genesis reset

set -euo pipefail

REPO="${GHOST_SEED_REPO:-https://github.com/ghostcoin-core/ghost-node}"
REPO="${REPO%/}"
GIT_REPO="${GHOST_SEED_GIT_REPO:-$REPO.git}"
CA_FILE="${GHOST_SEED_CA_FILE:-}"
KEY=
AUTHORITY="${GHOST_SEED_UPDATE_ROOT:-/etc/ghost-seed/update-root.pub}"
AUTHORIZER="${GHOST_SEED_AUTHORIZER:-/etc/ghost-seed/ghost-verify}"
KEY_B64="${GHOST_SEED_KEY_B64:-MCowBQYDK2VwAyEA/5nNW/CysxPVl+S5p5VJxi2ywNlEl3HQ1/BzHSAQZ3A=}"
BIN="${GHOST_SEED_BIN:-/opt/ghost-seed/bin}"
GETH="$BIN/geth"
STATE="${GHOST_SEED_STATE:-/opt/ghost-seed/RELEASE}"
DATA="${GHOST_SEED_DATA:-/var/lib/ghost-seed}"
LOCK="${GHOST_SEED_LOCK:-/run/ghost-seed-update.lock}"
PLATFORM="${GHOST_SEED_PLATFORM:-linux-amd64}"
PROC="${GHOST_SEED_PROC:-/proc}"
WAIT_IPC_ATTEMPTS="${GHOST_SEED_WAIT_IPC_ATTEMPTS:-40}"
WAIT_IPC_INTERVAL="${GHOST_SEED_WAIT_IPC_INTERVAL:-3}"
WAIT_BACK_ATTEMPTS="${GHOST_SEED_WAIT_BACK_ATTEMPTS:-60}"
WAIT_BACK_INTERVAL="${GHOST_SEED_WAIT_BACK_INTERVAL:-5}"
RESET_WAIT_ATTEMPTS="${GHOST_SEED_ALLOW_RESET_WAIT:-60}"
RESET_WAIT_INTERVAL="${GHOST_SEED_RESET_WAIT_INTERVAL:-5}"
MAX_BLOCK_AGE="${GHOST_SEED_MAX_BLOCK_AGE:-300}"
CMD_TIMEOUT="${GHOST_SEED_CMD_TIMEOUT:-20}"
GIT_TIMEOUT="${GHOST_SEED_GIT_TIMEOUT:-30}"
GIT_RETRY_SLEEP="${GHOST_SEED_GIT_RETRY_SLEEP:-2}"

PLACEHOLDER=0000000000000000000000000000000000000000000000000000000000000000
SEMVER_PART='(0|[1-9][0-9]{0,2})'
SEMVER_RE="^v${SEMVER_PART}\.${SEMVER_PART}\.${SEMVER_PART}$"
LEGACY_RE='^build-([0-9]+)-([0-9a-f]{12})$'

log() { printf 'ghost-seed-update: %s\n' "$*"; }
refuse() {
	log "$*; refusing to update. Nothing was changed."
	exit 1
}
is_num() { [[ "${1:-}" =~ ^[0-9]+$ ]]; }
is_hash() { [[ "${1:-}" =~ ^0x[0-9a-fA-F]{64}$ ]]; }

# parse_tag TAG prints "<kind> <build>" where kind is "semver" or "legacy".
# Semver build number matches ghost-node release.yml: MAJOR*1000000 + MINOR*1000 + PATCH (> 0).
parse_tag() {
	if [[ "${1:-}" =~ $SEMVER_RE ]]; then
		local b=$((BASH_REMATCH[1] * 1000000 + BASH_REMATCH[2] * 1000 + BASH_REMATCH[3]))
		[ "$b" -gt 0 ] || return 1
		printf 'semver %s\n' "$b"
		return 0
	fi
	if [[ "${1:-}" =~ $LEGACY_RE ]]; then
		printf 'legacy %s\n' "${BASH_REMATCH[1]}"
		return 0
	fi
	return 1
}

# check_not_downgrade INSTALLED_TAG CANDIDATE_TAG returns 0 if CANDIDATE_TAG is
# allowed to replace INSTALLED_TAG, or prints a reason and returns 1 otherwise.
check_not_downgrade() {
	local installed_tag="${1:-}" candidate_tag="${2:-}"
	local inst_kind='' inst_build='' cand_kind='' cand_build=''
	read -r cand_kind cand_build <<<"$(parse_tag "$candidate_tag" || true)"
	if [ -z "$cand_kind" ]; then
		printf 'could not parse candidate release tag %s\n' "$candidate_tag"
		return 1
	fi
	[ -n "$installed_tag" ] || return 0
	read -r inst_kind inst_build <<<"$(parse_tag "$installed_tag" || true)"
	if [ "$inst_kind" = semver ] && [ "$cand_kind" = legacy ]; then
		printf 'the latest release %s is a legacy build older than the installed %s\n' "$candidate_tag" "$installed_tag"
		return 1
	fi
	if [ -n "$inst_kind" ] && [ "$inst_kind" = "$cand_kind" ] && [ "$inst_build" -gt "$cand_build" ]; then
		printf 'the latest release %s is older than the installed %s\n' "$candidate_tag" "$installed_tag"
		return 1
	fi
	return 0
}

# tag_commit TAG prints the 40-char commit SHA TAG points to (peeling annotated tags).
tag_commit() {
	local raw sha
	for _ in 1 2 3; do
		raw=$(GIT_TERMINAL_PROMPT=0 timeout "$GIT_TIMEOUT" git ls-remote --tags "$GIT_REPO" "refs/tags/$1" "refs/tags/$1^{}" 2>/dev/null) || {
			sleep "$GIT_RETRY_SLEEP"
			continue
		}
		sha=$(printf '%s\n' "$raw" | awk -v t="$1" '
			$2 == "refs/tags/" t "^{}" { peeled = $1 }
			$2 == "refs/tags/" t       { direct = $1 }
			END { print (peeled != "" ? peeled : direct) }
		')
		if [[ "$sha" =~ ^[0-9a-f]{40}$ ]]; then
			printf '%s\n' "$sha"
			return 0
		fi
		sleep "$GIT_RETRY_SLEEP"
	done
	return 1
}

# commit_of prints the Git Commit a geth executable reports.
commit_of() {
	"$1" version 2>/dev/null </dev/null | sed -n 's/^Git Commit: *\([0-9a-f]\{40\}\)$/\1/p'
}

# units prints enabled or running node units: seeds first, then the miner.
units() {
	local seeds miner u
	seeds=$(systemctl list-units --plain --no-legend --all 'ghost-seed@*.service' |
		awk '{print $1}' | sort -u) || return 1
	for u in $seeds; do
		if systemctl is-enabled --quiet "$u" 2>/dev/null || systemctl is-active --quiet "$u"; then
			printf '%s\n' "$u"
		fi
	done
	miner=$(systemctl list-units --plain --no-legend --all 'ghost-miner.service' |
		awk '{print $1}' | sort -u) || return 1
	for u in $miner; do
		if systemctl is-enabled --quiet "$u" 2>/dev/null || systemctl is-active --quiet "$u"; then
			printf '%s\n' "$u"
		fi
	done
}

# stale_units prints units whose process is not running the installed geth.
stale_units() {
	local u pid
	for u in $(units); do
		pid=$(systemctl show -p MainPID --value "$u")
		if [ "$pid" = 0 ] || [ "$(readlink "$PROC/$pid/exe" 2>/dev/null || true)" != "$GETH" ]; then
			printf '%s\n' "$u"
		fi
	done
}

datadir_of() {
	case "$1" in
	ghost-seed@*.service)
		local i=${1#ghost-seed@}
		printf '%s/seed%s\n' "$DATA" "${i%.service}"
		;;
	ghost-miner.service) printf '%s/miner\n' "$DATA" ;;
	esac
}

ipc_of() {
	printf '%s/geth.ipc\n' "$(datadir_of "$1")"
}

# node_info IPC prints "<genesis_hash> <block> <timestamp> <peers>".
node_info() {
	timeout "$CMD_TIMEOUT" "$GETH" attach --exec \
		'var g = eth.getBlock(0); var b = eth.getBlock("latest"); g.hash + " " + b.number + " " + b.timestamp + " " + admin.peers.length' \
		"$1" 2>/dev/null </dev/null | tr -d '"'
}

# The node renames chaindata to a sibling on a test network reset.
# A directory keeps its device and inode across that rename. Record those
# two numbers rather than guessing which dated sibling is the original.
data_identity() {
	if [ -L "$1" ]; then return 1; fi
	if [ ! -e "$1" ]; then printf '%s\n' '-'; return; fi
	[ -d "$1" ] && stat -c '%d:%i' -- "$1"
}

moved_data() {
	local dir="$1/geth/chaindata" wanted="$2" path current
	[ "$wanted" != - ] || return 0
	current=$(data_identity "$dir") || return 1
	[ "$current" != "$wanted" ] || return 0
	for path in "$dir".old-*; do
		if [ ! -d "$path" ] || [ -L "$path" ]; then continue; fi
		if [ "$(data_identity "$path")" = "$wanted" ]; then
			printf '%s\n' "$path"
			return 0
		fi
	done
	return 1
}

# list_chaindata_old DATADIR prints sorted chaindata.old-* paths under DATADIR/geth.
list_chaindata_old() {
	local d="$1/geth"
	[ -d "$d" ] || return 0
	find "$d" -maxdepth 1 -mindepth 1 -type d -name 'chaindata.old-*' 2>/dev/null | sort
}

# find_new_chaindata_old DATADIR BEFORE_LIST prints any newly created chaindata.old-* dir.
find_new_chaindata_old() {
	local after
	after=$(list_chaindata_old "$1")
	comm -13 <(printf '%s\n' "$2" | sed '/^$/d') <(printf '%s\n' "$after" | sed '/^$/d') | tail -n 1
}

# network_head prints the highest block any running node reports.
network_head() {
	local best=0 u gen blk ts peers
	for u in $(units); do
		gen='' blk='' ts='' peers=''
		read -r gen blk ts peers <<<"$(node_info "$(ipc_of "$u")")" || true
		is_num "$blk" || continue
		[ "$blk" -gt "$best" ] && best=$blk
	done
	echo "$best"
}

# wait_ipc_up UNIT waits for UNIT to run the installed geth and answer IPC with
# a valid genesis hash, block number, timestamp, and peer count. Fails fast if
# the unit crash-loops (NRestarts >= 3).
wait_ipc_up() {
	local u="$1"
	local ipc pid gen blk ts peers cur_restarts
	ipc=$(ipc_of "$u")
	for _ in $(seq 1 "$WAIT_IPC_ATTEMPTS"); do
		sleep "$WAIT_IPC_INTERVAL"
		cur_restarts=$(systemctl show -p NRestarts --value "$u" 2>/dev/null || echo 0)
		if is_num "$cur_restarts" && [ "$cur_restarts" -ge 3 ]; then
			log "$u crash-looped ($cur_restarts restarts) on the new geth"
			return 1
		fi
		systemctl is-active --quiet "$u" || continue
		pid=$(systemctl show -p MainPID --value "$u")
		if [ "$pid" = 0 ] || [ "$(readlink "$PROC/$pid/exe" 2>/dev/null || true)" != "$GETH" ]; then
			continue
		fi
		gen='' blk='' ts='' peers=''
		read -r gen blk ts peers <<<"$(node_info "$ipc")" || true
		if is_hash "$gen" && is_num "$blk" && is_num "$ts" && is_num "$peers"; then
			return 0
		fi
	done
	return 1
}

# wait_back UNIT TARGET_HEAD EXPECTED_GENESIS waits for UNIT to stay on
# EXPECTED_GENESIS and reach block >= TARGET_HEAD with >= 1 peer.
wait_back() {
	local u="$1" target_head="$2" expected_gen="$3"
	local ipc pid gen blk ts peers cur_restarts
	ipc=$(ipc_of "$u")
	for _ in $(seq 1 "$WAIT_BACK_ATTEMPTS"); do
		cur_restarts=$(systemctl show -p NRestarts --value "$u" 2>/dev/null || echo 0)
		if is_num "$cur_restarts" && [ "$cur_restarts" -ge 3 ]; then
			log "$u crash-looped ($cur_restarts restarts) while syncing"
			return 1
		fi
		if systemctl is-active --quiet "$u"; then
			pid=$(systemctl show -p MainPID --value "$u")
			if [ "$pid" != 0 ] && [ "$(readlink "$PROC/$pid/exe" 2>/dev/null || true)" = "$GETH" ]; then
				gen='' blk='' ts='' peers=''
				read -r gen blk ts peers <<<"$(node_info "$ipc")" || true
				if is_hash "$gen" && is_num "$blk" && is_num "$peers"; then
					if [ -n "$expected_gen" ] && [ "$gen" != "$expected_gen" ]; then
						log "$u switched to unexpected genesis $gen (expected $expected_gen)"
						return 1
					fi
					if [ "$blk" -ge "$target_head" ] && [ "$peers" -ge 1 ]; then
						log "$u is back at block $blk with $peers peers"
						return 0
					fi
				fi
			fi
		fi
		sleep "$WAIT_BACK_INTERVAL"
	done
	return 1
}

# Check the entire planned group after restart. No unit may disappear from
# verification by becoming inactive after an earlier successful check.
verify_cluster() {
	local phase="$1" all_units="$2" target_gen="$3"
	local has_miner=0 u pid ipc gen blk ts peers cur_restarts
	[ -n "$all_units" ] || return 1
	for u in $all_units; do
		[ "$u" = ghost-miner.service ] && has_miner=1
	done

	local iter all_ok highest_blk highest_ts now age status_line
	for iter in $(seq 1 "$RESET_WAIT_ATTEMPTS"); do
		all_ok=1
		highest_blk=0
		highest_ts=0
		status_line=""
		for u in $all_units; do
			cur_restarts=$(systemctl show -p NRestarts --value "$u" 2>/dev/null || echo 0)
			if is_num "$cur_restarts" && [ "$cur_restarts" -ge 3 ]; then
				log "$u crash-looped ($cur_restarts restarts) during $phase verification"
				return 1
			fi
			if ! systemctl is-active --quiet "$u"; then
				all_ok=0
				status_line+="$u=inactive "
				continue
			fi
			pid=$(systemctl show -p MainPID --value "$u")
			if [ "$pid" = 0 ] || [ "$(readlink "$PROC/$pid/exe" 2>/dev/null || true)" != "$GETH" ]; then
				all_ok=0
				status_line+="$u=wrong-exe "
				continue
			fi
			ipc=$(ipc_of "$u")
			gen='' blk='' ts='' peers=''
			read -r gen blk ts peers <<<"$(node_info "$ipc")" || true
			if ! is_hash "$gen" || ! is_num "$blk" || ! is_num "$ts" || ! is_num "$peers"; then
				all_ok=0
				status_line+="$u=no-ipc "
				continue
			fi
			if [ -z "$target_gen" ]; then target_gen="$gen"; fi
			status_line+="$u(blk=$blk,peers=$peers) "
			if [ "$gen" != "$target_gen" ] || [ "$peers" -lt 1 ]; then
				all_ok=0
				continue
			fi
			if [ "$has_miner" = 1 ] && [ "$blk" -lt 1 ]; then
				all_ok=0
			fi
			if [ "$blk" -gt "$highest_blk" ]; then
				highest_blk=$blk
				highest_ts=$ts
			fi
		done
		if [ "$all_ok" = 1 ] && [ "$has_miner" = 1 ]; then
			now=$(date +%s)
			age=$((now - highest_ts))
			if [ "$highest_blk" -lt 1 ] || [ "$age" -ge "$MAX_BLOCK_AGE" ]; then
				all_ok=0
			fi
		fi
		if [ "$all_ok" = 1 ]; then
			log "$phase health check passed on $target_gen (attempt $iter): ${status_line% }"
			return 0
		fi
		sleep "$RESET_WAIT_INTERVAL"
	done
	log "$phase health check timed out on $target_gen: ${status_line% }"
	return 1
}

main() {
	umask 022
	export LC_ALL=C PATH="${GHOST_SEED_PATH:-/usr/sbin:/usr/bin:/sbin:/bin}"

	local check_only=0
	local allow_reset=0
	while [ "$#" -gt 0 ]; do
		case "$1" in
		--check) check_only=1 ;;
		--allow-reset) allow_reset=1 ;;
		*)
			echo "usage: ghost-seed-update [--check] [--allow-reset]" >&2
			exit 2
			;;
		esac
		shift
	done

	[ "$(id -u)" = 0 ] || refuse "must run as root"

	exec 9>"$LOCK"
	flock -n 9 || refuse "another ghost-seed-update is running"

	work=$(mktemp -d "${TMPDIR:-/tmp}/ghost-seed-update.XXXXXX")
	trap 'rm -rf "$work"' EXIT

	local curl_head_args=(
		-fsSI --proto "=https" --tlsv1.2
		--connect-timeout 30 --retry 3 --user-agent ghost-seed-update
	)
	local curl_fetch_args=(
		-fsSL --proto "=https" --proto-redir "=https" --tlsv1.2 --max-redirs 8
		--connect-timeout 30 --retry 3 --user-agent ghost-seed-update
	)
	if [ -n "$CA_FILE" ]; then
		curl_head_args+=(--cacert "$CA_FILE")
		curl_fetch_args+=(--cacert "$CA_FILE")
	fi

	fetch() {
		curl "${curl_fetch_args[@]}" --output "$2" "$1" 2>"$work/curl.log" ||
			refuse "could not download $1: $(tail -n 2 "$work/curl.log" | tr '\n' ' ')"
	}

	# ossl_verify FILE: FILE.sig is the release key's raw ed25519 signature of FILE.
	ossl_verify() {
		[ "$(wc -c <"$1.sig" | tr -d ' ')" = 64 ] || refuse "the signature of $(basename "$1") is not a 64-byte ed25519 signature"
		openssl pkeyutl -verify -pubin -inkey "$KEY" -rawin -in "$1" -sigfile "$1.sig" >"$work/ossl.log" 2>&1 ||
			refuse "openssl says the signature of $(basename "$1") does not match the release key"
	}

	local installed_commit installed_tag downgrade_reason=''
	installed_commit=
	local pending=0 phase="" recorded_units="" data_ids="" receipt installed_hash='' approved_hash='' recorded_binary='' actual_binary='' new_binary=''
	receipt=$(cat "$STATE") || refuse "enroll the installed release before updating"
	installed_tag=${receipt%% *}
	parse_tag "$installed_tag" >/dev/null || refuse "invalid installed release"
	if [ "$receipt" != "$installed_tag" ]; then
		[[ "$receipt" =~ ^[^[:space:]]+\ ([0-9a-f]{64})\ ([0-9a-f]{64})(\ (pending|activating|recovering)\ ([^[:space:]]+)\ ([0-9:,-]+))?$ ]] ||
			refuse "invalid installed approval"
		installed_hash=${BASH_REMATCH[1]}
		recorded_binary=${BASH_REMATCH[2]}
		if [ -n "${BASH_REMATCH[3]:-}" ]; then
			pending=1
			phase="${BASH_REMATCH[4]}"
			recorded_units="${BASH_REMATCH[5]}"
			data_ids="${BASH_REMATCH[6]}"
		fi
		actual_binary=$(sha256sum "$GETH" | cut -d' ' -f1) || refuse "could not hash installed geth"
	fi
	if [ "$pending" = 0 ] && [ "$recorded_binary" = "$actual_binary" ]; then
		installed_commit=$(commit_of "$GETH") || true
	fi
	local up_to_date=0
	if [ "$pending" = 1 ] && [ "$check_only" = 1 ]; then
		log "activation or recovery is still due for $installed_tag"
		exit 3
	fi

	# The previous receipt and executable must match the pair saved
	# before rollout. A mismatched live executable is never a backup.
	backup_hash() {
		sha256sum "$BIN/geth.previous" "$STATE.previous" | sha256sum | cut -d' ' -f1
	}
	verified_backup() {
		local saved actual
		[ -f "$BIN/geth.previous" ] && [ -f "$STATE.previous" ] && [ -f "$STATE.previous.sha256" ] || return 1
		saved=$(cat "$STATE.previous.sha256") || return 1
		actual=$(backup_hash) || return 1
		[[ "$saved" =~ ^[0-9a-f]{64}$ && "$saved" = "$actual" ]]
	}
	local planned_units
	planned_units=$(units) || refuse "could not enumerate installed units"
	[ -n "$planned_units" ] || refuse "no units available to confirm activation"
	# Compare the whole recorded group before a retry. Never restart
	# a unit just because its name appears in a file on disk.
	local group
	group=$(printf '%s\n' "$planned_units" | paste -sd, -)
	if [ "$pending" = 1 ] && [ "$recorded_units" != "$group" ]; then
		refuse "restore the pending unit group before retrying: $recorded_units"
	fi
	local restarted=()
	local -A moved_chaindata=()

	local -A original_data=()
	local -a ids=()
	local unit base identity index=0
	if [ "$pending" = 1 ]; then
		IFS=, read -r -a ids <<<"$data_ids"
	fi
	for unit in $planned_units; do
		base=$(datadir_of "$unit")
		if [ "$pending" = 1 ]; then
			identity="${ids[index]:-}"
			[[ "$identity" =~ ^([0-9]+:[0-9]+|-)$ ]] || refuse "invalid pending data record"
		else
			identity=$(data_identity "$base/geth/chaindata") || refuse "cannot record $unit data"
			ids+=("$identity")
		fi
		original_data["$unit"]=$identity
		index=$((index + 1))
	done
	[ "$index" = "${#ids[@]}" ] || refuse "pending directory count changed"
	data_ids=$(IFS=,; echo "${ids[*]}")

	local approval="$installed_tag $installed_hash $recorded_binary"
	save_phase() {
		printf '%s %s %s %s\n' "$approval" "$1" "$group" "$data_ids" >"$STATE.new" || refuse "could not write approved release phase $1"
		sync -f "$STATE.new" || refuse "could not flush $1"
		mv -fT "$STATE.new" "$STATE" || refuse "could not record $1"
		sync -f "$STATE" || refuse "could not persist $1"
	}

	rollback() {
		local failed_unit="${1:-}"
		local reason="${2:-did not come back healthy}"
		if [ "$up_to_date" = 1 ]; then
			log "$reason. Keeping confirmed $tag"
		else
			log "$reason; rolling back to previous geth"
		fi
		local to_restore=()
		local r seen old_cd dd failed_ts failed_cd
		for r in "${restarted[@]+"${restarted[@]}"}"; do
			to_restore+=("$r")
		done
		if [ -n "$failed_unit" ]; then
			seen=0
			for r in "${to_restore[@]+"${to_restore[@]}"}"; do
				[ "$r" = "$failed_unit" ] && seen=1
			done
			[ "$seen" = 0 ] && to_restore+=("$failed_unit")
		fi
		if [ "$up_to_date" = 1 ]; then
			# Do not interrupt successful, unaffected restarts. Stop
			# the failed unit and any unit whose data needs restoration.
			to_restore=()
			for r in $planned_units; do
				if [ "$r" = "$failed_unit" ] || [ -n "${moved_chaindata[$r]:-}" ]; then
					to_restore+=("$r")
				fi
			done
		fi
		# An earlier attempt may already have restarted any subset of
		# the cluster. A failed retry must recover those processes too.
		if [ "$pending" = 1 ]; then
			to_restore=()
			for r in $planned_units; do to_restore+=("$r"); done
		fi
		if [ "$up_to_date" = 1 ] || verified_backup; then
			if [ "$up_to_date" = 0 ]; then save_phase recovering; fi
			for r in "${to_restore[@]+"${to_restore[@]}"}"; do
				systemctl stop "$r" || refuse "could not stop $r during recovery"
			done
			failed_ts=$(date -u +%Y%m%dT%H%M%SZ)
			for r in "${to_restore[@]+"${to_restore[@]}"}"; do
				old_cd="${moved_chaindata[$r]:-}"
				dd=$(datadir_of "$r")
				if [ "${original_data[$r]}" != - ]; then
					old_cd=$(moved_data "$dd" "${original_data[$r]}") || refuse "cannot locate original data for $r"
				fi
				if [ -n "$old_cd" ] && [ -d "$old_cd" ]; then
					if [ -e "$dd/geth/chaindata" ]; then
						failed_cd="$dd/geth/chaindata.failed-$failed_ts"
						while [ -e "$failed_cd" ]; do
							failed_cd="${failed_cd}-1"
						done
						log "moving failed chaindata for $r aside to $failed_cd"
						mv "$dd/geth/chaindata" "$failed_cd"
					fi
					log "restoring pre-reset chaindata for $r from $old_cd"
					mv -T "$old_cd" "$dd/geth/chaindata"
					sync -f "$dd/geth"
				fi
			done
			if [ "$up_to_date" = 1 ]; then
				refuse "inspect the failed service and restored data before restarting it"
			fi
			verified_backup || refuse "the backup changed during recovery"
			cp -p "$BIN/geth.previous" "$BIN/geth.restore" || refuse "could not stage the previous executable"
			sync -f "$BIN/geth.restore" || refuse "could not flush the previous executable"
			mv -fT "$BIN/geth.restore" "$GETH" || refuse "could not restore the previous executable"
			sync -f "$GETH" || refuse "could not persist the previous executable"
			# Recovery restores availability. Keep the highest recorded
			# approval and its exact digests even across repeated failures.
			log "restored the previous executable, keeping the highest approval"
			for r in "${to_restore[@]+"${to_restore[@]}"}"; do
				systemctl start "$r" || log "warning: failed to start $r during recovery"
			done
			# The backup and data are back and all affected services
			# have been started or reported failed. A network outage on
			# the old release must not prevent a later signed upgrade.
			save_phase pending
			verify_cluster recovery "${to_restore[*]}" "" ||
				refuse "the previous executable needs attention. An approved upgrade can be retried"
		else
			log "warning: no verified previous release. Manual recovery required"
		fi
		exit 1
	}

	if [ "$pending" = 1 ]; then
		if [ "$phase" = recovering ] || [ "$phase" = activating ]; then
			rollback "" "resuming local recovery after interruption"
		fi
		# An interrupted reset must finish restoring the original chain
		# before this or a newer release gets another attempt.
		for unit in $planned_units; do
			base=$(datadir_of "$unit")
			identity=$(moved_data "$base" "${original_data[$unit]}") || refuse "cannot locate original data for $unit"
			[ -z "$identity" ] || rollback "" "interrupted activation moved chain data for $unit"
		done
	fi
	# The newest release, from the latest-release redirect.
	local loc tag=''
	loc=$(curl "${curl_head_args[@]}" "$REPO/releases/latest" 2>/dev/null |
		tr -d '\r' | sed -n 's/^[Ll]ocation:[[:space:]]*//p' | tail -n 1) || true
	if [[ "$loc" == "$REPO/releases/tag/"* ]]; then
		tag=${loc#"$REPO/releases/tag/"}
	fi
	local tag_kind='' tag_build=''
	read -r tag_kind tag_build <<<"$(parse_tag "$tag" || true)"
	[ -n "$tag_kind" ] || refuse "could not read the latest release tag (got '$tag')"

	local expected_commit='' short='' resolved=''
	if [ "$tag_kind" = semver ]; then
		expected_commit=$(tag_commit "$tag") || refuse "could not resolve the git commit for release tag $tag"
	else
		[[ "$tag" =~ $LEGACY_RE ]] || refuse "internal error parsing legacy tag $tag"
		short=${BASH_REMATCH[2]}
		resolved=$(tag_commit "$tag" || true)
		if [ -n "$resolved" ]; then
			[[ "$resolved" == "$short"* ]] || refuse "tag $tag resolves to commit $resolved, not $short"
			expected_commit=$resolved
		else
			expected_commit=$short
		fi
	fi

	log "latest release $tag (commit ${expected_commit:0:12}); installed geth commit ${installed_commit:-unknown} (${installed_tag:-no release recorded})"

	if [ -n "$installed_tag" ]; then
		if ! downgrade_reason=$(check_not_downgrade "$installed_tag" "$tag"); then
			refuse "$downgrade_reason"
		fi
	fi

	if [[ "$installed_tag" = "$tag" && -n "$installed_commit" && "$installed_commit" == "$expected_commit"* &&
		"$recorded_binary" = "$actual_binary" ]]; then
		up_to_date=1
	fi

	if [ "$up_to_date" = 1 ] && [ -z "$(stale_units)" ]; then
		log "every node already runs $tag"
		exit 0
	fi
	if [ "$check_only" = 1 ]; then
		log "an update to $tag is due"
		exit 3
	fi

	local dl="$REPO/releases/download/$tag"
	if [ "$up_to_date" = 0 ]; then
		local asset="ghost-node-$PLATFORM.tar.gz"
		local pinned archive_pinned script_build vhash vstatus ahash sum_asset sum_verify m new_commit

		# 1. Use only an independently installed verifier and offline root
		# to bind this exact script to the current release key. No downloaded
		# executable is run until both signatures and the time window pass.
		local root_b64
		[ "$tag_kind" = semver ] || refuse "a new release needs a signed build number"
		[ -x "$AUTHORIZER" ] || refuse "the local approval checker is not installed"
		root_b64=$(openssl pkey -pubin -in "$AUTHORITY" -outform DER | openssl base64 -A) ||
			refuse "the local update authority is missing or invalid"
		if [ -z "$root_b64" ] || [ "$root_b64" = "$KEY_B64" ]; then
			refuse "the update authority must be independent of the old release key"
		fi
		fetch "$dl/install.sh" "$work/install.sh"
		fetch "$dl/install.sh.sig" "$work/install.sh.sig"
		fetch "$dl/install.sh.root.sig" "$work/install.sh.root.sig"
		"$AUTHORIZER" --approve "$root_b64" "$work/install.sh" >"$work/approved.pub" ||
			refuse "the installer lacks a current independent approval"
		KEY="$work/approved.pub"
		approved_hash=$(sha256sum "$work/install.sh" | cut -d' ' -f1)
		if [ "$tag" = "$installed_tag" ] && [ "$approved_hash" != "$installed_hash" ]; then
			refuse "replacing a recorded build requires the same approved installer"
		fi
		ossl_verify "$work/install.sh"
		pinned=$(sed -n "s/^$PLATFORM \([0-9a-f]\{64\}\)\$/\1/p" "$work/install.sh" | head -n 1)
		if [ -z "$pinned" ] || [ "$pinned" = "$PLACEHOLDER" ]; then
			refuse "the release's install.sh pins no ghost-verify hash for $PLATFORM"
		fi
		archive_pinned=$(sed -n "s/^$asset \([0-9a-f]\{64\}\)\$/\1/p" "$work/install.sh" | head -n 1)
		if [ "$tag_kind" = semver ]; then
			script_build=$(sed -n 's/^release_build=\([0-9][0-9]*\)$/\1/p' "$work/install.sh" | head -n 1)
			[ "$script_build" = "$tag_build" ] ||
				refuse "the release's install.sh pins release_build='${script_build:-none}', not $tag_build for $tag"
			if [ -z "$archive_pinned" ] || [ "$archive_pinned" = "$PLACEHOLDER" ]; then
				refuse "the release's install.sh pins no archive hash for $asset"
			fi
		fi

		# 2. ghost-verify, by its pinned hash.
		fetch "$dl/ghost-verify-$PLATFORM" "$work/ghost-verify"
		vhash=$(sha256sum "$work/ghost-verify" | cut -d' ' -f1)
		[ "$vhash" = "$pinned" ] || refuse "ghost-verify has the SHA-256 $vhash, not the pinned $pinned"
		chmod 700 "$work/ghost-verify"

		# 3. The archive and its signature, checked by openssl, ghost-verify,
		#    install.sh's pinned archive hash (when present), and SHA256SUMS.
		fetch "$dl/$asset" "$work/$asset"
		fetch "$dl/$asset.sig" "$work/$asset.sig"
		ossl_verify "$work/$asset"
		vstatus=0
		"$work/ghost-verify" "$KEY" "$work/$asset" "$work/$asset.sig" >"$work/verify.log" 2>&1 </dev/null || vstatus=$?
		[ "$vstatus" = 0 ] || refuse "ghost-verify rejects the signature of $asset (status $vstatus)"
		ahash=$(sha256sum "$work/$asset" | cut -d' ' -f1)
		if [ -n "$archive_pinned" ] && [ "$archive_pinned" != "$PLACEHOLDER" ]; then
			[ "$ahash" = "$archive_pinned" ] ||
				refuse "$asset has the SHA-256 $ahash, not the $archive_pinned pinned in install.sh"
		fi
		fetch "$dl/SHA256SUMS" "$work/SHA256SUMS"
		sum_asset=$(awk -v f="$asset" '$2 == f { print $1 }' "$work/SHA256SUMS" | head -n 1)
		[ "$sum_asset" = "$ahash" ] ||
			refuse "SHA256SUMS lists '${sum_asset:-none}' for $asset, not $ahash"
		sum_verify=$(awk -v f="ghost-verify-$PLATFORM" '$2 == f { print $1 }' "$work/SHA256SUMS" | head -n 1)
		[ "$sum_verify" = "$vhash" ] ||
			refuse "SHA256SUMS lists '${sum_verify:-none}' for ghost-verify-$PLATFORM, not $vhash"
		log "$asset of $tag is signed by the release key and matches checksums"

		# 4. Unpack and check the geth inside.
		tar -tzf "$work/$asset" >"$work/members" 2>/dev/null || refuse "the release archive cannot be read"
		while IFS= read -r m; do
			if [[ "$m" == /* || "$m" == .. || "$m" == ../* || "$m" == */../* || "$m" == */.. ]]; then
				refuse "the release archive holds an unexpected entry: $m"
			fi
		done <"$work/members"
		mkdir "$work/release"
		tar -xzf "$work/$asset" -C "$work/release" --no-same-owner 2>/dev/null || refuse "the release archive cannot be unpacked"
		{ [ -f "$work/release/geth" ] && [ ! -L "$work/release/geth" ]; } || refuse "the release archive holds no geth executable"
		chmod 755 "$work/release/geth"
		new_commit=$(commit_of "$work/release/geth") || true
		[[ -n "$new_commit" && "$new_commit" == "$expected_commit"* ]] ||
			refuse "the release's geth reports commit '${new_commit:-none}', not $expected_commit"

		# 5. Stage the binary and the receipt before changing either.
		# Commit the receipt first. Interruption after this rename permits
		# only the approved bytes or a newer release, even if geth is old.
		[ -f "$GETH" ] || refuse "the installed geth is missing"
		cp "$work/release/geth" "$BIN/geth.new"
		chmod 755 "$BIN/geth.new"
		new_binary=$(sha256sum "$BIN/geth.new" | cut -d' ' -f1)
		if [ "$tag" = "$installed_tag" ] && [ "$new_binary" != "$recorded_binary" ]; then
			refuse "the approved executable differs from the recorded build"
		fi
		# An interrupted rollout never supplies the last working executable.
		if [ "$pending" = 0 ] && [ "$recorded_binary" = "$actual_binary" ]; then
			cp -p "$GETH" "$BIN/geth.previous.new"
			if [ -n "$recorded_binary" ]; then
				[ "$(sha256sum "$BIN/geth.previous.new" | cut -d' ' -f1)" = "$recorded_binary" ] ||
					refuse "the installed binary changed while preparing rollback"
			fi
			mv -fT "$BIN/geth.previous.new" "$BIN/geth.previous"
			printf '%s\n' "$receipt" >"$STATE.previous" || refuse "could not save previous release"
			backup_hash >"$STATE.previous.sha256" || refuse "could not record previous release"
		fi
		verified_backup || refuse "no verified previous executable and receipt for recovery"
		# On Linux sync -f flushes the filesystem containing each path.
		# The state and binary may live on different filesystems.
		sync -f "$BIN/geth.new" "$STATE.previous.sha256"
		approval="$tag $approved_hash $new_binary"
		save_phase activating
		mv -fT "$BIN/geth.new" "$GETH" || refuse "could not install approved release. Retry this release"
		sync -f "$GETH"
		log "installed geth $new_commit"
	else
		log "geth is already $tag; restarting the nodes still running an older executable"
	fi

	local reset_mode=0
	local new_genesis=""
	local u dd ipc before_old unit_old_gen _blk _ts _peers head=0 new_old gen blk ts peers genesis_changed

	local rollout
	if [ "$up_to_date" = 0 ]; then
		rollout="$planned_units"
	else
		rollout=$(stale_units) || refuse "could not enumerate stale units"
	fi
	for u in $rollout; do
		dd=$(datadir_of "$u")
		ipc=$(ipc_of "$u")
		before_old=$(list_chaindata_old "$dd")

		unit_old_gen='' _blk='' _ts='' _peers=''
		read -r unit_old_gen _blk _ts _peers <<<"$(node_info "$ipc")" || true
		is_hash "$unit_old_gen" || unit_old_gen=""

		if [ "$reset_mode" = 0 ]; then
			head=$(network_head)
			log "restarting $u (network head $head)"
		else
			log "restarting $u (genesis-reset mode, target genesis $new_genesis)"
		fi

		if ! systemctl restart "$u"; then
			new_old=$(find_new_chaindata_old "$dd" "$before_old")
			[ -n "$new_old" ] && moved_chaindata["$u"]="$new_old"
			rollback "$u" "could not restart $u"
		fi

		if ! wait_ipc_up "$u"; then
			new_old=$(find_new_chaindata_old "$dd" "$before_old")
			[ -n "$new_old" ] && moved_chaindata["$u"]="$new_old"
			rollback "$u" "$u failed to start or open IPC on the new geth"
		fi

		new_old=$(find_new_chaindata_old "$dd" "$before_old")
		if [ -n "$new_old" ]; then
			moved_chaindata["$u"]="$new_old"
			log "$u moved stale chaindata aside to $new_old"
		fi

		gen='' blk='' ts='' peers=''
		read -r gen blk ts peers <<<"$(node_info "$ipc")" || true
		if ! is_hash "$gen" || ! is_num "$blk"; then
			rollback "$u" "$u stopped responding on IPC immediately after startup"
		fi

		if [ "$reset_mode" = 0 ]; then
			genesis_changed=0
			if [ -n "$unit_old_gen" ] && [ "$gen" != "$unit_old_gen" ]; then
				genesis_changed=1
			fi
			if [ "$genesis_changed" = 1 ] || [ -n "$new_old" ]; then
				if [ "$allow_reset" != 1 ]; then
					rollback "$u" "genesis or chaindata reset detected on $u (${unit_old_gen:-unknown} -> $gen); re-run with --allow-reset for an intentional testnet genesis reset"
				fi
				reset_mode=1
				new_genesis="$gen"
				log "--allow-reset active; genesis reset detected on $u (${unit_old_gen:-unknown} -> $new_genesis, block $blk); restarting remaining nodes onto the new genesis"
			elif [ "$allow_reset" = 1 ] && [ "$blk" -lt "$head" ]; then
				reset_mode=1
				new_genesis="$gen"
				log "--allow-reset active on $u (genesis $new_genesis, block $blk < prior head $head); restarting remaining nodes"
			fi
		fi

		if [ "$reset_mode" = 1 ]; then
			if [ "$gen" != "$new_genesis" ]; then
				rollback "$u" "$u started on genesis $gen, expected $new_genesis"
			fi
			log "$u is up on new genesis $new_genesis at block $blk ($peers peers)"
			restarted+=("$u")
		else
			if ! wait_back "$u" "$head" "$unit_old_gen"; then
				if [ -z "${moved_chaindata[$u]:-}" ]; then
					new_old=$(find_new_chaindata_old "$dd" "$before_old")
					[ -n "$new_old" ] && moved_chaindata["$u"]="$new_old"
				fi
				rollback "$u" "$u did not come back at network head $head with peers"
			fi
			restarted+=("$u")
		fi
	done

	if [ "$reset_mode" = 1 ]; then
		verify_cluster genesis-reset "$planned_units" "$new_genesis" || rollback "" "nodes did not peer and advance on new genesis $new_genesis"
	elif [ "$up_to_date" = 0 ]; then
		verify_cluster activation "$planned_units" "$gen" || rollback "" "activation health check failed"
	fi

	if [ "$up_to_date" = 0 ]; then
		local final_units
		final_units=$(units) || rollback "" "could not verify activated units"
		[ "$final_units" = "$planned_units" ] || rollback "" "the units changed during activation"
		[ "$(sha256sum "$GETH" | cut -d' ' -f1)" = "$new_binary" ] || rollback "" "executable changed during startup"
		printf '%s %s %s\n' "$tag" "$approved_hash" "$new_binary" >"$STATE.new" || refuse "could not write activation"
		sync -f "$STATE.new"
		mv -fT "$STATE.new" "$STATE" || refuse "could not record activation"
		sync -f "$STATE"
	fi
	log "every node runs $tag (previous geth kept at $BIN/geth.previous)"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
	main "$@"
fi
