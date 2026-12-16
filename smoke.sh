#!/usr/bin/env bash
set -euo pipefail
# smoke.sh - Check implementatiopn against age & sops

bin=${1:-}
if [[ -z $bin ]]
then
	bin=$(dirname -- "${BASH_SOURCE[0]}")/rages
	[[ -f $bin && -x $bin ]] ||
		bin=rages
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

umask 077
pq=$("$bin" keygen "$tmp/pq")
classic=$("$bin" keygen --classic "$tmp/classic")

[[ $pq = age1pq1* && $classic = age1* && ! $classic = age1pq1* ]]

cat "$tmp/pq" "$tmp/classic" >"$tmp/both"

for f in age json yaml toml
do
	case "$f" in
		json) plain='{"x":"ok"}' ;;
		yaml) plain='x: ok' ;;
		*) plain='x = "ok"' ;;
	esac
	"$bin" encrypt -f "$f" "$pq" "$classic" <<<"$plain" >"$tmp/mixed" 2>/dev/null &&
		exit 1

	[[ ! -s $tmp/mixed ]]
done

for mode in pq classic
do
	pub=${!mode}
	printf '# recipient\n\n%s\n' "$pub" >"$tmp/key.pub"
	for bad in missing empty invalid
	do
		case "$bad" in
			empty) echo '# empty' >"$tmp/empty" ;;
			invalid) printf '%s\nbad\n' "$pub" >"$tmp/invalid" ;;
		esac

		"$bin" e "$tmp/$bad" <<<Text >"$tmp/out" 2>/dev/null &&
			exit 1

		[[ ! -s $tmp/out ]]
	done
	cp "$tmp/$mode" "$tmp/key"
	"$bin" keygen "$tmp/wrong-$mode" >/dev/null

	"$bin" keygen "$tmp/key" 2>/dev/null &&
		exit 1

	printf 'abc\0xyz' >"$tmp/plain"

	[[ $mode = classic || ${TEST_PQ_AGE:-0} = 1 ]] &&
		"$bin" encrypt "$pub" <"$tmp/plain" |age -d -i "$tmp/key" |cmp - "$tmp/plain" &&
		age -a -r "$pub" <"$tmp/plain" |"$bin" decrypt "$tmp/key" |cmp - "$tmp/plain"

	for f in age json yaml toml
	do
		case "$f" in
			json) echo '{"secret":"marker123"}' ;;
			yaml) echo 'secret: marker123' ;;
			*) echo 'secret = "marker123"' ;;
		esac >"$tmp/plain"

		"$bin" encrypt -f "$f" "$tmp/key.pub" <"$tmp/plain" >"$tmp/enc"

		grep -aq marker123 "$tmp/enc" &&
			exit 1

		"$bin" decrypt -f "$f" "$tmp/both" <"$tmp/enc" |grep marker123
		if [[ ${TEST_SOPS:-0} = 1 && ($f = yaml || $f = json) ]]
		then
			cp "$tmp/enc" "$tmp/enc.$f"
			SOPS_AGE_KEY_FILE="$tmp/key" sops decrypt "$tmp/enc.$f" |grep marker123
			cp "$tmp/plain" "$tmp/plain.$f"
			sops encrypt --age "$pub" "$tmp/plain.$f" |"$bin" decrypt -f "$f" "$tmp/key" |grep marker123
		fi

		"$bin" decrypt -f "$f" "$tmp/wrong-$mode" <"$tmp/enc" >"$tmp/out" 2>/dev/null &&
			exit 1

		[[ ! -s $tmp/out ]]

		[[ $f = age ]] &&
			head -c -1 "$tmp/enc" >"$tmp/bad" ||
			sed 's/secret/changed/g' "$tmp/enc" >"$tmp/bad"

		"$bin" decrypt -f "$f" "$tmp/key" <"$tmp/bad" >"$tmp/out" 2>/dev/null &&
			exit 1

		[[ ! -s $tmp/out ]]
	done
done

# Exercise terminal stdout even when CI runs without a TTY
if command -v script >/dev/null && [[ $OSTYPE == linux* ]]
then
	printf '%s\n' "$pq" >"$tmp/tty.pub"
	"$bin" e "$tmp/tty.pub" <<<Text >"$tmp/tty.age"
	export RAGES_BIN="$bin" RAGES_TMP="$tmp"
	script -qec '"$RAGES_BIN" d "$RAGES_TMP/pq" <"$RAGES_TMP/tty.age"' /dev/null </dev/null |tr -d '\r' |grep -qx Text
	script -qec '"$RAGES_BIN" e "$RAGES_TMP/tty.pub" </dev/null' /dev/null </dev/null >"$tmp/tty.log" &&
		exit 1

	grep -q 'redirect ciphertext' "$tmp/tty.log"
fi
