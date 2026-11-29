#!/usr/bin/env bash
# Repo scan: no tracked shell script names a fixed path in the shared temp dir.
#
# Property: scratch in the shared temp dir is created by `mktemp` (a private,
# unpredictable name) and removed on exit, so no other local user can pre-plant
# or race the path a script then writes, builds into, or removes. A non-comment
# line that spells a path under the shared temp dir must be a `mktemp`
# invocation line.
#
# The one exemption is the Linux admission jail's fixture handover path, which
# lives in the jail's own private tmpfs; it is keyed by the exact file AND the
# exact token, never a prefix.
#
# The temp-dir spellings below are assembled at run time so this file never
# spells one itself.
#
# Exit 0 when every case behaves; prints the failing case(s) and exits 1
# otherwise.
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"

fail=0
check() {
    local desc="$1" got="$2" want="$3"
    if [ "$got" != "$want" ]; then
        echo "FAIL: $desc — got '$got', want '$want'" >&2
        fail=1
    else
        echo "ok: $desc"
    fi
}

fixture_dir="$(mktemp -d)"
trap 'rm -rf "$fixture_dir"' EXIT

t=tmp
shared="/$t/"
# Fixtures spell `$` through `$d` so this file's own lines never match the scan.
d='$'
# A path under the shared temp dir: `/tmp/…`, `${TMPDIR:-/tmp}/…`,
# `${TMPDIR-/tmp}/…`, `$TMPDIR/…` or `${TMPDIR}/…`, each also with a closing
# quote before the slash (`"$TMPDIR"/…`).
needle_tmp="/$t/|\\\$\\{TMPDIR:?-/$t\\}\"?/|\\\$\\{?TMPDIR\\}?\"?/"
# `mktemp [-d|…] <template>` whose template holds a temp-dir path.
mktemp_template="(^|[^A-Za-z0-9_-])mktemp([[:blank:]]+-[A-Za-z-]+)*[[:blank:]]+\"?[^[:blank:]\";&|)]*($needle_tmp)[^[:blank:]\";&|)]*\"?"
# `mktemp -u` / `--dry-run` only prints a name; the path is still raced.
mktemp_unsafe='(^|[^A-Za-z0-9_-])mktemp[[:space:]]([^;&|]*[[:space:]])?(-[A-Za-z]*u|--dry-run)'
exempt_path=tools/scripts/admission/jail-linux.sh
exempt_token="JAIL_FIXTURE=${shared}admission-input/"

# scan_file <repo-relative path> <file>: prints one refusal line per offending
# line, nothing when the file is clean. Comment lines never count.
scan_file() {
    local rel="$1" f="$2" line code n=0
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ "$line" =~ $needle_tmp ]] || continue
        # A temp-dir path passes only as the template of a creating `mktemp`
        # (never `-u`); each such template is cut out and the rest of the line
        # scanned again. A trailing comment never counts.
        code="${line%%[[:space:]]#*}"
        if ! [[ "$code" =~ $mktemp_unsafe ]]; then
            while [[ "$code" =~ $mktemp_template ]]; do
                code="${code/"${BASH_REMATCH[0]}"/ }"
            done
            [[ "$code" =~ $needle_tmp ]] || continue
        fi
        if [ "$rel" = "$exempt_path" ] && [[ "$line" == *"$exempt_token"* ]]; then
            continue
        fi
        printf '%s:%s: fixed path in the shared temp dir\n' "$rel" "$n"
    done < "$f"
}

# shell_scope: tracked `*.sh` or bash/sh-shebang files under the scanned roots.
# A git failure leaves the scope empty, which the count check below refuses.
shell_scope() {
    local listing f first
    listing="$(git -C "$repo_root" ls-files -z tools/scripts .github/ci | tr '\0' '\n')" \
        || { echo "test-shared-tmp-paths: git ls-files failed" >&2; return 2; }
    while IFS= read -r f; do
        [ -f "$repo_root/$f" ] || continue
        case "$f" in
            *.sh) printf '%s\n' "$f" ;;
            *) IFS= read -r first < "$repo_root/$f" || true
               [[ "$first" =~ ^#!.*[/[:space:]](ba)?sh([[:space:]]|$) ]] && printf '%s\n' "$f" ;;
        esac
    done <<< "$listing"
}

scanned=0
while IFS= read -r f; do
    scanned=$((scanned + 1))
    check "shared tmp: $f" "$(scan_file "$f" "$repo_root/$f")" ""
done < <(shell_scope)
[ "$scanned" -gt 0 ] || check "shared tmp: scope covered files" 0 "> 0"

# Fixtures run through the same scan_file.
fixture() { # fixture <body> <repo-relative path> → scan output
    local f="$fixture_dir/fixture.sh"
    printf '#!/usr/bin/env bash\n%s\n' "$1" > "$f"
    scan_file "$2" "$f"
}
red() { # red <desc> <body> [path]
    local got
    got="$(fixture "$2" "${3:-tools/scripts/fixture.sh}")"
    case "$got" in *"fixed path in the shared temp dir"*) check "red refused: $1" refused refused ;;
        *) check "red refused: $1" "${got:-accepted}" refused ;; esac
}
green() { # green <desc> <body> [path]
    check "green accepted: $1" "$(fixture "$2" "${3:-tools/scripts/fixture.sh}")" ""
}
# Fixture bodies are literal script text: `$` must not expand here.
# shellcheck disable=SC2016
scan_fixtures() {
    red "fixed path" "out=${shared}x"
    red "TMPDIR-defaulted fixed path" 'log="${TMPDIR:-/'"$t"'}/a.log"'
    red "PID-suffixed log" "> ${shared}"'y.$$.log'
    red "bare TMPDIR path" "rm -rf \"${d}TMPDIR/z\""
    red "exempt token in a non-exempt file" "$exempt_token"'untrusted-build.sh'
    red "exempt file, other path" "out=${shared}admission-input-copy" "$exempt_path"
    red "mktemp only in a trailing comment" "out=${shared}x # mktemp"
    red "quoted TMPDIR then path" "rm -rf \"${d}TMPDIR\"/z"
    red "quoted defaulted TMPDIR then path" 'out="${TMPDIR:-/'"$t"'}"/w'
    red "TMPDIR default without colon" 'out=${TMPDIR-/'"$t"'}/w'
    red "mktemp -u name only" 'out="$(mktemp -u "${TMPDIR:-/'"$t"'}/n.XXXXXX")"'
    red "mktemp --dry-run name only" "out=\"\$(mktemp --dry-run ${shared}n.XXXXXX)\""
    red "fixed path beside a mktemp" 'd="$(mktemp -d)"; log='"${shared}"'fixed.log'
    green "mktemp template under var tmp" 'SCRATCH="$(mktemp -d /var/'"$t"'/s-XXXXXX)"'
    green "two mktemp templates" 'a="$(mktemp '"$shared"'a.XXXXXX)" b="$(mktemp -d '"$shared"'b.XXXXXX)"'
    green "mktemp under TMPDIR" 'mktemp -d "${TMPDIR:-/'"$t"'}/n.XXXXXX"'
    green "TMPDIR base, no path" 'TMPBASE="${TMPDIR:-/'"$t"'}"'
    green "exempt token in the exempt file" "$exempt_token"'untrusted-build.sh' "$exempt_path"
    green "comment line" "# writes ${shared}x"
}
scan_fixtures

if [ "$fail" -ne 0 ]; then
    echo "test-shared-tmp-paths: FAILED" >&2
    exit 1
fi
echo "test-shared-tmp-paths: all cases pass"
