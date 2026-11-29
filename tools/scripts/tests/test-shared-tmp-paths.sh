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

fixture_dir="$(mktemp -d)" || exit 2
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

# Unchecked scratch: a failed `mktemp` leaves its variable empty, and an empty
# scratch path turns `cd "$dir"` into a no-op and `pkill -f "$dir"` into a
# match on every process. An assignment from `mktemp` is checked: by `||` on
# its line or the continuation line, or by a top-level `set -e` in a file
# that has one. `local`/`export`/`declare`/`readonly` mask the status, so an
# assignment under one of them is never checked.
mktemp_assign='^[[:blank:]]*((local|export|declare|readonly|typeset)([[:blank:]]+-[A-Za-z]+)*[[:blank:]]+)?[A-Za-z_][A-Za-z0-9_]*="?\$\(mktemp([[:blank:]]|\))'
# scan_mktemp_checked <repo-relative path> <file>: one refusal line per
# unchecked assignment.
scan_mktemp_checked() {
    local rel="$1" f="$2" line code n=0 errexit=0 pending=0
    while IFS= read -r line || [ -n "$line" ]; do
        [[ "$line" =~ ^set[[:blank:]]+(-[A-Za-z]*e|-o[[:blank:]]+errexit) ]] && errexit=1
    done < "$f"
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        if [ "$pending" != 0 ]; then
            [[ "$line" =~ ^[[:blank:]]*\|\| ]] \
                || printf '%s:%s: mktemp result unchecked\n' "$rel" "$pending"
            pending=0
            continue
        fi
        [[ "$line" =~ $mktemp_assign ]] || continue
        if [ -n "${BASH_REMATCH[1]}" ]; then
            printf '%s:%s: mktemp status masked by %s\n' "$rel" "$n" "${BASH_REMATCH[2]}"
            continue
        fi
        code="${line%%[[:space:]]#*}"
        if [[ "$code" == *'||'* ]] || [ "$errexit" = 1 ]; then continue; fi
        if [[ "$code" =~ \\[[:blank:]]*$ ]]; then pending="$n"; continue; fi
        printf '%s:%s: mktemp result unchecked\n' "$rel" "$n"
    done < "$f"
    [ "$pending" = 0 ] || printf '%s:%s: mktemp result unchecked\n' "$rel" "$pending"
}

checked=0
while IFS= read -r f; do
    checked=$((checked + 1))
    check "mktemp checked: $f" "$(scan_mktemp_checked "$f" "$repo_root/$f")" ""
done < <(shell_scope)
[ "$checked" -gt 0 ] || check "mktemp checked: scope covered files" 0 "> 0"

# Exit handlers: a trap runs on the earliest exit, when an array it walks may
# still be empty, and bash before 4.4 treats an empty array as unset under
# `set -u` — the handler dies before it removes anything. Every array expansion
# in a trap string or a trap-named function must be the guarded
# `${a[@]+"${a[@]}"}`, `${a[@]:-…}` or a count `${#a[@]}`.
array_bare='\$\{[A-Za-z_][A-Za-z0-9_]*\[[@*]\]\}'
array_guarded='\$\{[A-Za-z_][A-Za-z0-9_]*\[[@*]\]\+"\$\{[A-Za-z_][A-Za-z0-9_]*\[[@*]\]\}"\}'
# scan_handlers <repo-relative path> <file>: one refusal line per bare array
# expansion inside an exit handler.
scan_handlers() {
    local rel="$1" f="$2" line code n=0 names=" " in_fn=0 trap_re fn_re
    trap_re='^[[:blank:]]*trap[[:blank:]]+([A-Za-z_][A-Za-z0-9_]*)[[:blank:]]'
    while IFS= read -r line || [ -n "$line" ]; do
        [[ "$line" =~ $trap_re ]] && names+="${BASH_REMATCH[1]} "
    done < "$f"
    fn_re='^[[:blank:]]*(function[[:blank:]]+)?([A-Za-z_][A-Za-z0-9_]*)[[:blank:]]*\(\)'
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        if [[ "$line" =~ $fn_re ]] && [[ "$names" == *" ${BASH_REMATCH[2]} "* ]]; then
            in_fn=1
        fi
        if [ "$in_fn" = 1 ] || [[ "$line" =~ ^[[:blank:]]*trap[[:blank:]] ]]; then
            code="$line"
            while [[ "$code" =~ $array_guarded ]]; do
                code="${code/"${BASH_REMATCH[0]}"/ }"
            done
            if [[ "$code" =~ $array_bare ]]; then
                printf '%s:%s: bare array expansion in an exit handler\n' "$rel" "$n"
            fi
        fi
        # A handler body ends at the first `}` that closes a line.
        if [ "$in_fn" = 1 ] && [[ "$line" =~ \}[[:blank:]]*(;[[:blank:]]*)?$ ]]; then in_fn=0; fi
    done < "$f"
}

handlers=0
while IFS= read -r f; do
    handlers=$((handlers + 1))
    check "exit handler arrays: $f" "$(scan_handlers "$f" "$repo_root/$f")" ""
done < <(shell_scope)
[ "$handlers" -gt 0 ] || check "exit handler arrays: scope covered files" 0 "> 0"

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

handler_red() { # handler_red <desc> <body>
    local f="$fixture_dir/handler.sh" got
    printf '#!/usr/bin/env bash\n%s\n' "$2" > "$f"
    got="$(scan_handlers fixture.sh "$f")"
    case "$got" in *"bare array expansion in an exit handler"*) check "handler red refused: $1" refused refused ;;
        *) check "handler red refused: $1" "${got:-accepted}" refused ;; esac
}
handler_green() { # handler_green <desc> <body>
    local f="$fixture_dir/handler.sh"
    printf '#!/usr/bin/env bash\n%s\n' "$2" > "$f"
    check "handler green accepted: $1" "$(scan_handlers fixture.sh "$f")" ""
}
handler_fixtures() {
    local n=$'\n'
    handler_red "bare array in a cleanup function" \
        "cleanup() {${n}  for p in \"${d}{PIDS[@]}\"; do kill \"${d}p\"; done${n}}${n}trap cleanup EXIT"
    handler_red "bare array in a one-line handler" \
        "stop() { rm -rf \"${d}{DIRS[@]}\"; }${n}trap stop EXIT INT"
    handler_red "bare array in a trap string" "trap 'rm -rf \"${d}{DIRS[*]}\"' EXIT"
    handler_red "guarded and bare on one line" \
        "cleanup() {${n}  x ${d}{A[@]+\"${d}{A[@]}\"} \"${d}{B[@]}\"${n}}${n}trap cleanup EXIT"
    handler_green "guarded array in a cleanup function" \
        "cleanup() {${n}  for p in ${d}{PIDS[@]+\"${d}{PIDS[@]}\"}; do kill \"${d}p\"; done${n}}${n}trap cleanup EXIT"
    handler_green "defaulted array and a count" \
        "cleanup() {${n}  echo \"${d}{#P[@]}\"; for p in \"${d}{P[@]:-}\"; do :; done${n}}${n}trap cleanup EXIT"
    handler_green "bare array outside any handler" \
        "run() {${n}  x \"${d}{A[@]}\"${n}}${n}cleanup() { :; }${n}trap cleanup EXIT"
}
handler_fixtures

checked_red() { # checked_red <desc> <body>
    local f="$fixture_dir/checked.sh" got
    printf '#!/usr/bin/env bash\n%s\n' "$2" > "$f"
    got="$(scan_mktemp_checked fixture.sh "$f")"
    case "$got" in *"mktemp result unchecked"* | *"mktemp status masked"*) check "mktemp red refused: $1" refused refused ;;
        *) check "mktemp red refused: $1" "${got:-accepted}" refused ;; esac
}
checked_green() { # checked_green <desc> <body>
    local f="$fixture_dir/checked.sh"
    printf '#!/usr/bin/env bash\n%s\n' "$2" > "$f"
    check "mktemp green accepted: $1" "$(scan_mktemp_checked fixture.sh "$f")" ""
}
mktemp_fixtures() {
    local n=$'\n' m="${d}(mktemp -d)"
    checked_red "no errexit, no check" "set -uo pipefail${n}w=\"$m\"${n}pkill -f \"${d}w\""
    checked_red "errexit only inside a function" "f() {${n}  set -e${n}}${n}w=\"$m\""
    checked_red "continuation without a check" "w=\"$m\" \\${n}  && echo ok"
    checked_red "status masked by local" "set -e${n}f() {${n}  local w=\"$m\"${n}}"
    checked_red "status masked by export" "set -e${n}export W=$m"
    checked_red "check only in a trailing comment" "w=\"$m\" # || exit 2"
    checked_green "checked on the line" "w=\"$m\" || exit 2"
    checked_green "checked on the continuation line" "w=\"$m\" \\${n}  || { echo no >&2; exit 2; }"
    checked_green "top-level errexit" "set -euo pipefail${n}w=\"$m\""
    checked_green "errexit by name" "set -o errexit${n}w=$m"
}
mktemp_fixtures

if [ "$fail" -ne 0 ]; then
    echo "test-shared-tmp-paths: FAILED" >&2
    exit 1
fi
echo "test-shared-tmp-paths: all cases pass"
