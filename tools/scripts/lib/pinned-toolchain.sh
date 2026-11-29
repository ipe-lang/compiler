# shellcheck shell=bash
# tools/scripts/lib/pinned-toolchain.sh — the checkout's Rust toolchain pin for
# repo scripts. SOURCE this (never execute it), then call `pin_rust_toolchain`
# before the first launch of an `ipe` binary.
#
# rustup picks a toolchain from `RUSTUP_TOOLCHAIN`, else from a
# `rust-toolchain.toml` above the cwd, else the host default. A script that runs
# `ipe` against a directory outside the checkout (a `mktemp -d` scratch) has no
# toml above its cwd, so the cargo `ipe` spawns would fall to the host default.
# Exporting the pin makes the variable, not the cwd's ancestry, select it.
#
# The helper is pure bash: no external command, no interpreter, no `git`, so
# every host reads the same pin whatever its `PATH`, `HOME`, Python or
# `GIT_DIR`. The checkout root is found from this file's own location
# (`tools/scripts/lib`).
#
# The reader accepts a closed subset of TOML, in which every accepted file
# means what rustup reads it to mean, and refuses everything else:
#   * a regular file (no symlink) of at most 8 KiB, each line at most 256
#     bytes (the caps bound the read's time: scanning one array line costs
#     the square of its length); no NUL or control byte other than tab; LF or
#     CRLF line ends; non-ASCII only inside a comment, and there well-formed
#     UTF-8 (rustup refuses a file that is not);
#   * no legacy `rust-toolchain` file beside it (rustup would prefer that one);
#   * exactly one `[toolchain]` header, before any key; no other table header;
#   * bare keys, each at most once; a value is a one-line string without
#     escapes, or an array of such strings (it may span lines, with commas
#     between elements, a trailing comma and comments); no multi-line string,
#     inline table, number or boolean;
#   * `channel` is a release `X.Y.Z`, the rule `.github/ci/verify-manifest.py`
#     (`toolchain_file_refusal`) applies with a full TOML parser.
# The key set inside `[toolchain]` stays verify-manifest's check.
#
# A caller-set `RUSTUP_TOOLCHAIN` always wins; a differing one is noted on
# stderr only, so stdout-captured scripts stay byte-clean.
#
# Failure returns 2 with a `pinned-toolchain:` reason on stderr; callers write
# `pin_rust_toolchain || exit 2`.
#
# `tools/scripts/tests/test-pinned-toolchain.sh` holds the reader to these
# refusals and refuses a tracked script that launches `ipe` before it reaches
# this helper.

# _pinned_toolchain_string <text>: when <text> starts with a one-line string of
# printable ASCII, sets `_pt_str` to its contents and `_pt_rest` to the text
# after it; else returns 1.
_pinned_toolchain_string() {
  local LC_ALL=C basic='^"([^"\\]*)"(.*)$' literal="^'([^']*)'(.*)$"
  if [[ $1 =~ $basic || $1 =~ $literal ]]; then
    _pt_str="${BASH_REMATCH[1]}"
    _pt_rest="${BASH_REMATCH[2]}"
    [[ $_pt_str =~ ^[[:print:]]*$ ]]
  else
    return 1
  fi
}

# _pinned_toolchain_refuse <path> <reason>
_pinned_toolchain_refuse() {
  printf 'pinned-toolchain: %s: %s\n' "$1" "$2" >&2
}

# read_pinned_channel <rust-toolchain.toml>: prints the release channel.
read_pinned_channel() {
  local LC_ALL=C path="$1" content="" line rest key n=0 header=0 channel=""
  local in_array=0 expect=value seen=" " max=8192 max_line=256
  local blank='[[:blank:]]*' tail='^[[:blank:]]*(#.*)?$'
  local bad=$'*[\001-\010\013-\037\177]*' high=$'*[\x80-\xff]*'
  # Well-formed UTF-8: no overlong form, no surrogate, nothing past U+10FFFF.
  local utf8=$'^([\x01-\x7f]|[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]'
  utf8+=$'|[\xe1-\xec\xee\xef][\x80-\xbf][\x80-\xbf]|\xed[\x80-\x9f][\x80-\xbf]'
  utf8+=$'|\xf0[\x90-\xbf][\x80-\xbf][\x80-\xbf]|[\xf1-\xf3][\x80-\xbf][\x80-\xbf][\x80-\xbf]'
  utf8+=$'|\xf4[\x80-\x8f][\x80-\xbf][\x80-\xbf])*$'
  local _pt_str _pt_rest

  if [[ -L $path || ! -f $path || ! -r $path ]]; then
    _pinned_toolchain_refuse "$path" "not a readable regular file"; return 2
  fi
  if [[ -e ${path%/*}/rust-toolchain || -L ${path%/*}/rust-toolchain ]]; then
    _pinned_toolchain_refuse "$path" "a legacy rust-toolchain file sits beside it"; return 2
  fi
  # `read -d ''` succeeds only when it meets a NUL or reads the byte cap.
  if IFS= read -r -d '' -n "$((max + 1))" content < "$path"; then
    if (( ${#content} > max )); then
      _pinned_toolchain_refuse "$path" "larger than $max bytes"
    else
      _pinned_toolchain_refuse "$path" "holds a NUL byte"
    fi
    return 2
  fi

  # One pass over the lines: cutting each line off the front of `content`
  # would copy the rest every time, quadratic in the file size.
  while IFS= read -r line || [[ -n $line ]]; do
    n=$((n + 1))
    line="${line%$'\r'}"
    if (( ${#line} > max_line )); then
      _pinned_toolchain_refuse "$path" "line $n: longer than $max_line bytes"; return 2
    fi
    # shellcheck disable=SC2053  # $bad is a glob on purpose
    if [[ $line == $bad ]]; then
      _pinned_toolchain_refuse "$path" "line $n: control byte"; return 2
    fi
    # shellcheck disable=SC2053  # $high is a glob on purpose
    if [[ $line == $high && ! $line =~ $utf8 ]]; then
      _pinned_toolchain_refuse "$path" "line $n: not well-formed UTF-8"; return 2
    fi

    if (( in_array )); then
      rest="$line"
    elif [[ $line =~ $tail ]]; then
      continue
    elif [[ $line =~ ^${blank}\[toolchain\](.*)$ ]]; then
      if [[ ! ${BASH_REMATCH[1]} =~ $tail ]]; then
        _pinned_toolchain_refuse "$path" "line $n: text after the header"; return 2
      fi
      if (( header )); then
        _pinned_toolchain_refuse "$path" "line $n: a second [toolchain] header"; return 2
      fi
      header=1; continue
    elif [[ $line =~ ^${blank}\[ ]]; then
      _pinned_toolchain_refuse "$path" "line $n: a table other than the one [toolchain]"; return 2
    elif [[ $line =~ ^${blank}([A-Za-z0-9_-]+)${blank}=${blank}(.*)$ ]]; then
      key="${BASH_REMATCH[1]}"; rest="${BASH_REMATCH[2]}"
      if (( ! header )); then
        _pinned_toolchain_refuse "$path" "line $n: key '$key' outside [toolchain]"; return 2
      fi
      if [[ $seen == *" $key "* ]]; then
        _pinned_toolchain_refuse "$path" "line $n: key '$key' given twice"; return 2
      fi
      seen+="$key "
      if [[ $key == channel ]]; then
        if ! _pinned_toolchain_string "$rest" || [[ ! $_pt_rest =~ $tail ]] \
          || [[ ! $_pt_str =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
          _pinned_toolchain_refuse "$path" "line $n: channel must be a release X.Y.Z string"
          return 2
        fi
        channel="$_pt_str"; continue
      fi
      if _pinned_toolchain_string "$rest"; then
        if [[ ! $_pt_rest =~ $tail ]]; then
          _pinned_toolchain_refuse "$path" "line $n: text after the value"; return 2
        fi
        continue
      fi
      if [[ ! $rest =~ ^\[(.*)$ ]]; then
        _pinned_toolchain_refuse "$path" "line $n: unsupported value for '$key'"; return 2
      fi
      rest="${BASH_REMATCH[1]}"; in_array=1; expect=value
    else
      _pinned_toolchain_refuse "$path" "line $n: not a header, key or comment"; return 2
    fi

    # Array body: strings separated by commas, closed by `]`.
    while (( in_array )); do
      rest="${rest#"${rest%%[![:blank:]]*}"}"
      if [[ -z $rest || $rest == '#'* ]]; then break; fi
      if [[ $rest == ']'* ]]; then
        rest="${rest#]}"
        if [[ ! $rest =~ $tail ]]; then
          _pinned_toolchain_refuse "$path" "line $n: text after the array"; return 2
        fi
        in_array=0
      elif [[ $expect == value ]] && _pinned_toolchain_string "$rest"; then
        rest="$_pt_rest"; expect=comma
      elif [[ $expect == comma && $rest == ','* ]]; then
        rest="${rest#,}"; expect=value
      else
        _pinned_toolchain_refuse "$path" "line $n: malformed array"; return 2
      fi
    done
  done < <(printf '%s' "$content")

  if (( in_array )); then _pinned_toolchain_refuse "$path" "unterminated array"; return 2; fi
  if (( ! header )); then _pinned_toolchain_refuse "$path" "no [toolchain] table"; return 2; fi
  if [[ -z $channel ]]; then _pinned_toolchain_refuse "$path" "no channel in [toolchain]"; return 2; fi
  printf '%s\n' "$channel"
}

# pin_rust_toolchain: export RUSTUP_TOOLCHAIN=<channel> unless the caller set it.
pin_rust_toolchain() {
  local here root channel
  here="${BASH_SOURCE[0]%/*}"
  [[ $here == "${BASH_SOURCE[0]}" ]] && here=.
  root="$(CDPATH='' cd -- "$here/../../.." && pwd)" || return 2
  channel="$(read_pinned_channel "$root/rust-toolchain.toml")" || return 2
  if [[ -z "${RUSTUP_TOOLCHAIN:-}" ]]; then
    export RUSTUP_TOOLCHAIN="$channel"
  elif [[ "$RUSTUP_TOOLCHAIN" != "$channel" && "$RUSTUP_TOOLCHAIN" != "$channel"-* ]]; then
    printf 'pinned-toolchain: keeping caller RUSTUP_TOOLCHAIN=%s (pin is %s)\n' \
      "$RUSTUP_TOOLCHAIN" "$channel" >&2
  fi
}
