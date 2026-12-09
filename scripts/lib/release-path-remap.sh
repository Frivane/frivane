#!/usr/bin/env bash
# Published files must not name the machine that built them. rustc writes the
# source path of every panic location into a binary and a C compiler expands
# __FILE__, so an unmapped release build carries the builder's home directory
# and account name. `release_remapped` runs one build command with those
# prefixes replaced by fixed ones. The caller supplies ROOT.
#
# The flags are exported for that command only: a debug `cargo run` of the
# same script keeps its own flags and its own cache.

# Without HOME a tilde is the home of the account itself. A new shell, because a
# running one may keep the tilde of the HOME it was started with.
release_account_home() {
  env -u HOME -u BASH_ENV "${BASH}" -c "printf '%s' ~"
}

# The home Cargo and rustup use: HOME, or the home of the account without it.
release_tool_home() {
  printf '%s' "${HOME:-$(release_account_home)}"
}

# One mapping per line, most general first: rustc and gcc let the last
# matching prefix win.
release_path_prefixes() {
  local account_home tool_home pair directory resolved
  tool_home="$(release_tool_home)"
  # A build that runs under a private HOME must not name the real one either.
  account_home="$(release_account_home)"
  for pair in \
    "${account_home}=/build" \
    "${HOME:-}=/build" \
    "${RUSTUP_HOME:-${tool_home}/.rustup}=/rustup" \
    "${CARGO_HOME:-${tool_home}/.cargo}=/cargo" \
    "${ROOT}=/aegis" \
    "${CARGO_TARGET_DIR:-${ROOT}/target}=/target"; do
    directory="${pair%=*}"
    # An account without a home of its own has nothing to hide.
    case "${directory}" in /|/nonexistent|"") continue ;; esac
    if [[ "${directory}" != /* || ! "${directory}" =~ ^[A-Za-z0-9._/@%:,+-]+$ ]]; then
      echo "release build path has characters that compilers cannot map: ${directory}" >&2
      return 1
    fi
    printf '%s=%s\n' "${directory%/}" "${pair##*=}"
    if resolved="$(cd "${directory}" 2>/dev/null && pwd -P)" && [[ "${resolved}" != "${directory%/}" ]]; then
      printf '%s=%s\n' "${resolved}" "${pair##*=}"
    fi
  done
}

release_append_flags() {
  local name="$1" current
  current="${!name:-}"
  export "${name}=${current:+${current} }$2"
}

# RUSTFLAGS hides every other source of rustc flags. A native build therefore
# takes its flags from RUSTFLAGS alone. A cross build takes the variable scoped
# to its target. Cargo applies the first source that is set and ignores the
# rest: CARGO_ENCODED_RUSTFLAGS, then RUSTFLAGS, then
# CARGO_TARGET_<triple>_RUSTFLAGS, then build.rustflags. The known cross
# targets are aarch64-unknown-linux-gnu and aarch64-linux-android.
release_rustflags_variable() {
  local name scoped directory config
  if [[ -n "${CARGO_ENCODED_RUSTFLAGS:-}" || -n "${CARGO_BUILD_RUSTFLAGS:-}" ]]; then
    echo "release builds take RUSTFLAGS, not CARGO_ENCODED_RUSTFLAGS or CARGO_BUILD_RUSTFLAGS" >&2
    return 1
  fi
  directory="${ROOT}"
  while :; do
    for config in "${directory%/}/.cargo/config.toml" "${directory%/}/.cargo/config"; do
      release_config_is_neutral "${config}" || return 1
    done
    [[ -n "${directory}" && "${directory}" != / ]] || break
    directory="${directory%/*}"
  done
  for config in config.toml config; do
    release_config_is_neutral "${CARGO_HOME:-$(release_tool_home)/.cargo}/${config}" || return 1
  done
  scoped=""
  case "${AEGIS_RELEASE_CROSS_TARGET:-}" in
    "") ;;
    aarch64-unknown-linux-gnu)
      scoped=CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS
      ;;
    aarch64-linux-android)
      scoped=CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS
      ;;
    *)
      echo "unknown release cross target: ${AEGIS_RELEASE_CROSS_TARGET}" >&2
      return 1
      ;;
  esac
  for name in $(compgen -v CARGO_TARGET_); do
    if [[ "${name}" =~ ^CARGO_TARGET_[A-Z0-9_]+_RUSTFLAGS$ && "${name}" != "${scoped}" ]]; then
      echo "release builds take RUSTFLAGS, not ${name}" >&2
      return 1
    fi
  done
  if [[ -n "${scoped}" && -n "${RUSTFLAGS:-}" ]]; then
    echo "a cross release build takes ${scoped}, not RUSTFLAGS" >&2
    return 1
  fi
  printf '%s\n' "${scoped:-RUSTFLAGS}"
}

# Cargo may read its configuration from the source tree, its parents and
# CARGO_HOME. Tables that say where crates come from are admitted; one that can
# choose a compiler, a wrapper, a linker, flags or the environment is not.
release_config_is_neutral() {
  local line table="" admitted='^\[(net|http|registry|registries|source|term|cache|alias)(\.[^][]+)?\]$'
  [[ -e "$1" ]] || return 0
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line#"${line%%[![:space:]]*}"}"
    case "${line}" in ""|"#"*) continue ;; esac
    if [[ "${line}" == "["* && "${line}" != "["*","* ]]; then
      table="${line%%#*}"
      table="${table%"${table##*[![:space:]]}"}"
      [[ "${table}" =~ ${admitted} ]] && continue
    elif [[ -n "${table}" ]]; then
      continue
    fi
    echo "release builds do not take compiler settings from $1" >&2
    return 1
  done < "$1"
}

release_export_path_remap() {
  local prefixes line name rust_flags="" c_flags="" rust_variable
  rust_variable="$(release_rustflags_variable)" || return 1
  prefixes="$(release_path_prefixes)" || return 1
  while IFS= read -r line; do
    rust_flags="${rust_flags} --remap-path-prefix=${line}"
    c_flags="${c_flags} -ffile-prefix-map=${line}"
  done <<< "${prefixes}"
  release_append_flags "${rust_variable}" "${rust_flags# }"
  # cc and cmake crates read the most specific variable that is set.
  for name in $(compgen -v) CFLAGS CXXFLAGS; do
    if [[ "${name}" =~ ^((HOST|TARGET)_)?C(XX)?FLAGS(_[a-z0-9_]+)?$|^CMAKE_C(XX)?_FLAGS$ ]]; then
      case " ${!name:-} " in
        *" ${c_flags# } "*) ;;
        *) release_append_flags "${name}" "${c_flags# }" ;;
      esac
    fi
  done
  RELEASE_RUSTC_REMAP="${rust_flags# }"
}

release_remapped() (
  release_export_path_remap || exit 1
  # A cross build compiles every published program for its target; the
  # packaging tools it runs are not built through this function.
  if [[ -n "${AEGIS_RELEASE_CROSS_TARGET:-}" ]]; then
    export CARGO_BUILD_TARGET="${AEGIS_RELEASE_CROSS_TARGET}"
  fi
  "$@"
)

# One commit gives one archive: times come from the source, not from the clock
# of the builder. Prints nothing for a tree without a Git of its own; its
# archives keep the times of their build.
release_source_date_epoch() {
  local epoch="${SOURCE_DATE_EPOCH:-}" top
  if [[ -z "${epoch}" ]]; then
    top="$(git -C "${ROOT}" rev-parse --show-toplevel 2>/dev/null)" || return 0
    [[ "${top}" == "$(cd "${ROOT}" && pwd -P)" ]] || return 0
    epoch="$(git -C "${ROOT}" show -s --format=%ct HEAD 2>/dev/null)" || return 0
  fi
  if [[ ! "${epoch}" =~ ^[0-9]{1,12}$ ]]; then
    echo "SOURCE_DATE_EPOCH must be a number of seconds" >&2
    return 1
  fi
  printf '%s' "${epoch}"
}

# GNU tar, which every Linux release archive is made with, in name order and
# with the time of the source. Another tar has neither option and runs as it is.
release_tar() {
  local epoch
  epoch="$(release_source_date_epoch)" || return 1
  if [[ -n "${epoch}" && "$(tar --version 2>/dev/null)" == *"GNU tar"* ]]; then
    tar --sort=name --mtime="@${epoch}" "$@"
  else
    tar "$@"
  fi
}

# dpkg-deb takes the times of the archive and of newer files from the source too.
release_dpkg_deb() {
  local epoch
  epoch="$(release_source_date_epoch)" || return 1
  env ${epoch:+SOURCE_DATE_EPOCH="${epoch}"} dpkg-deb "$@"
}

# Cargo prints its messages in the order compilation happens to finish. The
# record and the inventory carry the digest of the stream, so its lines are
# put in byte order first; the readers do not depend on the order.
release_order_build_messages() {
  LC_ALL=C sort -o "$1" "$1"
}

# A finished release file that still names this host is never published.
verify_release_host_paths() {
  python3 -I -B "${ROOT}/scripts/check-release-host-paths.py" "$@" >&2
}
