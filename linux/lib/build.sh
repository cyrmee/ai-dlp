# shellcheck shell=bash
# Sourced by install.sh: builds ai-dlp as the checkout's user, never as root.
# These are set here, never taken from the environment; the tests change them afterwards.
ETC=/etc/ai-dlp
SYSTEM_PATH=/usr/local/bin:/usr/bin
BUILD_JOBS=6
BUILD_FETCH=1   # 0 (--check): download nothing, so that only ai-dlp/target/ is written
builder=
builder_home=

# Prints the account the build runs as: yours, or with sudo the one that called it, or the
# one the first install recorded.
install_owner() {
  if (( EUID != 0 )); then id -un
  elif [[ -n ${SUDO_USER:-} ]]; then echo "$SUDO_USER"
  elif [[ -f $ETC/owner ]]; then head -n1 "$ETC/owner"
  fi
}

set_builder() {   # set_builder OWNER
  local entry uid=
  builder="" builder_home=""
  if [[ -n $1 ]] && entry=$(getent passwd -- "$1"); then
    IFS=: read -r _ _ uid _ _ builder_home _ < <(printf '%s\n' "$entry")
  fi
  if [[ -z $uid || $uid == 0 ]]; then
    echo "Run it with sudo from your own account: the build must not run as root." >&2
    return 1
  fi
  builder=$1
}

# Runs a command as the builder, with the same small environment with and without sudo.
# rustup puts cargo in ~/.cargo/bin.
as_builder() {
  local as=()
  if (( EUID == 0 )); then as=(runuser -u "${builder:?}" --); fi
  "${as[@]}" env -i HOME="$builder_home" USER="$builder" LANG=C.UTF-8 \
    PATH="$builder_home/.cargo/bin:$SYSTEM_PATH" "$@" 9>&-   # 9: install.sh's lock
}

# build_binary OWNER CHECKOUT: builds the packaged program and prints its path. The file is
# the builder's: root must not open it, only read it through `as_builder cat`.
build_binary() (
  set_builder "$1" || exit 1
  crate=$2/ai-dlp
  # A target folder of its own, so a test-harness build of the same checkout is never taken.
  target=$crate/target/install
  # cargo keeps notes in its home even when it downloads nothing, so it gets one in the
  # target folder, with the downloaded crates of the real one. The linker's temporary files
  # go there too.
  home=$target/cargo-home
  cargo=(env CARGO_HOME="$home" TMPDIR="$target/tmp" CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 cargo)
  # In this folder, because cargo reads the PCRE2 settings from its .cargo/config.toml.
  cd "$crate" || exit 1
  if ! as_builder sh -c 'command -v cargo' >/dev/null; then
    echo "$builder has no cargo. Install Rust first, as $builder: https://rustup.rs" >&2
    exit 1
  fi
  echo "Building ai-dlp as $builder (a few minutes the first time)" >&2
  if (( BUILD_FETCH )); then
    as_builder cargo fetch --locked --target "$(uname -m)-unknown-linux-gnu" >&2 || exit 1
  fi
  as_builder mkdir -p "$home" "$target/tmp" && as_builder ln -sfn "$builder_home/.cargo/registry" "$home/registry" \
    && as_builder rm -f "$target/release/ai-dlp" || exit 1
  if ! as_builder "${cargo[@]}" build --locked --release -j "$BUILD_JOBS" --target-dir "$target" >&2 \
     || ! as_builder test -x "$target/release/ai-dlp"; then
    echo "The build failed (above). Nothing was installed or changed." >&2
    (( BUILD_FETCH )) || echo "If crates or the Rust version are not downloaded yet, get them with:
  (cd '$crate' && cargo fetch --locked)" >&2
    exit 1
  fi
  echo "$target/release/ai-dlp"
)

# refuse_harness BINARY: a test build can be told to trust another CA, so it is never installed.
refuse_harness() {
  local help
  [[ -n $builder ]] || set_builder "$(install_owner)" || return 1
  if ! help=$(as_builder "$1" proxy --help 2>&1); then
    echo "$1 does not run." >&2
    return 1
  fi
  if [[ $help == *"test harness"* ]]; then
    echo "$1 is a test build (--features test-harness): it must not be installed." >&2
    return 1
  fi
}
