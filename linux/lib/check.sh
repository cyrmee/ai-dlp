# shellcheck shell=bash
# Sourced by install.sh, after build.sh: whether this machine can take the Rust ai-dlp.
# It only reads. These are set here, never taken from the environment; the tests change them.
CHECKOUT=$(readlink -f "$(dirname "${BASH_SOURCE[0]}")/../..")
UNITS=/etc/systemd/system
OS_RELEASE=/etc/os-release
SYSTEMD_RUN=/run/systemd/system
FREE_MB=200

pass() { echo "  PASS  $*"; }
warn() { echo "  WARN  $*"; }
fail() { echo "  FAIL  $*"; failed=1; }

# run_checks BINARY: prints `  PASS|WARN|FAIL  text` lines; 1 when there is a FAIL.
run_checks() {
  local PATH=$SYSTEM_PATH failed=0 binary=$1 state=none
  if [[ -z $builder ]] && ! set_builder "$(install_owner)" 2>/dev/null; then
    fail "cannot tell whose account this is for: run it with sudo from your own account"
    return 1
  fi
  check_system
  check_installed   # sets state: none, python or rust
  check_tools
  check_ca
  check_running
  check_settings
  check_space
  check_checkout
  if (( EUID != 0 )); then
    echo "Not checked, because it needs root: that the CA's key belongs to the CA, and a trial start of the new proxy. The install does both before it touches the running ai-dlp."
  fi
  return "$failed"
}

check_system() {
  if grep -qE '^(ID=arch|ID_LIKE=.*\barch\b.*)$' "$OS_RELEASE" 2>/dev/null; then
    pass "Arch Linux, or based on it"
  else
    fail "not Arch Linux: this version installs on Arch only"
  fi
  if [[ -d $SYSTEMD_RUN ]]; then pass "systemd is running"; else fail "systemd is not running"; fi
}

check_installed() {
  local unit=$UNITS/ai-dlp-proxy.service version="" new="" owner
  new=$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$CHECKOUT/core/ai_dlp.py")
  if [[ -e $unit || -e $ETC/ai_dlp.py ]]; then
    state=python
    if grep -q '^ExecStart=/usr/bin/ai-dlp ' "$unit" 2>/dev/null; then state=rust; fi
    version=$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$ETC/ai_dlp.py" 2>/dev/null)
  fi
  if [[ $state == none ]]; then
    pass "ai-dlp is not installed: this would be a new install"
  elif [[ $state == rust && -n $version && $version == "$new" ]]; then
    pass "the Rust ai-dlp $version is installed: it would be replaced by this build, its settings and data kept"
  elif [[ $version =~ ^0\.6\.[0-9]+$ ]]; then
    pass "ai-dlp $version is installed: it would be switched to the Rust version, its settings and data kept"
  else
    fail "ai-dlp ${version:-of an unknown version} is installed: only 0.6.x can be upgraded. Install 0.6.0 first"
  fi
  if [[ -e $UNITS/claude-dlp-proxy.service ]]; then
    fail "an older install named claude-dlp is present: remove it with its uninstall.sh"
  fi
  if owner=$(pacman -Qqo /usr/bin/ai-dlp 2>/dev/null) || owner=$(pacman -Qq ai-dlp 2>/dev/null); then
    fail "the pacman package $owner is installed: remove it first (sudo pacman -R $owner)"
  else
    pass "no pacman package owns ai-dlp"
  fi
  if [[ -e $ETC/team.conf ]]; then
    fail "a team policy is set up ($ETC/team.conf), and this version would stop applying it"
  fi
}

check_tools() {
  local tool package missing=0 have want
  while read -r tool package; do
    if command -v "$tool" >/dev/null; then continue; fi
    missing=1
    case $state/$tool in
      # What a new install gets from pacman.
      none/nft|none/setfacl|none/gitleaks) warn "$tool is missing: the install would add the package $package" ;;
      *) fail "$tool is missing: sudo pacman -S $package" ;;
    esac
  done < <(printf '%s\n' 'nft nftables' 'runuser util-linux' 'setfacl acl' 'trust p11-kit' \
    'update-ca-trust ca-certificates-utils' 'sudo sudo' 'gitleaks gitleaks' 'openssl openssl' 'ss iproute2')
  (( missing )) || pass "the programs ai-dlp needs are installed"
  if command -v gitleaks >/dev/null; then
    want=$(sed -n 's/^GITLEAKS_VERSION=//p' "$CHECKOUT/packaging/runtime.env")
    # Arch's build does not know its own version.
    have=$(gitleaks version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)
    [[ -n $have ]] || have=$(pacman -Q gitleaks 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)
    if [[ $have == "$want" ]]; then pass "gitleaks $have"
    else warn "gitleaks is ${have:-of an unknown version}; ai-dlp is tested with $want"; fi
  fi
  command -v tesseract >/dev/null || warn "tesseract is missing: images would not be scanned (sudo pacman -S tesseract tesseract-data-eng)"
  command -v pdftotext >/dev/null || warn "poppler is missing: PDFs would not be scanned (sudo pacman -S poppler)"
}

check_ca() {
  local ca=$ETC/ca.pem why
  if [[ $state == none && ! -e $ca ]]; then
    pass "a new certificate authority would be made and trusted"
    return
  fi
  # openssl first: --verify says nothing about the dates. The proxy's CA is made again when
  # it has less than 30 days left.
  if ! openssl x509 -in "$ca" -noout -checkend 0 >/dev/null 2>&1; then
    why="it is missing, unreadable or has expired"
  elif ! openssl x509 -in "$ca" -noout -checkend $(( 30 * 86400 )) >/dev/null 2>&1; then
    why="it expires within 30 days"
  elif ! as_builder "$binary" make-ca --verify "$ca" "$ETC/domains.txt" >/dev/null 2>&1; then
    why="it is not limited to exactly the domains in $ETC/domains.txt"
  else
    pass "the certificate authority fits domains.txt and would be kept"
    return
  fi
  if [[ $state == python ]]; then
    fail "the certificate authority ($ca) cannot be kept: $why. Run 0.6.0's own installer first, which makes a new one"
  else
    warn "a new certificate authority would be made: $why. Browsers and AI apps need a restart afterwards"
  fi
}

check_running() {
  local port used=
  if systemctl is-active -q ai-dlp-proxy 2>/dev/null; then
    pass "the proxy is running: it would be restarted, and HTTPS connections fail for a second or two"
  else
    for port in 18443 18444; do
      if ss -Hltn "sport = :$port" 2>/dev/null | grep -q .; then used+=" $port"; fi
    done
    if [[ -n $used ]]; then fail "another program uses port$used, which the proxy needs"
    else pass "ports 18443 and 18444 are free"; fi
  fi
  if systemctl is-active -q ai-dlp-firewall 2>/dev/null; then
    pass "routing is on, and would stay on"
  else
    warn "routing is off, and would stay off: the install could not test live traffic"
  fi
}

check_settings() {
  local out code=0 problems file
  if [[ $state != none ]]; then
    # Only counted: a line can quote what someone wrote into a settings file.
    out=$(as_builder "$binary" check-config 2>/dev/null) || code=$?
    problems=$(grep -cE '^  (WARN|FAIL)  ' < <(printf '%s\n' "$out"))
    if (( code == 0 )); then pass "the settings are valid"
    elif (( problems )); then warn "$problems problem(s) in the settings: \`ai-dlp check-config\` lists them"
    else warn "the settings could not be checked: try \`ai-dlp check-config\`"; fi
  fi
  for file in "$UNITS"/ai-dlp-proxy.service.d/*; do
    case ${file##*/} in
      '*'|requests.conf|runtime.conf) ;;
      *) warn "$file changes the proxy's unit, and would still apply" ;;
    esac
  done
}

check_space() {
  local dir free ok=1
  for dir in /usr /var; do
    free=$(df -BM --output=avail "$dir" 2>/dev/null | tr -dc '0-9\n' | tail -n1)
    if (( ${free:-0} < FREE_MB )); then
      ok=0
      fail "$dir has ${free:-an unknown number of} MB free: $FREE_MB are needed"
    fi
  done
  (( ! ok )) || pass "enough free space on /usr and /var"
}

check_checkout() {
  local changes
  # --no-optional-locks: `git status` would otherwise update .git/index.
  if ! changes=$(as_builder git --no-optional-locks -C "$CHECKOUT" status --porcelain 2>/dev/null); then
    warn "cannot tell which commit this checkout is (no git, or not a git checkout)"
  elif [[ -n $changes ]]; then
    warn "the checkout has uncommitted changes, and they would be installed"
  else
    pass "the checkout has no uncommitted changes"
  fi
}
