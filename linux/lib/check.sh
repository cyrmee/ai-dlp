# shellcheck shell=bash
# Sourced by install.sh, after build.sh: whether this machine can take the Rust ai-dlp.
# It only reads. These are set here, never taken from the environment; the tests change them.
CHECKOUT=$(readlink -f "$(dirname "${BASH_SOURCE[0]}")/../..")
UNITS=/etc/systemd/system
OS_RELEASE=/etc/os-release
SYSTEMD_RUN=/run/systemd/system
FREE_MB=200
# Set by run_checks: what is installed (see installed_kind in switch.sh), and what happens to the CA: keep or renew.
state=none
ca_plan=keep

pass() { echo "  PASS  $*"; }
warn() { echo "  WARN  $*"; }
fail() { echo "  FAIL  $*"; failed=1; }

# run_checks BINARY: prints `  PASS|WARN|FAIL  text` lines; 1 when there is a FAIL.
run_checks() {
  local PATH=$SYSTEM_PATH failed=0 binary=$1
  if [[ -z $builder ]] && ! set_builder "$(install_owner)" 2>/dev/null; then
    fail "cannot tell whose account this is for: run it with sudo from your own account"
    return 1
  fi
  check_system
  check_installed
  check_tools
  check_ca
  check_running
  check_settings
  check_space
  check_checkout
  if (( EUID != 0 )); then
    echo "Not checked, because it needs root or uses the network: that the CA's key belongs to the CA, whether mitmproxy's config.yaml has certificate settings of yours, that this machine finds api.anthropic.com, that the installed ai-dlp passes its own test, and a trial start of the new proxy. The install does these before it touches the running ai-dlp."
  fi
  return "$failed"
}

check_system() {
  if grep -qE '^(ID=arch|ID_LIKE=.*\barch\b.*)$' "$OS_RELEASE" 2>/dev/null; then
    pass "Arch Linux, or based on it"
  else
    fail "not Arch Linux: on Debian, Ubuntu and Fedora ai-dlp installs from its package, the .deb or the .rpm (see the README)"
  fi
  if [[ -d $SYSTEMD_RUN ]]; then pass "systemd is running"; else fail "systemd is not running"; fi
}

# The version of this checkout's Rust program.
new_version() { sed -n 's/^pub const VERSION: &str = "\(.*\)";$/\1/p' "$CHECKOUT/scan/src/engine.rs"; }

check_installed() {
  local version="" new="" owner
  new=$(new_version)
  state=$(installed_kind)
  version=$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$ETC/ai_dlp.py" 2>/dev/null) || true
  if [[ $state == none ]]; then
    pass "ai-dlp is not installed: this would be a new install"
  elif [[ $state == unknown ]]; then
    fail "ai-dlp ${version:-of an unknown version} is installed, but its service file is missing or changed ($UNITS/ai-dlp-proxy.service). Run its own installer again first"
  elif [[ $state == rust && ( $version == "$new" || $version =~ ^0\.[67]\.[0-9]+$ ) ]]; then
    pass "the Rust ai-dlp $version is installed: it would be replaced by this build ($new), its settings and data kept"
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
    fail "0.6.0's team policy is set up ($ETC/team.conf), and this version has no team features. Turn it off first: ai-dlp team policy off; ai-dlp team report off"
  fi
  if [[ -s $ETC/owner ]] && ! routed_user >/dev/null; then
    fail "$ETC/owner names \"$(head -n1 "$ETC/owner")\", which is not a user of this machine. Write your user name there"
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

# The CA is kept when nothing is wrong with it. One that is, apart from its domains, is made
# again: 0.6.0's installer would keep it, so sending the user there would lead nowhere.
check_ca() {
  local ca=$ETC/ca.pem problems="" why
  ca_plan=keep
  if [[ $state == none && ! -e $ca ]]; then
    ca_plan=renew
    pass "a new certificate authority will be made and trusted"
    return
  fi
  if [[ ! -e $ca ]]; then why="the present one is missing"
  else
    problems=$(as_builder "$binary" make-ca --verify "$ca" "$ETC/domains.txt" 2>&1 >/dev/null) \
      || problems=${problems:-unknown}
    if [[ $problems == *"differ from the domain list"* ]]; then why="domains.txt was changed after the present one was made"
    elif ! openssl x509 -in "$ca" -noout -checkend 0 >/dev/null 2>&1; then why="the present one has expired or cannot be read"
    elif [[ $problems == *"not valid now"* ]]; then
      fail "the certificate authority is not valid yet: check this machine's clock"
      return
    elif [[ -n $problems ]]; then why="the present one is not as ai-dlp makes them"
    elif ! openssl x509 -in "$ca" -noout -checkend $(( 30 * 86400 )) >/dev/null 2>&1; then
      why="the present one ends within 30 days"
    else
      pass "the certificate authority fits domains.txt and will be kept"
      return
    fi
  fi
  if [[ $state != rust && $why == domains.txt* ]]; then
    fail "$why, so a new certificate authority is needed. Either undo the change in $ETC/domains.txt, or run 0.6.0's installer again first:
          git -C $CHECKOUT worktree add $CHECKOUT-0.6.0 v0.6.0 && sudo $CHECKOUT-0.6.0/linux/install.sh"
    return
  fi
  ca_plan=renew
  warn "a new certificate authority will be made: $why. Restart your browser and AI apps afterwards"
}

check_running() {
  local port used=""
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
  # In the folder, and wherever else systemd has them from.
  while read -r file; do
    if grep -qsE '^[[:space:]]*ExecStart[[:space:]]*=' "$file"; then
      fail "$file makes a service run another program than ai-dlp's. Remove it, then: sudo systemctl daemon-reload"
    else
      case $file in
        "$UNITS"/ai-dlp-proxy.service.d/requests.conf|"$UNITS"/ai-dlp-proxy.service.d/runtime.conf) ;;
        *) warn "$file changes a service of ai-dlp, and would still apply" ;;
      esac
    fi
  done < <({ find "$UNITS"/ai-dlp-{proxy,firewall}.service.d -name '*.conf' 2>/dev/null || true
    systemctl show -P DropInPaths ai-dlp-proxy ai-dlp-firewall 2>/dev/null | tr ' ' '\n'; } | sort -u | grep / || true)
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
