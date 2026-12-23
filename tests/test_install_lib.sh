#!/bin/bash
# linux/lib/build.sh, linux/lib/check.sh and the systemd units, with fake commands:
#   bash tests/test_install_lib.sh
# Nothing here reads or changes this machine's ai-dlp, and install.sh itself is not run (its
# --check runs in tests/e2e/tests/installer.rs). As root, also the build as another user
# (BUILD_USER, default alice). AI_DLP_BIN and AI_DLP_HARNESS_BIN: a packaged and a
# test-harness program; without them the tests of the real programs are skipped.
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d) || exit 1; chmod 755 "$work"
trap 'rm -rf "$work"' EXIT
bad=0
ok() { echo "ok    $1"; }
not_ok() { printf 'FAIL  %s\n%s\n' "$1" "${2:-}" | sed '2,$s/^/  /'; bad=1; }
is() { if [[ $2 == "$3" ]]; then ok "$1"; else not_ok "$1" "got:  $2"$'\n'"want: $3"; fi; }
has() { if [[ $2 == *"$3"* ]]; then ok "$1"; else not_ok "$1" "no \"$3\" in:"$'\n'"$2"; fi; }
hasnt() { if [[ $2 != *"$3"* ]]; then ok "$1"; else not_ok "$1" "\"$3\" in:"$'\n'"$2"; fi; }

# ---- units_say ----
unit=$ROOT/linux/ai-dlp-proxy.service
section() { awk -v s="[$1]" '/^\[/ {on = ($0 == s)} on' "$unit"; }
for line in Type=exec User=ai-dlp Group=ai-dlp Environment=HOME=/var/lib/ai-dlp Environment=OMP_THREAD_LIMIT=2 \
  Environment=AI_DLP_KEEP_REQUESTS=50 StateDirectory=ai-dlp StateDirectoryMode=0700 LogsDirectory=ai-dlp \
  LogsDirectoryMode=0755 UMask=0022 'ExecStartPre=+/usr/bin/nft -f /etc/ai-dlp/ai-dlp-guard.nft' \
  'ExecStopPost=+-/usr/bin/nft delete table inet ai_dlp_guard' \
  'ExecStart=/usr/bin/ai-dlp proxy --confdir=/var/lib/ai-dlp' Restart=always RestartSec=1 TimeoutStopSec=15 \
  OOMPolicy=continue LimitNOFILE=65536 CapabilityBoundingSet= NoNewPrivileges=yes ProtectSystem=strict \
  ProtectHome=yes PrivateTmp=yes PrivateDevices=yes ProtectKernelTunables=yes ProtectKernelModules=yes \
  ProtectControlGroups=yes RestrictSUIDSGID=yes LockPersonality=yes; do
  is "proxy unit: $line" "$(section Service | grep -cxF -- "$line")" 1
done
is "proxy unit: StartLimitIntervalSec=0 in [Unit]" "$(section Unit | grep -cx StartLimitIntervalSec=0)" 1
is "proxy unit: no memory limit" "$(grep -cE '^(MemoryMax|MemoryHigh|MemoryDenyWriteExecute)=' "$unit")" 0
is "firewall unit: start" "$(grep '^ExecStart=' "$ROOT/linux/ai-dlp-firewall.service")" \
  'ExecStart=/usr/bin/ai-dlp admin firewall-up'
# Not while the machine shuts down: programs that stop late would reach AI sites unscanned.
is "firewall unit: stop" "$(grep '^ExecStop=' "$ROOT/linux/ai-dlp-firewall.service")" \
  "$(cat <<'STOP'
ExecStop=/bin/sh -c '[ "$$(systemctl is-system-running)" = stopping ] || exec /usr/bin/nft delete table inet ai_dlp'
STOP
)"
is "harvest unit" "$(grep -E '^Exec' "$ROOT/linux/ai-dlp-harvest.service")" 'ExecStart=/usr/bin/ai-dlp admin harvest'
is "units name nothing of 0.6.0's" "$(grep -iE 'PYTHONUNBUFFERED|mitmdump|python|/usr/local/lib' \
  "$ROOT"/linux/ai-dlp-{proxy,firewall,harvest}.service)" ""
is "allow-values shim" "$(cat "$ROOT/linux/shims/allow-values")" \
  $'#!/bin/bash\nexec /usr/bin/ai-dlp admin allow-values "$@"'
is "allow-values shim is executable" "$(stat -c %a "$ROOT/linux/shims/allow-values")" 755

# ---- a machine of fakes ----
me=$(id -un)
if (( EUID == 0 )); then me=${BUILD_USER:-alice}; fi
export SUDO_USER=$me   # read only when root
# rm first: never write through a link to the real program.
fake() { rm -f "$work/bin/$1"; printf '#!/bin/bash\n%s\n' "$2" > "$work/bin/$1"; chmod 755 "$work/bin/$1"; }
machine() {   # a machine with 0.6.0, routing on, where every check passes
  rm -rf "${work:?}"/*
  mkdir -p "$work"/{bin,etc,units,systemd,home/.cargo/bin,home/.cargo/registry,checkout/ai-dlp,checkout/core,checkout/packaging}
  local t
  for t in awk bash cat cp date env find getent grep head id ln mkdir openssl readlink rm sed sh sort stat tail test touch tr uname; do
    ln -s "$(type -P "$t")" "$work/bin/$t"
  done
  for t in nft setfacl trust update-ca-trust sudo tesseract pdftotext; do fake $t 'exit 0'; done
  ln -s "$(type -P runuser)" "$work/bin/runuser"
  fake gitleaks 'echo "version is set by build process"'
  fake pacman "case \"\$*\" in '-Q gitleaks') echo 'gitleaks 8.30.1-1' ;; *) grep -xF -A1 -e \"\$*\" $work/packages | sed 1d | grep . ;; esac"
  touch "$work/packages"
  fake systemctl "grep -qxF \"\${!#}\" $work/active"
  printf 'ai-dlp-proxy\nai-dlp-firewall\n' > "$work/active"
  fake ss "cat $work/listening"; touch "$work/listening"
  fake git "[[ \$* == '--no-optional-locks -C $work/checkout status --porcelain' ]] && cat $work/changes"; touch "$work/changes"
  fake df "[[ \$* == *' '\$(cat $work/full) ]] && printf 'Avail\n  199M\n' || printf 'Avail\n  200M\n'"; echo none > "$work/full"
  echo 'ID_LIKE=arch' > "$work/os-release"
  echo 'VERSION = "0.6.0"' | tee "$work/etc/ai_dlp.py" > "$work/checkout/core/ai_dlp.py"
  mkdir -p "$work/checkout/scan/src"
  echo 'pub const VERSION: &str = "0.7.0";' > "$work/checkout/scan/src/engine.rs"
  echo 'GITLEAKS_VERSION=8.30.1' > "$work/checkout/packaging/runtime.env"
  echo 'ExecStart=/usr/bin/mitmdump --x' > "$work/units/ai-dlp-proxy.service"
  echo "$me" > "$work/etc/owner"; echo api.example > "$work/etc/domains.txt"
  ca 3650
  # Stands in for the program: make-ca --verify finds what is in $work/ca-wrong.
  fake ai-dlp "case \"\$1 \$2\" in
    'proxy --help') echo usage ;;
    'make-ca --verify') [[ \$3 == $work/etc/ca.pem && \$4 == $work/etc/domains.txt && ! -e $work/ca-wrong ]] || { cat $work/ca-wrong >&2; exit 1; } ;;
    'check-config ') if [[ -e $work/problems ]]; then cat $work/problems; exit 1; fi; echo '  PASS  settings are valid' ;;
    *) exit 2 ;;
  esac"
  # Stands in for cargo: records who runs it, where and how, and leaves a program.
  cat > "$work/home/.cargo/bin/cargo" <<CARGO
#!/bin/bash
[[ \$1 == fetch ]] && { echo "fetch \$PWD" >&2; exit 0; }
while (( \$# )); do [[ \$1 == --target-dir ]] && target=\$2; [[ \$1 == -j ]] && jobs=\$2; shift; done
mkdir -p "\$target/release"
cp $work/bin/ai-dlp "\$target/release/ai-dlp"
echo "uid=\$(id -u) in=\$PWD jobs=\$jobs offline=\$CARGO_NET_OFFLINE leak=\${LEAK:-none}" > "\$target/ran"
CARGO
  chmod 755 "$work/home/.cargo/bin/cargo"
  if (( EUID == 0 )); then chown -R "$me" "$work/checkout" "$work/home"; fi
}
ca() {   # ca DAYS: a certificate valid for that long; -1: expired
  local new=(openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=t -keyout /dev/null)
  rm -f "$work/etc/ca.pem"
  if [[ $1 == -1 ]]; then   # -not_after from OpenSSL 3.4; before it, `x509 -req` takes a negative -days
    "${new[@]}" -not_before 20200101000000Z -not_after 20200201000000Z -out "$work/etc/ca.pem" 2>/dev/null \
      || { openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=t -keyout "$work/k" -out "$work/csr" 2>/dev/null \
           && openssl x509 -req -in "$work/csr" -signkey "$work/k" -days -1 -out "$work/etc/ca.pem" 2>/dev/null; }
  else
    "${new[@]}" -days "$1" -out "$work/etc/ca.pem" 2>/dev/null
  fi
  [[ -s $work/etc/ca.pem ]] || not_ok "a certificate for $1 days"
  chmod 644 "$work/etc/ca.pem"
}
lib() (   # lib COMMAND...: the libraries on that machine
  source "$ROOT/linux/lib/build.sh"
  source "$ROOT/linux/lib/check.sh"
  source "$ROOT/linux/lib/switch.sh"
  ETC=$work/etc CHECKOUT=$work/checkout UNITS=$work/units OS_RELEASE=$work/os-release \
    SYSTEMD_RUN=$work/systemd SYSTEM_PATH=$work/bin
  eval "$(declare -f set_builder | sed '1s/set_builder/real_set_builder/')"
  set_builder() { real_set_builder "$1" && builder_home=$work/home; }
  set -euo pipefail   # as install.sh
  if "$@"; then return 0; else return $?; fi
)
checks() { out=$(lib run_checks "$work/bin/ai-dlp" 2>&1); code=$?; }

# ---- the build ----
machine
want=$work/checkout/ai-dlp/target/install/release/ai-dlp
got=$(LEAK=1 lib build_binary "$me" "$work/checkout" 2>"$work/err"); is "build exits 0" $? 0
is "build prints the path" "$got" "$want"
is "build_runs_as_the_owner" "$(cat "$work/checkout/ai-dlp/target/install/ran" 2>&1)" \
  "uid=$(id -u "$me") in=$work/checkout/ai-dlp jobs=6 offline=true leak=none"
is "the program is the owner's" "$(stat -c %U "$want" 2>&1)" "$me"
has "the crates are fetched first" "$(cat "$work/err")" "fetch $work/checkout/ai-dlp"
no_fetch() { BUILD_FETCH=0; build_binary "$@"; }
hasnt "--check downloads nothing" "$(lib no_fetch "$me" "$work/checkout" 2>&1)" "fetch "
for owner in root "" no-such-user-x; do
  got=$(lib build_binary "$owner" "$work/checkout" 2>&1); code=$?
  is "root_owner_is_refused: '$owner'" "$code $got" \
    "1 Run it with sudo from your own account: the build must not run as root."
done
printf '#!/bin/bash\n[[ $1 == fetch ]]\n' > "$work/home/.cargo/bin/cargo"
got=$(lib build_binary "$me" "$work/checkout" 2>&1); is "a failed build exits 1" $? 1
has "a failed build says so" "$got" "Nothing was installed or changed"
is "a failed build leaves no old program" "$(ls "$want" 2>/dev/null)" ""
rm "$work/home/.cargo/bin/cargo"
has "no cargo" "$(lib build_binary "$me" "$work/checkout" 2>&1)" "$me has no cargo"
if (( EUID == 0 )); then
  is "sudo: the caller" "$(lib install_owner)" "$me"
  is "root without sudo: the recorded owner" "$(echo recorded > "$work/etc/owner"; SUDO_USER="" lib install_owner)" recorded
else
  is "no sudo: yourself" "$(SUDO_USER=root lib install_owner)" "$me"
fi

# ---- harness_build_is_refused ----
machine
lib refuse_harness "$work/bin/ai-dlp" 2>/dev/null; is "a packaged build is taken" $? 0
fake ai-dlp 'echo "  test harness build only:"'
lib refuse_harness "$work/bin/ai-dlp" 2>/dev/null; is "a harness build is refused" $? 1
fake ai-dlp 'exit 1'
lib refuse_harness "$work/bin/ai-dlp" 2>/dev/null; is "a program that does not run is refused" $? 1
if [[ -n ${AI_DLP_BIN:-} && -n ${AI_DLP_HARNESS_BIN:-} ]]; then
  lib refuse_harness "$AI_DLP_BIN"; is "the real packaged build is taken" $? 0
  lib refuse_harness "$AI_DLP_HARNESS_BIN" 2>/dev/null; is "the real harness build is refused" $? 1
else
  echo "skip  the real programs: set AI_DLP_BIN and AI_DLP_HARNESS_BIN"
fi

# ---- run_checks ----
machine; checks
is "a good machine passes" "$code" 0
is "a good machine: only PASS" "$(grep -E '^  (WARN|FAIL)' <<< "$out")" ""
is "every line has the format" "$(grep -vE '^  PASS  ' <<< "$out" | grep -vc '^Not checked')" 0
has "what an upgrade does" "$out" "ai-dlp 0.6.0 is installed: it would be switched to the Rust version"
if (( EUID != 0 )); then has "the last line names what needs root" "$(tail -n1 <<< "$out")" "Not checked, because it needs root"; fi

fails() {   # fails NAME TEXT: after a change to the machine
  checks
  is "$1: exits 1" "$code" 1
  has "$1" "$(grep '^  FAIL  ' <<< "$out")" "$2"
}
warns() { checks; is "$1: exits 0" "$code" 0; has "$1" "$(grep '^  WARN  ' <<< "$out")" "$2"; }
machine; echo ID=debian > "$work/os-release";     fails "not Arch" "not Arch Linux"
machine; rmdir "$work/systemd";                   fails "no systemd" "systemd is not running"
for tool in nft runuser setfacl trust update-ca-trust sudo gitleaks openssl ss; do
  machine; rm "$work/bin/$tool";                  fails "no $tool" "$tool is missing: sudo pacman -S "
done
for v in 0.5.1 0.7.0 0.6.0rc1 ""; do
  machine; echo "VERSION = \"$v\"" > "$work/etc/ai_dlp.py"; fails "version '$v'" "only 0.6.x can be upgraded"
done
machine; touch "$work/units/claude-dlp-proxy.service"; fails "claude-dlp" "named claude-dlp"
machine; printf -- '-Qqo /usr/bin/ai-dlp\nai-dlp-git\n' > "$work/packages"; fails "a package owns it" "the pacman package ai-dlp-git"
machine; printf -- '-Qq ai-dlp\nai-dlp\n' > "$work/packages";               fails "a package has the name" "the pacman package ai-dlp "
machine; touch "$work/etc/team.conf";             fails "team policy" "a team policy is set up"
other_domains() { echo "ai-dlp CA check failed: permitted names ['a'] differ from the domain list" > "$work/ca-wrong"; }
not_valid_now() { echo "ai-dlp CA check failed: it is not valid now" > "$work/ca-wrong"; }
machine; echo 'ExecStart=/usr/bin/other' > "$work/units/ai-dlp-proxy.service"; fails "a unit of someone else's" "service file is missing or changed"
machine; rm "$work/units/ai-dlp-proxy.service";   fails "no unit" "service file is missing or changed"
machine; echo no-such-user-x > "$work/etc/owner"; fails "unknown owner" "is not a user of this machine"
machine; mkdir "$work/units/ai-dlp-proxy.service.d"; printf '[Service]\nExecStart=\n ExecStart = /x\n' > "$work/units/ai-dlp-proxy.service.d/own.conf"
fails "a drop-in with a program" "own.conf makes a service run another program"
machine; other_domains;                           fails "CA for other domains" "domains.txt was changed"
has "CA for other domains: the way out" "$out" "0.6.0's installer"
machine; other_domains; ca 10;                    fails "other domains and near its end" "domains.txt was changed"
machine; not_valid_now;                           fails "CA not valid yet" "clock"
machine; echo ai-dlp-firewall > "$work/active"; echo LISTEN > "$work/listening"; fails "ports taken" "another program uses port 18443 18444"
for dir in /usr /var; do
  machine; echo $dir > "$work/full";              fails "$dir full" "$dir has 199 MB free"
done

machine; fake gitleaks 'echo 8.29.0';             warns "another gitleaks" "gitleaks is 8.29.0; ai-dlp is tested with 8.30.1"
machine; rm "$work/bin/tesseract";                warns "no tesseract" "tesseract is missing"
machine; rm "$work/bin/pdftotext";                warns "no poppler" "poppler is missing"
machine; mkdir "$work/units/ai-dlp-proxy.service.d"; touch "$work/units/ai-dlp-proxy.service.d/"{requests,runtime,mine}.conf
warns "a drop-in" "mine.conf changes a service of ai-dlp"
is "only that drop-in" "$(grep -c "changes a service" <<< "$out")" 1
machine; ca 10;                                   warns "CA near its end" "a new certificate authority will be made: the present one ends within 30 days"
machine; ca -1; not_valid_now;                    warns "CA expired" "the present one has expired"
machine; rm "$work/etc/ca.pem";                   warns "CA missing" "the present one is missing"
machine; echo 'ai-dlp CA check failed: the key is not RSA-3072' > "$work/ca-wrong"; warns "CA of another shape" "is not as ai-dlp makes them"
machine; echo ' M linux/install.sh' > "$work/changes"; warns "uncommitted changes" "uncommitted changes"
machine; rm "$work/bin/git";                      warns "no git" "cannot tell which commit"
machine; echo ai-dlp-proxy > "$work/active";      warns "routing off" "routing is off"
machine; secret=$(head -c12 /dev/urandom | od -An -tx1 | tr -d ' \n')
printf '  WARN  options.conf: unknown option %s\n  FAIL  other\n' "$secret" > "$work/problems"
warns "settings problems" '2 problem(s) in the settings'
hasnt "a settings value is not printed" "$out" "$secret"

machine; mkdir "$work/aside"; mv "$work"/{etc,units} "$work/bin/"{nft,setfacl,gitleaks} "$work/aside"
mkdir "$work"/{etc,units}; : > "$work/active"
warns "a new install" "nft is missing: the install would add the package nftables"
has "a new install says so" "$out" "this would be a new install"
machine; echo 'ExecStart=/usr/bin/ai-dlp proxy --x' > "$work/units/ai-dlp-proxy.service"; other_domains
warns "Rust over Rust makes a new CA" "a new certificate authority will be made: domains.txt was changed"

# ---- check_writes_nothing ----
machine
list() { find "$work" -path "$work/checkout/ai-dlp/target" -prune -o -printf '%p %y %m %u %s %T@ %C@ %l\n' | sort; }
mkdir "$work/checkout/ai-dlp/target"; if (( EUID == 0 )); then chown "$me" "$work/checkout/ai-dlp/target"; fi
before=$(list)
both() { BUILD_FETCH=0; run_checks "$(build_binary "$me" "$CHECKOUT")"; }
lib both >/dev/null 2>&1; is "check_writes_nothing: it passes" $? 0
is "check_writes_nothing" "$(diff <(echo "$before") <(list))" ""

echo
if (( bad )); then echo "FAILED"; else echo "OK"; fi
exit "$bad"
