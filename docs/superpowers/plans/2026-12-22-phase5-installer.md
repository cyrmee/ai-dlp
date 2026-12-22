# Phase 5 (installer part): the Rust ai-dlp on the user's Arch machine. Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `sudo ./linux/install.sh` from this checkout switches an installed 0.6.0 to the Rust `ai-dlp` in place, keeps all its data, undoes itself when anything fails, and can be rolled back with one command. The user then runs it for a few days.

**Architecture:**
- `linux/install.sh` builds the binary as the user, proves it on copies of the real state, and only then changes the units. It removes 0.6.0's files last, after the Rust proxy has passed a live test.
- Before the first change it saves 0.6.0's program files in `/var/lib/ai-dlp-rollback/`. The automatic undo and the rollback command both restore from there. Data files are never moved, so both versions use the same ones.
- Everything is tested in rootless podman containers that run systemd, have no network, and start from a real 0.6.0 install.

**Tech Stack:** bash (installer), systemd, nftables, p11-kit, Rust 1.100.0 (binary and tests), rootless podman with a dated Arch image. No new crate in the product.

**Spec:** docs/superpowers/specs/2026-12-18-rust-only-linux-design.md, phases 5 and 6. Phase 4's plan (docs/superpowers/plans/2026-12-21-phase4-commands.md) defines the `ai-dlp admin` helpers used here.

## Scope

- **In:** install, upgrade from 0.6.0, automatic undo, rollback, uninstall, a read-only check, a memory comparison, and the full test tier, all on Arch.
- **Out (the user, 2026-12-22):** .deb, .rpm and Arch packages; team sync; the widget's Rust feed.
- **Consequences:**
  - `install.sh` run by a package (`AI_DLP_PACKAGED=1` or `AI_DLP_NO_PACMAN=1`) stops with `This version installs from a checkout only.`, exit 1. The CI jobs that build and test Linux packages are switched off on this branch (Task 6). They must return before this branch merges to main.
  - A machine with `/etc/ai-dlp/team.conf` is refused, because this build would stop applying its policy.
  - Only 0.6.x is upgraded in place. Anything older is told to install 0.6.0 first. This drops install.sh's two Python clean-ups for 0.3.x-0.4.1 data.

**Needs from phase 4, merged:** Tasks 7, 8, 9, 10 (without team), 11, 12 and the phase 4 gate. Tasks 1 and 2 here need none of them. Task 3 needs Task 8 (`make-ca --verify`).

## Global Constraints

- **Never test on the host.** It runs a real 0.6.0.
  - No task reads or writes /etc/ai-dlp, /var/lib/ai-dlp or /var/log/ai-dlp, touches its units or nftables, binds 18443 or 18444, or uses sudo.
  - No builder runs `linux/install.sh`, `rollback.sh` or `uninstall.sh` on the host in any mode, `--check` included.
  - The one exception is Task 1's sampler, which **the user** starts. It reads systemd properties, the unit's cgroup files and the event log's timestamps.
- **Containers:** rootless podman, removed by a trap, `--network none` while tests run. The network is used only to build the image.
- **No kernel module is loaded by a test.** The host has no `dummy`, `veth` or `bridge` module loaded; `tun` is loaded.
- **The build never runs as root.** Root never opens a file in the user's build folder: the user's process reads it, root writes the copy.
- **Root never writes, or follows a link, in /var/lib/ai-dlp.** Work there runs as `ai-dlp` through `runuser`.
- **0.6.0 can read every file the Rust version leaves.** No new option is written to options.conf.
- **Only the packaged build is installed.** The installer refuses a test-harness build.
- Phase 4's common.md applies: "Scope and speed", worktrees, `-j 6`, the marker grep and gitleaks before each commit, no AI-authorship trailers, never push.

## Review Focus

- **The machine is offline, or DNS is down, during the switch.** The live test cannot run, which must not count as a broken proxy. Test: `offline_mid_switch_is_not_a_failure` (Task 5).
- **domains.txt was edited after the CA was made.** An upgrade must not silently issue a new CA. Test: `upgrade_stops_when_the_ca_would_change` (Task 4).
- **The user updated the system during the trial and mitmproxy no longer runs.** Rollback must notice before it changes anything. Test: `rollback_stops_when_mitmproxy_is_broken` (Task 5).
- **install.sh is run again during the trial with a newer build.** 0.6.0's saved files must survive. Test: `second_rust_install_keeps_the_0_6_0_copy` (Task 5).
- **systemd kills a slow stop.** This host's default stop timeout is 5 s, the same as the proxy's own stop window, so a restart could look like a crash and mark a good body as suspect. The unit sets 15 s. Test: `restart_mid_request_leaves_no_suspect` (Task 8).

---

## Design

### What replaces what

**Program:**
- `/usr/local/bin/ai-dlp` (bash wrapper): `/usr/bin/ai-dlp`, the Rust binary. The old path becomes a symlink to it, because the widget calls it and it comes first in `PATH`.
- `/usr/local/bin/ai-dlp-secrets`: `ai-dlp add-secrets`. Removed.

**`/usr/local/lib/ai-dlp/`:**
- `allow-values`: kept as a two-line script, `exec /usr/bin/ai-dlp admin allow-values "$@"`, for the widget.
- `set-option`, `merge-secrets`, `renew-ca`, `harvest`, `firewall-up`: `ai-dlp admin <same name>`. Removed.
- `team-set`: nothing. Removed.

**`/etc/ai-dlp/`:**
- `ai_dlp.py`: the binary. A small file stays at this path because the widget reads its `VERSION` line:
  ```python
  # ai-dlp is now /usr/bin/ai-dlp. The bar widget reads the version from this file.
  VERSION = "<version>"
  raise ImportError("ai-dlp is now /usr/bin/ai-dlp; this file only names the version")
  ```
  The `raise` means a stray mitmdump fails to start with it instead of passing traffic unscanned.
- `make_ca.py`: `ai-dlp make-ca`. `aidlp_tool.py`: the commands. `aidlp_team.py`: nothing. `rules/`: compiled in. All removed.
- `gitleaks.toml` and the three `.nft` files: still used, installed from the checkout.
- `/usr/lib/ai-dlp/aidlp_scan.abi3.so`: compiled in. Removed.

**Units:**
- `ai-dlp-team.service` and `.timer`: disabled and removed.
- `ai-dlp-harvest.timer`: unchanged.
- `ai-dlp-harvest.service`: `ExecStart=/usr/bin/ai-dlp admin harvest`.
- `ai-dlp-firewall.service`: `ExecStart=/usr/bin/ai-dlp admin firewall-up`. `ExecStop` unchanged.
- `ai-dlp-proxy.service`: below.

The helpers and wrapper stay in the repo's `linux/`: phase 4's parity tests run copies of them. They are no longer installed.

### The proxy unit

Unchanged: `User=`, `Group=ai-dlp`, the state and log directories, the guard table's `ExecStartPre` and `ExecStopPost`, `Restart=always`, `RestartSec=1`, `HOME`, `OMP_THREAD_LIMIT`, `AI_DLP_KEEP_REQUESTS`, and every hardening line. Changes:
- `ExecStart=/usr/bin/ai-dlp proxy --confdir=/var/lib/ai-dlp`. Its default listeners are 127.0.0.1:18443 and 0.0.0.0:18444.
- `Type=exec`, so a binary that cannot be executed fails the start.
- `PYTHONUNBUFFERED` removed.
- `LimitNOFILE=65536`. The proxy needs 20,544 for its 4,096 connections (proxy/src/limits.rs).
- `CapabilityBoundingSet=` (empty). Both ports are above 1024, and `SO_ORIGINAL_DST` needs no capability. The `+` commands are not affected.
- `TimeoutStopSec=15`. See Review Focus.
- `StartLimitIntervalSec=0` (in `[Unit]`). With the default, five fast failures in 10 s leave the proxy down for good with HTTPS still routed to it.
- `OOMPolicy=continue`. An out-of-memory kill of gitleaks or tesseract then does not stop the proxy.
- **No `MemoryMax` or `MemoryHigh`:** either would turn load into an outage. `scan-memory` already bounds scans.
- **No `MemoryDenyWriteExecute`:** the scan engine's PCRE2 compiles patterns to machine code.

The spec says only `ExecStart` changes. The others are deliberate additions, each for the reason given.

**The proxy's own traffic** stays exempt through `meta skuid "ai-dlp" return` in ai-dlp.nft. The user is the same, so no `.nft` file changes.

### Data that is kept

The installer creates these only when missing, and never rewrites, moves or re-owns an existing one:
- **/etc/ai-dlp:** `domains.txt`, `allow.txt`, `options.conf`, `ca.pem`, `owner` (0644 root:root); `secrets.txt`, `harvested.txt` (0640 root:ai-dlp); `policy/`.
- **/var/lib/ai-dlp (0700 ai-dlp):** `mitmproxy-ca.pem` (0600), `mitmproxy-ca-cert.pem` (0644), `marker.key`, `learned.json`.
- **/var/log/ai-dlp (0755 ai-dlp):** `events.jsonl*`, `requests/` (0750, with the owner's read ACL).

One exception, as in 0.6.0's installer: a domains.txt with no `relay` line gets the default relay section.

The Rust proxy adds one file, `/var/lib/ai-dlp/scan-in-progress`, which 0.6.0 ignores.

**An upgrade from 0.6.0 does not run `renew-ca`.** `prove` checks that the CA would be kept, then leaves the CA and its system trust alone. `renew-ca` runs on a fresh install, and on a Rust-to-Rust install after a domains.txt edit.

### Saved program files

`/var/lib/ai-dlp-rollback/` (0700 root:root) holds:
- `0.6.0/`: every program path listed above as 0.6.0 installed it, with owner and mode, a `SHA256SUMS`, and the list of enabled units. It is written as `0.6.0.new` and renamed when complete. It is replaced only when the unit on disk runs mitmdump, so a second Rust install cannot overwrite it.
- `undo/`: the same for whatever was installed when this run began. The automatic undo uses it.
- `rollback`, `switch.sh`: the rollback command, independent of the checkout and its branch.
- `build`: commit, dirty flag, build date and binary sha256, for trial reports.

It holds no secrets and no data files.

### The steps, and what a failure leaves

`install.sh` sets `STEP` before each step through `mark NAME`. Up to `units`, a failure stops the script with 0.6.0 untouched. From `units` to `commands`, a failure or Ctrl-C runs the undo. A kill or power loss runs nothing, so each state below must also be safe by itself after a reboot.

1. **`build`**: cargo, as the user.
   - Failure: nothing outside the checkout has changed.
2. **`check`**: everything `--check` checks, plus the root-only parts.
   - Failure: nothing has changed.
3. **`baseline`**: when routing is on, 0.6.0's own `ai-dlp test`, as the owner.
   - Failure: stop, with "0.6.0's own test fails: fix that first, or run `ai-dlp off`". Nothing has changed.
4. **`save`**: writes `undo/` and `0.6.0/`.
   - Failure: at most an unused `.new` folder is left.
5. **`binary`**: copies the new binary to `/usr/bin/.ai-dlp.new`, root:root 0755. `/usr/bin/ai-dlp` does not change yet, so a failed `prove` also leaves an earlier Rust install as it was.
   - Failure: one unused file, which the next run replaces.
6. **`prove`**: that file, run as user `ai-dlp`, in a private folder with copies of the CA and marker.key.
   - `make-ca` must print `ca: kept`. On a Rust-to-Rust install, `ca: new` is allowed when domains.txt was edited.
   - The proxy must log ` running` on 127.0.0.1:0 with the real settings, within 10 s.
   - `nft -c` must accept the rules.
   - Failure: as for `binary`. The copies are deleted.
7. **`units`**: renames the binary to `/usr/bin/ai-dlp`, runs `renew-ca` where it applies, stops the harvest timer, renames the three unit files into place, then `daemon-reload`.
   - Killed here: 0.6.0 keeps running from memory. A restart or reboot starts whichever proxy unit is on disk, and both work, because the binary and 0.6.0's files are all still there.
8. **`switch`**: `systemctl restart ai-dlp-proxy`, then waits up to 30 s for this run's ` running` line, checks that both ports belong to the new process, and that it is still the same process 3 s later.
   - HTTPS connections are refused for the second or two between the two proxies, as in any restart today. Nothing passes unscanned.
   - Killed here: systemd completes the restart.
9. **`verify`**: when routing is on, runs `ai-dlp admin firewall-up`, then `ai-dlp test` as the owner.
   - `firewall-up` replaces the table in one nftables transaction, so there is no moment without rules. The unit is not restarted: its `ExecStop` would open such a gap.
   - Killed here: the Rust proxy runs, with the old or new copy of the same rules.
10. **`commands`**: the symlink and the `allow-values` script; harvest timer started.
    - Killed here: the old wrapper still works, because its helpers and Python files are still there.
11. **`cleanup`**: the `ai_dlp.py` stub, then removal of 0.6.0's other files and the team units.
    - Failure: leftover files that nothing runs. Reported, not undone. Running the installer again finishes it.

**Why 0.6.0's Python goes last:** a running mitmdump reloads `ai_dlp.py` when it changes, and a failed reload drops the addon, so traffic would pass unscanned with routing on.

**The undo** restores `undo/` in the order 0.6.0's installer uses (`rules/` before `ai_dlp.py`, units after both), restarts the proxy and waits for it. `/usr/bin/ai-dlp` goes back or is removed last. The script exits 1 with the reason and the proxy's last 40 log lines.

**If the restored proxy does not start either,** the script runs `systemctl disable --now ai-dlp-firewall`, sends the owner a desktop notification, prints this last, and exits 3:
```
ROUTING IS OFF: AI traffic now goes out UNSCANNED.
Neither proxy would start (logs above). Your HTTPS works, without ai-dlp.
Turn it back on after fixing the proxy: ai-dlp on
```
The alternative, leaving all HTTPS blocked, breaks the rule that HTTPS is never left routed to a dead proxy. The off state survives a reboot, and the widget shows its crossed-out shield.

### Rollback

```
sudo /var/lib/ai-dlp-rollback/rollback
```
1. Checks `SHA256SUMS`, and that `mitmdump --version` and `python3 -I -c 'import cryptography'` run. Failure: nothing has changed.
2. Writes `undo/` from the Rust install.
3. Restores `0.6.0/` in the undo's order, reloads units, restarts the proxy, waits for it, reloads the rules when routing is on, and runs 0.6.0's live test.
4. Removes `/usr/bin/ai-dlp`. Routing stays as it was, on or off.

If 0.6.0 does not come up, the Rust version is put back. Data files are not touched, so values learned during the trial are kept.

### The bar widget

Its files do not change. What it needs, and what provides it:
- the proxy unit file at its path; `is-active` of both units: same names;
- `/usr/local/bin/ai-dlp on|off`: the symlink;
- `pkexec /usr/local/lib/ai-dlp/allow-values --fp …`: the kept script;
- `VERSION` in `/etc/ai-dlp/ai_dlp.py`: the stub;
- options.conf, ca.pem, events.jsonl, `requests/`: same files and formats.

**It loses nothing.** Two limits remain:
- Its feed, `dlpwatch`, is still a Python script run by the system's Python.
- The version it shows is 0.6.0 for both programs, until VERSION is raised for a release.

### The test container

- **Image:** `docker.io/library/archlinux` at a dated `base-devel` tag, with pacman pointed at the same date on archive.archlinux.org. Task 2 picks a date whose mitmproxy and gitleaks match this machine's (12.3.1 and 8.30.1).
- **0.6.0 is real:** `git archive v0.6.0`, installed by its own `linux/install.sh` as alice (`SUDO_USER=alice`, `AI_DLP_NO_PACMAN=1`), one new container per scenario.
- **No network:** `--network none`. 203.0.113.10 and 2001:db8::10 sit on `lo`. `api.anthropic.com`, `example.com` and `example.org` name 203.0.113.10 in /etc/hosts. A boot unit adds the addresses again after a reboot.
- **Host isolation:** the container has its own network namespace, so its nftables and ports 18443 and 18444 are its own. No host path is mounted except the checkout, the built programs, and for builds the toolchain and crate cache, all read-only.
- **Two builds are tested:**
  - *Packaged build*, for every installer test. The echo header is answered by the proxy itself, so redaction can be proved without a trusted upstream.
  - *Harness build*, only for tests that need the fake service to be trusted. A drop-in changes the proxy's `ExecStart` to it. Commands always run the packaged build.

## Files

- **Create:**
  - `linux/lib/build.sh`, `linux/lib/check.sh`, `linux/lib/switch.sh`, `linux/rollback.sh`, `linux/shims/allow-values`, `linux/trial-memory.sh`
  - `tests/e2e/container/arch.Containerfile`, `build-arch.sh`, `run-arch.sh`, `kill-at.sh`
  - `tests/e2e/src/tun.rs`, `tests/e2e/tests/installer.rs`
- **Rewrite:** `linux/install.sh`.
- **Modify:** `linux/uninstall.sh`, the proxy, firewall and harvest units, `tests/e2e/src/system.rs`, `tests/e2e/tests/system.rs`, `tests/e2e/src/bin/` (e2e-helper), `tests/e2e/rust-ready.txt`, `tests/e2e/README.md`, `README.md`, `.github/workflows/{ci,packages}.yml`.

## Order

- **Wave 1, in parallel:** Tasks 1, 2, 3.
- **Wave 2:** Task 4 (needs 2 and 3).
- **Wave 3, in parallel:** Tasks 5, 6, 7 (each needs 4).
- **Wave 4:** Task 8 (needs 5), then Task 9.

Tasks 5-8 all add tests to `installer.rs`. Each puts its own in a `mod` named for the task (`undo`, `uninstall`, `routes`, `lifecycle`), so merges stay simple.

---

### Task 1: The memory sampler

First, because a comparison needs days of 0.6.0 data and the user can start it at once.

**Files:** Create `linux/trial-memory.sh`. Test: `tests/test_trial_memory.sh`.

**Interfaces:**
- `trial-memory.sh start|stop|sample|report`. No root. `start` installs a `systemd --user` timer that runs `sample` every 5 minutes; `stop` removes it.
- Data: `${XDG_STATE_HOME:-$HOME/.local/state}/ai-dlp-trial/memory.tsv`, one line per sample: epoch, `python|rust` (from the unit's `ExecStart` path), InvocationID, seconds since start, anonymous memory plus swap in bytes, `MemoryPeak`, `NRestarts`, events since the last sample.
- Memory is `anon` from the cgroup's `memory.stat` plus `memory.swap.current`. `MemoryCurrent` also counts file cache, which would mislead. All child processes are included, so Python's workers count.
- `report`: per kind, the samples, hours, requests, and median, 95th percentile and highest memory. It leaves out each run's first 10 minutes.
- For its test, the script reads `TRIAL_CGROUP`, `TRIAL_EVENTS` and `TRIAL_SYSTEMCTL`.

- [ ] **Step 1: Write the failing test** with a fake cgroup folder, event log and systemctl:
  - `sample` twice gives two lines with the fake values and the right event count;
  - `report` over a fixture of 40 lines of each kind prints the hand-computed medians, 95th percentiles and maxima;
  - a stopped unit adds no line and exits 0.
- [ ] **Step 2: Run** `bash tests/test_trial_memory.sh`. Expected: FAIL, no such script.
- [ ] **Step 3: Implement** in bash and awk.
- [ ] **Step 4: Run it again.** Expected: PASS. Also `bash -n`, and shellcheck where installed.
- [ ] **Step 5: Commit** "linux: trial-memory.sh, memory samples for the 0.6.0 and Rust comparison".

**Done when:** the test passes and the user has been given `./linux/trial-memory.sh start`.

### Task 2: The Arch container, with a real 0.6.0 in it

**Files:** Create `tests/e2e/container/{arch.Containerfile,build-arch.sh,run-arch.sh}`, `tests/e2e/tests/installer.rs` (the harness and first test). Modify `tests/e2e/src/system.rs`, e2e-helper, `tests/e2e/README.md`.

**Interfaces:**
- `build-arch.sh`: inside the image, offline with this machine's toolchain and crate cache mounted read-only (as build.sh does), builds into `tests/e2e/target/arch/bin/`: `ai-dlp`, `ai-dlp-harness`, `system`, `installer`, `e2e-helper`. Cargo gets `-j 6`.
- `run-arch.sh SUITE [FILTER...]`: SUITE is `system-python`, `system-rust` or `installer`. For `installer` it lists the tests and gives each a new container. A test whose name ends in `_reboot` runs twice with `podman restart` between, with `AIDLP_E2E_PHASE=1`, then `2`.
- Inside: `/src` (this checkout, read-only), `/src060` (the v0.6.0 tree), `/e2e` (programs), `/home/alice/ai-dlp` (a copy of the checkout owned by alice).
- `e2e-helper serve`: the fake service as a boot unit, `e2e-upstream.service`, which appends each body it receives to `/run/e2e-upstream.log`.
- In `installer.rs`:
  - `fn install_060()`;
  - `fn install_rust(args: &[&str]) -> CmdOut`: alice's checkout, `SUDO_USER=alice`, `--binary /e2e/ai-dlp`;
  - `struct Data`, with `fn data() -> Data`: path, sha256, mode, owner and ACL of every file in "Data that is kept";
  - `fn echo_redacts(user: &str) -> bool`.

- [ ] **Step 1: Write the failing test** `real_0_6_0_install_works`: after `install_060()` and `ai-dlp on`, the proxy unit runs mitmdump, `echo_redacts("alice")` is true, `ip route` shows no default route, and the service received nothing from the echo request.
- [ ] **Step 2: Run** `run-arch.sh installer real_0_6_0`. Expected: FAIL, no such script.
- [ ] **Step 3: Implement.** Take run.sh's systemd, account and trap handling.
- [ ] **Step 4: Run it, then** `run-arch.sh system-python`. Expected: the test passes, and the seven tests of system.rs pass against 0.6.0 on Arch, which proves the container before any Rust runs in it. If a golden differs only by distribution, extend `PLATFORM_LINES` rather than bless a second golden.
- [ ] **Step 5: Check the host.** `podman ps -a` shows no container left, and `/sys/module` lists the same modules as before.
- [ ] **Step 6: Commit** "e2e: an Arch systemd container with a real 0.6.0 install and no network".

**Done when:** both suites pass and the host is unchanged.

### Task 3: The units, the build, and `--check`

**Files:** Create `linux/lib/build.sh`, `linux/lib/check.sh`, `linux/shims/allow-values`. Modify the three units. Test: `tests/test_install_lib.sh`.

**Interfaces:**
- `build_binary OWNER CHECKOUT`: prints the built path.
  - OWNER is `SUDO_USER`, else the account in `/etc/ai-dlp/owner`. Root or empty: `Run it with sudo from your own account: the build must not run as root.`, exit 1.
  - Runs `cargo build --locked --release -j 6` in `CHECKOUT/ai-dlp`, through 0.6.0 install.sh's `as_builder` when root, directly when not. It must run in that folder, because cargo reads the PCRE2 settings from `.cargo/config.toml` there.
- `refuse_harness BINARY`: exit 1 when `BINARY proxy --help` contains `test harness`.
- `run_checks BINARY`: prints `  PASS|WARN|FAIL  text` lines and returns 1 on any FAIL. It writes nothing.
- `./linux/install.sh --check`, without root: builds, then `run_checks`. It writes only in the checkout's `ai-dlp/target/`.

`run_checks` covers:
- **FAIL:**
  - not Arch, or systemd not running;
  - missing nft, runuser, setfacl, trust, update-ca-trust, sudo, gitleaks;
  - an installed version other than none, 0.6.x or this one;
  - a pacman package that owns `/usr/bin/ai-dlp` or is named `ai-dlp`;
  - `/etc/ai-dlp/team.conf` exists;
  - `make-ca --verify /etc/ai-dlp/ca.pem /etc/ai-dlp/domains.txt` fails, or the CA has expired;
  - ports 18443 or 18444 in use while the proxy unit is stopped;
  - less than 200 MB free on `/usr` or `/var`.
- **WARN:**
  - gitleaks other than `GITLEAKS_VERSION`; tesseract or poppler missing;
  - a `check-config` problem;
  - a proxy drop-in other than `requests.conf` and `runtime.conf`;
  - uncommitted changes in the checkout;
  - routing off, so there will be no live test.
- The last line says what needs root and was not checked: that the CA's key matches it, and the trial start.

- [ ] **Step 1: Write the failing tests:**
  - `units_say`: each directive under "The proxy unit" is present, `PYTHONUNBUFFERED`, `mitmdump`, `python` and `/usr/local/lib` are absent from the three units, and no 0.6.0 hardening line is missing;
  - `build_runs_as_the_owner`: a fake cargo records its uid and working folder;
  - `root_owner_is_refused`;
  - `harness_build_is_refused`, with the real harness binary;
  - `check_writes_nothing`: a file listing of the scratch checkout before and after differs only under `ai-dlp/target`;
  - one test per FAIL line, with fake commands on `PATH`. Paths come from variables at the top of check.sh that the test overrides after sourcing it; install.sh never reads them from the environment.
- [ ] **Step 2: Run** `bash tests/test_install_lib.sh`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run it again,** and `systemd-analyze verify` on the three units inside the Task 2 image once it is merged. Expected: PASS, with no warning about a directive.
- [ ] **Step 5: Commit** "linux: units for the Rust proxy, the build as the user, and install.sh --check".

**Done when:** the tests pass and the units differ from 0.6.0's only as this plan says.

### Task 4: install.sh: fresh install and upgrade

**Files:** Rewrite `linux/install.sh`. Create `linux/lib/switch.sh`. Test: `tests/e2e/tests/installer.rs`.

**Interfaces:**
- `install.sh [--check] [--binary FILE]`. `--binary` installs a built file instead of building. No other option.
- One run at a time: `flock` on `/run/lock/ai-dlp-install.lock`.
- `switch.sh`, sourced by install.sh and rollback.sh:
  - `mark NAME`: sets `STEP` and prints `==> NAME: …`;
  - `put MODE OWNER SRC DEST`: temporary name in the same folder, then `mv -fT`. It replaces a symlink and never writes through one: `/usr/local/bin/ai-dlp` points at the binary;
  - `save_program DIR`, `restore_program DIR`;
  - `restart_proxy`: 0 when ready, by step 8's three conditions;
  - `live_test OWNER COMMAND`: 0 passed, 1 failed, 2 could not run. It is 2 when `getent ahostsv4 api.anthropic.com` finds nothing. The command runs under `env -i`;
  - `routing_on`: whether ai-dlp-firewall is active;
  - `routing_off_loudly OWNER`.
- `install.sh` keeps from 0.6.0: the sysusers file, default settings when missing, browser policies, `NODE_EXTRA_CA_CERTS`, the log folders and ACL, `requests.conf`, harvest.conf, the widget copy, and the closing text. A fresh install runs pacman for gitleaks, tesseract, tesseract-data-eng, poppler, nftables and acl, and creates `/var/lib/ai-dlp/.learned-0.4.2` as `ai-dlp`, so a later 0.6.0 install does not discard learned values.

- [ ] **Step 1: Write the failing tests:**
  - `fresh_install`: active proxy running `/usr/bin/ai-dlp` as `ai-dlp`; routing off until `ai-dlp on`; then `echo_redacts`; owners and modes as in "Data that is kept"; no Python file but the stub; `ai-dlp doctor` has no FAIL.
  - `upgrade_keeps_everything`: 0.6.0 with traffic, a listed secret, an allowed value, `pii-email = off`, `containers = on`, a learned value and stored requests. Afterwards:
    - `data()` is equal, except for lines appended to events.jsonl and learned.json's rewrite, whose old entries are all present;
    - the same input gives the same marker;
    - the CA fingerprint and the trust bundle are unchanged;
    - the learned value is redacted for alice and not for bob;
    - routing is still on.
  - `upgrade_never_sends_unscanned`: alice sends a request with a new key every 50 ms throughout the upgrade. The service receives no key and no unredacted body; the longest run of refused connections is under 10 s, and is printed.
  - `upgrade_stops_when_the_ca_would_change`: a domain is added to domains.txt first. Exit 1, the message names 0.6.0's installer, `data()` is equal, mitmdump still runs with the same pid.
  - `builds_as_alice_not_root`: no `--binary`, a fake cargo in alice's `~/.cargo/bin` that records its uid.
  - `team_conf_is_refused`, `old_version_is_refused`, `packaged_run_is_refused`: nothing changed.
  - `rust_reinstall_after_a_domain_edit_renews_the_ca`: the new CA is trusted and the old one is not.
- [ ] **Step 2: Run** `run-arch.sh installer`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement** steps 1-11 in order. Until Task 5, a failure from `units` on prints `STEP` and exits 1.
- [ ] **Step 4: Run it again.** Expected: PASS.
- [ ] **Step 5: Commit** "linux: install.sh installs the Rust ai-dlp and upgrades 0.6.0 in place".

**Review gate:** a security review: what root reads that a user or `ai-dlp` controls, links in every path written, the environment, and the temporary CA key copy.

**Done when:** the tests pass, and no Python runs during the install.

### Task 5: Undo and rollback

**Files:** Create `linux/rollback.sh`, `tests/e2e/container/kill-at.sh`. Modify `linux/install.sh`, `linux/lib/switch.sh`. Test: `installer.rs`, `mod undo`.

**Interfaces:**
- `undo_install`: run by install.sh's EXIT, INT, TERM and HUP traps when `STEP` is `units`, `switch`, `verify` or `commands`. Exit 1, or 3 when routing had to be turned off.
- `rollback.sh`: installed as `/var/lib/ai-dlp-rollback/rollback` in step `save`, beside `switch.sh`. No arguments. Same exit codes.
- `kill-at.sh`: a `BASH_ENV` file for tests. A DEBUG trap sends the script SIGKILL at the first command after `STEP` becomes `$KILL_AT`, so install.sh needs no test hook.

Bad binaries for the tests are small scripts passed with `--binary`. They run `/e2e/ai-dlp` for everything except what they break.

- [ ] **Step 1: Write the failing tests:**
  - `rollback_restores_0_6_0`: upgrade, traffic with a newly learned value, rollback. Every program file equals 0.6.0's by sha256, mode and owner; `/usr/bin/ai-dlp` is gone; `data()` is kept; the value learned under Rust is redacted by 0.6.0; `ai-dlp stats` counts both periods.
  - `rollback_never_sends_unscanned`: as the upgrade's version.
  - `rollback_with_routing_off_leaves_it_off`.
  - `rollback_stops_when_mitmproxy_is_broken`: mitmdump replaced by a script that exits 1. Exit 1, the Rust proxy keeps its pid.
  - `second_rust_install_keeps_the_0_6_0_copy`, then a rollback to 0.6.0.
  - `proxy_that_will_not_start_is_undone`: a binary that passes `prove` and exits 1 under the unit. 0.6.0 is back, routing is on, `echo_redacts`, exit 1.
  - `proxy_that_does_not_redact_is_undone`: a binary whose `test` exits 1.
  - `interrupt_during_verify_is_undone`: SIGINT.
  - `offline_mid_switch_is_not_a_failure`: the name is removed from /etc/hosts after `baseline`. The install completes and says the live test did not run.
  - `both_proxies_broken_turns_routing_off_loudly`: exit 3, the firewall is inactive and disabled, the last lines are the message above, and alice reaches the service.
  - `killed_at_each_step`: for each of the 11 steps, in a new container: kill, then check that the proxy is active and `echo_redacts`. Then `podman restart` and check again. Then run install.sh again: it completes and `data()` is equal.
  - `rollback_killed_at_each_step`: the same for the rollback.
- [ ] **Step 2: Run** `run-arch.sh installer undo::`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run it again.** Expected: PASS.
- [ ] **Step 5: Commit** "linux: the installer undoes a failed switch; one command rolls back to 0.6.0".

**Review gate:** a second reader checks "The steps, and what a failure leaves" against the code, step by step.

**Done when:** no kill point leaves HTTPS refused after systemd settles, or leaves AI traffic unscanned while the firewall unit is active.

### Task 6: Uninstall, CI, and the README

**Files:** Modify `linux/uninstall.sh`, `.github/workflows/ci.yml`, `.github/workflows/packages.yml`, `README.md`. Test: `installer.rs`, `mod uninstall`.

- [ ] **Step 1: Write the failing test** `uninstall_leaves_nothing`: list every file under /etc, /usr and /var (package caches, the journal and /var/tmp excluded), the nftables ruleset, the trust bundle's sha256 and `getent passwd`, before a fresh install and after the uninstall. They are equal. Run it also after an upgrade and after a rollback, against the listing from before 0.6.0.
- [ ] **Step 2: Run it.** Expected: FAIL on `/usr/bin/ai-dlp` and `/var/lib/ai-dlp-rollback`.
- [ ] **Step 3: Implement.** Add both paths, and `/usr/bin/.ai-dlp.new`. The firewall goes first and the proxy after it, so HTTPS is never routed to nothing.
- [ ] **Step 4: Switch off the Linux package jobs** with `if: false` and the comment `# Linux packages ship 0.6.0's Python; back before this branch merges (phase 5, packaging)`: `linux-build` and `linux-test` in packages.yml, `e2e-system` in ci.yml. Add the new scripts to the `shell-scripts` job, and run `tests/test_install_lib.sh` and `tests/test_trial_memory.sh` there. The Arch container suite stays local for now.
- [ ] **Step 5: README.** A section "Trying the Rust version (Arch, unreleased)" with the commands of "The trial" below. The existing `sudo ./linux/uninstall.sh` line stays right.
- [ ] **Step 6: Run** the uninstall tests and `bash -n` on every script. Expected: PASS.
- [ ] **Step 7: Commit** "linux: uninstall removes the Rust install; Linux package jobs off until packaging".

**Done when:** the three uninstall cases leave no difference.

### Task 7: The system tests on Rust, IPv6, LAN and containers

**Files:** Create `tests/e2e/src/tun.rs`. Modify `tests/e2e/tests/system.rs`, `src/system.rs`, `rust-ready.txt`, e2e-helper, `run-arch.sh`, `tests/e2e/README.md`. Test: also `installer.rs`, `mod routes`.

**Interfaces:**
- `run-arch.sh system-rust`: installs with `--binary /e2e/ai-dlp`, then a drop-in sets `ExecStart=/e2e/ai-dlp-harness proxy --confdir=/var/lib/ai-dlp --listen=127.0.0.1:18443 --listen=0.0.0.0:18444 --trust-upstream-ca=/etc/aidlp-e2e/upstream-ca.pem --no-address-lookup`.
- `e2e-helper tun-pair NAME PID`: makes a tun device NAME here and `eth0` in process PID's network namespace, and copies packets between them until killed. This stands in for a container bridge, since a veth pair would make the host load a module.
- The no-scan proof on Rust: `AIDLP_E2E_NO_SCAN=1` turns routing off after setup, and every redaction test must then fail.

- [ ] **Step 1: Add the seven tests of system.rs to rust-ready.txt and run** `run-arch.sh system-rust`. Record what fails. Expected differences are only README "Differences from 0.6.0" and ALLOWED_DIFFS; anything else is a product bug, fixed here with its own test.
- [ ] **Step 2: Write the failing tests** in `mod routes`, on the packaged build:
  - `ipv6_https_is_refused`: alice to [2001:db8::10]:443 gets a reset, root connects, `::1` is exempt;
  - `quic_is_refused`: UDP 443 to 203.0.113.10 is rejected for alice;
  - `lan_https_is_direct`: 192.168.77.1:443, on `lo`, answers alice with its own certificate and leaves no event;
  - `proxy_user_is_exempt`: a connection made as `ai-dlp` reaches the service directly, so the proxy never loops into itself;
  - `container_traffic_follows_the_option`: from a namespace behind `podman9`, api.anthropic.com is redacted with `containers = on` and direct with `off`, and its IPv6 and UDP 443 are refused when on;
  - `port_18444_refuses_direct_connections`: from the same namespace and from `lo`;
  - `containers_toggle_keeps_the_host_rules`: after `ai-dlp containers on`, then `off`, alice is still redirected.
- [ ] **Step 3: Implement** `tun-pair` with /dev/net/tun and `libc`, already a dependency, then what the tests show is missing.
- [ ] **Step 4: Run** `run-arch.sh system-rust`, `run-arch.sh installer routes::`, and the no-scan proof. Expected: PASS, PASS, and every redaction test failing.
- [ ] **Step 5: README.** Replace "The full tier on rust (TODO, phase 5)" with how it runs. Update "Waiting tests" and "Not covered".
- [ ] **Step 6: Commit** "e2e: the full tier on rust, with IPv6, LAN and container traffic".

**Done when:** all seven system tests and the seven route tests pass on Rust, and still pass on `system-python` where they apply.

### Task 8: Reboot, crash, and the widget

**Files:** Test: `installer.rs`, `mod lifecycle`.

- [ ] **Step 1: Write the tests.** They run on the packaged build after a real upgrade:
  - `upgraded_machine_reboot`: after `podman restart`, both units are active and `echo_redacts`. From boot on, alice's requests are redacted or refused, never direct.
  - `crash_restarts_within_5_s`: SIGKILL. No key reaches the service, and the next request is redacted.
  - `failing_proxy_keeps_being_restarted`: the binary is replaced by one that exits 1 for 30 s, then put back. The proxy recovers by itself; with systemd's default start limit it would not.
  - `restart_mid_request_leaves_no_suspect`: with `DefaultTimeoutStopSec=5s` as on this machine, `systemctl restart` during a large scan. `scan-in-progress` has no line afterwards, and the same body gets a full scan with no crash-guard note.
  - `oom_kill_of_gitleaks_keeps_the_proxy`: an out-of-memory kill in a child, forced with a temporary `MemoryMax` drop-in and a fake gitleaks that allocates. The proxy keeps its pid.
  - `harvest_runs_from_its_unit`: a scratch `.env` of alice's. The value is in harvested.txt, still 0640 root:ai-dlp, and is redacted; the journal does not contain it.
  - `widget_works`, with the unmodified `omarchy/ai-dlp.widget/dlpwatch`:
    - `status` gives `installed` true, both units active, `version` equal to VERSION, `caTrusted` true and the last request;
    - `detail ID` shows its redaction;
    - `allowfp` reports success and the value then passes;
    - `/usr/local/bin/ai-dlp off`, then `on`, exit 0 and `status` follows.
- [ ] **Step 2: Run** `run-arch.sh installer lifecycle::`. For each unit directive a test depends on, remove it once and see that test fail.
- [ ] **Step 3: Fix** what the tests show.
- [ ] **Step 4: Run it again.** Expected: PASS.
- [ ] **Step 5: Commit** "e2e: reboot, crash, restart, harvest and the bar widget after an upgrade".

**Done when:** all seven pass, and the widget needed no change.

### Task 9: Gate

- [ ] **Step 1: Record the host's state:** `systemctl show ai-dlp-proxy -p InvocationID -p NRestarts`, `podman ps -a`, `/sys/module`.
- [ ] **Step 2: Build for real.** In the container, `install.sh` as alice with no `--binary`, using the mounted toolchain and crate cache, offline. The installed binary has no test-only strings (phase 4's check).
- [ ] **Step 3: Run everything once from the merged branch:** `run-arch.sh installer`, `system-rust`, `system-python`; `tests/test_install_lib.sh`; `tests/test_trial_memory.sh`; the proxy and ai-dlp crates in both feature sets; e2e rust strict; e2e python.
- [ ] **Step 4: Compare the host's state with step 1.** No difference caused by the tests.
- [ ] **Step 5: Final review** of the whole branch diff since phase 4's gate, by a reader who has not seen the tasks. Questions: can any path leave HTTPS dead, or AI traffic unscanned with routing on? Does root trust anything a user controls?
- [ ] **Step 6: Update** tests/e2e/README.md "Last run". Commit "e2e: installer gate". Give the user "The trial".

**Done when:** steps 2-5 hold. The user, not an agent, then runs the installer.

---

## The trial (for the user)

Use a normal terminal, not one inside Claude Code: the switch restarts the proxy that Claude's own connection goes through. Save open AI work first.

**Before:**
- [ ] As early as possible, on 0.6.0: `./linux/trial-memory.sh start`. A few ordinary working days are enough.
- [ ] `./linux/install.sh --check`: no FAIL line. It changes nothing outside the checkout.
- [ ] `ai-dlp test` passes on 0.6.0.
- [ ] Write down the rollback command: `sudo /var/lib/ai-dlp-rollback/rollback`

**Install:**
- [ ] `sudo ./linux/install.sh`
- [ ] `ai-dlp test --claude`, `ai-dlp doctor`, `ai-dlp status`.
- [ ] The widget shows the check mark. Click a request; switch off and on once.
- [ ] Reboot once on the first day, then `ai-dlp test`.

**Each day:**
- [ ] `ai-dlp doctor`: no FAIL, and no new "last resort" or "crash guard" line.
- [ ] `systemctl show -p NRestarts ai-dlp-proxy`: 0, or a reason in `ai-dlp log`.
- [ ] Note any app that stops connecting.

**If something is wrong:**
- **AI apps or websites cannot connect:** `ai-dlp off`. It takes effect at once, and AI traffic is then unscanned.
- **`ai-dlp` itself does not run:** `sudo systemctl disable --now ai-dlp-firewall`. Same effect.
- **Back to 0.6.0, data kept:** `sudo /var/lib/ai-dlp-rollback/rollback`
- **For a report:** `sudo cat /var/lib/ai-dlp-rollback/build`, `ai-dlp doctor`, `ai-dlp log | tail -200`. Read them before sharing: they hold host names, never values.

**Until you decide:** keep the mitmproxy, python-cryptography and gitleaks packages. Rollback needs all three, and the Rust version needs gitleaks.

**At the end:** `./linux/trial-memory.sh report`, then `stop`. Compare the medians and 95th percentiles over a similar number of requests. The highest value depends most on single large requests.

## Decisions made here

1. **Both proxies failing turns routing off, loudly.** The other choice is to leave all HTTPS blocked. This one the user may want to change.
2. **The CA is not reissued in an upgrade from 0.6.0,** even when domains.txt changed. The installer stops instead.
3. **`/usr/bin/ai-dlp` belongs to no pacman package.** A later Arch package needs `linux/uninstall.sh` or a rollback first, or pacman reports a file conflict.
4. **VERSION stays 0.6.0 for the trial.** Raising it belongs to the release. `ai-dlp doctor`'s first line tells the two apart: only 0.6.0's names Python.
5. **0.6.0's helpers stay in `linux/`** as parity references until Python is deleted (spec phase 9).

## Left for later

- Linux packages and their CI jobs, before the branch merges to main.
- `admin team-sync`, `admin team-set` and the team units.
- `ai-dlp widget`, replacing dlpwatch.
- `ai-dlp containers on|off` restarts the firewall unit, as 0.6.0 does, which leaves a moment without rules. Reloading with `firewall-up` alone would close it.
