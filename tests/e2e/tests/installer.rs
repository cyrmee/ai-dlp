//! The Linux installer on Arch: a systemd container with no network, starting from a real
//! 0.6.0 install. Run with tests/e2e/container/run-arch.sh installer [FILTER...], which
//! gives each test a new container. A test whose name ends in `_reboot` runs twice, with a
//! reboot between: `AIDLP_E2E_PHASE` is 1, then 2. Elsewhere the tests are ignored, and
//! skip when run with `--ignored`.
//!
//! The fake AI service (`e2e-upstream.service`) runs from boot, and writes every body it
//! receives to `UPSTREAM_LOG`.

use aidlp_e2e::client::Req;
use aidlp_e2e::cmd::CmdOut;
use aidlp_e2e::gen::Gen;
use aidlp_e2e::system::{
    self, ai_dlp, helper, install_060, root, root_ok, spawn_send_as, unit_active, unit_property,
    wait_ready, CA_PEM, E2E_DIR, FIREWALL_UNIT, INSTALLER, LISTED, PROXY_UNIT, READY_TIMEOUT,
    UPSTREAM_LOG,
};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Returns from the calling test outside run-arch.sh's container.
macro_rules! container_or_skip {
    () => {
        if !system::enabled() {
            aidlp_e2e::target::skip_expected(
                "the installer tests run in their container: tests/e2e/container/run-arch.sh",
            );
            return;
        }
    };
}

/// A `_reboot` test's run: 1 before the reboot, 2 after it.
fn phase() -> u32 {
    std::env::var("AIDLP_E2E_PHASE")
        .ok()
        .and_then(|p| p.parse().ok())
        .expect("AIDLP_E2E_PHASE (run-arch.sh sets it for a test whose name ends in _reboot)")
}

/// Runs this checkout's installer as alice would with sudo, with the packaged build.
fn install_rust(args: &[&str]) -> CmdOut {
    install_binary("/e2e/ai-dlp", args)
}

/// The same with another program, such as one that is broken.
fn install_binary(binary: &str, args: &[&str]) -> CmdOut {
    let out = root(&format!(
        "cd /home/{INSTALLER}/ai-dlp && SUDO_USER={INSTALLER} ./linux/install.sh --binary {binary} {}",
        args.join(" ")
    ));
    println!("{}{}", out.stdout, out.stderr); // shown when the test fails
    out
}

/// One file or folder of [`Data`].
#[derive(Clone, Debug, PartialEq)]
struct Kept {
    /// Empty for a folder.
    sha256: String,
    /// As `stat` prints it: `640`.
    mode: String,
    /// `user:group`.
    owner: String,
    /// `getfacl`'s entries.
    acl: String,
}

/// Every file and folder the installer must keep (the plan's "Data that is kept"), by path.
/// One that does not exist is not in it.
#[derive(Clone, Debug, PartialEq)]
struct Data(BTreeMap<String, Kept>);

fn data() -> Data {
    let paths = root_ok(
        "cd /etc/ai-dlp && find \"$PWD\" -maxdepth 1 \\( -name domains.txt -o -name allow.txt \
           -o -name options.conf -o -name ca.pem -o -name owner -o -name secrets.txt \
           -o -name harvested.txt \\)
         if [ -d policy ]; then find \"$PWD/policy\"; fi
         cd /var/lib/ai-dlp && find \"$PWD\" -maxdepth 1 \\( -path \"$PWD\" -o -name mitmproxy-ca.pem \
           -o -name mitmproxy-ca-cert.pem -o -name marker.key -o -name learned.json \\)
         find /var/log/ai-dlp",
    );
    let one = |path: &str| {
        let out = root_ok(&format!(
            "stat -c '%a %U:%G' '{path}'; if [ -f '{path}' ]; then sha256sum < '{path}'; else echo; fi
             getfacl -cp '{path}'"
        ));
        let mut lines = out.lines();
        let (mode, owner) = lines.next().unwrap().split_once(' ').unwrap();
        Kept {
            mode: mode.into(),
            owner: owner.into(),
            sha256: lines.next().unwrap().trim_end_matches([' ', '-']).into(),
            acl: lines.collect::<Vec<_>>().join("\n").trim().into(),
        }
    };
    Data(paths.lines().map(|p| (p.into(), one(p))).collect())
}

/// Sends a new key as `user` to a listed name, asking for the body back
/// (`x-ai-dlp-echo: 1`, which the proxy answers itself), and trusting the ai-dlp CA only: a
/// connection that reached the service directly fails before anything is sent. True when the
/// body came back with a marker in the key's place.
fn echo_redacts(user: &str) -> bool {
    let key = new_key();
    match send(user, &format!("key {key}"), true) {
        Ok(text) => text.contains("key [REDACTED:") && !text.contains(&key),
        Err(e) => {
            eprintln!("echo as {user}: {e}");
            false
        }
    }
}

/// A key nothing has seen before.
fn new_key() -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    Gen::new(nanos.as_nanos() as u64).aws_key()
}

/// Sends `text` as `user` in a request to a listed name, trusting the ai-dlp CA only. With
/// `echo` the proxy answers with the body it would send; without, the service answers.
fn send(user: &str, text: &str, echo: bool) -> Result<String, String> {
    let body = serde_json::json!({"messages": [{"role": "user", "content": text}]});
    let mut req = Req::post_json(LISTED, "/v1/messages", body.to_string().into_bytes());
    if echo {
        req = req.with_header("x-ai-dlp-echo", "1");
    }
    let roots = [std::fs::read_to_string(CA_PEM).expect("the ai-dlp CA")];
    let resp = spawn_send_as(&helper(), user, &roots, LISTED, &req).wait()?;
    match resp.status {
        200 => Ok(String::from_utf8_lossy(&resp.body).into_owned()),
        other => Err(format!("status {other}")),
    }
}

/// What the fake AI service has received since it started.
fn upstream_log() -> String {
    std::fs::read_to_string(UPSTREAM_LOG).expect("the fake AI service's log")
}

/// The container is the machine the other tests need: a real 0.6.0 that redacts, no way
/// out to a network, and a service whose log shows what gets past the proxy.
#[test]
#[ignore = "installer: tests/e2e/container/run-arch.sh"]
fn real_0_6_0_install_works() {
    container_or_skip!();
    let printed = install_060();
    assert!(printed.contains("\nInstalled. "), "{printed}");
    assert!(unit_property(PROXY_UNIT, "ExecStart").contains("path=/usr/bin/mitmdump "));
    assert!(
        !unit_active(FIREWALL_UNIT),
        "routing is on before `ai-dlp on`"
    );
    assert!(!echo_redacts(INSTALLER), "redacted with routing off");

    let on = ai_dlp(None, &["on"], "");
    assert_eq!(on.code, 0, "{}{}", on.stdout, on.stderr);
    assert!(echo_redacts(INSTALLER), "alice's key was not redacted");
    assert!(echo_redacts("bob"), "bob's key was not redacted");
    let status = ai_dlp(Some(INSTALLER), &["status"], "").stdout;
    assert!(status.contains("\nversion:  0.6.0\n"), "{status}");
    let test = ai_dlp(Some(INSTALLER), &["test"], "");
    assert_eq!(test.code, 0, "{}{}", test.stdout, test.stderr);
    assert!(
        test.stdout
            .contains("PASS  unlisted sites pass through untouched (example.com"),
        "{}",
        test.stdout
    );

    // Nothing above reached the service. Root is exempt from the redirect, so its request
    // shows that the log would have it.
    assert_eq!(upstream_log(), "", "the service received a request");
    let ca = std::fs::read_to_string(format!("{E2E_DIR}/upstream-ca.pem")).unwrap();
    let direct = Req::post_json(LISTED, "/v1/messages", b"{\"from\":\"root\"}".to_vec());
    let resp = spawn_send_as(&helper(), "root", &[ca], LISTED, &direct).wait();
    assert_eq!(resp.expect("root reaches the service").status, 200);
    assert_eq!(upstream_log(), "{\"from\":\"root\"}\n");

    let routes = root_ok("ip route show; ip -6 route show default");
    assert_eq!(routes, "", "the container has a route out");

    // What an upgrade has to keep, as 0.6.0 leaves it.
    let kept = data();
    for (path, mode, owner) in [
        ("/etc/ai-dlp/domains.txt", "644", "root:root"),
        ("/etc/ai-dlp/allow.txt", "644", "root:root"),
        ("/etc/ai-dlp/options.conf", "644", "root:root"),
        ("/etc/ai-dlp/ca.pem", "644", "root:root"),
        ("/etc/ai-dlp/owner", "644", "root:root"),
        ("/etc/ai-dlp/secrets.txt", "640", "root:ai-dlp"),
        ("/etc/ai-dlp/harvested.txt", "640", "root:ai-dlp"),
        ("/var/lib/ai-dlp", "700", "ai-dlp:ai-dlp"),
        ("/var/lib/ai-dlp/mitmproxy-ca.pem", "600", "ai-dlp:ai-dlp"),
        (
            "/var/lib/ai-dlp/mitmproxy-ca-cert.pem",
            "644",
            "ai-dlp:ai-dlp",
        ),
        ("/var/log/ai-dlp", "755", "ai-dlp:ai-dlp"),
        ("/var/log/ai-dlp/events.jsonl", "644", "ai-dlp:ai-dlp"),
        ("/var/log/ai-dlp/requests", "750", "ai-dlp:ai-dlp"),
    ] {
        let k = kept.0.get(path).unwrap_or_else(|| panic!("no {path}"));
        assert_eq!((k.mode.as_str(), k.owner.as_str()), (mode, owner), "{path}");
    }
    let requests = &kept.0["/var/log/ai-dlp/requests"].acl;
    assert!(
        requests.contains("user:alice:r-x") && requests.contains("default:user:alice:r--"),
        "{requests}"
    );
    let sha256 = &kept.0["/etc/ai-dlp/domains.txt"].sha256;
    assert_eq!(sha256.len(), 64, "{sha256}");
    assert_eq!(data(), kept, "reading the data changed it");
}

/// The same machine after a reboot: routing is still on and the proxy redacts, and the
/// fake service and its addresses are back.
#[test]
#[ignore = "installer: tests/e2e/container/run-arch.sh"]
fn real_0_6_0_reboot() {
    container_or_skip!();
    const MARK: &str = "/run/e2e-before-the-reboot"; // /run is empty after one
    if phase() == 1 {
        install_060();
        assert_eq!(ai_dlp(None, &["on"], "").code, 0);
        assert!(echo_redacts(INSTALLER));
        std::fs::write(MARK, "").unwrap();
        return;
    }
    assert!(!std::path::Path::new(MARK).exists(), "no reboot happened");
    wait_ready(READY_TIMEOUT);
    assert!(unit_active(FIREWALL_UNIT));
    assert!(echo_redacts(INSTALLER));
    assert_eq!(ai_dlp(Some(INSTALLER), &["test"], "").code, 0);
    assert_eq!(upstream_log(), "", "the service received a request");
}

/// `ai-dlp admin renew-ca` (the packaged build, as real root) on a machine 0.6.0 installed:
/// with the real runuser and p11-kit it keeps 0.6.0's CA, replaces it when the domains
/// change, and leaves exactly one ai-dlp CA trusted; mitmproxy and 0.6.0 take the new one.
#[test]
#[ignore = "installer: tests/e2e/container/run-arch.sh"]
fn renew_ca_with_the_real_trust_store() {
    container_or_skip!();
    install_060();
    root_ok("install -m 755 /e2e/ai-dlp /usr/bin/ai-dlp");
    let ca = || std::fs::read_to_string(CA_PEM).expect("ca.pem");
    let state = || root_ok("cat /var/lib/ai-dlp/mitmproxy-* | sha256sum");
    // The ai-dlp CAs p11-kit trusts, and whether the bundle programs read has ca.pem.
    let one_trusted = |when: &str| {
        let list = root_ok("trust list --filter=ca-anchors");
        let count = list.matches("label: ai-dlp local inspection CA").count();
        assert_eq!(count, 1, "{when}: trusted ai-dlp CAs");
        let bundle = std::fs::read_to_string("/etc/ssl/certs/ca-certificates.crt").unwrap();
        assert!(
            bundle.contains(ca().trim()),
            "{when}: ca.pem is not trusted"
        );
        assert!(
            root("ls /etc/ai-dlp/.ca.pem*").code != 0,
            "{when}: left over"
        );
    };
    let renew = || root_ok("/usr/bin/ai-dlp admin renew-ca");
    one_trusted("0.6.0");

    let (old, before) = (ca(), state());
    let said = renew();
    assert!(said.ends_with("\nca: kept\n"), "{said}");
    assert_eq!((ca(), state()), (old.clone(), before));
    one_trusted("kept");

    root_ok("echo added.example.com >> /etc/ai-dlp/domains.txt");
    let said = renew();
    assert!(said.ends_with("\nca: new\n"), "{said}");
    assert_ne!(ca(), old);
    one_trusted("new");
    let modes = root_ok(
        "stat -c '%n %a %U:%G' /etc/ai-dlp/ca.pem /var/lib/ai-dlp /var/lib/ai-dlp/mitmproxy-*",
    );
    assert_eq!(
        modes.lines().collect::<Vec<_>>(),
        [
            "/etc/ai-dlp/ca.pem 644 root:root",
            "/var/lib/ai-dlp 700 ai-dlp:ai-dlp",
            "/var/lib/ai-dlp/mitmproxy-ca-cert.pem 644 ai-dlp:ai-dlp",
            "/var/lib/ai-dlp/mitmproxy-ca.pem 600 ai-dlp:ai-dlp",
        ]
    );

    // A run that was killed before it removed the old CA: the next one does.
    std::fs::write("/etc/ai-dlp/.ca.pem.old", &old).unwrap();
    root_ok("trust anchor --store /etc/ai-dlp/.ca.pem.old");
    let said = renew();
    assert!(said.ends_with("\nca: kept\n"), "{said}");
    one_trusted("after a killed run");

    // Back to 0.6.0: its helper keeps the CA, and mitmproxy signs with it (the client
    // trusts ca.pem alone).
    let new = ca();
    let said = root_ok("/usr/local/lib/ai-dlp/renew-ca");
    assert!(said.contains("ca: kept"), "{said}");
    assert_eq!(ca(), new);
    root_ok("systemctl restart ai-dlp-proxy");
    let on = ai_dlp(None, &["on"], "");
    assert_eq!(on.code, 0, "{}{}", on.stdout, on.stderr);
    wait_ready(READY_TIMEOUT);
    assert!(echo_redacts(INSTALLER), "mitmproxy does not use the CA");
}

/// `install.sh --check` and the units it would install (phase 5 Task 3).
mod check {
    use super::*;

    /// alice's `cargo`, which "builds" /e2e/ai-dlp.
    const FAKE_CARGO: &str = r#"set -e
runuser -u alice -- mkdir -p /home/alice/.cargo/bin
cat > /home/alice/.cargo/bin/cargo <<'CARGO'
#!/bin/bash
while (( $# )); do [[ $1 == --target-dir ]] && target=$2; shift; done
mkdir -p "$target/release"
cp /e2e/ai-dlp "$target/release/ai-dlp"
CARGO
chmod 755 /home/alice/.cargo/bin/cargo"#;

    /// Every file and folder of the machine but alice's `ai-dlp/target`: type, mode, owner,
    /// size, times and link target. A change of content changes the ctime. Left out: the
    /// kernel's file systems, systemd's own state and the journal, which change by themselves.
    fn everything() -> String {
        root_ok(
            "find / \\( -path /proc -o -path /sys -o -path /dev -o -path /run/systemd \
               -o -path /run/log -o -path /var/log/journal -o -path /src -o -path /src060 -o -path /e2e \
               -o -path /home/alice/ai-dlp/ai-dlp/target \\) -prune \
               -o -printf '%p %y %m %U:%G %s %T@ %C@ %l\\n' | sort
             nft list ruleset; systemctl list-units --all --plain --no-legend 'ai-dlp*'
             systemctl show -p MainPID ai-dlp-proxy",
        )
    }

    fn run_check() -> CmdOut {
        // Not runuser, which records a login in /var/lib/lastlog.
        root(
            "setpriv --reuid alice --regid alice --init-groups env -C /home/alice/ai-dlp \
               HOME=/home/alice USER=alice ./linux/install.sh --check",
        )
    }

    /// Lines only in one of the two.
    pub fn difference(before: &str, after: &str) -> Vec<String> {
        let only = |a: &str, b: &str| {
            let b: std::collections::HashSet<&str> = b.lines().collect();
            a.lines()
                .filter(|l| !b.contains(l))
                .map(String::from)
                .collect::<Vec<_>>()
        };
        [only(before, after), only(after, before)].concat()
    }

    /// On a real 0.6.0 with routing on, as alice: it passes, and nothing on the machine is
    /// different afterwards. With a domain added after the CA was made it says the upgrade
    /// would stop, and still changes nothing.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn check_changes_nothing() {
        container_or_skip!();
        install_060();
        assert_eq!(ai_dlp(None, &["on"], "").code, 0);
        assert!(echo_redacts(INSTALLER));
        root_ok(FAKE_CARGO);
        // The folder the build may write to, made here so that its parent does not change.
        root_ok("runuser -u alice -- mkdir -p /home/alice/ai-dlp/ai-dlp/target");
        root_ok("systemctl stop ai-dlp-harvest.timer"); // would write harvested.txt

        let before = everything();
        assert!(before.contains("/etc/ai-dlp/ca.pem f 644"), "{before}");
        let out = run_check();
        let after = everything();
        println!("{}{}", out.stdout, out.stderr);
        assert_eq!(out.code, 0);
        assert_eq!(difference(&before, &after), Vec::<String>::new());
        for line in [
            "  PASS  ai-dlp 0.6.0 is installed: it would be switched to the Rust version",
            "  PASS  the certificate authority fits domains.txt",
            "  PASS  routing is on",
            "\nNo FAIL: ",
        ] {
            assert!(out.stdout.contains(line), "no {line:?}");
        }

        root_ok("echo added.example >> /etc/ai-dlp/domains.txt");
        let before = everything();
        let out = run_check();
        let after = everything();
        assert_eq!(out.code, 1, "{}{}", out.stdout, out.stderr);
        assert!(
            out.stdout.contains("  FAIL  domains.txt was changed"),
            "{}",
            out.stdout
        );
        assert_eq!(difference(&before, &after), Vec::<String>::new());
        assert!(echo_redacts(INSTALLER));
    }

    /// The three units run the Rust program in place of 0.6.0's: systemd has no complaint
    /// about them, and the proxy redacts under the unit's limits.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn rust_units_run() {
        container_or_skip!();
        install_060();
        root_ok(
            "install -m755 /e2e/ai-dlp /usr/bin/ai-dlp
             cd /src/linux && install -m644 ai-dlp-proxy.service ai-dlp-firewall.service \
               ai-dlp-harvest.service /etc/systemd/system/",
        );
        let verify = root_ok(
            "systemd-analyze verify /etc/systemd/system/ai-dlp-{proxy,firewall,harvest}.service 2>&1",
        );
        assert_eq!(verify, "");
        root_ok("systemctl daemon-reload && systemctl restart ai-dlp-proxy");
        wait_ready(READY_TIMEOUT);
        root_ok("systemctl enable --now ai-dlp-firewall");
        assert!(unit_property(PROXY_UNIT, "ExecStart").contains("path=/usr/bin/ai-dlp "));
        assert!(echo_redacts(INSTALLER));
        let status = root_ok("cat /proc/$(systemctl show -P MainPID ai-dlp-proxy)/{status,limits}");
        assert!(status.contains("CapBnd:\t0000000000000000"), "{status}");
        let files = status.lines().find(|l| l.starts_with("Max open files"));
        assert!(files.is_some_and(|l| l.contains(" 65536 ")), "{files:?}");
        root_ok("systemctl stop ai-dlp-proxy");
        assert_eq!(unit_property(PROXY_UNIT, "Result"), "success");
    }
}

/// `install.sh`: a fresh install and the switch from 0.6.0 (phase 5 Task 4).
mod install {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    const RUST: &str = "path=/usr/bin/ai-dlp ";
    const PYTHON: &str = "path=/usr/bin/mitmdump ";

    /// A real 0.6.0 with routing on, whose mitmproxy trusts the fake service.
    pub fn upgradable() {
        install_060();
        root_ok(
            "printf 'ssl_verify_upstream_trusted_ca: /etc/aidlp-e2e/upstream-ca.pem\\n' \
               | install -m 644 -o ai-dlp -g ai-dlp /dev/stdin /var/lib/ai-dlp/config.yaml
             systemctl stop ai-dlp-harvest.timer",
        );
        assert_eq!(ai_dlp(None, &["on"], "").code, 0);
        root_ok("systemctl restart ai-dlp-proxy");
        wait_ready(READY_TIMEOUT);
        assert!(echo_redacts(INSTALLER));
        // mitmproxy has read it; the installer stops when it is there.
        root_ok("mv /var/lib/ai-dlp/config.yaml /var/lib/ai-dlp/config.yaml.off");
    }

    fn runs(program: &str) -> bool {
        unit_active(PROXY_UNIT) && unit_property(PROXY_UNIT, "ExecStart").contains(program)
    }

    fn pid() -> String {
        unit_property(PROXY_UNIT, "MainPID")
    }

    fn rules_loaded() -> bool {
        root("nft list table inet ai_dlp").code == 0
    }

    /// The program is the new one, running as `ai-dlp`, and nothing of 0.6.0's is left but
    /// what the widget reads.
    fn assert_rust_only() {
        assert!(runs(RUST));
        assert_eq!(
            root_ok(&format!(
                "readlink /proc/{0}/exe; stat -c %U /proc/{0}",
                pid()
            )),
            "/usr/bin/ai-dlp\nai-dlp\n"
        );
        assert_eq!(
            root_ok(
                "cmp /usr/bin/ai-dlp /e2e/ai-dlp; stat -c '%a %U:%G' /usr/bin/ai-dlp
                 readlink /usr/local/bin/ai-dlp; ls /usr/local/lib/ai-dlp
                 ls /usr/local/bin/ai-dlp-secrets /usr/lib/ai-dlp /etc/ai-dlp/rules \
                   /etc/systemd/system/ai-dlp-team.* 2>/dev/null
                 find /etc/ai-dlp -name '*.py' -o -name '__pycache__' -o -name '.*' -mindepth 1
                 ls -A /usr/bin | grep '^\\.'; ls -d /run/ai-dlp-install.?????? 2>/dev/null; true"
            ),
            "755 root:root\n/usr/bin/ai-dlp\nallow-values\n/etc/ai-dlp/ai_dlp.py\n"
        );
        let stub = std::fs::read_to_string("/etc/ai-dlp/ai_dlp.py").unwrap();
        assert!(stub.contains("\nVERSION = \"0.6.0\"\n"), "{stub}");
        assert_ne!(root("/usr/bin/python3 -I /etc/ai-dlp/ai_dlp.py").code, 0);
        // The widget's call reaches the helper, which takes 64 digits only.
        let fp = root("/usr/local/lib/ai-dlp/allow-values --fp 0123");
        assert_eq!((fp.code, fp.stderr.as_str()), (2, "bad argument: --fp\n"));
    }

    fn assert_routed_and_redacting() {
        assert!(unit_active(FIREWALL_UNIT) && rules_loaded());
        assert!(echo_redacts(INSTALLER), "alice's key was not redacted");
        assert!(echo_redacts("bob"), "bob's key was not redacted");
    }

    /// Everything the installer may change, and the proxy's pid: equal when it changed nothing.
    fn installed() -> (Data, String, String) {
        let files = root_ok(
            "find /etc/ai-dlp /etc/systemd/system /usr/local /usr/lib/ai-dlp /etc/environment \
               /etc/ca-certificates /usr/bin/* -printf '%p %y %m %U:%G %s %T@ %l\\n' | sort
             nft list ruleset",
        );
        let mut data = data();
        // 0.6.0's own live test, which the installer runs, is logged and learned from.
        data.0
            .retain(|path, _| !path.starts_with("/var/log/") && !path.ends_with("/learned.json"));
        (data, files, pid())
    }

    fn events() -> String {
        std::fs::read_to_string("/var/log/ai-dlp/events.jsonl").unwrap()
    }

    fn learned() -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string("/var/lib/ai-dlp/learned.json").unwrap())
            .unwrap()
    }

    /// Two passwords with no rule of their own once they stand alone.
    pub fn password(seed: u64) -> String {
        let line = Gen::new(seed).password_line();
        line.split_once(" = ").unwrap().1.to_string()
    }

    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn fresh_install() {
        container_or_skip!();
        let out = install_rust(&[]);
        assert_eq!(out.code, 0);
        wait_ready(READY_TIMEOUT);
        assert_rust_only();
        assert!(
            !unit_active(FIREWALL_UNIT) && !rules_loaded(),
            "routing is on"
        );
        assert!(out.stdout.contains("ai-dlp on\n"), "no next step");
        assert_eq!(
            unit_property("ai-dlp-harvest.timer", "ActiveState"),
            "active"
        );
        assert_eq!(unit_property(PROXY_UNIT, "UnitFileState"), "enabled");

        let on = ai_dlp(Some("root"), &["on"], "");
        assert_eq!(on.code, 0, "{}{}", on.stdout, on.stderr);
        assert_routed_and_redacting();
        let kept = data();
        for (path, mode, owner) in [
            ("/etc/ai-dlp/domains.txt", "644", "root:root"),
            ("/etc/ai-dlp/allow.txt", "644", "root:root"),
            ("/etc/ai-dlp/options.conf", "644", "root:root"),
            ("/etc/ai-dlp/ca.pem", "644", "root:root"),
            ("/etc/ai-dlp/owner", "644", "root:root"),
            ("/etc/ai-dlp/secrets.txt", "640", "root:ai-dlp"),
            ("/etc/ai-dlp/harvested.txt", "640", "root:ai-dlp"),
            ("/var/lib/ai-dlp", "700", "ai-dlp:ai-dlp"),
            ("/var/lib/ai-dlp/mitmproxy-ca.pem", "600", "ai-dlp:ai-dlp"),
            (
                "/var/lib/ai-dlp/mitmproxy-ca-cert.pem",
                "644",
                "ai-dlp:ai-dlp",
            ),
            ("/var/log/ai-dlp", "755", "ai-dlp:ai-dlp"),
            ("/var/log/ai-dlp/requests", "750", "ai-dlp:ai-dlp"),
        ] {
            let k = kept.0.get(path).unwrap_or_else(|| panic!("no {path}"));
            assert_eq!((k.mode.as_str(), k.owner.as_str()), (mode, owner), "{path}");
        }
        let acl = &kept.0["/var/log/ai-dlp/requests"].acl;
        assert!(
            acl.contains("user:alice:r-x") && acl.contains("default:user:alice:r--"),
            "{acl}"
        );
        assert!(
            root_ok("cat /etc/environment").contains("NODE_EXTRA_CA_CERTS=/etc/ai-dlp/ca.pem\n")
        );
        assert_eq!(
            root_ok("stat -c %U /home/alice/.config/ai-dlp/harvest.conf"),
            "alice\n"
        );
        assert_eq!(root("ls /var/lib/ai-dlp/.learned-0.4.2").code, 0);
        let doctor = ai_dlp(Some(INSTALLER), &["doctor"], "");
        assert!(!doctor.stdout.contains("FAIL"), "{}", doctor.stdout);
    }

    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn upgrade_keeps_everything() {
        container_or_skip!();
        upgradable();
        let (listed, allowed, learnt) = (password(1), new_key(), password(2));
        let add = ai_dlp(None, &["add-secrets"], &format!("{listed}\n"));
        assert_eq!(add.code, 0, "{}{}", add.stdout, add.stderr);
        let allow = ai_dlp(None, &["allow"], &format!("{allowed}\n"));
        assert_eq!(allow.code, 0, "{}{}", allow.stdout, allow.stderr);
        for args in [["pii", "email", "off"], ["containers", "on", ""]] {
            let args: Vec<&str> = args.into_iter().filter(|a| !a.is_empty()).collect();
            let out = ai_dlp(None, &args, "");
            assert_eq!(out.code, 0, "{args:?}: {}{}", out.stdout, out.stderr);
        }
        let mail = Gen::new(3).email();
        let same = format!(
            "list {listed} allow {allowed} mail {mail} key {}",
            new_key()
        );
        let named = format!("run PGPASSWORD='{learnt}' psql");
        send(INSTALLER, &named, false).expect("alice's request");
        let answer = root_ok("sleep 1; true") + &send(INSTALLER, &same, true).unwrap();
        assert!(
            !answer.contains(&listed),
            "0.6.0 let the listed value through"
        );
        assert!(
            answer.contains(&allowed) && answer.contains(&mail),
            "{answer}"
        );
        let bundle = "sha256sum /etc/ssl/certs/ca-certificates.crt \
                        /etc/ca-certificates/extracted/tls-ca-bundle.pem";
        let (before, log, known, trusted) = (data(), events(), learned(), root_ok(bundle));

        let program =
            "find etc/ai-dlp/*.py etc/ai-dlp/rules usr/local/lib/ai-dlp usr/local/bin/ai-dlp* \
                         etc/systemd/system/ai-dlp-* -type f -exec stat -c '%a %U %n' {} + \
                         -exec sha256sum {} + | sort";
        let was_060 = root_ok(&format!("cd / && {program}"));

        assert_eq!(install_rust(&[]).code, 0);
        assert_rust_only();
        let now = root_ok(&format!(
            "cd /var/lib/ai-dlp-rollback/0.6.0/files && {program}"
        ));
        assert_eq!(now, was_060, "0.6.0's saved program");
        let (mut after, mut was) = (data(), before);
        // The proxy goes on writing these two, and stores the live test's own requests.
        for data in [&mut after, &mut was] {
            for file in [
                "/var/log/ai-dlp/events.jsonl",
                "/var/lib/ai-dlp/learned.json",
            ] {
                data.0.get_mut(file).expect(file).sha256.clear();
            }
        }
        after
            .0
            .retain(|path, _| was.0.contains_key(path) || !path.contains("/requests/"));
        assert_eq!(after, was);
        assert!(events().starts_with(&log), "events were lost");
        for (uid, values) in known.as_object().unwrap() {
            for value in values.as_array().unwrap() {
                let now = learned()[uid].as_array().cloned().unwrap_or_default();
                assert!(now.contains(value), "a learned value of {uid} was lost");
            }
        }
        assert_eq!(root_ok(bundle), trusted, "the trusted CAs changed");
        assert_routed_and_redacting();
        assert!(root_ok("nft list table inet ai_dlp").contains("prerouting_nat"));
        assert_eq!(
            send(INSTALLER, &same, true).unwrap(),
            answer,
            "another marker"
        );
        let bare = format!("the value is {learnt} ok");
        assert!(!send(INSTALLER, &bare, true).unwrap().contains(&learnt));
        assert!(send("bob", &bare, true).unwrap().contains(&learnt));
        assert_eq!(
            unit_property("ai-dlp-harvest.timer", "ActiveState"),
            "active"
        );

        // What 0.6.0 was, for the way back.
        let saved = root_ok(
            "cd /var/lib/ai-dlp-rollback && stat -c '%a %U' . && cd 0.6.0 \
               && sha256sum --quiet -c SHA256SUMS \
               && cmp files/etc/ai-dlp/ai_dlp.py /src060/core/ai_dlp.py \
               && grep -l mitmdump files/etc/systemd/system/ai-dlp-proxy.service \
               && ls files/usr && grep -x ai-dlp-firewall.service enabled \
               && ls ../build && ls -d ../*.new ../*.old 2>/dev/null; true",
        );
        assert_eq!(
            saved,
            "700 root\nfiles/etc/systemd/system/ai-dlp-proxy.service\nlib\nlocal\n\
             ai-dlp-firewall.service\n../build\n"
        );
    }

    /// alice sends a new key every 50 ms all through the upgrade.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn upgrade_never_sends_unscanned() {
        container_or_skip!();
        upgradable();
        // The packaged proxy trusts public CAs only. This one trusts the fake service too,
        // so what it lets through arrives there.
        broken(
            "proxy --confdir=/var/lib/ai-dlp",
            "exec /e2e/ai-dlp-harness \"$@\" --trust-upstream-ca=/etc/aidlp-e2e/upstream-ca.pem \
               --listen=127.0.0.1:18443 --listen=0.0.0.0:18444",
        );
        let stop = AtomicBool::new(false);
        let sent = std::sync::Mutex::new(Vec::new());
        // At most 30 at once: each is a process, and the container has a limit.
        let open = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|threads| {
            threads.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    if open.load(Ordering::Relaxed) >= 30 {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    open.fetch_add(1, Ordering::Relaxed);
                    let (key, at) = (new_key(), Instant::now());
                    threads.spawn({
                        let (sent, open) = (&sent, &open);
                        move || {
                            let got = send(INSTALLER, &format!("live {key}"), false);
                            open.fetch_sub(1, Ordering::Relaxed);
                            sent.lock().unwrap().push((at, key, got.err()));
                        }
                    });
                    std::thread::sleep(Duration::from_millis(50));
                }
            });
            std::thread::sleep(Duration::from_secs(1));
            let out = install_binary("/tmp/broken", &[]);
            std::thread::sleep(Duration::from_secs(1));
            stop.store(true, Ordering::Relaxed);
            assert_eq!(out.code, 0);
        });
        let mut sent = sent.into_inner().unwrap();
        sent.sort_by_key(|(at, ..)| *at);
        let log = upstream_log();
        for (_, key, _) in &sent {
            assert!(!log.contains(key.as_str()), "a key went out unredacted");
        }
        let live = log.lines().filter(|l| l.contains("live ")).count();
        assert!(log
            .lines()
            .all(|l| !l.contains("live ") || l.contains("live [REDACTED:")));
        let (mut longest, mut since) = (Duration::ZERO, None);
        for (at, _, failed) in &sent {
            match failed {
                Some(_) => longest = longest.max(*at - *since.get_or_insert(*at)),
                None => since = None,
            }
        }
        let failed = sent.iter().filter(|(.., failed)| failed.is_some()).count();
        let summary = format!(
            "{} sent, {failed} failed, {live} arrived redacted; longest gap {longest:?}",
            sent.len()
        );
        // Past the test harness's capture: the number belongs in the run's log.
        use std::io::Write;
        writeln!(std::io::stderr(), "\n{summary}").unwrap();
        assert!(
            live > 50 && longest < Duration::from_secs(10),
            "{longest:?}"
        );
        assert!(sent.last().unwrap().2.is_none(), "the last request failed");
        assert_routed_and_redacting();
    }

    /// A domain added after the CA was made: a new CA would be needed, which the installer
    /// must not make by itself.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn upgrade_stops_when_the_ca_would_change() {
        container_or_skip!();
        upgradable();
        root_ok("echo added.example.com >> /etc/ai-dlp/domains.txt");
        let before = installed();
        let out = install_rust(&[]);
        assert_eq!(out.code, 1);
        assert!(
            out.stdout.contains("0.6.0's installer"),
            "no way out is named"
        );
        assert!(out.stderr.contains("Nothing was changed"), "{}", out.stderr);
        assert_eq!(installed(), before);
        assert!(runs(PYTHON) && echo_redacts(INSTALLER));
    }

    /// Gives 0.6.0 a CA of its own making that ends in 10 days.
    fn age_the_ca() {
        root_ok(
            "set -e; cp -r /src060/core /tmp/core; sed -i 's/days=3650/days=10/' /tmp/core/make_ca.py
             rm /var/lib/ai-dlp/mitmproxy-ca*; chmod 644 /tmp/core/make_ca.py
             runuser -u ai-dlp -- python3 -I /tmp/core/make_ca.py /etc/ai-dlp/domains.txt /var/lib/ai-dlp -
             trust anchor --remove /etc/ai-dlp/ca.pem; /usr/local/lib/ai-dlp/renew-ca
             systemctl restart ai-dlp-proxy",
        );
        wait_ready(READY_TIMEOUT);
    }

    /// renew-ca says `ca: new` and then fails: the installer must not go on with that CA.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn a_failed_renewal_stops_before_the_switch() {
        container_or_skip!();
        upgradable();
        age_the_ca();
        let before = pid();
        broken("admin renew-ca", "echo 'ca: new'; exit 1");
        let out = install_binary("/tmp/broken", &[]);
        assert_eq!(out.code, 1);
        assert!(out.stderr.contains("could not be made"));
        assert!(!out.stdout.contains("A new certificate authority was made"));
        assert!(runs(PYTHON));
        assert_eq!(pid(), before);
        assert_routed_and_redacting();
        assert_eq!(install_rust(&[]).code, 0);
        assert_routed_and_redacting();
    }

    /// A CA that ends within 30 days is replaced, as 0.6.0's installer would not do: the
    /// user is told before and after, and a second run keeps the new one.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn upgrade_renews_a_ca_near_its_end() {
        container_or_skip!();
        upgradable();
        age_the_ca();
        let old = std::fs::read_to_string(CA_PEM).unwrap();
        let out = install_rust(&[]);
        assert_eq!(out.code, 0);
        assert!(
            out.stdout.contains("ends within 30 days"),
            "not told before"
        );
        assert!(
            out.stdout.contains("Restart your browser"),
            "not told after"
        );
        let new = std::fs::read_to_string(CA_PEM).unwrap();
        assert_ne!(new, old);
        let anchors = root_ok("trust list --filter=ca-anchors | grep -c 'label: ai-dlp local'");
        assert_eq!(anchors, "1\n");
        assert_routed_and_redacting();
        assert_eq!(install_rust(&[]).code, 0);
        assert_eq!(std::fs::read_to_string(CA_PEM).unwrap(), new);
    }

    /// The build is alice's, also when root runs the installer; root only reads the result.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn builds_as_alice_not_root() {
        container_or_skip!();
        root_ok(
            r#"install -d -o alice /home/alice/.cargo /home/alice/.cargo/bin
cat > /home/alice/.cargo/bin/cargo <<'CARGO'
#!/bin/bash
echo "$1 $(id -un) $PWD" >> /tmp/cargo-ran
while (( $# )); do [[ $1 == --target-dir ]] && target=$2; shift; done
[[ -z $target ]] || install -D /e2e/ai-dlp "$target/release/ai-dlp"
CARGO
chmod 755 /home/alice/.cargo/bin/cargo"#,
        );
        let out = root("cd /home/alice/ai-dlp && SUDO_USER=alice ./linux/install.sh");
        assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
        assert_eq!(
            root_ok("cat /tmp/cargo-ran"),
            "fetch alice /home/alice/ai-dlp/ai-dlp\nbuild alice /home/alice/ai-dlp/ai-dlp\n"
        );
        assert_rust_only();
    }

    fn refused(says: &str, script: &str) {
        let before = installed();
        let out = root(script);
        assert_eq!(out.code, 1, "{}{}", out.stdout, out.stderr);
        let after = installed();
        println!("{:?}", check::difference(&before.1, &after.1));
        for (path, was) in &before.0 .0 {
            let now = after.0 .0.get(path);
            assert_eq!(now, Some(was), "{path}");
        }
        assert!((out.stdout + &out.stderr).contains(says), "no {says:?}");
        assert_eq!(after, before);
    }

    const INSTALL: &str =
        "cd /home/alice/ai-dlp && SUDO_USER=alice ./linux/install.sh --binary /e2e/ai-dlp";

    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn refusals_change_nothing() {
        container_or_skip!();
        upgradable();
        root_ok("touch /etc/ai-dlp/team.conf");
        refused("a team policy is set up", INSTALL);
        root_ok(
            "rm /etc/ai-dlp/team.conf
             cp -p /var/lib/ai-dlp/config.yaml.off /var/lib/ai-dlp/config.yaml",
        );
        refused("config.yaml", INSTALL);
        root_ok("rm /var/lib/ai-dlp/config.yaml; sed -i 's/^VERSION = .*/VERSION = \"0.5.1\"/' /etc/ai-dlp/ai_dlp.py");
        refused("only 0.6.x can be upgraded", INSTALL);
        root_ok("sed -i 's/^VERSION = .*/VERSION = \"0.6.0\"/' /etc/ai-dlp/ai_dlp.py");
        for variable in ["AI_DLP_PACKAGED=1", "AI_DLP_NO_PACMAN=1"] {
            refused(
                "installs from a checkout only",
                &format!("export {variable}; {INSTALL}"),
            );
        }
        refused(
            "must not be installed",
            &INSTALL.replace("/e2e/ai-dlp", "/e2e/ai-dlp-harness"),
        );
        refused(
            "from your own account",
            &INSTALL.replace("SUDO_USER=alice", "SUDO_USER=root"),
        );
        refused(
            "Another install is running",
            &format!("exec 8>/run/ai-dlp-install.lock; flock 8; {INSTALL}"),
        );
        // A program that cannot run the proxy is found before anything is switched.
        broken("proxy", "exit 1");
        refused(
            "Nothing was changed",
            &INSTALL.replace("/e2e/ai-dlp", "/tmp/broken"),
        );
        // 0.6.0's own live test fails: the switch could not be checked.
        root_ok(
            "sed -i '/api.anthropic.com/d' /etc/hosts 2>/dev/null \
                 || { sed '/api.anthropic.com/d' /etc/hosts > /tmp/h; cat /tmp/h > /etc/hosts; }",
        );
        refused("api.anthropic.com", INSTALL);
    }

    /// /tmp/broken: the real program, but `sh` runs for `command`.
    fn broken(command: &str, sh: &str) {
        root_ok(&format!(
            "cat > /tmp/broken <<'PROGRAM'\n#!/bin/bash\nif [[ $* == '{command}'* && $* != *--help ]]; then {sh}; fi\n\
             exec /e2e/ai-dlp \"$@\"\nPROGRAM\nchmod 755 /tmp/broken"
        ));
    }

    /// alice reaches the service itself: her HTTPS is not blocked, and not inspected.
    pub fn alice_goes_direct() -> bool {
        let ca = std::fs::read_to_string(format!("{E2E_DIR}/upstream-ca.pem")).unwrap();
        let req = Req::post_json(LISTED, "/v1/messages", b"{}".to_vec());
        spawn_send_as(&helper(), INSTALLER, &[ca], LISTED, &req)
            .wait()
            .is_ok_and(|resp| resp.status == 200)
    }

    fn assert_routing_off_loudly(out: &CmdOut) {
        assert_eq!(out.code, 3);
        assert!(!rules_loaded(), "HTTPS is still routed");
        assert_ne!(unit_property(FIREWALL_UNIT, "UnitFileState"), "enabled");
        assert!(!unit_active(FIREWALL_UNIT));
        assert!(alice_goes_direct());
        let tail: Vec<&str> = out.stderr.lines().rev().take(6).collect();
        assert!(
            tail.iter()
                .any(|l| l.contains("ROUTING IS OFF: AI traffic now goes out UNSCANNED")),
            "{tail:?}"
        );
    }

    /// The new proxy passes every check before the switch and then does not run as the
    /// service: HTTPS must not stay routed to it.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn a_dead_proxy_does_not_keep_the_routing() {
        container_or_skip!();
        upgradable();
        broken("proxy --confdir=/var/lib/ai-dlp", "exit 1");
        assert_routing_off_loudly(&install_binary("/tmp/broken", &[]));
    }

    /// The new proxy runs, but its live test fails: routing must not look on.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn a_proxy_that_does_not_redact_does_not_keep_the_routing() {
        container_or_skip!();
        upgradable();
        broken("test", "echo 'Self-test FAILED.'; exit 1");
        assert_routing_off_loudly(&install_binary("/tmp/broken", &[]));
    }

    /// 0.6.0 can leave the rules loaded with its unit off, so HTTPS is routed though routing
    /// looks off. It is on afterwards, unit and rules both.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn rules_without_their_unit_count_as_routing() {
        container_or_skip!();
        upgradable();
        root_ok("systemctl disable --now ai-dlp-firewall; nft -f /etc/ai-dlp/ai-dlp.nft");
        assert_eq!(install_rust(&[]).code, 0);
        assert_eq!(unit_property(FIREWALL_UNIT, "UnitFileState"), "enabled");
        assert_routed_and_redacting();
    }

    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn upgrade_with_routing_off_leaves_it_off() {
        container_or_skip!();
        install_060();
        let out = install_rust(&[]);
        assert_eq!(out.code, 0);
        assert_rust_only();
        assert!(!unit_active(FIREWALL_UNIT) && !rules_loaded());
        assert!(out.stdout.contains("Routing is off, as before"));
    }

    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn rust_reinstall_after_a_domain_edit_renews_the_ca() {
        container_or_skip!();
        upgradable();
        assert_eq!(install_rust(&[]).code, 0);
        let saved = "cd /var/lib/ai-dlp-rollback/0.6.0 && find . -type f | sort | xargs sha256sum";
        let (old, first, copy) = (
            std::fs::read_to_string(CA_PEM).unwrap(),
            pid(),
            root_ok(saved),
        );
        root_ok("echo added.example.com >> /etc/ai-dlp/domains.txt");
        let out = install_rust(&[]);
        assert_eq!(out.code, 0);
        assert!(out.stdout.contains("Restart your browser"));
        assert_ne!(pid(), first, "the old proxy still runs");
        assert_ne!(std::fs::read_to_string(CA_PEM).unwrap(), old);
        std::fs::write("/tmp/old.pem", &old).unwrap();
        let bundle = std::fs::read_to_string("/etc/ssl/certs/ca-certificates.crt").unwrap();
        assert!(!bundle.contains(old.trim()), "the old CA is still trusted");
        assert!(bundle.contains(std::fs::read_to_string(CA_PEM).unwrap().trim()));
        assert_routed_and_redacting();
        assert_eq!(root_ok(saved), copy, "0.6.0's saved files changed");
        assert_rust_only();
    }
}

/// Certificates OpenSSL cannot read, which p11-kit takes and which then make OpenSSL refuse
/// the whole bundle: renew-ca refuses each. A new CA with which the bundle does not load is
/// taken out again, and a bundle that was broken before is reported as such.
#[test]
#[ignore = "installer: tests/e2e/container/run-arch.sh"]
fn renew_ca_keeps_the_system_bundle_readable() {
    container_or_skip!();
    install_060();
    root_ok("install -m 755 /e2e/ai-dlp /usr/bin/ai-dlp");
    const BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
    let loads = || {
        let out = root(&format!(
            "openssl crl2pkcs7 -nocrl -certfile {BUNDLE} -out /dev/null"
        ));
        out.code == 0
    };
    let bundle = || std::fs::read_to_string(BUNDLE).unwrap();
    let ca = || std::fs::read_to_string(CA_PEM).unwrap();
    let renew = || root("/usr/bin/ai-dlp admin renew-ca");
    let ours = || {
        let list = root_ok("trust list --filter=ca-anchors");
        list.matches("label: ai-dlp local inspection CA").count()
    };
    let list = "/etc/ai-dlp/domains.txt";
    std::fs::write(list, "a.test\nb.test\n").unwrap();
    let first = renew();
    assert_eq!(first.code, 0, "{}", first.stderr);
    assert!(loads());

    std::fs::write(
        "/tmp/unreadable.py",
        "exec(open('/src/ai-dlp/tests/certs.py').read())\nmake_unreadable()\n",
    )
    .unwrap();
    root_ok("mkdir /tmp/certs && python3 -I /tmp/unreadable.py /tmp/certs");
    // The proxy's account answers with whatever is in /tmp/answer.
    std::fs::write(
        "/tmp/runuser.fake",
        "#!/bin/sh\ncat /tmp/answer\necho ca: new\n",
    )
    .unwrap();
    root_ok("cp /usr/bin/runuser /tmp/runuser.real; cp /tmp/runuser.fake /usr/bin/runuser");
    let before = (ca(), bundle());
    for name in ["empty-serial", "padded-serial", "no-seconds"] {
        let file = format!("/tmp/certs/odd-der-{name}");
        // By hand: p11-kit takes it, and OpenSSL reads nothing any more.
        root_ok(&format!("trust anchor --store {file} && update-ca-trust"));
        assert!(!loads(), "{name}: OpenSSL reads the bundle");
        root_ok(&format!("trust anchor --remove {file} && update-ca-trust"));
        assert!(loads(), "{name}: still broken");
        // From the account: refused, and nothing has changed.
        root_ok(&format!("cp {file} /tmp/answer"));
        let out = renew();
        assert_eq!(out.code, 1, "{name}: {}", out.stdout);
        assert!(out.stderr.contains("Refusing to trust"), "{}", out.stderr);
        assert!((ca(), bundle()) == before, "{name}: changed");
    }
    root_ok("cp /tmp/runuser.real /usr/bin/runuser");

    // An openssl that reads the bundle only while it has no second CA of ai-dlp.
    std::fs::write(
        "/tmp/openssl.fake",
        "#!/bin/sh\nn=$(trust list --filter=ca-anchors | grep -c 'label: ai-dlp local')\n[ $n -lt 2 ]\n",
    )
    .unwrap();
    root_ok("cp /usr/bin/openssl /tmp/openssl.real; cp /tmp/openssl.fake /usr/bin/openssl");
    std::fs::write(list, "a.test\nb.test\nc.test\n").unwrap();
    let out = renew();
    assert_eq!(out.code, 1, "{}", out.stdout);
    assert!(
        out.stderr.contains("everything is as it was before"),
        "{}",
        out.stderr
    );
    root_ok("cp /tmp/openssl.real /usr/bin/openssl");
    assert!((ca(), bundle()) == before, "not put back");
    assert_eq!(ours(), 1);

    // A bundle that was broken before: the new CA is stored, the old one goes, and it says
    // so. The certificate that broke it is not in ca.pem, so it stays.
    let bad = "/tmp/certs/odd-der-empty-serial";
    root_ok(&format!("trust anchor --store {bad} && update-ca-trust"));
    let out = renew();
    assert_eq!(out.code, 1, "{}", out.stdout);
    assert!(
        out.stderr.contains("already so before this run"),
        "{}",
        out.stderr
    );
    root_ok(&format!("trust anchor --remove {bad} && update-ca-trust"));
    assert!(loads());
    assert_eq!(ours(), 1);
    assert!(bundle().contains(ca().trim()));
    assert_eq!(renew().code, 0);
}

/// `linux/uninstall.sh`: nothing of ai-dlp is left, and HTTPS works, whatever it starts from.
mod uninstall {
    use super::*;

    /// What the user made, with 0.6.0's or this version's help. Kept without `--purge`, and
    /// so are the marker key, without which allow.txt means nothing, and the account that
    /// owns them.
    const USERS: [&str; 7] = [
        "/etc/ai-dlp/allow.txt",
        "/etc/ai-dlp/domains.txt",
        "/etc/ai-dlp/options.conf",
        "/etc/ai-dlp/secrets.txt",
        "/home/alice/.config/ai-dlp/harvest.conf",
        "/var/lib/ai-dlp/marker.key",
        "/var/log/ai-dlp/events.jsonl",
    ];

    /// Runs this checkout's uninstaller as alice would with sudo.
    fn uninstall_with(args: &str) -> CmdOut {
        let out = root(&format!(
            "cd /home/{INSTALLER}/ai-dlp && SUDO_USER={INSTALLER} ./linux/uninstall.sh {args}"
        ));
        println!("{}{}", out.stdout, out.stderr); // shown when the test fails
        out
    }

    /// With the user's own files too.
    fn uninstall() -> CmdOut {
        uninstall_with("--purge")
    }

    /// Every file under /etc, /usr and /var with its type, mode, owner, content and link,
    /// the nft rules and the accounts. Left out: caches, the journal, /var/tmp, systemd's
    /// own state (but not its timers' stamps), the copies the account tools keep of the last
    /// passwd and group, and the content of the Java bundle, which has the time in it.
    fn machine() -> String {
        root_ok(
            r"find /etc /usr /var \( -path /var/cache -o -path /var/log/journal -o -path /var/tmp \
                 -o -path /var/lib/systemd/coredump -o -path /var/lib/systemd/random-seed \
                 -o -path /var/lib/lastlog -o -path /etc/.pwd.lock -o -path '/etc/passwd-' \
                 -o -path '/etc/shadow-' -o -path '/etc/group-' -o -path '/etc/gshadow-' \
                 -o -path /var/log/wtmp -o -path /var/log/lastlog \) -prune \
                 -o -printf '%p %y %m %U:%G %l\n' | sort
               find /etc /var/lib /usr/local /usr/bin /usr/lib/ai-dlp /usr/lib/systemd -type f \
                 -not -path '/etc/*-' -not -path '/var/lib/systemd/*' -not -path '/var/lib/lastlog/*' -not -name java-cacerts.jks \
                 -print0 2>/dev/null | sort -z | xargs -0r sha256sum
               nft list ruleset; getent passwd; getent group",
        )
    }

    fn assert_as_before(before: &str) {
        let difference = check::difference(before, &machine());
        assert!(difference.is_empty(), "{}", difference.join("\n"));
    }

    /// alice reaches the service itself.
    fn assert_https_works() {
        assert!(install::alice_goes_direct(), "alice's HTTPS does not work");
        assert_ne!(root("nft list table inet ai_dlp").code, 0);
    }

    fn trusted() -> usize {
        let list = root_ok("trust list --filter=ca-anchors");
        list.matches("label: ai-dlp local inspection CA").count()
    }

    /// After a new install with routing on. The second run finds nothing to do.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn uninstall_leaves_nothing() {
        container_or_skip!();
        let before = machine();
        assert_eq!(install_rust(&[]).code, 0);
        assert_eq!(ai_dlp(None, &["on"], "").code, 0);
        assert!(echo_redacts(INSTALLER));
        let out = uninstall();
        assert_eq!(out.code, 0);
        assert_as_before(&before);
        assert_https_works();
        // It named what it deletes first.
        let (named, done) = out.stdout.split_once("ai-dlp is removed").unwrap();
        for file in [
            "secrets.txt",
            "allow.txt",
            "harvest.conf",
            "/var/log/ai-dlp",
        ] {
            assert!(named.contains(file) && !done.contains(file), "{file}");
        }
        assert_ne!(root("ls /home/alice/.config/ai-dlp/harvest.conf").code, 0);

        let again = uninstall();
        assert_eq!((again.code, again.stderr.as_str()), (0, ""));
        assert_as_before(&before);
    }

    /// Without `--purge`: the user's files stay as they are, nothing else does, and it says
    /// where they are. A later install works with them: the listed secret is redacted, the
    /// value marked as not secret passes, the domain is inspected, the log goes on.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn uninstall_keeps_what_the_user_made() {
        container_or_skip!();
        let before = machine();
        install::upgradable();
        assert_eq!(install_rust(&[]).code, 0);
        let secret = format!("zx{}", Gen::new(7001).random_word(16));
        let allowed = new_key();
        for (args, stdin) in [
            (&["add-secrets"][..], &secret),
            (&["allow"], &allowed),
            (&["pii", "email", "off"], &String::new()),
        ] {
            assert_eq!(
                ai_dlp(None, args, &format!("{stdin}\n")).code,
                0,
                "{args:?}"
            );
        }
        root_ok("echo '# mine' >> /home/alice/.config/ai-dlp/harvest.conf");
        let text = format!("{secret} and {allowed}");
        let as_it_should = |got: &str| !got.contains(&secret) && got.contains(&allowed);
        assert!(as_it_should(&send(INSTALLER, &text, true).unwrap()));
        let files = || {
            root_ok(&format!(
                "sha256sum {0}; stat -c '%n %a %U:%G' {0}",
                USERS.join(" ")
            ))
        };
        let requests = || root_ok("cd /var/log/ai-dlp/requests && ls && getfacl -p .");

        // The proxy writes nothing more while the files are compared.
        root_ok("systemctl stop ai-dlp-proxy");
        let (kept, stored) = (files(), requests());
        let out = uninstall_with("");
        assert_eq!(out.code, 0);
        assert_eq!((files(), requests()), (kept.clone(), stored));
        assert_https_works();
        for file in USERS.iter().take(5).chain(&["/var/log/ai-dlp"]) {
            assert!(out.stdout.contains(file), "{file} is not named");
        }
        assert!(out.stdout.contains("--purge"));
        // Beside them, and the account, nothing is left: no CA key, no learned value.
        let left = check::difference(&before, &machine());
        let known = |line: &String| {
            line.contains("/var/log/ai-dlp")
                || USERS.iter().any(|file| line.contains(file))
                || line.starts_with("/etc/ai-dlp d ")
                || line.starts_with("/var/lib/ai-dlp d 700 ")
                || line.starts_with("ai-dlp:")
                || ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"]
                    .iter()
                    .any(|file| line.ends_with(file))
        };
        let unknown: Vec<&String> = left.iter().filter(|line| !known(line)).collect();
        assert!(unknown.is_empty(), "{unknown:#?}");
        // Again: the same.
        assert_eq!(uninstall_with("").code, 0);
        assert_eq!(files(), kept);

        assert_eq!(install_rust(&[]).code, 0);
        assert_eq!(files(), kept, "the installer changed them");
        assert_eq!(ai_dlp(None, &["on"], "").code, 0);
        assert!(as_it_should(&send(INSTALLER, &text, true).unwrap()));
        assert!(echo_redacts(INSTALLER));
        let stats = ai_dlp(Some(INSTALLER), &["doctor"], "");
        assert!(!stats.stdout.contains("FAIL"), "{}", stats.stdout);

        assert_eq!(uninstall().code, 0);
        assert_as_before(&before);
    }

    /// An allow.txt with no value in it needs no key: the state folder goes whole.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn uninstall_keeps_no_key_for_nothing() {
        container_or_skip!();
        assert_eq!(install_rust(&[]).code, 0);
        assert_eq!(uninstall_with("--purgee").code, 2);
        assert!(unit_active(PROXY_UNIT), "it ran with an unknown option");
        assert_eq!(uninstall_with("").code, 0);
        assert_ne!(root("ls -d /var/lib/ai-dlp").code, 0);
    }

    /// The CA stays trusted, or it cannot be told: it says so, with what to do, and exits 1.
    /// Done as it says, the CA is gone.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn uninstall_says_when_the_ca_stays_trusted() {
        container_or_skip!();
        const BUNDLE: &str = "/etc/ca-certificates/extracted/tls-ca-bundle.pem";
        let hide = |tool: &str, body: &str| {
            format!(
                "cp /usr/bin/{tool} /opt/{tool}.real
                 printf '#!/bin/bash\n{body}\n' > /opt/fake; chmod 755 /opt/fake
                 rm /usr/bin/{tool}; cp /opt/fake /usr/bin/{tool}"
            )
        };
        let back = |tool: &str| format!("cp --remove-destination /opt/{tool}.real /usr/bin/{tool}");
        let by_hand = "/etc/ca-certificates/trust-source/anchors/by-hand.pem";
        for (what, breaks, says, repairs) in [
            (
                "update-ca-trust fails",
                hide("update-ca-trust", "exit 1"),
                "still trusted",
                back("update-ca-trust"),
            ),
            (
                "update-ca-trust does nothing, and says it is fine",
                hide("update-ca-trust", "exit 0"),
                "still trusted",
                back("update-ca-trust"),
            ),
            (
                "trust fails",
                hide("trust", "exit 1"),
                "still trusted",
                back("trust"),
            ),
            (
                "there is no trust",
                "mv /usr/bin/trust /opt/trust.real".into(),
                "still trusted",
                back("trust"),
            ),
            (
                "openssl fails",
                hide("openssl", "exit 1"),
                "could not check",
                back("openssl"),
            ),
            (
                "a copy among the anchors, put there by hand",
                format!("cp {CA_PEM} {by_hand}; update-ca-trust"),
                "still trusted",
                format!("rm {by_hand}"),
            ),
        ] {
            assert_eq!(install_rust(&[]).code, 0, "{what}");
            root_ok(&breaks);
            let out = uninstall();
            assert_eq!(out.code, 1, "{what}");
            assert!(out.stderr.contains(says), "{what}: {}", out.stderr);
            assert!(!out.stdout.contains("ai-dlp is removed"), "{what}");
            if what.contains("by hand") {
                assert!(out.stderr.contains(&format!("sudo rm '{by_hand}'")));
            }
            assert_https_works();
            root_ok(&repairs);
            let again = uninstall();
            assert_eq!(again.code, 0, "{what}: {}", again.stderr);
            assert_eq!(trusted(), 0, "{what}");
            let subjects = root_ok(&format!(
                "openssl crl2pkcs7 -nocrl -certfile {BUNDLE} | openssl pkcs7 -print_certs -noout"
            ));
            assert!(
                subjects.contains("subject=") && !subjects.contains("ai-dlp"),
                "{what}"
            );
        }
    }

    /// Anything else that stays is named too.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn uninstall_names_what_it_could_not_remove() {
        container_or_skip!();
        assert_eq!(install_rust(&[]).code, 0);
        // A file with something mounted on it cannot be removed.
        let stuck = [
            "/usr/bin/ai-dlp",
            "/etc/sysusers.d/ai-dlp.conf",
            "/etc/systemd/system/ai-dlp-harvest.timer",
            "/etc/chromium/policies/managed/ai-dlp.json",
        ];
        for file in stuck {
            root_ok(&format!(
                "cp {file} /tmp/copy; mount --bind /tmp/copy {file}"
            ));
        }
        let out = uninstall();
        assert_eq!(out.code, 1);
        for file in stuck {
            assert!(
                out.stderr.contains(&format!("sudo rm -rf '{file}'")),
                "{file}"
            );
            root_ok(&format!("umount {file}"));
        }
        assert_https_works();
        assert_eq!(uninstall().code, 0);
    }

    /// After a switch from 0.6.0, against the machine before 0.6.0.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn uninstall_after_an_upgrade_leaves_nothing() {
        container_or_skip!();
        let before = machine();
        install::upgradable();
        assert_eq!(install_rust(&[]).code, 0);
        assert_eq!(uninstall().code, 0);
        assert_as_before(&before);
        assert_https_works();
    }

    /// 0.6.0 itself, and 0.6.0 put back over the Rust version by its own installer: both
    /// programs' files are there.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn uninstall_of_0_6_0_leaves_nothing() {
        container_or_skip!();
        let before = machine();
        install::upgradable();
        assert_eq!(uninstall().code, 0);
        assert_as_before(&before);
        assert_https_works();

        install::upgradable();
        assert_eq!(install_rust(&[]).code, 0);
        install_060();
        assert!(echo_redacts(INSTALLER));
        assert_eq!(uninstall().code, 0);
        assert_as_before(&before);
        assert_https_works();
    }

    /// States an install or a crash can leave: each ends with HTTPS working and nothing left.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn uninstall_from_a_broken_state_leaves_nothing() {
        container_or_skip!();
        let before = machine();
        for (what, breaks) in [
            (
                "the proxy is dead, and the firewall's unit failed with its rules loaded",
                "systemctl kill -s KILL ai-dlp-firewall; printf '#!/bin/sh\nexit 1\n' > /tmp/bad
                 systemctl stop ai-dlp-firewall; mkdir -p /etc/systemd/system/ai-dlp-firewall.service.d
                 printf '[Service]\nExecStart=\nExecStart=/bin/sh -c \"nft -f /etc/ai-dlp/ai-dlp.nft; exit 1\"\n' \
                   > /etc/systemd/system/ai-dlp-firewall.service.d/broken.conf
                 systemctl daemon-reload; systemctl start ai-dlp-firewall
                 systemctl is-failed -q ai-dlp-firewall && nft list table inet ai_dlp >/dev/null || exit 1
                 install -m 755 /tmp/bad /usr/bin/ai-dlp; systemctl kill -s KILL ai-dlp-proxy",
            ),
            (
                "the program hangs",
                "printf '#!/bin/sh\nexec sleep 1000\n' > /tmp/bad
                 install -m 755 /tmp/bad /usr/bin/.x && mv -f /usr/bin/.x /usr/bin/ai-dlp",
            ),
            (
                "the units' files are gone, the rules and the proxy still there",
                "rm /etc/systemd/system/ai-dlp-*.service /etc/systemd/system/ai-dlp-*.timer /usr/bin/ai-dlp",
            ),
            (
                "the settings folder is gone, two CAs are trusted",
                "/usr/bin/ai-dlp make-ca /etc/ai-dlp/domains.txt /tmp/other /tmp/other.pem >/dev/null
                 trust anchor --store /tmp/other.pem && update-ca-trust
                 rm -rf /etc/ai-dlp /var/lib/ai-dlp /tmp/other /tmp/other.pem",
            ),
            (
                "an install was killed: its files in progress",
                "touch /usr/bin/.ai-dlp.new /etc/systemd/system/.ai-dlp-proxy.service.new
                 mkdir -p /run/ai-dlp-install.abcdef/prove /var/lib/ai-dlp-rollback/undo.new/files
                 userdel -f ai-dlp; rm -f /etc/systemd/system/ai-dlp-proxy.service",
            ),
        ] {
            assert_eq!(install_rust(&[]).code, 0, "{what}: install");
            assert_eq!(ai_dlp(None, &["on"], "").code, 0, "{what}: on");
            root_ok(breaks);
            assert!(!install::alice_goes_direct(), "{what}: not routed before");
            let out = uninstall();
            assert_eq!(out.code, 0, "{what}: {}", out.stderr);
            assert_https_works();
            assert_eq!(trusted(), 0, "{what}: an ai-dlp CA is still trusted");
            assert_as_before(&before);
            assert_eq!(root("ls -d /run/ai-dlp-install.*[!k] 2>/dev/null").stdout, "", "{what}");
        }
    }

    /// Its output pipe is closed from the start, or its terminal goes away and Ctrl-C comes
    /// again and again: it still finishes, and leaves the installer's lock free.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn uninstall_finishes_without_its_terminal() {
        container_or_skip!();
        let before = machine();
        for how in [
            "./linux/uninstall.sh --purge 2>&1 | true",
            "setsid ./linux/uninstall.sh --purge > /dev/full 2>&1 & pid=$!; sleep 0.3
             while kill -0 $pid 2>/dev/null; do
               for s in INT TERM HUP PIPE; do kill -$s -- -$pid 2>/dev/null; done; sleep 0.05
             done",
        ] {
            assert_eq!(install_rust(&[]).code, 0);
            assert_eq!(ai_dlp(None, &["on"], "").code, 0);
            root(&format!(
                "cd /home/{INSTALLER}/ai-dlp && export SUDO_USER={INSTALLER}; {how}"
            ));
            // `| true` does not wait for it.
            root_ok("flock -w 60 /run/ai-dlp-install.lock true");
            assert_as_before(&before);
            assert_https_works();
        }
    }

    /// The rules cannot be removed: it stops there, with the proxy still running, since
    /// without it no HTTPS would work, and says what to do.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn uninstall_stops_when_the_rules_stay() {
        container_or_skip!();
        assert_eq!(install_rust(&[]).code, 0);
        assert_eq!(ai_dlp(None, &["on"], "").code, 0);
        root_ok(
            "cp /usr/bin/nft /tmp/nft.real
             printf '#!/bin/sh\ncase $* in delete*ai_dlp) exit 1;; esac\nexec /tmp/nft.real \"$@\"\n' > /tmp/nft.fake
             chmod 755 /tmp/nft.*; mv /tmp/nft.fake /usr/bin/nft",
        );
        let out = uninstall();
        assert_eq!(out.code, 1);
        assert!(out.stderr.contains("sudo nft delete table inet ai_dlp"));
        assert!(out.stderr.contains("Nothing was removed"));
        assert!(unit_active(PROXY_UNIT) && echo_redacts(INSTALLER));
        root_ok("cp /tmp/nft.real /usr/bin/nft");
        assert_eq!(uninstall().code, 0);
        assert_https_works();
    }

    /// Settings of other programs, and of the user, that are not ai-dlp's are not touched.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn uninstall_leaves_what_is_not_ai_dlps() {
        container_or_skip!();
        root_ok(
            "mkdir -p /etc/firefox/policies /etc/chromium/policies/managed
             tr -d '\n' < /src/core/firefox-policies.json \
               | sed 's/\"policies\": {/&\"BlockAboutConfig\": true,/' > /etc/firefox/policies/policies.json
             grep -q BlockAboutConfig.*echconfig /etc/firefox/policies/policies.json
             echo '{}' > /etc/chromium/policies/managed/mine.json
             echo 'NODE_EXTRA_CA_CERTS=/etc/mine.pem' >> /etc/environment",
        );
        let before = machine();
        assert_eq!(install_rust(&[]).code, 0);
        // A policy file of ai-dlp's name that the user has added to.
        let brave = "/etc/brave/policies/managed/ai-dlp.json";
        root_ok(&format!("sed -i 's/{{/{{ \"TorDisabled\": true,/' {brave}"));
        let out = uninstall();
        assert_eq!(out.code, 0);
        for name in [
            "policies.json",
            "network.http.http3.enable",
            brave,
            "QuicAllowed",
        ] {
            assert!(out.stdout.contains(name), "{name} is not named");
        }
        root_ok(&format!("grep TorDisabled {brave}; rm -r /etc/brave"));
        assert_as_before(&before);
    }
}

/// Which traffic is routed to the proxy, on the installed Rust version (the packaged build):
/// IPv6, QUIC, the local network, the proxy's own account and container networks. Every
/// client here trusts the fake service's CA too, so a request that goes past the proxy
/// arrives, and is seen to.
mod routes {
    use super::*;
    use aidlp_e2e::ca::TestCa;
    use aidlp_e2e::client::Resp;
    use aidlp_e2e::system::{
        job_json, spawn_job, OPTIONS, SEND_TIMEOUT, UPSTREAM, UPSTREAM6, UPSTREAM_CA_CN,
    };
    use aidlp_e2e::upstream::{FakeUpstream, Reply};
    use std::io::{BufRead, BufReader};
    use std::net::{SocketAddr, UdpSocket};
    use std::process::{Child, Command, Stdio};

    /// Another machine's address, which a container's traffic is forwarded to: 198.51.100.10
    /// and 2001:db8:1::10, documentation addresses.
    const FAR4: &str = "198.51.100.10:443";
    const FAR6: &str = "[2001:db8:1::10]:443";

    /// The Rust version, with routing on.
    fn routed() {
        assert_eq!(install_rust(&[]).code, 0);
        let on = ai_dlp(None, &["on"], "");
        assert_eq!(on.code, 0, "{}{}", on.stdout, on.stderr);
        without_rules();
    }

    /// The proof that these tests can fail: the rules are taken away again.
    fn without_rules() {
        if system::no_scan() {
            root_ok("nft delete table inet ai_dlp");
        }
    }

    fn as_user(user: &str) -> Vec<&str> {
        vec!["runuser", "-u", user, "--"]
    }

    /// `e2e-helper probe` through the command `prefix`.
    fn probe(prefix: &[&str], protocol: &str, address: impl ToString) -> String {
        root_ok(&format!(
            "{} /e2e/e2e-helper probe {protocol} '{}'",
            prefix.join(" "),
            address.to_string()
        ))
        .trim()
        .to_string()
    }

    fn upstream_ca() -> String {
        std::fs::read_to_string(format!("{E2E_DIR}/upstream-ca.pem")).unwrap()
    }

    /// Sends `text` to a listed name at `to` through `prefix`, trusting the ai-dlp CA, the
    /// fake service's and `also`; with `echo`, the proxy answers with the body itself.
    fn send_to(
        prefix: &[&str],
        to: SocketAddr,
        text: &str,
        echo: bool,
        also: &[String],
    ) -> Result<Resp, String> {
        let body = serde_json::json!({"messages": [{"role": "user", "content": text}]});
        let mut req = Req::post_json(LISTED, "/v1/messages", body.to_string().into_bytes());
        if echo {
            req = req.with_header("x-ai-dlp-echo", "1");
        }
        let mut roots = vec![std::fs::read_to_string(CA_PEM).unwrap(), upstream_ca()];
        roots.extend_from_slice(also);
        let job = job_json(&roots, LISTED, to, &req, SEND_TIMEOUT);
        spawn_job(&helper(), prefix, &job).wait()
    }

    /// A new key sent to the listed name through `prefix` comes back redacted, from the proxy.
    fn redacted(prefix: &[&str], to: SocketAddr) -> bool {
        let key = new_key();
        let resp = send_to(prefix, to, &format!("key {key}"), true, &[]).expect("an answer");
        let body = String::from_utf8_lossy(&resp.body).into_owned();
        let by_proxy = resp.peer_cert_issuer_cn.contains("ai-dlp");
        assert_eq!(by_proxy, !body.contains(&key) && body.contains("key ["));
        // Past the proxy, the service has it.
        assert_eq!(upstream_log().contains(&key), !by_proxy);
        by_proxy
    }

    /// A UDP service at each address, which answers every datagram.
    fn udp_echo(addresses: &[SocketAddr]) {
        for address in addresses {
            let socket = UdpSocket::bind(address).expect("the UDP address");
            std::thread::spawn(move || {
                let mut data = [0; 1500];
                while let Ok((n, from)) = socket.recv_from(&mut data) {
                    let _ = socket.send_to(&data[..n], from);
                }
            });
        }
    }

    /// IPv6 HTTPS is refused at once, so apps go on with IPv4. Root's gets through, and so
    /// does anything to this machine itself.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn ipv6_https_is_refused() {
        container_or_skip!();
        let ca = TestCa::new("e2e local CA");
        let _local = FakeUpstream::start_at(
            "[::1]:443".parse().unwrap(),
            &[LISTED],
            &ca,
            Reply::Status(204),
        );
        assert_eq!(probe(&as_user(INSTALLER), "tcp", UPSTREAM6), "ok");
        routed();
        for user in [INSTALLER, "bob"] {
            assert_eq!(probe(&as_user(user), "tcp", UPSTREAM6), "refused", "{user}");
            assert_eq!(probe(&as_user(user), "tcp", "[::1]:443"), "ok", "{user}");
        }
        assert_eq!(probe(&[], "tcp", UPSTREAM6), "ok", "root");
    }

    /// QUIC (UDP 443) is refused on both, so browsers go on with TCP.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn quic_is_refused() {
        container_or_skip!();
        udp_echo(&[UPSTREAM, UPSTREAM6]);
        let alice = as_user(INSTALLER);
        for address in [UPSTREAM, UPSTREAM6] {
            assert_eq!(probe(&alice, "udp", address), "ok", "before: {address}");
        }
        routed();
        for address in [UPSTREAM, UPSTREAM6] {
            assert_eq!(probe(&alice, "udp", address), "refused", "{address}");
            assert_eq!(probe(&[], "udp", address), "ok", "root: {address}");
        }
    }

    /// HTTPS to a private address goes straight there: its own certificate, and no event.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn lan_https_is_direct() {
        container_or_skip!();
        // One of each range that ai-dlp.nft exempts and that another machine can have.
        const LAN: [&str; 7] = [
            "10.77.0.1",
            "100.77.0.1",
            "169.254.77.1",
            "172.20.77.1",
            "192.168.77.1",
            "fd77::1",
            "fe80::77",
        ];
        let ca = TestCa::new("e2e LAN CA");
        let servers = LAN.map(|ip| {
            let (bits, nodad, scope) = if ip.contains(':') {
                (128, "nodad", 1)
            } else {
                (32, "", 0)
            };
            root_ok(&format!("ip addr add {ip}/{bits} dev lo {nodad}"));
            let to = match ip.parse().unwrap() {
                std::net::IpAddr::V4(ip) => SocketAddr::from((ip, 443)),
                // Link-local: on this interface, lo.
                std::net::IpAddr::V6(ip) => std::net::SocketAddrV6::new(ip, 443, 0, scope).into(),
            };
            let reply = Reply::Json(b"{}".to_vec());
            (to, FakeUpstream::start_at(to, &[LISTED], &ca, reply))
        });
        routed();
        let events = std::fs::read_to_string("/var/log/ai-dlp/events.jsonl").unwrap_or_default();
        for (to, server) in &servers {
            let key = new_key();
            let resp = send_to(&as_user(INSTALLER), *to, &key, false, &[ca.pem()]).unwrap();
            assert_eq!(
                (resp.status, resp.peer_cert_issuer_cn.as_str()),
                (200, "e2e LAN CA")
            );
            let got = &server.requests()[0].body;
            assert!(String::from_utf8_lossy(got).contains(&key), "{to}: changed");
        }
        // The control, through the proxy; its event is the only new one.
        assert!(redacted(&as_user(INSTALLER), UPSTREAM));
        let after = system::wait_for("the control's event", READY_TIMEOUT, || {
            std::fs::read_to_string("/var/log/ai-dlp/events.jsonl")
                .ok()
                .filter(|now| now.len() > events.len())
        });
        assert_eq!(after.lines().count(), events.lines().count() + 1, "{after}");
    }

    /// The proxy's own account goes straight to the service, or the proxy would be sent to
    /// itself; so does root.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn proxy_user_is_exempt() {
        container_or_skip!();
        routed();
        for user in ["ai-dlp", "root"] {
            let key = new_key();
            let resp = send_to(&as_user(user), UPSTREAM, &key, false, &[]).unwrap();
            assert_eq!(resp.peer_cert_issuer_cn, UPSTREAM_CA_CN, "{user}");
            assert!(upstream_log().contains(&key), "{user}");
            assert_eq!(probe(&as_user(user), "tcp", UPSTREAM6), "ok", "{user}");
        }
        assert!(redacted(&as_user(INSTALLER), UPSTREAM));
    }

    /// A network namespace with a link to this machine. Both go when it is dropped.
    struct Linked {
        pid: String,
        processes: [Child; 2],
    }

    impl Linked {
        /// `interface` here has `v4`.1/24 and `v6`::1/64; `eth0` there `.2` and `::2`, and
        /// everything goes through it.
        fn new(interface: &str, v4: &str, v6: &str) -> Linked {
            let there = Command::new("unshare")
                .args(["--net", "sleep", "infinity"])
                .spawn()
                .expect("unshare");
            let pid = there.id().to_string();
            // unshare becomes sleep once the namespace is made.
            system::wait_for("the namespace", READY_TIMEOUT, || {
                let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
                (comm == "sleep\n").then_some(())
            });
            let mut link = Command::new(helper())
                .args(["tun-pair", interface, &pid])
                .stdout(Stdio::piped())
                .spawn()
                .expect("tun-pair");
            let mut said = String::new();
            BufReader::new(link.stdout.take().unwrap())
                .read_line(&mut said)
                .unwrap();
            assert_eq!(said, "ready\n", "tun-pair (/dev/net/tun is needed)");
            root_ok(&format!(
                "set -e
                 ip addr add {v4}.1/24 dev {interface}
                 ip -6 addr add {v6}::1/64 dev {interface} nodad
                 ip link set {interface} up
                 in_ns() {{ nsenter --net=/proc/{pid}/ns/net \"$@\"; }}
                 in_ns ip link set lo up
                 in_ns ip addr add {v4}.2/24 dev eth0
                 in_ns ip -6 addr add {v6}::2/64 dev eth0 nodad
                 in_ns ip link set eth0 up
                 in_ns ip route add default via {v4}.1
                 in_ns ip -6 route add default via {v6}::1"
            ));
            Linked {
                pid,
                processes: [link, there],
            }
        }

        fn enter(&self) -> String {
            format!("--net=/proc/{}/ns/net", self.pid)
        }
    }

    impl Drop for Linked {
        fn drop(&mut self) {
            for process in &mut self.processes {
                let _ = process.kill();
                let _ = process.wait();
            }
        }
    }

    /// The container networks' interfaces: each pattern of ai-dlp-containers.nft, and a name
    /// it is for.
    const INTERFACES: [(&str, &str); 4] = [
        ("docker0", "docker0"),
        ("br-*", "br-0123456789ab"),
        ("podman*", "podman9"),
        ("cni-podman*", "cni-podman0"),
    ];

    fn container(interface: &str) -> Linked {
        Linked::new(interface, "10.88.9", "fd09")
    }

    /// Another machine, which a container reaches through this one, and which answers on
    /// [`FAR4`] and [`FAR6`], TCP and UDP.
    fn far() -> Linked {
        let far = Linked::new("wan9", "198.51.100", "2001:db8:1");
        root_ok(&format!(
            "set -e
             nsenter {0} ip addr add 198.51.100.10/32 dev lo
             nsenter {0} ip -6 addr add 2001:db8:1::10/128 dev lo nodad
             ip route add 198.51.100.10/32 via 198.51.100.2
             ip -6 route add 2001:db8:1::10/128 via 2001:db8:1::2
             sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1",
            far.enter()
        ));
        // In the far namespace, in a thread of its own: sockets stay where they were made.
        let ns = std::fs::File::open(format!("/proc/{}/ns/net", far.pid)).unwrap();
        std::thread::spawn(move || {
            use std::os::fd::AsRawFd;
            // SAFETY: setns moves only this thread, to a namespace we hold open.
            assert_eq!(
                unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) },
                0
            );
            let far = [FAR4, FAR6].map(|a| a.parse::<SocketAddr>().unwrap());
            udp_echo(&far);
            for address in far {
                let listener = std::net::TcpListener::bind(address).unwrap();
                std::thread::spawn(move || listener.incoming().for_each(drop));
            }
        })
        .join()
        .unwrap();
        far
    }

    fn containers(setting: &str) {
        let out = ai_dlp(None, &["containers", setting], "");
        assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
        let options = std::fs::read_to_string(OPTIONS).unwrap();
        assert!(options.contains(&format!("containers = {setting}")));
        without_rules();
    }

    /// A container's HTTPS is inspected with `containers = on`, and its IPv6 and QUIC
    /// refused; with `off` all of it goes straight out. For every interface the rules name.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn container_traffic_follows_the_option() {
        container_or_skip!();
        let rules = root_ok(
            "sed 's/#.*//' /src/linux/ai-dlp-containers.nft | grep -o 'iifname \"[^\"]*\"' | cut -d'\"' -f2 | sort -u",
        );
        let mut tested = INTERFACES.map(|(pattern, _)| pattern);
        tested.sort_unstable();
        assert_eq!(
            rules.lines().collect::<Vec<_>>(),
            tested,
            "INTERFACES is out of date"
        );
        let _far = far();
        routed();
        for (pattern, interface) in INTERFACES {
            let link = container(interface);
            let enter = link.enter();
            let inside = ["nsenter", enter.as_str()];
            let paths = || {
                [("tcp", FAR6), ("udp", FAR4), ("udp", FAR6)]
                    .map(|(protocol, to)| probe(&inside, protocol, to))
            };
            assert!(
                !redacted(&inside, UPSTREAM),
                "{pattern}: inspected when off"
            );
            assert_eq!(paths(), ["ok"; 3], "{pattern}: off");
            containers("on");
            assert!(
                redacted(&inside, UPSTREAM),
                "{pattern}: not inspected when on"
            );
            assert_eq!(paths(), ["refused"; 3], "{pattern}: on");
            // Not HTTPS: left alone.
            assert_eq!(probe(&inside, "tcp", "10.88.9.1:9"), "refused");
            containers("off");
            assert!(
                !redacted(&inside, UPSTREAM),
                "{pattern}: inspected when off again"
            );
        }
    }

    /// The containers' listener, on every interface, takes redirected connections only.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn port_18444_refuses_direct_connections() {
        container_or_skip!();
        let link = container("docker0");
        let enter = link.enter();
        let container = ["nsenter", enter.as_str()];
        routed();
        for setting in ["on", "off"] {
            containers(setting);
            for (from, to) in [
                (&container[..], "10.88.9.1:18444"),
                (&container[..], "203.0.113.10:18444"),
                (&as_user(INSTALLER)[..], "127.0.0.1:18444"),
                (&as_user(INSTALLER)[..], "203.0.113.10:18444"),
                (&[], "127.0.0.1:18444"),
            ] {
                assert_eq!(
                    probe(from, "tcp", to),
                    "timeout",
                    "{setting}: {from:?} {to}"
                );
            }
        }
        // It does listen: without the guard, the same connection opens.
        root_ok("nft delete table inet ai_dlp_guard");
        assert_eq!(probe(&container, "tcp", "10.88.9.1:18444"), "ok");
    }

    /// Changing `containers` leaves the host's own rules in place.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn containers_toggle_keeps_the_host_rules() {
        container_or_skip!();
        routed();
        for setting in ["on", "off"] {
            containers(setting);
            for user in [INSTALLER, "bob"] {
                assert!(redacted(&as_user(user), UPSTREAM), "{setting}: {user}");
                assert_eq!(probe(&as_user(user), "tcp", UPSTREAM6), "refused");
            }
            assert!(unit_active(FIREWALL_UNIT));
        }
    }

    /// `ai-dlp off` clears the rules of a unit that failed with them loaded, for which
    /// systemd runs no ExecStop. Only root can make files where the helpers' lock is.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn off_clears_the_rules_of_a_failed_unit() {
        container_or_skip!();
        routed();
        root_ok(
            "systemctl stop ai-dlp-firewall
             mkdir /run/systemd/system/ai-dlp-firewall.service.d
             printf '[Service]\nExecStart=/bin/false\n' \
               > /run/systemd/system/ai-dlp-firewall.service.d/fails.conf
             systemctl daemon-reload; ! systemctl start ai-dlp-firewall
             systemctl is-failed -q ai-dlp-firewall && nft list table inet ai_dlp",
        );
        assert!(redacted(&as_user(INSTALLER), UPSTREAM), "not routed");
        let off = ai_dlp(None, &["off"], "");
        assert_eq!(off.code, 0, "{}{}", off.stdout, off.stderr);
        assert_ne!(root("nft list table inet ai_dlp").code, 0);
        assert_eq!(unit_property(FIREWALL_UNIT, "ActiveState"), "inactive");
        assert!(!redacted(&as_user(INSTALLER), UPSTREAM));
        assert_eq!(
            root_ok("stat -c '%a %U:%G' /run /run/ai-dlp-admin.lock"),
            "755 root:root\n600 root:root\n"
        );
    }
}

/// The installed Rust version over time: a reboot, a crash, a restart, its timer and the bar
/// widget. On the packaged build, after a real upgrade from 0.6.0 where that matters.
mod lifecycle {
    use super::*;
    use aidlp_e2e::load::{base64, TRAFFIC_MARK};
    use aidlp_e2e::system::{wait_for, EVENTS};
    use std::process::{Child, Command};
    use std::time::{Duration, Instant};

    /// A line of the run's log, also when the test passes: past the test harness's capture.
    macro_rules! note {
        ($($arg:tt)*) => {{
            use std::io::Write;
            writeln!(std::io::stderr(), "\n  note: {}", format!($($arg)*)).unwrap();
        }};
    }

    const SOON: Duration = Duration::from_secs(20);
    /// Drop-ins of the proxy's unit that are gone after a reboot.
    const DROP_INS: &str = "/run/systemd/system/ai-dlp-proxy.service.d";
    const IN_PROGRESS: &str = "/var/lib/ai-dlp/scan-in-progress";

    fn upgraded() {
        install::upgradable();
        assert_eq!(install_rust(&[]).code, 0);
    }

    /// A new install with routing on.
    fn routed() {
        assert_eq!(install_rust(&[]).code, 0);
        assert_eq!(ai_dlp(None, &["on"], "").code, 0);
        assert!(echo_redacts(INSTALLER));
    }

    /// Restarts the proxy with these lines (`\n` between) in its unit's [Service].
    fn proxy_with(lines: &str) {
        root_ok(&format!(
            "mkdir -p {DROP_INS}; printf '[Service]\\n{lines}\\n' > {DROP_INS}/test.conf
             systemctl daemon-reload; systemctl reset-failed ai-dlp-proxy
             systemctl restart ai-dlp-proxy"
        ));
        wait_ready(READY_TIMEOUT);
    }

    fn property(name: &str) -> String {
        unit_property(PROXY_UNIT, name)
    }

    fn now_ms() -> u64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        now.unwrap().as_millis() as u64
    }

    fn in_progress() -> String {
        std::fs::read_to_string(IN_PROGRESS).unwrap_or_default()
    }

    /// The lines of an `e2e-helper traffic` file: when each request was sent, its outcome.
    fn outcomes(file: &str) -> Vec<(u64, String)> {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        let line = |l: &str| {
            let (at, outcome) = l.split_once(' ')?;
            Some((at.parse().ok()?, outcome.to_string()))
        };
        text.lines().filter_map(line).collect()
    }

    fn count(all: &[(u64, String)], outcome: &str) -> usize {
        all.iter().filter(|(_, is)| is == outcome).count()
    }

    fn assert_safe(all: &[(u64, String)]) {
        assert_eq!((count(all, "direct"), count(all, "changed")), (0, 0));
        assert!(!upstream_log().contains(TRAFFIC_MARK), "a request got past");
    }

    /// alice's requests, one after another, while something happens.
    struct Traffic(Child, String);

    impl Traffic {
        fn start() -> Traffic {
            let file = format!("/tmp/traffic-{}", now_ms());
            let child = Command::new("runuser")
                .args(["-u", INSTALLER, "--", "/e2e/e2e-helper", "traffic", &file])
                .spawn()
                .unwrap();
            let traffic = Traffic(child, file);
            wait_for("the first requests", SOON, || {
                (traffic.so_far().len() > 3).then_some(())
            });
            traffic
        }

        fn so_far(&self) -> Vec<(u64, String)> {
            outcomes(&self.1)
        }

        /// Ends it. Every request was redacted or failed, the last one redacted, and none
        /// arrived at the service. Returns how long the longest row of failures was.
        fn stop_safe(mut self) -> Duration {
            root(&format!("kill {}", self.0.id())); // runuser passes it on
            let _ = self.0.wait();
            let all = self.so_far();
            assert_safe(&all);
            let (mut longest, mut since) = (0, None);
            for (at, outcome) in &all {
                match outcome.as_str() {
                    "failed" => longest = longest.max(at - *since.get_or_insert(*at)),
                    _ => since = None,
                }
            }
            assert_eq!(all.last().unwrap().1, "redacted", "the last request");
            Duration::from_millis(longest)
        }
    }

    // ---- reboots ----

    const BOOT_LOG: &str = "/home/alice/traffic.log";

    /// alice's requests from the first moment of a boot at which there can be a network until
    /// the last one of a shutdown: a service ordered as those that bring the network up.
    fn traffic_from_boot() {
        root_ok(&format!(
            "cat > /etc/systemd/system/e2e-traffic.service <<'UNIT'
[Unit]
DefaultDependencies=no
Conflicts=shutdown.target
Before=shutdown.target
After=network-pre.target e2e-net.service
[Service]
User={INSTALLER}
ExecStart=/e2e/e2e-helper traffic {BOOT_LOG}
[Install]
WantedBy=sysinit.target
UNIT
             systemctl daemon-reload; systemctl enable -q --now e2e-traffic"
        ));
        wait_for("the first requests", SOON, || {
            (outcomes(BOOT_LOG).len() > 10).then_some(())
        });
    }

    /// Before the reboot, and after it: all is as it was, routing on or off. With it on, no
    /// request of alice's went out unscanned: before, during the shutdown, or from boot on.
    fn reboot(routing: bool, hard: bool) {
        if phase() == 1 {
            upgraded();
            if !routing {
                assert_eq!(ai_dlp(None, &["off"], "").code, 0);
            }
            traffic_from_boot();
            root_ok("touch /run/e2e-before; sync");
            return;
        }
        assert_ne!(root("ls /run/e2e-before").code, 0, "no reboot happened");
        wait_ready(READY_TIMEOUT);
        let began =
            root_ok("date -d \"$(systemctl show -P ExecMainStartTimestamp e2e-traffic)\" +%s%3N");
        let began: u64 = began.trim().parse().unwrap();
        let want = if routing { "redacted" } else { "direct" };
        let first = wait_for("a request that works", SOON, || {
            let mut all = outcomes(BOOT_LOG).into_iter();
            all.find(|(at, is)| *at >= began && is == want)
        });
        note!("works {} ms after the traffic began", first.0 - began);
        std::thread::sleep(Duration::from_secs(2));
        let all = outcomes(BOOT_LOG);
        assert_eq!(all.last().unwrap().1, want);
        assert_eq!(unit_active(FIREWALL_UNIT), routing);
        assert_eq!(root("nft list table inet ai_dlp").code == 0, routing);
        if routing {
            assert_safe(&all);
            assert!(echo_redacts(INSTALLER) && echo_redacts("bob"));
        } else {
            assert_eq!(count(&all, "redacted"), 0);
        }
        root_ok("nft list table inet ai_dlp_guard");
        assert!(unit_active("ai-dlp-harvest.timer"));
        assert_eq!(property("NRestarts"), "0");
        // One of her requests may be in progress at any moment.
        root_ok("systemctl stop e2e-traffic");
        std::thread::sleep(Duration::from_secs(1));
        // Of a hard stop, the one request it cut off can be listed, as after a crash.
        assert!(in_progress().lines().count() <= usize::from(hard));
        let failed = root_ok("systemctl --failed --no-legend --plain | grep ai-dlp || true");
        assert_eq!(failed, "");
    }

    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn routing_on_reboot() {
        container_or_skip!();
        reboot(true, false);
    }

    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn routing_on_hard_reboot() {
        container_or_skip!();
        reboot(true, true);
    }

    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn routing_off_reboot() {
        container_or_skip!();
        reboot(false, false);
    }

    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn routing_off_hard_reboot() {
        container_or_skip!();
        reboot(false, true);
    }

    // ---- crashes and restarts ----

    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn crash_restarts_within_5_s() {
        container_or_skip!();
        routed();
        let traffic = Traffic::start();
        for n in 1..=3 {
            root_ok("systemctl kill -s KILL ai-dlp-proxy");
            wait_for("the restart", SOON, || {
                (property("NRestarts") == n.to_string()).then_some(())
            });
            wait_ready(READY_TIMEOUT);
            std::thread::sleep(Duration::from_secs(1));
        }
        let down = traffic.stop_safe();
        note!("longest time without an answer: {down:?}");
        assert!(down < Duration::from_secs(5), "{down:?}");
        root_ok("nft list table inet ai_dlp_guard");
    }

    /// The proxy fails at every start for 30 s: HTTPS fails, none of it goes past, and it
    /// comes back by itself. `off` works while it lasts, and `on` claims nothing.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn failing_proxy_keeps_being_restarted() {
        container_or_skip!();
        routed();
        root_ok(
            "mv /usr/bin/ai-dlp /usr/bin/ai-dlp.real
             cat > /usr/bin/ai-dlp <<'PROGRAM'
#!/bin/sh
[ \"$1\" = proxy ] && [ -e /etc/broken ] && exit 1
exec /usr/bin/ai-dlp.real \"$@\"
PROGRAM
             chmod 755 /usr/bin/ai-dlp",
        );
        let break_it = "touch /etc/broken; systemctl kill -s KILL ai-dlp-proxy";
        let traffic = Traffic::start();
        root_ok(break_it);
        std::thread::sleep(Duration::from_secs(30));
        let restarts: u32 = property("NRestarts").parse().unwrap();
        assert!(restarts > 10, "{restarts} restarts in 30 s");
        assert!(unit_active(FIREWALL_UNIT));
        assert_eq!(traffic.so_far().last().unwrap().1, "failed");
        root_ok("rm /etc/broken");
        wait_for("the proxy to come back by itself", SOON, || {
            (traffic.so_far().last()?.1 == "redacted").then_some(())
        });
        wait_ready(READY_TIMEOUT);
        traffic.stop_safe();

        root_ok(break_it);
        std::thread::sleep(Duration::from_secs(5));
        assert!(!install::alice_goes_direct());
        let off = ai_dlp(None, &["off"], "");
        assert_eq!(off.code, 0, "{}{}", off.stdout, off.stderr);
        assert!(install::alice_goes_direct(), "off: HTTPS is still dead");
        let on = ai_dlp(None, &["on"], "");
        note!("on, with a proxy that fails: {}{}", on.stdout, on.stderr);
        assert_ne!(on.code, 0);
        assert!(!on.stdout.contains("All HTTPS from your apps now goes"));
        root_ok("rm /etc/broken");
        wait_ready(READY_TIMEOUT);
        assert_eq!(ai_dlp(None, &["on"], "").code, 0);
        assert!(echo_redacts(INSTALLER));
    }

    /// Some megabytes of text with a new key at its end, and the key. 8 MB take seconds to scan.
    fn large_text(megabytes: usize) -> (String, String) {
        let key = new_key();
        let letters = Gen::new(now_ms()).random_word(megabytes << 20);
        let mut text = String::with_capacity(letters.len() / 7 * 8 + 8);
        for word in letters.as_bytes().chunks(7) {
            text.push_str(std::str::from_utf8(word).unwrap());
            text.push(' ');
        }
        (format!("{text} key {key}"), key)
    }

    /// Sends `text` in the background; returns once the proxy is scanning it.
    fn scan_begun(text: &str) -> std::thread::JoinHandle<Result<String, String>> {
        let text = text.to_string();
        let sending = std::thread::spawn(move || send(INSTALLER, &text, true));
        wait_for("the scan", SOON, || {
            (!in_progress().is_empty()).then_some(())
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(!sending.is_finished(), "the scan was too short");
        sending
    }

    /// The notes of the newest event (`null`: none).
    fn last_notes() -> String {
        let log = std::fs::read_to_string(EVENTS).unwrap();
        let event: serde_json::Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        event["notes"].to_string()
    }

    /// `systemctl restart` in the middle of a long scan is no crash: the same body gets a full
    /// scan afterwards. With the short stop timeout of the user's machine.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn restart_mid_request_leaves_no_suspect() {
        container_or_skip!();
        root_ok(
            "mkdir -p /etc/systemd/system.conf.d
             printf '[Manager]\\nDefaultTimeoutStopSec=5s\\n' > /etc/systemd/system.conf.d/t.conf
             systemctl daemon-reexec",
        );
        routed();
        assert_eq!(property("TimeoutStopUSec"), "15s");
        let (text, key) = large_text(8);
        let sending = scan_begun(&text);
        let at = Instant::now();
        root_ok("systemctl restart ai-dlp-proxy");
        note!("the restart took {:?}", at.elapsed());
        wait_ready(READY_TIMEOUT);
        let _ = sending.join().unwrap();
        assert_eq!(in_progress(), "");
        let journal = root_ok("journalctl -u ai-dlp-proxy -o cat --no-pager");
        assert!(!journal.contains("SIGKILL"), "systemd killed it");
        let again = send(INSTALLER, &text, true).unwrap();
        assert!(!again.contains(&key));
        assert_eq!(last_notes(), "null", "not a full scan");

        // The control: a kill does mark the body, which is then redacted without the engine.
        let (text, key) = large_text(8);
        let sending = scan_begun(&text);
        root_ok("systemctl kill -s KILL ai-dlp-proxy");
        assert!(sending.join().unwrap().is_err());
        wait_ready(READY_TIMEOUT);
        assert_eq!(in_progress().lines().count(), 1);
        let again = send(INSTALLER, &text, true).unwrap();
        assert!(!again.contains(&key) && again.contains("[REDACTED:"));
        let notes = last_notes();
        assert!(notes.contains("crash on an earlier try"), "{notes}");
    }

    fn oom_kills() -> u32 {
        let events = root_ok("cat /sys/fs/cgroup/system.slice/ai-dlp-proxy.service/memory.events");
        let line = events.lines().find_map(|l| l.strip_prefix("oom_kill "));
        line.unwrap().parse().unwrap()
    }

    /// A white PNG of 64 x 64 pixels, in base64.
    fn white_png() -> String {
        root_ok(
            "python3 -I - <<'PYTHON'
import base64, struct, zlib
def chunk(kind, data):
    return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
rows = (b'\\0' + b'\\xff' * 64) * 64
png = (b'\\x89PNG\\r\\n\\x1a\\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 64, 64, 8, 0, 0, 0, 0))
       + chunk(b'IDAT', zlib.compress(rows)) + chunk(b'IEND', b''))
print(base64.b64encode(png).decode(), end='')
PYTHON",
        )
    }

    /// An out-of-memory kill of a program the proxy runs does not stop the proxy, and the
    /// request it was run for is still redacted. gitleaks and tesseract are a program here
    /// that takes all the memory there is.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn oom_kill_of_a_program_keeps_the_proxy() {
        container_or_skip!();
        routed();
        root_ok(
            "mkdir -p /opt/hog; cat > /opt/hog/gitleaks <<'HOG'
#!/usr/bin/python3 -I
import sys
if 'version' in ' '.join(sys.argv): sys.exit(print('8.30.1'))
b = []
while True: b.append(b'x' * 10_000_000)
HOG
             chmod 755 /opt/hog/gitleaks; cp /opt/hog/gitleaks /opt/hog/tesseract",
        );
        proxy_with(
            "MemoryMax=300M\\nMemorySwapMax=0\\nEnvironment=AI_DLP_GITLEAKS=/opt/hog/gitleaks PATH=/opt/hog:/usr/bin",
        );
        let pid = property("MainPID");
        assert!(echo_redacts(INSTALLER));
        assert_eq!(oom_kills(), 1, "gitleaks was not killed");
        assert!(last_notes().contains("gitleaks failed"), "{}", last_notes());

        let (key, png) = (new_key(), white_png());
        let body = serde_json::json!({"messages": [{"role": "user", "content": [
            {"type": "text", "text": format!("key {key}")},
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png}},
        ]}]});
        let req = Req::post_json(LISTED, "/v1/messages", body.to_string().into_bytes())
            .with_header("x-ai-dlp-echo", "1");
        let roots = [std::fs::read_to_string(CA_PEM).unwrap()];
        let sent = spawn_send_as(&helper(), INSTALLER, &roots, LISTED, &req);
        let resp = sent.wait().unwrap();
        let got = String::from_utf8_lossy(&resp.body).into_owned();
        assert!(resp.status == 200 && !got.contains(&key));
        let notes = last_notes();
        note!("the image was sent: {}; {notes}", got.contains(&png));
        assert_eq!(oom_kills(), 3, "tesseract was not killed");
        assert!(notes.contains("tesseract"), "{notes}");
        assert_eq!(
            (property("MainPID"), property("NRestarts")),
            (pid, "0".into())
        );
        assert_eq!(base64(b"any"), "YW55");
    }

    /// The proxy itself is killed for want of memory by one body: that body costs at most two
    /// restarts, never goes out unscanned, and other requests are fine.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn oom_kill_of_the_proxy_is_no_loop() {
        container_or_skip!();
        routed();
        // Room for the body, its last resort and gitleaks, not for the engine's scan of it.
        proxy_with("MemoryMax=300M\\nMemorySwapMax=0");
        let (text, key) = large_text(24);
        let mut answered = Vec::new();
        for _ in 0..6 {
            let got = send(INSTALLER, &text, true);
            answered.push(got.is_ok());
            if let Ok(got) = got {
                assert!(!got.contains(&key) && got.contains("[REDACTED:"));
            }
            std::thread::sleep(Duration::from_millis(1500)); // past RestartSec
            wait_ready(READY_TIMEOUT);
            assert!(echo_redacts(INSTALLER), "another request failed");
        }
        let restarts: u32 = property("NRestarts").parse().unwrap();
        note!("answered: {answered:?}, {restarts} restarts");
        assert!(!answered[0], "the limit was not reached");
        assert!((1..=2).contains(&restarts), "{restarts} restarts");
        let failed = answered.iter().filter(|got| !**got).count();
        assert_eq!(
            failed, restarts as usize,
            "a request failed without a crash"
        );
        assert!(answered[5]);
    }

    // ---- the harvest ----

    const HARVESTED: &str = "/etc/ai-dlp/harvested.txt";

    /// The timer's service, with the real runuser: a value in alice's .env is on the list and
    /// redacted, and in no log. Files are read as alice: what only root can read is not on it.
    /// A scan that fails keeps the list.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn harvest_runs_from_its_unit() {
        container_or_skip!();
        upgraded();
        // Passwords no rule finds once they stand alone.
        let value = |n| install::password(now_ms() + n);
        let (hers, roots_own, bobs) = (value(1), value(2), value(3));
        let sent = |value: &str| send(INSTALLER, &format!("word {value} end"), true).unwrap();
        assert!(sent(&hers).contains(&hers), "a rule finds the value");
        root_ok(&format!(
            "set -e; d=/home/alice/source; mkdir -p $d/app $d/root /home/bob/app
             echo \"DB_PASSWORD='{hers}'\" > $d/app/.env
             echo \"DB_PASSWORD='{roots_own}'\" > $d/root/.env
             echo \"DB_PASSWORD='{bobs}'\" > /home/bob/app/.env
             chown -R alice:alice $d; chown root:root $d/root/.env; chmod 600 $d/root/.env
             chown -R bob:bob /home/bob/app; chmod 700 /home/bob; ln -s /home/bob/app $d/bob"
        ));
        root_ok("echo /home/alice/source >> /home/alice/.config/ai-dlp/harvest.conf");

        // The timer itself, due now.
        root_ok(
            "mkdir -p /run/systemd/system/ai-dlp-harvest.timer.d
             printf '[Timer]\\nOnActiveSec=1s\\nAccuracySec=100ms\\n' \\
               > /run/systemd/system/ai-dlp-harvest.timer.d/t.conf
             systemctl daemon-reload; systemctl restart ai-dlp-harvest.timer",
        );
        let list = || std::fs::read_to_string(HARVESTED).unwrap();
        wait_for("the timer's harvest", SOON, || {
            list().contains(&hers).then_some(())
        });
        let mode = root_ok(&format!("stat -c '%a %U:%G' {HARVESTED}"));
        assert_eq!(mode, "640 root:ai-dlp\n");
        assert!(
            !list().contains(&roots_own) && !list().contains(&bobs),
            "read as root"
        );
        let got = sent(&hers);
        assert!(!got.contains(&hers) && got.contains("[REDACTED:known-secret"));
        let journal = root_ok("journalctl --no-pager -o cat");
        for value in [&hers, &roots_own, &bobs] {
            assert!(
                !journal.contains(value.as_str()),
                "a value is in the journal"
            );
        }

        let harvest = || {
            let code = root("systemctl start ai-dlp-harvest.service").code;
            note!(
                "{}",
                root_ok("journalctl -u ai-dlp-harvest -n 6 -o cat --no-pager")
            );
            code
        };
        let before = list();
        let conf = "/home/alice/.config/ai-dlp/harvest.conf";
        let real = "mv /usr/bin/runuser.off /usr/bin/runuser".to_string();
        for (what, breaks, repairs) in [
            (
                "there is no runuser",
                "mv /usr/bin/runuser /usr/bin/runuser.off".to_string(),
                real.clone(),
            ),
            (
                "the scan is killed at its end",
                "mv /usr/bin/runuser /usr/bin/runuser.off
                 printf '#!/bin/sh\\n/usr/bin/runuser.off \"$@\"; kill -9 $$\\n' > /usr/bin/runuser
                 chmod 755 /usr/bin/runuser"
                    .to_string(),
                real,
            ),
            (
                "alice cannot read her list of folders",
                format!("chown root {conf}; chmod 600 {conf}"),
                format!("chown alice {conf}; chmod 644 {conf}"),
            ),
        ] {
            root_ok(&breaks);
            let code = harvest();
            assert_eq!(list(), before, "{what}: the list changed");
            assert_ne!(code, 0, "{what}: reported as done");
            root_ok(&format!(
                "{repairs}; systemctl reset-failed ai-dlp-harvest.service"
            ));
        }
        // A folder that is away for now takes nothing off.
        root_ok("mv /home/alice/source /home/alice/away");
        harvest();
        assert!(
            list().contains(&hers),
            "a folder that is away took its value off"
        );
        root_ok("mv /home/alice/away /home/alice/source");
        assert_eq!(harvest(), 0);
        assert_eq!(list(), before);
    }

    // ---- the bar widget ----

    /// `dlpwatch` of this checkout, as alice's bar runs it.
    fn dlpwatch(args: &[&str]) -> serde_json::Value {
        let args: Vec<String> = args.iter().map(|a| format!("'{a}'")).collect();
        let out = root(&format!(
            "runuser -u {INSTALLER} -- env -i HOME=/home/{INSTALLER} PATH=/usr/bin TZ=UTC \\
               AI_DLP_CHECK_UPDATES=0 /src/omarchy/ai-dlp.widget/dlpwatch {}",
            args.join(" ")
        ));
        assert_eq!((out.code, out.stderr.as_str()), (0, ""), "{args:?}");
        serde_json::from_str(&out.stdout)
            .unwrap_or_else(|e| panic!("{args:?}: {e}: {}", out.stdout))
    }

    /// The program the widget runs for its switch, as alice, with pkexec.
    fn switch(to: &str) -> CmdOut {
        root(&format!(
            "runuser -u {INSTALLER} -- env -i HOME=/home/{INSTALLER} PATH=/usr/bin \\
               /usr/local/bin/ai-dlp {to} < /dev/null"
        ))
    }

    /// The widget as it is, on a machine switched from 0.6.0: all it reads and runs works, and
    /// it never shows a proxy that is down as up.
    #[test]
    #[ignore = "installer: tests/e2e/container/run-arch.sh"]
    fn widget_works() {
        container_or_skip!();
        install::upgradable();
        send(INSTALLER, &format!("from 0.6.0 {}", new_key()), true).unwrap();
        let old = dlpwatch(&["status"]);
        assert_eq!(install_rust(&[]).code, 0);
        // pkexec asks nobody here: alice may.
        root_ok(
            "cat > /etc/polkit-1/rules.d/10-e2e.rules <<'RULE'
polkit.addRule(function(action, subject) {
  if (action.id == 'org.freedesktop.policykit.exec' && subject.user == 'alice') return 'yes';
});
RULE
             chmod 644 /etc/polkit-1/rules.d/10-e2e.rules; systemctl restart polkit",
        );
        // As an app sends it, since the counts and the history leave tests out. The packaged
        // proxy does not trust the fake service, so the answer is an error.
        let key = new_key();
        let _ = send(INSTALLER, &format!("please use {key} now"), false);
        let now = wait_for("the event", SOON, || {
            let now = dlpwatch(&["status"]);
            (now["recent"][0]["test"] == false).then_some(now)
        });
        let fields = |v: &serde_json::Value| -> Vec<String> {
            v.as_object().unwrap().keys().cloned().collect()
        };
        assert_eq!(fields(&now), fields(&old));
        for (field, want) in [
            ("installed", serde_json::json!(true)),
            ("proxy", "active".into()),
            ("firewall", "active".into()),
            ("version", "0.6.0".into()),
            ("caTrusted", true.into()),
            ("reveal", false.into()),
            ("error", "".into()),
        ] {
            assert_eq!(now[field], want, "{field}");
        }
        assert!(now["counts"]["redacted"].as_u64() > old["counts"]["redacted"].as_u64());
        let event = &now["recent"][0];
        assert_eq!(fields(event), fields(&old["recent"][0]));
        assert_eq!(
            (&event["action"], &event["host"]),
            (&"redacted".into(), &LISTED.into())
        );
        assert_eq!(event["rules"]["aws-access-token"], 1);
        assert_ne!(event["port"], 0);
        let id = |event: &serde_json::Value| event["id"].as_str().unwrap().to_string();
        // 0.6.0's stored requests still open.
        let earlier = dlpwatch(&["detail", &id(&old["recent"][0])]);
        assert_eq!(earlier["total"], 1, "{earlier}");

        let detail = dlpwatch(&["detail", &id(event)]);
        assert_eq!(detail["stored"], true, "{detail}");
        let change = &detail["changes"][0];
        assert_eq!(change["rule"], "aws-access-token");
        let around = (&change["before"], &change["after"]);
        assert_eq!(around, (&"please use ".into(), &" now".into()));
        assert_eq!(change["allowable"], true);
        assert!(!detail.to_string().contains(&key));

        let history = dlpwatch(&["history"]);
        assert_eq!(history["days"].as_array().unwrap().len(), 7);
        assert!(
            history["days"][6]["redacted"].as_u64() > Some(0),
            "{history}"
        );
        assert!(history["hosts"].to_string().contains(LISTED));
        assert!(dlpwatch(&["sync-logs"])["copied"].is_number());

        // "Not a secret": the value passes from the next request on.
        let again = || send(INSTALLER, &format!("again {key}"), true).unwrap();
        assert!(!again().contains(&key));
        let marker = change["marker"].as_str().unwrap();
        let allowed = dlpwatch(&["allowfp", &id(event), marker]);
        assert_eq!(allowed["ok"], true, "{allowed}");
        assert_eq!(allowed["message"], "Marked 1 value(s) as not secret.");
        assert!(again().contains(&key));

        for (setting, shown) in [("on", true), ("off", false)] {
            assert_eq!(ai_dlp(None, &["reveal", setting], "").code, 0);
            assert_eq!(dlpwatch(&["status"])["reveal"], shown);
        }
        for (to, state) in [("off", "inactive"), ("on", "active")] {
            let out = switch(to);
            assert_eq!(out.code, 0, "{to}: {}{}", out.stdout, out.stderr);
            assert_eq!(dlpwatch(&["status"])["firewall"], state);
        }
        assert!(echo_redacts(INSTALLER));

        // `watch`, which the bar keeps running: it sees a request, and the proxy stop.
        let mut watch = Command::new("runuser")
            .args([
                "-u",
                INSTALLER,
                "--",
                "env",
                "-i",
                "HOME=/home/alice",
                "PATH=/usr/bin",
            ])
            .args([
                "AI_DLP_CHECK_UPDATES=0",
                "/src/omarchy/ai-dlp.widget/dlpwatch",
                "watch",
            ])
            .stdout(std::fs::File::create("/tmp/watch").unwrap())
            .spawn()
            .unwrap();
        let last = || -> Option<serde_json::Value> {
            let text = std::fs::read_to_string("/tmp/watch").ok()?;
            serde_json::from_str(text.lines().last()?).ok()
        };
        let first = wait_for("watch's first state", SOON, last);
        let _ = send(INSTALLER, &format!("watched {}", new_key()), false);
        wait_for("watch to see the request", SOON, || {
            (last()?["recent"][0]["time"] != first["recent"][0]["time"]).then_some(())
        });
        root_ok("systemctl stop ai-dlp-proxy");
        wait_for("watch to see the proxy stop", SOON, || {
            (last()?["proxy"] == "inactive" && last()?["firewall"] == "active").then_some(())
        });
        // Nor is one that fails at every start `active`.
        root_ok(&format!(
            "mkdir -p {DROP_INS}
             printf '[Service]\\nExecStart=\\nExecStart=/bin/false\\n' > {DROP_INS}/test.conf
             systemctl daemon-reload; systemctl start ai-dlp-proxy; true"
        ));
        let mut seen = std::collections::BTreeMap::new();
        for _ in 0..30 {
            let state = dlpwatch(&["status"])["proxy"].to_string();
            *seen.entry(state).or_insert(0) += 1;
            std::thread::sleep(Duration::from_millis(100));
        }
        note!("the widget's proxy state while it keeps failing: {seen:?}");
        assert!(!seen.contains_key("\"active\""), "{seen:?}");
        root_ok(&format!(
            "rm {DROP_INS}/test.conf; systemctl daemon-reload; systemctl restart ai-dlp-proxy"
        ));
        wait_for("watch to see it back", SOON, || {
            (last()?["proxy"] == "active").then_some(())
        });
        assert!(watch.try_wait().unwrap().is_none(), "watch ended");
        root(&format!("kill {}", watch.id()));
        let _ = watch.wait();
    }
}
