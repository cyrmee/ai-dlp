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
#[allow(dead_code)] // phase 5 Task 4's tests are the first to use it
fn install_rust(args: &[&str]) -> CmdOut {
    root(&format!(
        "cd /home/{INSTALLER}/ai-dlp && SUDO_USER={INSTALLER} ./linux/install.sh --binary /e2e/ai-dlp {}",
        args.join(" ")
    ))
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
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let key = Gen::new(nanos.as_nanos() as u64).aws_key();
    let body = serde_json::json!({"messages": [{"role": "user", "content": format!("key {key}")}]});
    let req = Req::post_json(LISTED, "/v1/messages", body.to_string().into_bytes())
        .with_header("x-ai-dlp-echo", "1");
    let roots = [std::fs::read_to_string(CA_PEM).expect("the ai-dlp CA")];
    match spawn_send_as(&helper(), user, &roots, LISTED, &req).wait() {
        Ok(resp) => {
            let text = String::from_utf8_lossy(&resp.body);
            resp.status == 200 && text.contains("key [REDACTED:") && !text.contains(&key)
        }
        Err(e) => {
            eprintln!("echo as {user}: {e}");
            false
        }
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
