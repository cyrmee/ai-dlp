//! The full tier's helper, run inside the containers (tests/e2e/container/run-arch.sh and
//! run-arch.sh):
//!
//! - `e2e-helper make-ca DIR`: makes the fake AI service's CA (DIR/upstream-ca.pem and
//!   DIR/upstream-ca.key), which run.sh then has the system and mitmproxy trust.
//! - `e2e-helper send`: sends one request, described as JSON on stdin, straight to its
//!   destination (the firewall redirects it to the proxy), and prints the answer as JSON.
//!   The tests run it as alice or bob (`runuser`), so the connection is that account's.
//! - `e2e-helper serve`: the fake AI service, until killed: run-arch.sh's
//!   `e2e-upstream.service`. Each body it receives is a line of /run/e2e-upstream.log.
//! - `e2e-helper probe tcp|udp ADDRESS`: opens a connection, or sends a datagram, and prints
//!   `ok` (udp: something came back), `refused`, `reset` or `timeout`.
//! - `e2e-helper tun-pair NAME PID`: a link to another network namespace (src/tun.rs).
//! - `e2e-helper traffic FILE` and `e2e-helper soak SECONDS PNG...`: src/load.rs.
//! - `e2e-helper install-060`: installs the real 0.6.0 in run-arch.sh's container.

use std::io::Read;
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["make-ca", dir] => aidlp_e2e::system::make_upstream_ca(Path::new(dir)),
        ["send"] => {
            let mut job = String::new();
            std::io::stdin()
                .read_to_string(&mut job)
                .expect("read the job from stdin");
            println!("{}", aidlp_e2e::system::run_job(&job));
        }
        ["serve"] => aidlp_e2e::system::serve(),
        ["probe", protocol, address] => {
            println!("{}", aidlp_e2e::system::run_probe(protocol, address));
        }
        ["traffic", file] => aidlp_e2e::load::traffic(file),
        ["soak", seconds, images @ ..] => aidlp_e2e::load::soak(seconds, images),
        ["tun-pair", name, pid] => {
            if let Err(e) = aidlp_e2e::tun::run_pair(name, pid) {
                eprintln!("tun-pair: {e}");
                std::process::exit(1);
            }
        }
        ["install-060"] => print!("{}", aidlp_e2e::system::install_060()),
        _ => {
            eprintln!(
                "usage: e2e-helper make-ca DIR | send < job.json | serve | install-060 | \
                 probe tcp|udp ADDRESS | tun-pair NAME PID | \
                 traffic FILE | soak SECONDS PNG..."
            );
            std::process::exit(2);
        }
    }
}
