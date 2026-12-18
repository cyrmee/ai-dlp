//! The full tier's helper, run inside the container (tests/e2e/container/run.sh):
//!
//! - `e2e-helper make-ca DIR`: makes the fake AI service's CA (DIR/upstream-ca.pem and
//!   DIR/upstream-ca.key), which run.sh then has the system and mitmproxy trust.
//! - `e2e-helper send`: sends one request, described as JSON on stdin, straight to its
//!   destination (the firewall redirects it to the proxy), and prints the answer as JSON.
//!   The tests run it as alice or bob (`runuser`), so the connection is that account's.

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
        _ => {
            eprintln!("usage: e2e-helper make-ca DIR | e2e-helper send < job.json");
            std::process::exit(2);
        }
    }
}
