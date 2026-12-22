//! `ai-dlp make-ca DOMAINS STATE OUT|-` and `ai-dlp make-ca --verify CERT DOMAINS`:
//! 0.6.0's core/make_ca.py. An internal command, not in the usage text: `ai-dlp admin
//! renew-ca` runs it as the proxy's user, so its paths are its arguments.

use crate::ca;
use crate::out::Out;
use std::ffi::OsString;
use std::fs::File;
use std::path::Path;

/// Printed on stderr (exit 2) for any other arguments.
const USAGE: &str = "\
usage: ai-dlp make-ca DOMAINS_FILE STATE_DIR CA_OUT      (CA_OUT \"-\" prints the certificate)
       ai-dlp make-ca --verify CERT_FILE DOMAINS_FILE    (exit 1 unless CERT_FILE is a proper ai-dlp CA)";

pub fn run(args: &[OsString]) -> i32 {
    let done = match args {
        [flag, cert, domains] if flag == "--verify" => verify(Path::new(cert), Path::new(domains)),
        [domains, state, out] => make(Path::new(domains), Path::new(state), Path::new(out)),
        _ => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    done.unwrap_or_else(|line| {
        eprintln!("{line}");
        1
    })
}

fn make(domains: &Path, state: &Path, out: &Path) -> Result<i32, String> {
    let to_stdout = out == Path::new("-");
    let ca = ca::ensure(domains, state, (!to_stdout).then_some(out))?;
    let mut stdout = Out::stdout();
    stdout.line(format!("domains: {}", ca.domains.join(" ")));
    stdout.line(if ca.created { "ca: new" } else { "ca: kept" });
    if to_stdout {
        stdout.write(&ca.cert_pem);
    }
    Ok(stdout.exit_code(0))
}

fn verify(cert: &Path, domains: &Path) -> Result<i32, String> {
    let domains = ca::listed_domains(domains)?;
    let pem = File::open(cert)
        .and_then(|f| crate::admin::read_bounded(f, crate::admin::INPUT_LIMIT))
        .map_err(|e| {
            let why = crate::admin::error_text(&e, cert);
            format!("ai-dlp: cannot read the certificate: {why}")
        })?;
    let problems = ca::verify(&pem, &domains);
    for problem in &problems {
        eprintln!("ai-dlp CA check failed: {problem}");
    }
    Ok(i32::from(!problems.is_empty()))
}
