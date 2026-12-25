//! `ai-dlp domains` (0.6.0: linux/ai-dlp runs `aidlp_tool.py domains
//! /etc/ai-dlp/domains.txt /etc/ai-dlp/ca.pem`, aidlp_tool.py `cmd_domains`): the inspected
//! domains, the relayed ones, and the ones the CA does not cover, as the proxy decides
//! them (`DomainList`), from the files the proxy reads (`AI_DLP_DOMAINS`, `AI_DLP_CA`;
//! README "Differences from 0.6.0"). The invalid entries the proxy logs are not printed: 0.6.0 turns its
//! log down to errors for this command.

use crate::out::Out;
use crate::paths::UserPaths;
use proxy::domains::Lists;

/// Prints the lists for `paths.domains` and `paths.ca`; exit 0, or 1 when domains.txt
/// exists and cannot be read (0.6.0: a traceback).
pub fn run(paths: &UserPaths) -> i32 {
    let lists = match read(paths) {
        Ok(lists) => lists,
        Err(e) => {
            // 0.6.0: a traceback, exit 1.
            eprintln!(
                "ai-dlp: cannot read the domain list: {}",
                crate::py::os_error(&e, &paths.domains)
            );
            return 1;
        }
    };
    let mut out = Out::stdout();
    for name in &lists.inspect {
        out.line(format!("  inspected      {name}"));
    }
    for name in &lists.relay {
        out.line(format!(
            "  relayed        {name}  (decrypted, not inspected or logged)"
        ));
    }
    for name in &lists.uncovered {
        out.line(format!(
            "  NOT inspected  {name}  (the CA does not cover it: run the installer again)"
        ));
    }
    out.exit_code(0)
}

/// 0.6.0's `DomainList(domains, ca).current()`: DEFAULT_DOMAINS when domains.txt does not
/// exist (its `stat` fails), else the file read as UTF-8 with errors replaced; restricted
/// by the CA's name constraint, and not restricted when the CA cannot be read
/// (`ca_permitted_names` gives None for any error).
pub fn read(paths: &UserPaths) -> std::io::Result<Lists> {
    let listed = match std::fs::metadata(&paths.domains) {
        Err(_) => Lists::defaults(),
        Ok(_) => {
            let bytes = std::fs::read(&paths.domains)?;
            Lists::parse(&String::from_utf8_lossy(&bytes), |_, _| {})
        }
    };
    let permitted = proxy::ca::permitted_names_of(&paths.ca).unwrap_or(None);
    Ok(listed.restricted(permitted.as_deref()))
}
