//! The ai-dlp program: every command is in the library ([`aidlp_cli::run`]).

fn main() {
    std::process::exit(aidlp_cli::run(std::env::args_os().skip(1).collect()));
}
