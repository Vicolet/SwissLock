mod cli;
mod commands;
mod crypto;
mod error;
mod fs;
mod password;
mod server;
mod store;


use clap::Parser;
use cli::Cli;

fn main() {
    let cli = Cli::parse();
    if let Err(e) = commands::run(cli) {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}
