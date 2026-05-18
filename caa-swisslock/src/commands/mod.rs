use crate::cli::Cli;
use crate::error::RansomError;

pub mod encrypt;
pub mod pay;
pub mod unlock_one;
pub mod unlock_all;
pub mod change_password;
pub mod shell;
pub mod server_init;
pub mod crypto_selftest;


pub fn run(cli: Cli) -> Result<(), RansomError> {
    match cli.command {
        crate::cli::Command::Encrypt { dir } => encrypt::run(dir),
        crate::cli::Command::Pay { dir } => pay::run(dir),
        crate::cli::Command::UnlockOne { dir, file } => unlock_one::run(dir, file),
        crate::cli::Command::ChangePassword { dir } => change_password::run(dir),
        crate::cli::Command::UnlockAll { dir } => unlock_all::run(dir),
        crate::cli::Command::Shell { dir } => shell::run(dir),
        crate::cli::Command::ServerInit { path } => server_init::run(path),
        crate::cli::Command::CryptoSelftest => crypto_selftest::run(),

    }
}
