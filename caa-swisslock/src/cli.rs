use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "caa-swisslock")]
#[command(about = "CAA Mini-project swisslock (educational)", long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Encrypt all files in a directory
    Encrypt {
        /// Target directory
        #[arg(short, long)]
        dir: String,
    },

    /// Simulate payment and recover global password
    Pay {
        /// Target directory
        #[arg(short, long)]
        dir: String,
    },

    /// Unlock a single file
    UnlockOne {
        /// Target directory
        #[arg(short, long)]
        dir: String,

        /// File name to unlock
        #[arg(short, long)]
        file: String,
    },

    /// Unlock (decrypt) all encrypted files in a directory
    UnlockAll {
    /// Target directory
    #[arg(short, long)]
    dir: String,
    },

    /// Change the global password
    ChangePassword {
        /// Target directory
        #[arg(short, long)]
        dir: String,
    },

    /// Interactive shell mode
    Shell {
        /// Target directory
        #[arg(short, long)]
        dir: String,
    },

    /// Generate/load PQ server keys (ML-KEM-1024 + ML-DSA-87) and store them in a JSON file
    ServerInit {
        /// Path where to store the server keys JSON
        #[arg(long, default_value = "server_keys.json")]
        path: String,
    },

    CryptoSelftest,
}
