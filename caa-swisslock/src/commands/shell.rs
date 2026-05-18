use crate::error::RansomError;
use std::io::{self, Write};
use std::path::Path;

fn print_help() {
    println!(
        "\nCommands:
  status
  encrypt
  unlock-one <file.enc>
  unlock-all
  change-password
  help
  exit\n"
    );
}

fn status(dir: &Path) -> Result<(), RansomError> {
    let mut locked = Vec::new();
    let mut unlocked = Vec::new();
    let mut plain = Vec::new();

    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let name = p.file_name().unwrap().to_string_lossy().to_string();

        if name == ".caa_state" || name == ".server_password" {
            continue;
        }
        if name.ends_with(".enc") {
            locked.push(name);
        } else if name.ends_with(".dec") {
            unlocked.push(name);
        } else {
            plain.push(name);
        }
    }

    locked.sort();
    unlocked.sort();
    plain.sort();

    println!("\n== STATUS: {} ==", dir.display());

    println!("Locked (.enc): {}", locked.len());
    for f in &locked {
        println!("  - {f}");
    }

    println!("Decrypted (.dec): {}", unlocked.len());
    for f in &unlocked {
        println!("  - {f}");
    }

    println!("Plain (original): {}", plain.len());
    for f in &plain {
        println!("  - {f}");
    }

    println!();
    Ok(())
}

pub fn run(dir: String) -> Result<(), RansomError> {
    let dir_path = Path::new(&dir);

    println!("Interactive mode (dir: {})", dir_path.display());
    print_help();
    status(dir_path)?;

    loop {
        print!("caa> ");
        io::stdout().flush()?;

        let mut line = String::new();
        if io::stdin().read_line(&mut line)? == 0 {
            // EOF (Ctrl-D)
            println!();
            break;
        }

        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        let cmd = parts[0];

        match cmd {
            "help" => print_help(),

            "exit" | "quit" => break,

            "status" => {
                status(dir_path)?;
            }

            "encrypt" => {
                // appelle ta commande existante
                crate::commands::encrypt::run(dir.clone())?;
                status(dir_path)?;
            }

            "unlock-all" => {
                crate::commands::unlock_all::run(dir.clone())?;
                status(dir_path)?;
            }

            "unlock-one" => {
                if parts.len() != 2 {
                    println!("Usage: unlock-one <file.enc>");
                    continue;
                }
                let file = parts[1].to_string();
                crate::commands::unlock_one::run(dir.clone(), file)?;
                status(dir_path)?;
            }

            "change-password" => {
                crate::commands::change_password::run(dir.clone())?;
                println!("(Tip) If you use server simulation, check .server_password.");
            }

            _ => {
                println!("Unknown command: {cmd}");
                print_help();
            }
        }
    }

    println!("Bye.");
    Ok(())
}
