use crate::error::RansomError;
use crate::server::keys::ensure_server_keys;
use std::path::Path;

pub fn run(path: String) -> Result<(), RansomError> {
    let p = Path::new(&path);
    let _keys = ensure_server_keys(p)?;
    println!("Server keys ready at {}", p.display());
    Ok(())
}
