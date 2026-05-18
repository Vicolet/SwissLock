use crate::error::RansomError;

pub fn run(dir: String) -> Result<(), RansomError> {
    println!("Processing payment for directory: {dir}");
    println!("TODO: payment logic");
    Ok(())
}
