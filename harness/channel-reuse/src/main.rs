fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    println!("{}", channel_reuse::bench::run(&args)?);
    Ok(())
}
