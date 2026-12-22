//! Measures the operations an app waits for.
//!
//! `cargo run --release --example bench`

use std::time::{Duration, Instant};

use vaultkit_core::{KdfParams, Key, Vault};

const ROUNDS: usize = 200;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let folder = std::env::temp_dir().join(format!("vaultkit-bench-{}", std::process::id()));
    std::fs::create_dir_all(&folder)?;
    let result = run(&folder);
    std::fs::remove_dir_all(&folder)?;
    result
}

fn run(folder: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let key = Key::Passphrase(b"benchmark");
    let mut vault = Vault::create(folder.join("bench"), key, KdfParams::default())?;
    println!("typical / slowest of 20 in milliseconds");
    println!("{ROUNDS} rounds; the vault also holds 100 values of 1 KB");
    for i in 0..100 {
        vault.put(&format!("other {i}"), &[7; 1024])?;
    }
    for size in [100, 1024, 100 * 1024] {
        let value = vec![7; size];
        report(&format!("put {size} B"), ROUNDS, || {
            vault.put("value", &value)
        })?;
        report(&format!("get {size} B"), ROUNDS, || {
            vault.get("value").map(drop)
        })?;
    }
    report("unlock with passphrase", 10, || vault.unlock(key))?;
    Ok(())
}

fn report(
    name: &str,
    rounds: usize,
    mut work: impl FnMut() -> vaultkit_core::Result<()>,
) -> vaultkit_core::Result<()> {
    let mut times = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        work()?;
        times.push(start.elapsed());
    }
    times.sort();
    let ms = |time: Duration| time.as_secs_f64() * 1000.0;
    println!(
        "{name:24} {:8.3} / {:8.3}",
        ms(times[rounds / 2]),
        ms(times[rounds * 19 / 20])
    );
    Ok(())
}
