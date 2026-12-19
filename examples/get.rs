//! 抓一個網址，印出狀態、大小與時間：`cargo run --release --example get -- URL [次數]`。

use std::sync::Arc;
use std::time::{Duration, Instant};

use barenet::http::{Client, Options, Request};
use barenet::url::Url;
use barenet::x509::Roots;

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        return Err("用法：get URL [次數]".to_owned());
    }
    let url = Url::parse(&args[1])?;
    let count = match args.get(2) {
        Some(text) => text.parse::<usize>().map_err(|e| e.to_string())?,
        None => 1,
    };
    let started = Instant::now();
    let roots = Roots::system()?;
    println!(
        "{} 張根憑證，{:.1} ms",
        roots.len(),
        started.elapsed().as_secs_f64() * 1000.0
    );
    let client = Client::new(
        Options {
            connect_timeout: Duration::from_secs(5),
            total_timeout: Duration::from_secs(10),
            user_agent: "barenet/0.1".to_owned(),
            max_idle: 1,
            max_redirects: 5,
            keep_cookies: false,
            https_only: false,
        },
        Arc::new(roots),
    );
    for _ in 0..count {
        let started = Instant::now();
        let response = client
            .send(&Request::get(url.clone()))
            .map_err(|e| e.to_string())?;
        println!(
            "{} {} bytes {:.1} ms reused={} sha={}",
            response.status,
            response.body.len(),
            started.elapsed().as_secs_f64() * 1000.0,
            response.reused,
            response.body.iter().fold(0u32, |sum, byte| sum
                .wrapping_mul(31)
                .wrapping_add(*byte as u32)),
        );
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        println!("ERROR {error}");
        std::process::exit(1);
    }
}
