use std::env;
use std::io::Write;

use sluice_sim::{FaultScenario, OriginScenarioConfig, SimConfig, Simulator};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = env::args().collect();
    let mut cfg = SimConfig::default();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--proxies" => {
                i += 1;
                cfg.proxy_count = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(10);
            }
            "--origins" => {
                i += 1;
                cfg.origin_count = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(20);
            }
            "--hot-origins" => {
                i += 1;
                cfg.hot_origin_count = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(2);
            }
            "--min-connect-ms" => {
                i += 1;
                cfg.min_connect_ms = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(40);
            }
            "--max-connect-ms" => {
                i += 1;
                cfg.max_connect_ms = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(100);
            }
            "--base-ttfb-ms" => {
                i += 1;
                cfg.origin_config.base_ttfb_ms =
                    args.get(i).and_then(|s| s.parse().ok()).unwrap_or(15);
            }
            "--tarpit-ms" => {
                i += 1;
                cfg.origin_config.tarpit_ttfb_ms =
                    args.get(i).and_then(|s| s.parse().ok()).unwrap_or(1200);
            }
            "--scenario" => {
                i += 1;
                cfg.origin_config.scenario = match args.get(i).map(String::as_str) {
                    Some("storm429") => FaultScenario::Storm429,
                    Some("tarpit") => FaultScenario::Tarpit,
                    Some("thrash") => FaultScenario::Thrash,
                    _ => FaultScenario::Clean,
                };
            }
            "--seed" => {
                i += 1;
                cfg.seed = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(42);
            }
            _ => {}
        }
        i += 1;
    }

    let _ = OriginScenarioConfig::default();
    let sim = Simulator::start(cfg).await?;
    let manifest = sim.manifest();
    println!("{}", serde_json::to_string(&manifest)?);
    std::io::stdout().flush()?;

    tokio::signal::ctrl_c().await?;
    Ok(())
}
