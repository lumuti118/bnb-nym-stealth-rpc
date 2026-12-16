// Alternative embedding path (not compiled in this repo): use the official
// Rust SDK's SOCKS5 module in-process instead of the standalone binary.
// Source pattern: https://nym.com/docs/developers/rust/socks5
// The agent in this repo is language-agnostic: it only needs the local
// socks5h:// URL, whichever way the client is started.
//
// Cargo.toml: nym-sdk = { version = "...", features = ["socks5"] }
//             tokio = { version = "1", features = ["full"] }

use nym_sdk::mixnet::{NetworkRequesterSelector, Socks5MixnetClient};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Auto-discover a Network Requester (Exit Gateway), weighted by
    // performance; or pin one: NetworkRequesterSelector::exact("addr...")?
    // or constrain exit jurisdiction: ::in_countries(["CH", "DE"])?
    let client = Socks5MixnetClient::connect_with(NetworkRequesterSelector::any(), None).await?;

    // socks5_url() is socks5h:// — hostname is resolved at the exit,
    // so there is no local DNS leak of the RPC hostname.
    println!("export NYM_SOCKS5={}", client.socks5_url());
    println!("export NYM_CLIENT_ATTESTED=1");
    println!("then run: node src/agent.mjs --mode nym --leak-check");

    // Keep the client alive while the agent runs; disconnect on shutdown.
    tokio::signal::ctrl_c().await?;
    client.disconnect().await;
    Ok(())
}
