use nostr_did_resolver::Resolve;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let resolver = Resolve::builder()
        .with_relay("wss://relay.damus.io")
        .with_relay("wss://nos.lol")
        .with_relay("wss://purplepag.es")
        .with_cache_ttl(300)
        .with_relay_timeout(15)
        .build()
        .unwrap();

    let did = "did:nostr:124c0fa99407182ece5a24fad9b7f6674902fc422843d3128d38a0afbee0fdd2";

    println!("Resolving: {did}\n");
    let result = resolver.resolve(did).await;
    println!("{}", serde_json::to_string_pretty(&result).unwrap());

    println!("\nCache stats: {:?}", resolver.cache_stats());

    // Offline resolution
    println!("\n--- Offline resolution ---");
    let offline = resolver.resolve_offline(did);
    println!("{}", serde_json::to_string_pretty(&offline).unwrap());
}
