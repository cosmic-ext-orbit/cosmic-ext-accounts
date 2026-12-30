//! Minimal headless example showing how an application configures `Accounts`,
//! lists connected accounts, and starts an OAuth sign-in flow.
//!
//! Run with:
//! `ACCOUNTS_GOOGLE_CALENDAR_CLIENT_ID="..." cargo run --example quickstart --features calendar`

use accounts::{Accounts, Config, Provider, Service};

#[tokio::main]
async fn main() -> accounts::Result<()> {
    let config = Config::new("dev.example.Quickstart")
        .with_client_from_env(Provider::Google, Service::Calendar)
        .with_client_from_env(Provider::Microsoft, Service::Calendar);

    let accounts = Accounts::new(config).await?;
    let connected = accounts.list(Service::Calendar).await;
    println!("Connected calendar accounts: {}", connected.len());

    for account in &connected {
        println!(
            "- {} ({:?}, enabled={})",
            account.email_or_identity(),
            account.provider,
            account.enabled
        );
    }

    // If OAuth client credentials were supplied via environment variables,
    // prepare a loopback authorization request (without opening a browser).
    match accounts
        .begin_auth(Provider::Google, Service::Calendar)
        .await
    {
        Ok(request) => {
            println!("Authorization URL ready: {}", request.url);
            accounts.cancel_auth(&request.state).await;
        }
        Err(err) => {
            println!("Skipping OAuth sign-in demo: {err}");
        }
    }

    #[cfg(feature = "calendar")]
    if let Some(first) = connected.first() {
        let _creds = accounts.calendar_credentials(first.id).await?;
        println!("Fetched calendar credentials for {}", first.id);
    }

    Ok(())
}
