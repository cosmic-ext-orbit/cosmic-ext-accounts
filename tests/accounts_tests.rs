use accounts::{
    Account, ClientConfig, Config, Credential, Endpoint, Error, Provider, Resource, SecretString,
    Service,
    model::{STORE_VERSION, StoredData},
    provider,
    store::SecretStore,
};
use chrono::Utc;
use tempfile::tempdir;
use uuid::Uuid;

fn sample_client(id: &str) -> ClientConfig {
    ClientConfig {
        client_id: id.into(),
        client_secret: Some(SecretString::new("test-secret")),
        redirect_uri: None,
    }
}

#[test]
fn store_roundtrip_encrypts_and_restores_accounts() {
    let dir = tempdir().expect("tempdir");
    let mut config = Config::new("dev.example.Test");
    config.data_dir = Some(dir.path().to_path_buf());

    let master = [7u8; 32];
    let store = SecretStore::open_with_key(&config, &master).expect("open store");

    let empty = store.load().expect("load empty");
    assert_eq!(empty.version, STORE_VERSION);
    assert!(empty.accounts.is_empty());

    let account_id = Uuid::new_v4();
    let payload = StoredData {
        version: STORE_VERSION,
        accounts: vec![Account {
            id: account_id,
            provider: Provider::Google,
            service: Service::Calendar,
            display_name: "Test User".into(),
            username: "test@example.com".into(),
            email: Some("test@example.com".into()),
            enabled: true,
            created_at: Utc::now(),
            generation: 1,
            endpoint: Endpoint::None,
        }],
        credentials: vec![Credential {
            account_id,
            resource: Resource::Primary,
            access_token: "access-token-123".into(),
            refresh_token: Some(SecretString::new("refresh-token-456")),
            expires_at: None,
            scope: vec!["openid".into()],
            token_type: "Bearer".into(),
            secret: None,
            generation: 1,
        }],
    };

    store.save(&payload).expect("save payload");

    let reloaded = store.load().expect("reload payload");
    assert_eq!(reloaded.accounts.len(), 1);
    assert_eq!(reloaded.accounts[0].id, account_id);
    assert_eq!(reloaded.credentials[0].access_token, "access-token-123");
}

#[test]
fn store_rejects_wrong_key_truncated_and_bad_version() {
    let dir = tempdir().expect("tempdir");
    let mut config = Config::new("dev.example.Test");
    config.data_dir = Some(dir.path().to_path_buf());

    let store = SecretStore::open_with_key(&config, &[1u8; 32]).expect("open store");
    store
        .save(&StoredData {
            version: STORE_VERSION,
            ..StoredData::default()
        })
        .expect("save valid");

    let wrong_key_store = SecretStore::open_with_key(&config, &[2u8; 32]).expect("open wrong key");
    assert!(matches!(
        wrong_key_store.load(),
        Err(Error::StorageCorrupt(_))
    ));

    let bad_version = StoredData {
        version: STORE_VERSION + 99,
        ..StoredData::default()
    };
    store.save(&bad_version).expect("save bad version");
    assert!(matches!(store.load(), Err(Error::StorageCorrupt(_))));

    std::fs::write(dir.path().join("accounts.enc"), b"short").expect("write truncated");
    assert!(matches!(store.load(), Err(Error::StorageCorrupt(_))));
}

#[test]
fn config_resolves_resource_override_and_validates_loopback() {
    let config = Config::new("dev.example.Mail")
        .with_client(
            Provider::Microsoft,
            Service::Mail,
            sample_client("graph-client"),
        )
        .with_resource_client(
            Provider::Microsoft,
            Service::Mail,
            Resource::Exchange,
            sample_client("exchange-client"),
        );

    let (graph, redirect) = config
        .client(Provider::Microsoft, Service::Mail, Resource::Graph)
        .expect("graph client");
    assert_eq!(graph.client_id, "graph-client");
    assert_eq!(redirect, "http://127.0.0.1/callback");

    let (exchange, _) = config
        .client(Provider::Microsoft, Service::Mail, Resource::Exchange)
        .expect("exchange client");
    assert_eq!(exchange.client_id, "exchange-client");

    let invalid_host = Config::new("dev.example.App").with_client(
        Provider::Google,
        Service::Calendar,
        ClientConfig {
            client_id: "id".into(),
            client_secret: None,
            redirect_uri: Some("http://localhost:8080/callback".into()),
        },
    );
    assert!(matches!(
        invalid_host.client(Provider::Google, Service::Calendar, Resource::Primary),
        Err(Error::InvalidClientConfig(_))
    ));

    let invalid_scheme = Config::new("dev.example.App").with_client(
        Provider::Google,
        Service::Calendar,
        ClientConfig {
            client_id: "id".into(),
            client_secret: None,
            redirect_uri: Some("https://127.0.0.1/callback".into()),
        },
    );
    assert!(matches!(
        invalid_scheme.client(Provider::Google, Service::Calendar, Resource::Primary),
        Err(Error::InvalidClientConfig(_))
    ));
}

#[test]
fn microsoft_mail_keeps_graph_and_exchange_scopes_isolated() {
    let resources = provider::resources_for(Provider::Microsoft, Service::Mail);
    assert_eq!(resources, vec![Resource::Graph, Resource::Exchange]);

    let graph_scopes =
        provider::resource_scopes(Provider::Microsoft, Service::Mail, Resource::Graph);
    assert!(
        graph_scopes
            .iter()
            .any(|s| s == "https://graph.microsoft.com/Mail.ReadWrite")
    );
    assert!(
        !graph_scopes
            .iter()
            .any(|s| s.contains("outlook.office.com"))
    );

    let exchange_scopes =
        provider::resource_scopes(Provider::Microsoft, Service::Mail, Resource::Exchange);
    assert!(
        exchange_scopes
            .iter()
            .any(|s| s == "https://outlook.office.com/IMAP.AccessAsUser.All")
    );
    assert!(
        !exchange_scopes
            .iter()
            .any(|s| s.contains("graph.microsoft.com"))
    );
}

#[test]
fn secrets_are_redacted_in_debug_output() {
    let secret = SecretString::new("top-secret-password");
    let debug = format!("{secret:?}");
    assert!(!debug.contains("top-secret-password"));
    assert!(debug.contains("redacted"));

    let cred = Credential {
        account_id: Uuid::new_v4(),
        resource: Resource::Primary,
        access_token: "secret-access-token".into(),
        refresh_token: Some(SecretString::new("secret-refresh-token")),
        expires_at: None,
        scope: vec![],
        token_type: "Bearer".into(),
        secret: Some(b"raw-secret-bytes".to_vec()),
        generation: 1,
    };
    let cred_debug = format!("{cred:?}");
    assert!(!cred_debug.contains("secret-access-token"));
    assert!(!cred_debug.contains("secret-refresh-token"));
    assert!(!cred_debug.contains("raw-secret-bytes"));
}

#[cfg(feature = "calendar")]
#[test]
fn calendar_feature_exposes_expected_providers() {
    let providers = provider::providers_for(Service::Calendar);
    assert_eq!(
        providers,
        vec![
            Provider::Google,
            Provider::Microsoft,
            Provider::CustomCalDav
        ]
    );
    assert!(provider::ensure_supported(Provider::Google, Service::Calendar).is_ok());
    assert!(matches!(
        provider::ensure_supported(Provider::CustomLdap, Service::Calendar),
        Err(Error::UnsupportedProvider(
            Provider::CustomLdap,
            Service::Calendar
        ))
    ));
}
