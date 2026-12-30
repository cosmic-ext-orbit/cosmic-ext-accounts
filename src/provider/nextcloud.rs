//! Nextcloud: OpenID Connect sign-in against a self-hosted instance, with
//! CalDAV and CardDAV served from its `/remote.php/dav/` root.

use std::time::Duration;

use serde_json::Value;
use url::Url;

use super::{DEFAULT_REDIRECT_URI, OAuthEndpoints, ProviderSpec};
use crate::{
    error::{Error, Result},
    model::{Endpoint, NextcloudSettings, Provider},
    oauth::AuthOptions,
};

pub(super) const SPEC: ProviderSpec = ProviderSpec {
    provider: Provider::Nextcloud,
    name: "Nextcloud",
    env: "NEXTCLOUD",
    oauth: None,
    default_redirect_uri: DEFAULT_REDIRECT_URI,
};

pub(super) const BASE_SCOPES: &[&str] = &["offline_access", "openid", "email", "profile"];

impl NextcloudSettings {
    /// The WebDAV root serving CalDAV and CardDAV for the signed-in user.
    pub fn dav_url(&self) -> String {
        format!("{}/remote.php/dav/", self.server_url.trim_end_matches('/'))
    }
}

impl From<&NextcloudSettings> for OAuthEndpoints {
    fn from(settings: &NextcloudSettings) -> Self {
        Self {
            auth_url: settings.authorization_url.clone(),
            token_url: settings.token_url.clone(),
            userinfo_url: settings.userinfo_url.clone(),
            display_name_field: "name".into(),
            email_field: "email".into(),
            username_field: Some("preferred_username".into()),
            extra_params: Vec::new(),
        }
    }
}

pub(super) async fn resolve(options: &AuthOptions) -> Result<(OAuthEndpoints, Endpoint)> {
    let server_url = options
        .server_url
        .as_deref()
        .ok_or_else(|| Error::InvalidEndpoint("a server URL is required".into()))?;
    let settings = discover(server_url).await?;
    Ok((
        OAuthEndpoints::from(&settings),
        Endpoint::Nextcloud(settings),
    ))
}

pub(super) fn same_server(left: &Endpoint, right: &Endpoint) -> bool {
    match (left, right) {
        (Endpoint::Nextcloud(left), Endpoint::Nextcloud(right)) => {
            left.server_url == right.server_url
        }
        _ => true,
    }
}

/// Finds the OpenID Connect endpoints of a Nextcloud instance by reading its
/// discovery document. The server must be reachable over HTTPS.
async fn discover(server_url: &str) -> Result<NextcloudSettings> {
    let mut base = Url::parse(server_url.trim())
        .map_err(|_| Error::InvalidEndpoint("server URL is not a valid URL".into()))?;
    if base.scheme() != "https"
        || base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err(Error::InvalidEndpoint(
            "server URL must be an https address".into(),
        ));
    }
    let path = base.path().trim_end_matches('/').to_owned();
    base.set_path(&path);
    let server = base.as_str().trim_end_matches('/').to_owned();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|error| Error::Network(error.to_string()))?;
    let candidates = [
        format!("{server}/index.php/apps/oidc/openid-configuration"),
        format!("{server}/.well-known/openid-configuration"),
    ];
    let mut last_error = None;
    for candidate in candidates {
        let response = match client.get(&candidate).send().await {
            Ok(response) if response.status().is_success() => response,
            Ok(response) => {
                last_error = Some(Error::ProviderResponse(format!(
                    "{candidate} returned {}",
                    response.status()
                )));
                continue;
            }
            Err(error) => {
                last_error = Some(Error::Network(error.to_string()));
                continue;
            }
        };
        let document = response
            .json::<Value>()
            .await
            .map_err(|error| Error::ProviderResponse(error.to_string()))?;
        let endpoint = |name: &str| {
            document
                .get(name)
                .and_then(Value::as_str)
                .filter(|value| value.starts_with("https://"))
                .map(str::to_owned)
                .ok_or_else(|| {
                    Error::ProviderResponse(format!("discovery document has no valid {name}"))
                })
        };
        return Ok(NextcloudSettings {
            server_url: server,
            authorization_url: endpoint("authorization_endpoint")?,
            token_url: endpoint("token_endpoint")?,
            userinfo_url: endpoint("userinfo_endpoint")?,
        });
    }
    Err(last_error.unwrap_or_else(|| Error::ProviderResponse("discovery failed".into())))
}

#[cfg(feature = "libcosmic")]
pub(super) fn icon() -> cosmic::widget::icon::Handle {
    cosmic::widget::icon::from_svg_bytes(include_bytes!("../../assets/nextcloud.svg").as_slice())
}

#[cfg(feature = "libcosmic")]
pub(super) fn form<'a, M: Clone + 'static>(
    column: crate::ui::FormColumn<'a, M>,
    state: &crate::ui::FormState<'a>,
    labels: &crate::ui::Labels<'a>,
    on_change: &'a dyn Fn(crate::ui::FormField, String) -> M,
) -> crate::ui::FormColumn<'a, M> {
    column.push(crate::ui::input_row(
        labels.url.clone(),
        "https://cloud.example.com",
        state.url,
        crate::ui::FormField::Url,
        on_change,
    ))
}
