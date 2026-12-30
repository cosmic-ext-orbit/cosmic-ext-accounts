//! Provider metadata and dispatch.
//!
//! Each provider owns its endpoints, scopes, account construction and form in
//! its own module; this module only selects between them. Client IDs and
//! secrets are intentionally *not* stored here. Applications supply their own
//! registrations through [`crate::config::ClientConfig`], keyed by provider
//! and service.

mod caldav;
mod carddav;
mod google;
mod imap_smtp;
mod ldap;
mod microsoft;
mod nextcloud;

use crate::{
    error::{Error, Result},
    model::{Account, Endpoint, Provider, Resource, Service},
    oauth::AuthOptions,
};

#[derive(Clone, Copy)]
pub struct OAuthSpec {
    pub auth_url: &'static str,
    pub token_url: &'static str,
    pub userinfo_url: &'static str,
    pub display_name_field: &'static str,
    pub email_field: &'static str,
    pub username_field: Option<&'static str>,
    pub extra_params: &'static [(&'static str, &'static str)],
}

/// OAuth endpoints and profile fields resolved for one sign-in. Providers
/// with fixed endpoints derive them from [`OAuthSpec`]; self-hosted providers
/// such as Nextcloud supply them per instance.
#[derive(Clone, Debug)]
pub struct OAuthEndpoints {
    pub auth_url: String,
    pub token_url: String,
    pub userinfo_url: String,
    pub display_name_field: String,
    pub email_field: String,
    pub username_field: Option<String>,
    pub extra_params: Vec<(String, String)>,
}

impl From<&OAuthSpec> for OAuthEndpoints {
    fn from(spec: &OAuthSpec) -> Self {
        Self {
            auth_url: spec.auth_url.to_owned(),
            token_url: spec.token_url.to_owned(),
            userinfo_url: spec.userinfo_url.to_owned(),
            display_name_field: spec.display_name_field.to_owned(),
            email_field: spec.email_field.to_owned(),
            username_field: spec.username_field.map(str::to_owned),
            extra_params: spec
                .extra_params
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
        }
    }
}

#[derive(Clone, Copy)]
pub struct ProviderSpec {
    pub provider: Provider,
    pub name: &'static str,
    /// Segment used in `ACCOUNTS_<ENV>_<SERVICE>_*` variables.
    pub env: &'static str,
    pub oauth: Option<OAuthSpec>,
    pub default_redirect_uri: &'static str,
}

pub(crate) const DEFAULT_REDIRECT_URI: &str = "http://127.0.0.1/callback";

pub fn spec(provider: Provider) -> Option<&'static ProviderSpec> {
    Some(match provider {
        Provider::Google => &google::SPEC,
        Provider::Microsoft => &microsoft::SPEC,
        Provider::Nextcloud => &nextcloud::SPEC,
        Provider::CustomCalDav => &caldav::SPEC,
        Provider::CustomImapSmtp => &imap_smtp::SPEC,
        Provider::CustomCardDav => &carddav::SPEC,
        Provider::CustomLdap => &ldap::SPEC,
    })
}

pub fn label(provider: Provider) -> &'static str {
    spec(provider).map_or("", |spec| spec.name)
}

/// Providers offered for a service in this build.
pub fn providers_for(service: Service) -> Vec<Provider> {
    match service {
        Service::Calendar => {
            #[cfg(feature = "calendar")]
            {
                vec![
                    Provider::Google,
                    Provider::Microsoft,
                    Provider::Nextcloud,
                    Provider::CustomCalDav,
                ]
            }
            #[cfg(not(feature = "calendar"))]
            {
                let _ = service;
                Vec::new()
            }
        }
        Service::Mail => {
            #[cfg(feature = "mail")]
            {
                vec![
                    Provider::Google,
                    Provider::Microsoft,
                    Provider::CustomImapSmtp,
                ]
            }
            #[cfg(not(feature = "mail"))]
            {
                let _ = service;
                Vec::new()
            }
        }
        Service::Contacts => {
            #[cfg(feature = "contacts")]
            {
                vec![
                    Provider::Google,
                    Provider::Microsoft,
                    Provider::Nextcloud,
                    Provider::CustomCardDav,
                    Provider::CustomLdap,
                ]
            }
            #[cfg(not(feature = "contacts"))]
            {
                let _ = service;
                Vec::new()
            }
        }
        Service::Tasks => {
            #[cfg(feature = "tasks")]
            {
                vec![Provider::Google, Provider::Microsoft, Provider::Nextcloud]
            }
            #[cfg(not(feature = "tasks"))]
            {
                let _ = service;
                Vec::new()
            }
        }
    }
}

pub fn supports(provider: Provider, service: Service) -> bool {
    providers_for(service).contains(&provider)
}

const fn service_enabled(service: Service) -> bool {
    match service {
        Service::Calendar => cfg!(feature = "calendar"),
        Service::Mail => cfg!(feature = "mail"),
        Service::Contacts => cfg!(feature = "contacts"),
        Service::Tasks => cfg!(feature = "tasks"),
    }
}

pub fn ensure_supported(provider: Provider, service: Service) -> Result<()> {
    if !service_enabled(service) {
        return Err(Error::FeatureDisabled(match service {
            Service::Calendar => "calendar",
            Service::Mail => "mail",
            Service::Contacts => "contacts",
            Service::Tasks => "tasks",
        }));
    }
    if !supports(provider, service) {
        return Err(Error::UnsupportedProvider(provider, service));
    }
    Ok(())
}

/// The resource used for the token returned by the authorization exchange.
pub fn primary_resource(provider: Provider, service: Service) -> Resource {
    match provider {
        Provider::Microsoft => microsoft::primary_resource(service),
        Provider::Google | Provider::Nextcloud => Resource::Primary,
        Provider::CustomCalDav => Resource::CalDav,
        Provider::CustomImapSmtp => Resource::ImapSmtp,
        Provider::CustomCardDav => Resource::CardDav,
        Provider::CustomLdap => Resource::Ldap,
    }
}

/// The resource whose credential authenticates IMAP/SMTP access.
pub fn mail_access_resource(provider: Provider) -> Resource {
    match provider {
        Provider::Microsoft => microsoft::MAIL_ACCESS_RESOURCE,
        _ => primary_resource(provider, Service::Mail),
    }
}

fn base_scopes(provider: Provider) -> &'static [&'static str] {
    match provider {
        Provider::Google => google::BASE_SCOPES,
        Provider::Microsoft => microsoft::BASE_SCOPES,
        Provider::Nextcloud => nextcloud::BASE_SCOPES,
        _ => &[],
    }
}

fn service_scopes(
    provider: Provider,
    service: Service,
    resource: Resource,
) -> &'static [&'static str] {
    match provider {
        Provider::Google => google::service_scopes(service),
        Provider::Microsoft => microsoft::service_scopes(service, resource),
        _ => &[],
    }
}

/// All resources a service needs for a provider.
pub fn resources_for(provider: Provider, service: Service) -> Vec<Resource> {
    match provider {
        Provider::Microsoft => microsoft::resources_for(service),
        _ => vec![primary_resource(provider, service)],
    }
}

/// Scopes requested during the authorization redirect.
pub fn authorization_scopes(provider: Provider, service: Service) -> Vec<String> {
    let mut scopes: Vec<String> = base_scopes(provider)
        .iter()
        .map(|scope| (*scope).to_owned())
        .collect();
    if provider == Provider::Microsoft {
        scopes.extend(microsoft::SIGN_IN_SCOPES.iter().map(|s| (*s).to_owned()));
    }
    for resource in resources_for(provider, service) {
        scopes.extend(
            service_scopes(provider, service, resource)
                .iter()
                .map(|s| (*s).to_owned()),
        );
    }
    scopes.sort();
    scopes.dedup();
    scopes
}

/// Scopes used when refreshing a particular resource.
pub fn resource_scopes(provider: Provider, service: Service, resource: Resource) -> Vec<String> {
    let mut scopes: Vec<String> = base_scopes(provider)
        .iter()
        .chain(service_scopes(provider, service, resource))
        .map(|scope| (*scope).to_owned())
        .collect();
    scopes.sort();
    scopes.dedup();
    scopes
}

/// Provider-supplied DAV/Graph base URL where applicable.
pub fn endpoint_base(provider: Provider, service: Service) -> Option<&'static str> {
    match provider {
        Provider::Google => google::endpoint_base(service),
        Provider::Microsoft => microsoft::endpoint_base(service),
        _ => None,
    }
}

/// The URL an account's service talks to: its stored endpoint when it has
/// one, otherwise the provider's fixed base.
pub fn endpoint_url(account: &Account, service: Service) -> Option<String> {
    match &account.endpoint {
        Endpoint::CalDav(settings) | Endpoint::CardDav(settings) => Some(settings.url.clone()),
        Endpoint::Nextcloud(settings) => Some(settings.dav_url()),
        _ => endpoint_base(account.provider, service).map(str::to_owned),
    }
}

/// The endpoint a new account of this provider starts with, before any
/// per-instance discovery.
pub(crate) fn default_endpoint(provider: Provider, service: Service) -> Endpoint {
    match endpoint_base(provider, service) {
        Some(url) if matches!(service, Service::Calendar | Service::Contacts) => {
            Endpoint::CalDav(crate::model::CalDavSettings {
                url: url.to_owned(),
            })
        }
        _ => Endpoint::None,
    }
}

/// Resolves the OAuth endpoints for a sign-in, discovering them when the
/// provider is self-hosted.
pub(crate) async fn resolve_endpoints(
    provider: Provider,
    service: Service,
    options: &AuthOptions,
) -> Result<(OAuthEndpoints, Endpoint)> {
    if provider == Provider::Nextcloud {
        return nextcloud::resolve(options).await;
    }
    let oauth = spec(provider)
        .and_then(|spec| spec.oauth)
        .ok_or(Error::UnsupportedProvider(provider, service))?;
    Ok((
        OAuthEndpoints::from(&oauth),
        default_endpoint(provider, service),
    ))
}

/// The OAuth endpoints an existing account refreshes against.
pub(crate) fn account_oauth_endpoints(account: &Account) -> Result<OAuthEndpoints> {
    if let Endpoint::Nextcloud(settings) = &account.endpoint {
        return Ok(OAuthEndpoints::from(settings));
    }
    spec(account.provider)
        .and_then(|spec| spec.oauth)
        .map(|oauth| OAuthEndpoints::from(&oauth))
        .ok_or(Error::UnsupportedProvider(
            account.provider,
            account.service,
        ))
}

/// The options needed to sign in to an existing account again.
pub(crate) fn reconnect_options(account: &Account) -> AuthOptions {
    match &account.endpoint {
        Endpoint::Nextcloud(settings) => AuthOptions::server(settings.server_url.clone()),
        _ => AuthOptions::default(),
    }
}

/// Whether two endpoints of the same provider point at the same server.
pub(crate) fn same_server(left: &Endpoint, right: &Endpoint) -> bool {
    nextcloud::same_server(left, right)
}

#[cfg(feature = "mail")]
pub(crate) fn mail_settings(provider: Provider) -> Option<crate::service::MailConnectionSettings> {
    match provider {
        Provider::Google => Some(google::mail_settings()),
        Provider::Microsoft => Some(microsoft::mail_settings()),
        _ => None,
    }
}

#[cfg(any(feature = "calendar", feature = "contacts"))]
pub(crate) fn validate_secure_url(value: &str, schemes: &[&str]) -> Result<()> {
    let url = url::Url::parse(value)
        .map_err(|_| Error::InvalidEndpoint("endpoint is not a valid URL".into()))?;
    if !schemes.contains(&url.scheme())
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::InvalidEndpoint(format!(
            "endpoint must use one of {}",
            schemes.join(", ")
        )));
    }
    Ok(())
}

#[cfg(feature = "libcosmic")]
pub(crate) use ui_dispatch::{form, icon};

#[cfg(feature = "libcosmic")]
mod ui_dispatch {
    use cosmic::widget;

    use crate::{
        model::Provider,
        ui::{FormField, FormState, Labels},
    };

    use super::{caldav, carddav, google, imap_smtp, ldap, microsoft, nextcloud};

    pub(crate) fn icon(provider: Provider) -> widget::icon::Handle {
        match provider {
            Provider::Google => google::icon(),
            Provider::Microsoft => microsoft::icon(),
            Provider::Nextcloud => nextcloud::icon(),
            Provider::CustomCalDav => caldav::icon(),
            Provider::CustomImapSmtp => imap_smtp::icon(),
            Provider::CustomCardDav => carddav::icon(),
            Provider::CustomLdap => ldap::icon(),
        }
    }

    /// Appends the provider's input fields to a form column.
    pub(crate) fn form<'a, M>(
        column: crate::ui::FormColumn<'a, M>,
        state: &FormState<'a>,
        labels: &Labels<'a>,
        on_change: &'a dyn Fn(FormField, String) -> M,
        on_starttls: Option<&'a dyn Fn(bool) -> M>,
    ) -> crate::ui::FormColumn<'a, M>
    where
        M: Clone + 'static,
    {
        match state.provider {
            Provider::Google => google::form(column, state, labels),
            Provider::Microsoft => microsoft::form(column, state, labels),
            Provider::Nextcloud => nextcloud::form(column, state, labels, on_change),
            Provider::CustomCalDav => caldav::form(column, state, labels, on_change),
            Provider::CustomImapSmtp => {
                imap_smtp::form(column, state, labels, on_change, on_starttls)
            }
            Provider::CustomCardDav => carddav::form(column, state, labels, on_change),
            Provider::CustomLdap => ldap::form(column, state, labels, on_change),
        }
    }
}
