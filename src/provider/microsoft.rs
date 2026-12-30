//! Microsoft: OAuth sign-in with Graph for most services and a separate
//! Exchange Online registration for IMAP/SMTP.

use super::{DEFAULT_REDIRECT_URI, OAuthSpec, ProviderSpec};
use crate::model::{Provider, Resource, Service};

pub(super) const SPEC: ProviderSpec = ProviderSpec {
    provider: Provider::Microsoft,
    name: "Microsoft",
    env: "MICROSOFT",
    oauth: Some(OAuthSpec {
        auth_url: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        token_url: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        userinfo_url: "https://graph.microsoft.com/v1.0/me",
        display_name_field: "displayName",
        email_field: "mail",
        username_field: Some("userPrincipalName"),
        extra_params: &[],
    }),
    default_redirect_uri: DEFAULT_REDIRECT_URI,
};

pub(super) const BASE_SCOPES: &[&str] = &["offline_access", "openid", "email", "profile"];

/// Sign-in reads the signed-in user's profile from Microsoft Graph /me.
pub(super) const SIGN_IN_SCOPES: &[&str] = &["https://graph.microsoft.com/User.Read"];

pub(super) const MAIL_ACCESS_RESOURCE: Resource = Resource::Exchange;

pub(super) fn primary_resource(_service: Service) -> Resource {
    Resource::Graph
}

pub(super) fn resources_for(service: Service) -> Vec<Resource> {
    match service {
        Service::Mail => vec![Resource::Graph, Resource::Exchange],
        _ => vec![Resource::Graph],
    }
}

pub(super) fn service_scopes(service: Service, resource: Resource) -> &'static [&'static str] {
    match (service, resource) {
        (Service::Calendar, Resource::Graph) => &["https://graph.microsoft.com/calendars.read"],
        (Service::Mail, Resource::Graph) => &[
            "https://graph.microsoft.com/Mail.ReadWrite",
            "https://graph.microsoft.com/Mail.Send",
        ],
        (Service::Mail, Resource::Exchange) => &[
            "https://outlook.office.com/IMAP.AccessAsUser.All",
            "https://outlook.office.com/SMTP.Send",
        ],
        (Service::Contacts, Resource::Graph) => &["https://graph.microsoft.com/contacts.read"],
        (Service::Tasks, Resource::Graph) => &[
            "https://graph.microsoft.com/tasks.readwrite",
            "https://graph.microsoft.com/tasks.readwrite.shared",
        ],
        _ => &[],
    }
}

pub(super) fn endpoint_base(service: Service) -> Option<&'static str> {
    match service {
        Service::Calendar | Service::Contacts => Some("https://outlook.office365.com/"),
        Service::Tasks => Some("https://graph.microsoft.com/v1.0/me/todo"),
        Service::Mail => None,
    }
}

#[cfg(feature = "mail")]
pub(super) fn mail_settings() -> crate::service::MailConnectionSettings {
    use crate::service::{MailConnectionSettings, MailTransport};
    MailConnectionSettings {
        transport: MailTransport::ImapSmtp,
        imap_host: "outlook.office365.com".into(),
        imap_port: 993,
        imap_tls: true,
        smtp_host: "smtp.office365.com".into(),
        smtp_port: 587,
        smtp_starttls: true,
    }
}

#[cfg(feature = "libcosmic")]
pub(super) fn icon() -> cosmic::widget::icon::Handle {
    cosmic::widget::icon::from_raster_bytes(include_bytes!("../../assets/microsoft.png").as_slice())
}

#[cfg(feature = "libcosmic")]
pub(super) fn form<'a, M: Clone + 'static>(
    column: crate::ui::FormColumn<'a, M>,
    state: &crate::ui::FormState<'a>,
    labels: &crate::ui::Labels<'a>,
) -> crate::ui::FormColumn<'a, M> {
    column.push(cosmic::widget::text::body((labels.finish_body)(
        state.provider,
    )))
}
