//! Google: OAuth sign-in with CalDAV, CardDAV, Gmail and Tasks.

use super::{DEFAULT_REDIRECT_URI, OAuthSpec, ProviderSpec};
use crate::model::{Provider, Service};

pub(super) const SPEC: ProviderSpec = ProviderSpec {
    provider: Provider::Google,
    name: "Google",
    env: "GOOGLE",
    oauth: Some(OAuthSpec {
        auth_url: "https://accounts.google.com/o/oauth2/v2/auth",
        token_url: "https://oauth2.googleapis.com/token",
        userinfo_url: "https://www.googleapis.com/oauth2/v2/userinfo",
        display_name_field: "name",
        email_field: "email",
        username_field: None,
        extra_params: &[("access_type", "offline"), ("prompt", "consent")],
    }),
    default_redirect_uri: DEFAULT_REDIRECT_URI,
};

pub(super) const BASE_SCOPES: &[&str] = &["openid", "email", "profile"];

pub(super) fn service_scopes(service: Service) -> &'static [&'static str] {
    match service {
        Service::Calendar => &["https://www.googleapis.com/auth/calendar"],
        Service::Mail => &["https://mail.google.com/"],
        Service::Contacts => &["https://www.googleapis.com/auth/contacts"],
        Service::Tasks => &["https://www.googleapis.com/auth/tasks"],
    }
}

pub(super) fn endpoint_base(service: Service) -> Option<&'static str> {
    match service {
        Service::Calendar => Some("https://apidata.googleusercontent.com/caldav/v2/"),
        Service::Contacts => Some("https://www.googleapis.com/.well-known/carddav"),
        Service::Tasks => Some("https://tasks.googleapis.com/tasks/v1/"),
        Service::Mail => None,
    }
}

#[cfg(feature = "mail")]
pub(super) fn mail_settings() -> crate::service::MailConnectionSettings {
    use crate::service::{MailConnectionSettings, MailTransport};
    MailConnectionSettings {
        transport: MailTransport::ImapSmtp,
        imap_host: "imap.gmail.com".into(),
        imap_port: 993,
        imap_tls: true,
        smtp_host: "smtp.gmail.com".into(),
        smtp_port: 587,
        smtp_starttls: true,
    }
}

#[cfg(feature = "libcosmic")]
pub(super) fn icon() -> cosmic::widget::icon::Handle {
    cosmic::widget::icon::from_raster_bytes(include_bytes!("../../assets/google.png").as_slice())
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
