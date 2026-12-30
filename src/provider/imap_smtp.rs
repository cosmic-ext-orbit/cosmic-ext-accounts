//! Custom IMAP/SMTP server with password authentication.

use super::{DEFAULT_REDIRECT_URI, ProviderSpec};
use crate::model::Provider;

pub(super) const SPEC: ProviderSpec = ProviderSpec {
    provider: Provider::CustomImapSmtp,
    name: "IMAP/SMTP",
    env: "CUSTOM_MAIL",
    oauth: None,
    default_redirect_uri: DEFAULT_REDIRECT_URI,
};

#[cfg(feature = "mail")]
impl crate::manager::Accounts {
    pub async fn add_imap_smtp_account(
        &self,
        settings: crate::model::ImapSmtpSettings,
        username: String,
        password: crate::model::SecretString,
    ) -> crate::error::Result<crate::model::Account> {
        if settings.imap_host.trim().is_empty()
            || settings.smtp_host.trim().is_empty()
            || settings.imap_port == 0
            || settings.smtp_port == 0
        {
            return Err(crate::error::Error::InvalidEndpoint(
                "IMAP and SMTP hosts and ports are required".into(),
            ));
        }
        self.insert_password_account(
            Provider::CustomImapSmtp,
            crate::model::Service::Mail,
            username,
            None,
            crate::model::Endpoint::ImapSmtp(settings),
            password,
        )
        .await
    }
}

#[cfg(feature = "libcosmic")]
pub(super) fn icon() -> cosmic::widget::icon::Handle {
    cosmic::widget::icon::from_svg_bytes(include_bytes!("../../assets/mail.svg").as_slice())
}

#[cfg(feature = "libcosmic")]
pub(super) fn form<'a, M: Clone + 'static>(
    column: crate::ui::FormColumn<'a, M>,
    state: &crate::ui::FormState<'a>,
    labels: &crate::ui::Labels<'a>,
    on_change: &'a dyn Fn(crate::ui::FormField, String) -> M,
    on_starttls: Option<&'a dyn Fn(bool) -> M>,
) -> crate::ui::FormColumn<'a, M> {
    use cosmic::{
        iced::{Alignment, Length},
        theme,
        widget::{self, text},
    };

    use crate::ui::{FormField, input_row, secure_row};
    let spacing = theme::spacing();
    column
        .push(input_row(
            labels.email.clone(),
            "user@example.com",
            state.email,
            FormField::Email,
            on_change,
        ))
        .push(input_row(
            labels.username.clone(),
            "user@example.com",
            state.username,
            FormField::Username,
            on_change,
        ))
        .push(secure_row(
            labels.password.clone(),
            state.password,
            on_change,
        ))
        .push(input_row(
            labels.imap_host.clone(),
            "imap.example.com",
            state.imap_host,
            FormField::ImapHost,
            on_change,
        ))
        .push(input_row(
            labels.imap_port.clone(),
            "993",
            state.imap_port,
            FormField::ImapPort,
            on_change,
        ))
        .push(input_row(
            labels.smtp_host.clone(),
            "smtp.example.com",
            state.smtp_host,
            FormField::SmtpHost,
            on_change,
        ))
        .push(input_row(
            labels.smtp_port.clone(),
            "587",
            state.smtp_port,
            FormField::SmtpPort,
            on_change,
        ))
        .push_maybe(on_starttls.map(|on_toggle| {
            widget::row::with_capacity(2)
                .spacing(spacing.space_s)
                .align_y(Alignment::Center)
                .push(text::body(labels.starttls.clone()).width(Length::Fill))
                .push(widget::toggler(state.starttls).on_toggle(on_toggle))
        }))
}
