//! Custom CalDAV server with password authentication.

use super::{DEFAULT_REDIRECT_URI, ProviderSpec};
use crate::model::Provider;

pub(super) const SPEC: ProviderSpec = ProviderSpec {
    provider: Provider::CustomCalDav,
    name: "CalDAV",
    env: "CUSTOM_CALDAV",
    oauth: None,
    default_redirect_uri: DEFAULT_REDIRECT_URI,
};

#[cfg(feature = "calendar")]
impl crate::manager::Accounts {
    pub async fn add_caldav_account(
        &self,
        settings: crate::model::CalDavSettings,
        username: String,
        password: crate::model::SecretString,
    ) -> crate::error::Result<crate::model::Account> {
        super::validate_secure_url(&settings.url, &["https"])?;
        self.insert_password_account(
            Provider::CustomCalDav,
            crate::model::Service::Calendar,
            username,
            None,
            crate::model::Endpoint::CalDav(settings),
            password,
        )
        .await
    }
}

#[cfg(feature = "libcosmic")]
pub(super) fn icon() -> cosmic::widget::icon::Handle {
    cosmic::widget::icon::from_svg_bytes(include_bytes!("../../assets/calendar.svg").as_slice())
}

#[cfg(feature = "libcosmic")]
pub(super) fn form<'a, M: Clone + 'static>(
    column: crate::ui::FormColumn<'a, M>,
    state: &crate::ui::FormState<'a>,
    labels: &crate::ui::Labels<'a>,
    on_change: &'a dyn Fn(crate::ui::FormField, String) -> M,
) -> crate::ui::FormColumn<'a, M> {
    use crate::ui::{FormField, input_row, secure_row};
    column
        .push(input_row(
            labels.url.clone(),
            "https://example.com/dav",
            state.url,
            FormField::Url,
            on_change,
        ))
        .push(input_row(
            labels.username.clone(),
            "Username",
            state.username,
            FormField::Username,
            on_change,
        ))
        .push(secure_row(
            labels.password.clone(),
            state.password,
            on_change,
        ))
}
