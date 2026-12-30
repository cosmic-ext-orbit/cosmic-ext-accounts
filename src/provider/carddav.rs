//! Custom CardDAV server with password authentication.

use super::{DEFAULT_REDIRECT_URI, ProviderSpec};
use crate::model::Provider;

pub(super) const SPEC: ProviderSpec = ProviderSpec {
    provider: Provider::CustomCardDav,
    name: "CardDAV",
    env: "CUSTOM_CARDDAV",
    oauth: None,
    default_redirect_uri: DEFAULT_REDIRECT_URI,
};

#[cfg(feature = "contacts")]
impl crate::manager::Accounts {
    pub async fn add_carddav_account(
        &self,
        settings: crate::model::CalDavSettings,
        username: String,
        password: crate::model::SecretString,
    ) -> crate::error::Result<crate::model::Account> {
        super::validate_secure_url(&settings.url, &["https"])?;
        self.insert_password_account(
            Provider::CustomCardDav,
            crate::model::Service::Contacts,
            username,
            None,
            crate::model::Endpoint::CardDav(settings),
            password,
        )
        .await
    }
}

#[cfg(feature = "libcosmic")]
pub(super) fn icon() -> cosmic::widget::icon::Handle {
    cosmic::widget::icon::from_name("x-office-address-book-symbolic").into()
}

#[cfg(feature = "libcosmic")]
pub(super) use super::caldav::form;
