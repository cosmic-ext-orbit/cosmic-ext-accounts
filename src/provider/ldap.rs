//! Custom LDAP directory with password authentication.

use super::{DEFAULT_REDIRECT_URI, ProviderSpec};
use crate::model::Provider;

pub(super) const SPEC: ProviderSpec = ProviderSpec {
    provider: Provider::CustomLdap,
    name: "LDAP",
    env: "CUSTOM_LDAP",
    oauth: None,
    default_redirect_uri: DEFAULT_REDIRECT_URI,
};

#[cfg(feature = "contacts")]
impl crate::manager::Accounts {
    pub async fn add_ldap_account(
        &self,
        settings: crate::model::LdapSettings,
        username: String,
        password: crate::model::SecretString,
    ) -> crate::error::Result<crate::model::Account> {
        super::validate_secure_url(&settings.url, &["ldaps"])?;
        if settings.base_dn.trim().is_empty() {
            return Err(crate::error::Error::InvalidEndpoint(
                "LDAP base DN is required".into(),
            ));
        }
        self.insert_password_account(
            Provider::CustomLdap,
            crate::model::Service::Contacts,
            username,
            None,
            crate::model::Endpoint::Ldap(settings),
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
            "ldaps://example.com",
            state.url,
            FormField::Url,
            on_change,
        ))
        .push(input_row(
            "Base DN".into(),
            "dc=example,dc=com",
            state.base_dn,
            FormField::BaseDn,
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
