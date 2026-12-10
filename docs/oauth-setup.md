# OAuth Provider Setup

`accounts` is an embedded library: consuming applications supply their own OAuth
client registrations at runtime via `Config::with_client`,
`Config::with_resource_client`, or environment variables (`Config::with_client_from_env`).

## Loopback Redirect URI Requirement

Every OAuth sign-in binds an ephemeral listener on `127.0.0.1` with a random
free port (`http://127.0.0.1:<port>/callback`).

- The configured redirect URI must use `http://127.0.0.1` (not `localhost` or `https`).
- Both Google Desktop clients and Microsoft Mobile/Desktop public clients accept
  dynamic loopback ports on `http://127.0.0.1`.

## Google Cloud Console Setup

1. Open the [Google Cloud Console](https://console.cloud.google.com/) and create
   or select a project.
2. Enable the APIs required by your application's enabled features:
   - **Calendar (`calendar`):** Google Calendar API
   - **Mail (`mail`):** Gmail API
   - **Contacts (`contacts`):** People API
   - **Tasks (`tasks`):** Google Tasks API
3. Configure the **OAuth consent screen** (External or Internal) and add the
   matching scopes (`openid`, `email`, `profile`, plus the service scope).
4. Go to **Credentials -> Create Credentials -> OAuth client ID** and choose
   **Desktop app**.
5. Export the credentials for your target service:

~~~sh
export ACCOUNTS_GOOGLE_CALENDAR_CLIENT_ID="your-client-id.apps.googleusercontent.com"
export ACCOUNTS_GOOGLE_CALENDAR_CLIENT_SECRET="your-client-secret"
~~~

Replace `CALENDAR` with `MAIL`, `CONTACTS`, or `TASKS` as needed.

## Microsoft Entra ID Setup

1. Open the [Microsoft Entra admin center](https://entra.microsoft.com/) and
   navigate to **App registrations -> New registration**.
2. Choose the supported account types (for example, organizational and personal
   Microsoft accounts).
3. Under **Redirect URI**, select **Mobile and desktop applications** and add
   `http://127.0.0.1/callback`.
4. Under **API permissions**, add the delegated permissions required by your
   service (`User.Read`, `offline_access`, and e.g. `Calendars.Read`,
   `Contacts.Read`, `Tasks.ReadWrite`, or `Mail.ReadWrite` + `Mail.Send`).
5. Export the Application (client) ID:

~~~sh
export ACCOUNTS_MICROSOFT_CALENDAR_CLIENT_ID="00000000-0000-0000-0000-000000000000"
~~~

### Separate Exchange Online Registration for Mail

Microsoft Graph tokens cannot be used for IMAP/SMTP. When using `Service::Mail`
with IMAP/SMTP transport, register a separate client (or configure separate
Exchange permissions `IMAP.AccessAsUser.All` and `SMTP.Send`) and supply it via:

~~~sh
export ACCOUNTS_MICROSOFT_MAIL_CLIENT_ID="graph-client-id"
export ACCOUNTS_MICROSOFT_MAIL_EXCHANGE_CLIENT_ID="exchange-client-id"
~~~
