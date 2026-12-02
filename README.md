# LimeSurvey Keycloak Auth plugin

Keycloak Authentication for LimeSurvey

The plugin adds Keycloak to the LimeSurvey Community Edition admin login page alongside local passwords and LDAP. Survey participants use their usual survey links.

![LimeSurvey administrator login with Keycloak selected and the Authenticate with Keycloak button visible](keycloak-admin-login.png)

## Install

1. Download `KeycloakAuth.zip` from the [release page](https://github.com/ilyadrv/limesurvey-keycloak-auth/releases/) or [build it from source](#build-from-source).
2. In LimeSurvey, go to **Configuration → Plugins** and choose **Upload & install**.
3. Select `KeycloakAuth.zip`, then activate **KeycloakAuth**.

## Connect your realm

1. In Keycloak, create an **OpenID Connect** client. Enable **Client authentication** and **Standard flow**, select **S256** for PKCE, and use **RS256** for ID token signatures. Assign the **profile** and **email** client scopes.
2. In LimeSurvey, open the plugin settings. Enter the **authentication method name**, **realm issuer URL**, **client ID**, and **client secret**. Copy the exact issuer from the realm’s OpenID Endpoint Configuration. PHP must trust the realm’s HTTPS certificate.
3. Enter the **public LimeSurvey admin login URL**. Copy the full login route shown in the settings, including any port, installation subdirectory or routing query. Keycloak returns the authorization code to this route. If the browser returns to the LimeSurvey home page with `code` and `state` in the address bar, check that the callback includes the admin login route. Register the exact callback address in Keycloak under **Valid redirect URIs**. For a local HTTP installation, enable **Allow HTTP callback and logout return URLs for local development**. The realm issuer always requires HTTPS.
4. To send users back after they confirm logout, set the **return URL after Keycloak logout** and register that exact URL under the Keycloak client’s **Valid post logout redirect URIs**. Leave it empty to finish on Keycloak’s page.

Save the settings. On the admin login page, select your Keycloak method and click **Authenticate with Keycloak**. Set **Keycloak sign-in button caption** to change the button text, and enable **Preselect this method on the login form** to show the Keycloak button when the page first opens. Select a different method to display its standard login form.

Enter your credentials on Keycloak when prompted. An existing SSO session can take you straight back to LimeSurvey. After signing in with Keycloak, click **Log out** in LimeSurvey to end the local session. On the Keycloak confirmation page, click **Logout** to end your SSO session.

For container deployments, nonempty environment variables override the corresponding text fields. Use `KEYCLOAK_ISSUER`, `KEYCLOAK_CLIENT_ID`, `KEYCLOAK_CLIENT_SECRET`, `KEYCLOAK_CALLBACK_URL`, `KEYCLOAK_LOGOUT_RETURN_URL`, `KEYCLOAK_LOGIN_TITLE`, `KEYCLOAK_LOGIN_BUTTON_CAPTION`, or `KEYCLOAK_LOGIN_DESCRIPTION`. If the full issuer is unset, the plugin also accepts `KEYCLOAK_URL` (server base URL) and `KEYCLOAK_REALM` together. LimeSurvey encrypts a client secret saved through the settings page.

## Existing accounts and permissions

The plugin looks up the LimeSurvey account by Keycloak’s `preferred_username`. By default, the plugin rejects Keycloak login for accounts with **Use internal database authentication**. Enable **Allow Keycloak login for superadministrators other than UID 1** to let those superadministrators sign in even when they have this permission. UID 1 remains subject to the internal database authentication check and its separate initial administrator setting.

For accounts eligible for Keycloak login, reassigning an administrator’s username to another person in Keycloak can give that person the administrator’s account. This also applies when automatic creation is off. Reserve privileged usernames across local, LDAP, and Keycloak directories, restrict access to the Keycloak client, and revoke each available login method when offboarding.

- New accounts are created on first login by default and need a valid, unused email from Keycloak. Granting survey creation to new accounts is optional and starts off.
- When an existing account signs in through Keycloak, the plugin updates the name and email if supplied. UID 1 keeps its existing email address.
- LimeSurvey checks account status and expiry. Keycloak login for the initial administrator (UID 1) requires an explicit opt-in.

## Compatibility and upgrades

The plugin targets LimeSurvey 7 Community Edition.

LimeSurvey treats `KeycloakAuth` as a separate plugin from `AuthKeycloak`. To switch, copy your settings from the previous plugin, deactivate it, then configure and activate `KeycloakAuth`. The same `KEYCLOAK_*` environment variables apply.

## Build from source

With Composer 2 and PHP cURL installed, run these commands from the repository root.

```sh
composer install --working-dir=KeycloakAuth --no-dev --optimize-autoloader
zip -qr KeycloakAuth.zip KeycloakAuth -x '*/tests/*' '*/.git*' '*/client_example.php' '*/phpunit.xml.dist' '*.sh'
```

Licensed under GPL-2.0-or-later. [License](KeycloakAuth/LICENSE)
