# Azugo auth external provider drivers

External identity provider drivers for [`azugo.io/auth`](https://github.com/azugo/auth).
Each driver package self-registers in `init()` - import it to register and reference it by
driver name in the auth configuration:

```go
import (
	_ "azugo.io/auth-provider/authentik"
	_ "azugo.io/auth-provider/azure"
	_ "azugo.io/auth-provider/google"
	_ "azugo.io/auth-provider/oidc"
)
```

```yaml
auth:
  providers:
    - name: corp
      driver: azure
      client_id: ...
      client_secret: ...
      redirect_url: https://app.example/auth/external/corp/callback
      config:
        tenant: organizations
        tenants: 11111111-2222-3333-4444-555555555555
    - name: gmail
      driver: google
      client_id: ...
      client_secret: ...
      redirect_url: https://app.example/auth/external/gmail/callback
      config:
        hd: mycorp.com
    - name: authentik
      driver: authentik
      client_id: ...
      client_secret: ...
      redirect_url: https://app.example/auth/external/authentik/callback
      trust_verified_contacts: true
      config:
        url: https://auth.example
        application: my-app
    - name: dex
      driver: oidc
      client_id: ...
      client_secret: ...
      redirect_url: https://app.example/auth/external/dex/callback
      scopes: [openid, profile, email, groups]
      config:
        issuer: https://dex.example/dex
```

## Drivers

| Package | Driver name | Notes |
|---|---|---|
| `azure` | `azure` | Azure AD / Microsoft Entra ID. Optional `tenant` config option (default `organizations`); `tenants` (comma-separated directory IDs, or `*` for any) is required with `common`/`organizations`. The email counts as verified only when the `xms_edov` optional claim is true, so add `xms_edov` to the app registration's ID token claims. Supports RP-initiated (federated) logout. |
| `authentik` | `authentik` | [authentik](https://goauthentik.io). Required `url` (the authentik base URL) and `application` (the application slug) config options; the issuer is `<url>/application/o/<application>/`. authentik's default email scope mapping always sends `email_verified: false`; use a custom mapping that sets it true only for verified addresses before relying on `trust_verified_contacts`. Groups are in the `groups` claim of the `profile` scope. Supports RP-initiated (federated) logout. |
| `google` | `google` | Google Workspace. Optional `hd` config option to restrict sign-in to one Workspace domain; no RP-initiated logout (Google has no `end_session_endpoint`). |
| `oidc` | `oidc` | Any OpenID Connect provider (Dex, Keycloak, ...). Required `issuer` config option; the id_token `iss` matches it with or without a trailing slash. Supports RP-initiated (federated) logout when the provider has an `end_session_endpoint`. |

All drivers are thin wrappers over the generic OIDC authorization-code core in
`azugo.io/auth/provider/oidc`.

## Integration tests

`integration/` runs the full authorization code flow against a real Dex and authentik
(`.woodpecker/integration.yaml` starts both in CI):

```sh
DEX_ISSUER=http://127.0.0.1:5556/dex \
AUTHENTIK_URL=http://127.0.0.1:9000 AUTHENTIK_TOKEN=<bootstrap token> \
sh -c './integration/wait.sh && go test -tags integration ./integration/'
```

Dex uses `integration/testdata/dex.yaml`; the authentik test creates its user, group and
application through the API with the bootstrap token. `integration/wait.sh` waits until both are
ready (authentik needs a few minutes on first start). A test is skipped when its variables are
not set.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
