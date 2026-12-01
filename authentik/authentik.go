// Package authentik implements the authentik external provider driver.
//
// Import it for side effects to register the "authentik" driver:
//
//	import _ "azugo.io/auth-provider/authentik"
//
// The required config options "url" (the authentik base URL) and "application" (the
// application slug) give the issuer <url>/application/o/<application>/ of an OAuth2/OpenID
// provider in the default per-provider issuer mode.
//
// The email counts as verified only when the email_verified claim is true, which authentik's
// default email scope mapping never sends; use a custom mapping to mark verified addresses.
// Groups are sent in the groups claim of the profile scope.
package authentik

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"azugo.io/auth/contract"
	"azugo.io/auth/provider"
	"azugo.io/auth/provider/oidc"
)

func init() {
	provider.Register("authentik", driver{})
}

type driver struct{}

// Open authentik IdP provider driver.
func (driver) Open(cfg *contract.ExternalProviderConfig) (provider.Provider, error) {
	base := strings.TrimRight(cfg.Config["url"], "/")
	if base == "" {
		return nil, errors.New("authentik: url is required")
	}

	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("authentik: url %q is not an http(s) URL", base)
	}

	slug := cfg.Config["application"]
	if slug == "" {
		return nil, errors.New("authentik: application is required")
	}

	if strings.ContainsFunc(slug, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_'
	}) {
		return nil, fmt.Errorf("authentik: application %q is not a slug", slug)
	}

	return &oidc.LogoutProvider{Provider: oidc.New(oidc.Config{
		Issuer:       base + "/application/o/" + slug + "/",
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURL:  cfg.RedirectURL,
		Scopes:       cfg.Scopes,
		ClockSkew:    cfg.EffectiveClockSkew(),
	})}, nil
}

// DefaultClaimMapper for authentik driver.
func (driver) DefaultClaimMapper() provider.ClaimMapper {
	return provider.ClaimMapperFunc(provider.MapStandardClaims)
}
