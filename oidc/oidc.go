// Package oidc implements the generic OpenID Connect external provider driver.
//
// Import it for side effects to register the "oidc" driver:
//
//	import _ "azugo.io/auth-provider/oidc"
//
// The required config option "issuer" is the provider's issuer URL; its discovery document is
// read from <issuer>/.well-known/openid-configuration. The id_token iss claim must match the
// issuer, with or without a trailing slash.
package oidc

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"azugo.io/auth/contract"
	"azugo.io/auth/provider"
	authoidc "azugo.io/auth/provider/oidc"
)

func init() {
	provider.Register("oidc", driver{})
}

type driver struct{}

// Open generic OpenID Connect provider driver.
func (driver) Open(cfg *contract.ExternalProviderConfig) (provider.Provider, error) {
	issuer := cfg.Config["issuer"]
	if issuer == "" {
		return nil, errors.New("oidc: issuer is required")
	}

	u, err := url.Parse(issuer)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("oidc: issuer %q is not an http(s) URL", issuer)
	}

	trimmed := strings.TrimRight(issuer, "/")

	return &authoidc.LogoutProvider{Provider: authoidc.New(authoidc.Config{
		Issuer:       issuer,
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURL:  cfg.RedirectURL,
		Scopes:       cfg.Scopes,
		ClockSkew:    cfg.EffectiveClockSkew(),
		IssuerCheck: func(iss string) error {
			if strings.TrimRight(iss, "/") != trimmed {
				return fmt.Errorf("unexpected issuer %q", iss)
			}

			return nil
		},
	})}, nil
}

// DefaultClaimMapper for the generic OpenID Connect driver.
func (driver) DefaultClaimMapper() provider.ClaimMapper {
	return provider.ClaimMapperFunc(provider.MapStandardClaims)
}
