package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"azugo.io/auth/contract"
	"azugo.io/auth/provider"

	"github.com/go-quicktest/qt"
	"github.com/goccy/go-json"
	"github.com/golang-jwt/jwt/v5"
)

// fakeIdP serves discovery, JWKS and a token endpoint that issues an id_token with the iss
// claim of its URL and issPath.
func fakeIdP(t *testing.T, issPath string) *httptest.Server {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	qt.Assert(t, qt.IsNil(err))

	var srv *httptest.Server

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		iss := srv.URL + issPath

		switch {
		case strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration"):
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 iss,
				"authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint":         srv.URL + "/token",
				"jwks_uri":               srv.URL + "/jwks",
				"end_session_endpoint":   srv.URL + "/logout",
			})
		case r.URL.Path == "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			}}})
		case r.URL.Path == "/token":
			tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
				"iss": iss, "aud": "cid", "sub": "s1", "nonce": "n1",
				"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
			})
			tok.Header["kid"] = "k1"
			idToken, err := tok.SignedString(key)
			qt.Check(t, qt.IsNil(err))
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": idToken, "access_token": "at"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	return srv
}

func open(t *testing.T, issuer string) (provider.Provider, error) {
	t.Helper()

	return driver{}.Open(&contract.ExternalProviderConfig{
		Name: "corp", Driver: "oidc", ClientID: "cid", ClientSecret: "secret",
		RedirectURL: "https://app.example/auth/external/corp/callback",
		Config:      map[string]string{"issuer": issuer},
	})
}

func TestOpenRequiresIssuer(t *testing.T) {
	for _, issuer := range []string{"", "idp.example", "ftp://idp.example", "https://", "https://idp.example?x=1"} {
		_, err := open(t, issuer)
		qt.Check(t, qt.IsNotNil(err), qt.Commentf("issuer %q", issuer))
	}
}

func TestOpenSupportsRPInitiatedLogout(t *testing.T) {
	p, err := open(t, "https://idp.example")
	qt.Assert(t, qt.IsNil(err))

	_, ok := p.(provider.Logouter)
	qt.Check(t, qt.IsTrue(ok))
}

func TestExchangeIssuerTrailingSlash(t *testing.T) {
	for _, tt := range []struct {
		configured, iss string
		ok              bool
	}{
		{"", "/realm/", true},
		{"/", "/realm", true},
		{"", "/realm", true},
		{"", "/other/", false},
	} {
		srv := fakeIdP(t, tt.iss)

		p, err := open(t, srv.URL+"/realm"+tt.configured)
		qt.Assert(t, qt.IsNil(err))

		_, err = p.Exchange(context.Background(), "code", "verifier", "n1")
		if tt.ok {
			qt.Check(t, qt.IsNil(err), qt.Commentf("configured %q, iss %q", tt.configured, tt.iss))
		} else {
			qt.Check(t, qt.ErrorMatches(err, `.*unexpected issuer.*`))
		}
	}
}

func TestDriverRegistered(t *testing.T) {
	m, err := provider.DefaultClaimMapper("oidc")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsNotNil(m))
}
