package authentik

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"azugo.io/auth/contract"
	"azugo.io/auth/provider"

	"github.com/go-quicktest/qt"
	"github.com/goccy/go-json"
)

func open(t *testing.T, config map[string]string) (provider.Provider, error) {
	t.Helper()

	return driver{}.Open(&contract.ExternalProviderConfig{
		Name: "authentik", Driver: "authentik", ClientID: "cid", ClientSecret: "secret",
		RedirectURL: "https://app.example/auth/external/authentik/callback",
		Config:      config,
	})
}

func TestOpenValidatesConfig(t *testing.T) {
	for _, config := range []map[string]string{
		{"application": "app"},
		{"url": "https://ak.example"},
		{"url": "ak.example", "application": "app"},
		{"url": "https://ak.example?x=1", "application": "app"},
		{"url": "https://ak.example", "application": "app/../x"},
	} {
		_, err := open(t, config)
		qt.Check(t, qt.IsNotNil(err), qt.Commentf("config %v", config))
	}
}

func TestOpenSupportsRPInitiatedLogout(t *testing.T) {
	p, err := open(t, map[string]string{"url": "https://ak.example", "application": "app"})
	qt.Assert(t, qt.IsNil(err))

	_, ok := p.(provider.Logouter)
	qt.Check(t, qt.IsTrue(ok))
}

func TestOpenDiscoversApplicationIssuer(t *testing.T) {
	var path string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"authorization_endpoint": "https://ak.example/application/o/authorize/",
			"token_endpoint":         "https://ak.example/application/o/token/",
			"jwks_uri":               "https://ak.example/application/o/app/jwks/",
		})
	}))
	defer srv.Close()

	p, err := open(t, map[string]string{"url": srv.URL + "/", "application": "app"})
	qt.Assert(t, qt.IsNil(err))

	uri, err := p.AuthURL(context.Background(), "state", "nonce", "challenge")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(path, "/application/o/app/.well-known/openid-configuration"))
	qt.Check(t, qt.StringContains(uri, "https://ak.example/application/o/authorize/?"))
}

func TestDriverRegistered(t *testing.T) {
	m, err := provider.DefaultClaimMapper("authentik")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsNotNil(m))
}
