//go:build integration

// Package integration runs full login flows against real identity providers: Dex (DEX_ISSUER)
// and authentik (AUTHENTIK_URL with the bootstrap API token AUTHENTIK_TOKEN).
//
//	go test -tags integration ./integration/
package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	_ "azugo.io/auth-provider/authentik"
	_ "azugo.io/auth-provider/oidc"
	"azugo.io/auth/contract"
	"azugo.io/auth/provider"

	"github.com/go-quicktest/qt"
	"github.com/goccy/go-json"
)

const (
	clientID     = "integration"
	clientSecret = "integration-secret"
	redirectURL  = "http://127.0.0.1/callback"
	username     = "tester"
	password     = "integration-password-0123"
)

// browser follows the login flow of an IdP with a cookie jar until it redirects to redirectURL.
type browser struct {
	t      *testing.T
	client *http.Client
}

func newBrowser(t *testing.T) *browser {
	t.Helper()

	jar, err := cookiejar.New(nil)
	qt.Assert(t, qt.IsNil(err))

	return &browser{t: t, client: &http.Client{
		Jar:     jar,
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

func (b *browser) do(method, uri string, body any) (*http.Response, []byte) {
	b.t.Helper()

	var r io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		qt.Assert(b.t, qt.IsNil(err))

		r = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(b.t.Context(), method, uri, r)
	qt.Assert(b.t, qt.IsNil(err))

	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	for _, c := range b.client.Jar.Cookies(req.URL) {
		if c.Name == "authentik_csrf" {
			req.Header.Set("X-Authentik-Csrf", c.Value)
		}
	}

	resp, err := b.client.Do(req)
	qt.Assert(b.t, qt.IsNil(err))

	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	qt.Assert(b.t, qt.IsNil(err))

	return resp, data
}

// login starts at authURL and returns the authorization code the IdP redirects back with.
func (b *browser) login(authURL, state string) string {
	b.t.Helper()

	next, err := url.Parse(authURL)
	qt.Assert(b.t, qt.IsNil(err))

	for range 30 {
		if strings.HasPrefix(next.String(), redirectURL) {
			q := next.Query()
			qt.Assert(b.t, qt.Equals(q.Get("state"), state), qt.Commentf("callback %s", next))

			return q.Get("code")
		}

		resp, body := b.do(http.MethodGet, next.String(), nil)

		var to string

		switch {
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			to = resp.Header.Get("Location")
		case resp.StatusCode == http.StatusOK && strings.HasPrefix(next.Path, "/if/flow/"):
			to = b.authentikFlow(next, strings.Trim(strings.TrimPrefix(next.Path, "/if/flow/"), "/"))
		default:
			b.t.Fatalf("unexpected %d from %s: %.500s", resp.StatusCode, next, body)
		}

		next, err = next.Parse(to)
		qt.Assert(b.t, qt.IsNil(err))
	}

	b.t.Fatalf("no callback after 30 steps, last at %s", next)

	return ""
}

// executor calls the authentik flow executor API and follows its redirects to the next challenge.
func (b *browser) executor(uri, method string, body any) []byte {
	b.t.Helper()

	resp, data := b.do(method, uri, body)
	for resp.StatusCode >= 300 && resp.StatusCode < 400 {
		next, err := resp.Request.URL.Parse(resp.Header.Get("Location"))
		qt.Assert(b.t, qt.IsNil(err))

		resp, data = b.do(http.MethodGet, next.String(), nil)
	}

	qt.Assert(b.t, qt.Equals(resp.StatusCode, http.StatusOK), qt.Commentf("%s %s: %.500s", method, uri, data))

	return data
}

// authentikFlow answers the stages of an authentik flow through its executor API and returns
// where the flow redirects to.
func (b *browser) authentikFlow(page *url.URL, slug string) string {
	b.t.Helper()

	executor := page.ResolveReference(&url.URL{
		Path:     "/api/v3/flows/executor/" + slug + "/",
		RawQuery: url.Values{"query": {page.RawQuery}}.Encode(),
	}).String()

	body := b.executor(executor, http.MethodGet, nil)

	for range 10 {
		var challenge struct {
			Component string `json:"component"`
			To        string `json:"to"`
			Token     string `json:"token"`
		}
		qt.Assert(b.t, qt.IsNil(json.Unmarshal(body, &challenge)), qt.Commentf("%s", body))

		var answer map[string]any

		switch challenge.Component {
		case "xak-flow-redirect":
			return challenge.To
		case "ak-stage-identification":
			answer = map[string]any{"component": challenge.Component, "uid_field": username}
		case "ak-stage-password":
			answer = map[string]any{"component": challenge.Component, "password": password}
		case "ak-stage-consent":
			answer = map[string]any{"component": challenge.Component, "token": challenge.Token}
		default:
			b.t.Fatalf("unexpected authentik challenge: %.1000s", body)
		}

		body = b.executor(executor, http.MethodPost, answer)
	}

	b.t.Fatalf("authentik flow %s did not finish", slug)

	return ""
}

// authenticate runs the authorization code flow of the provider and returns the mapped user.
func authenticate(t *testing.T, cfg *contract.ExternalProviderConfig) (provider.Provider, contract.UserInfo) {
	t.Helper()

	cfg.ClientID = clientID
	cfg.ClientSecret = clientSecret
	cfg.RedirectURL = redirectURL

	p, _, err := provider.NewConfigRegistry(&contract.Configuration{
		Providers: []contract.ExternalProviderConfig{*cfg},
	}).Get(t.Context(), cfg.Name)
	qt.Assert(t, qt.IsNil(err))

	verifier := "integration-verifier-0123456789-0123456789-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	state := fmt.Sprintf("state-%d", time.Now().UnixNano())
	nonce := fmt.Sprintf("nonce-%d", time.Now().UnixNano())

	authURL, err := p.AuthURL(t.Context(), state, nonce, base64.RawURLEncoding.EncodeToString(sum[:]))
	qt.Assert(t, qt.IsNil(err))

	code := newBrowser(t).login(authURL, state)
	qt.Assert(t, qt.Not(qt.Equals(code, "")))

	tokens, err := p.Exchange(t.Context(), code, verifier, nonce)
	qt.Assert(t, qt.IsNil(err))

	mapper, err := provider.DefaultClaimMapper(cfg.Driver)
	qt.Assert(t, qt.IsNil(err))

	info, err := mapper.MapClaims(context.Background(), cfg.Name, tokens.RawClaims)
	qt.Assert(t, qt.IsNil(err))

	return p, info
}

func TestDex(t *testing.T) {
	issuer := os.Getenv("DEX_ISSUER")
	if issuer == "" {
		t.Skip("DEX_ISSUER is not set")
	}

	for _, configured := range []string{issuer, issuer + "/"} {
		_, info := authenticate(t, &contract.ExternalProviderConfig{
			Name:   "dex",
			Driver: "oidc",
			Scopes: []string{"openid", "profile", "email", "groups"},
			Config: map[string]string{"issuer": configured},
		})

		qt.Check(t, qt.Not(qt.Equals(info.ID, "")))
		qt.Check(t, qt.Equals(info.Name, "Kilgore Trout"))
		qt.Check(t, qt.DeepEquals(info.Contacts[contract.ChannelEmail], []contract.Contact{
			{Address: "kilgore@kilgore.trout", Verified: true, Primary: true},
		}))
		qt.Check(t, qt.DeepEquals(info.Claims["groups"], any([]any{"authors"})))
	}
}

func TestAuthentik(t *testing.T) {
	base := strings.TrimRight(os.Getenv("AUTHENTIK_URL"), "/")
	token := os.Getenv("AUTHENTIK_TOKEN")

	if base == "" || token == "" {
		t.Skip("AUTHENTIK_URL or AUTHENTIK_TOKEN is not set")
	}

	setupAuthentik(t, base, token)

	p, info := authenticate(t, &contract.ExternalProviderConfig{
		Name:   "authentik",
		Driver: "authentik",
		Config: map[string]string{"url": base, "application": clientID},
	})

	qt.Check(t, qt.Not(qt.Equals(info.ID, "")))
	qt.Check(t, qt.Equals(info.Name, "Integration Tester"))
	// authentik's default email scope mapping never marks the email verified.
	qt.Check(t, qt.DeepEquals(info.Contacts[contract.ChannelEmail], []contract.Contact{
		{Address: "tester@example.com", Primary: true},
	}))
	qt.Check(t, qt.Equals(info.Claims["preferred_username"], any(username)))
	qt.Check(t, qt.DeepEquals(info.Claims["groups"], any([]any{"integration-testers"})))

	lo, ok := p.(provider.Logouter)
	qt.Assert(t, qt.IsTrue(ok))

	uri, err := lo.LogoutURL(t.Context(), "", "state", "http://127.0.0.1/logout")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.StringContains(uri, base+"/application/o/"+clientID+"/end-session/"))
}

// setupAuthentik creates the test user, its group and the OAuth2 application through the API.
func setupAuthentik(t *testing.T, base, token string) {
	t.Helper()

	api := func(method, path string, body any) map[string]any {
		t.Helper()

		var r io.Reader
		if body != nil {
			data, err := json.Marshal(body)
			qt.Assert(t, qt.IsNil(err))

			r = bytes.NewReader(data)
		}

		req, err := http.NewRequestWithContext(t.Context(), method, base+"/api/v3"+path, r)
		qt.Assert(t, qt.IsNil(err))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")

		resp, err := http.DefaultClient.Do(req)
		qt.Assert(t, qt.IsNil(err))

		defer resp.Body.Close()

		data, err := io.ReadAll(resp.Body)
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.IsTrue(resp.StatusCode < 300), qt.Commentf("%s %s: %d %s", method, path, resp.StatusCode, data))

		out := map[string]any{}
		if len(data) > 0 {
			qt.Assert(t, qt.IsNil(json.Unmarshal(data, &out)))
		}

		return out
	}

	// first returns the pk of the first object path lists, or nil.
	first := func(path string) any {
		t.Helper()

		results, _ := api(http.MethodGet, path, nil)["results"].([]any)
		if len(results) == 0 {
			return nil
		}

		obj, _ := results[0].(map[string]any)

		return obj["pk"]
	}

	// upsert creates the object or replaces the existing one with pk and returns its pk.
	upsert := func(list string, pk any, body map[string]any) any {
		t.Helper()

		if pk == nil {
			return api(http.MethodPost, list, body)["pk"]
		}

		api(http.MethodPut, fmt.Sprintf("%s%v/", list, pk), body)

		return pk
	}

	group := upsert("/core/groups/", first("/core/groups/?name=integration-testers"), map[string]any{
		"name": "integration-testers",
	})

	user := upsert("/core/users/", first("/core/users/?username="+username), map[string]any{
		"username":  username,
		"name":      "Integration Tester",
		"email":     "tester@example.com",
		"is_active": true,
		"groups":    []any{group},
	})
	api(http.MethodPost, fmt.Sprintf("/core/users/%v/set_password/", user), map[string]any{"password": password})

	scopes := []any{}
	for _, s := range []string{"openid", "profile", "email"} {
		scopes = append(scopes, first("/propertymappings/provider/scope/?managed=goauthentik.io/providers/oauth2/scope-"+s))
	}

	login := upsert("/providers/oauth2/", first("/providers/oauth2/?name=integration"), map[string]any{
		"name":                       "integration",
		"client_type":                "confidential",
		"grant_types":                []any{"authorization_code"},
		"client_id":                  clientID,
		"client_secret":              clientSecret,
		"redirect_uris":              []any{map[string]any{"matching_mode": "strict", "url": redirectURL}},
		"authorization_flow":         first("/flows/instances/?slug=default-provider-authorization-implicit-consent"),
		"invalidation_flow":          first("/flows/instances/?slug=default-provider-invalidation-flow"),
		"signing_key":                first("/crypto/certificatekeypairs/?name=authentik%20Self-signed%20Certificate"),
		"sub_mode":                   "hashed_user_id",
		"include_claims_in_id_token": true,
		"property_mappings":          scopes,
	})

	app := map[string]any{"name": "integration", "slug": clientID, "provider": login}
	if first("/core/applications/?slug="+clientID) == nil {
		api(http.MethodPost, "/core/applications/", app)
	} else {
		api(http.MethodPut, "/core/applications/"+clientID+"/", app)
	}
}
