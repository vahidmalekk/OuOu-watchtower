// Package ai describes the AI providers an administrator can connect and checks that a configured
// provider answers, and sends a conversation to one (see chat.go; used by the assistant).
//
// A check only lists the provider's models (and, where the provider has one, reads the key's own
// status): it never sends a prompt, so it costs nothing.
package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/watchtower-easm/watchtower/internal/notify"
)

// Descriptor is one supported provider.
type Descriptor struct {
	ID              string `json:"id"`
	Label           string `json:"label"`
	Description     string `json:"description"`
	NeedsKey        bool   `json:"needs_key"`
	BaseURLEditable bool   `json:"base_url_editable"`
	DefaultBaseURL  string `json:"default_base_url"`
	KeyHelp         string `json:"key_help"`
	ModelHint       string `json:"model_hint"`
	DocsURL         string `json:"docs_url"`
	// Local: the provider runs on the user's own machines, so its address may be a private one.
	Local bool `json:"local"`
}

var providers = []Descriptor{
	{ID: "claude", Label: "Claude (Anthropic)", NeedsKey: true, DefaultBaseURL: "https://api.anthropic.com",
		Description: "Anthropic's Claude models, used directly through the Anthropic API.",
		KeyHelp:     "Create a key in the Claude Console under API keys. It starts with sk-ant-.",
		ModelHint:   "For example claude-opus-5-5 or claude-sonnet-5-5.",
		DocsURL:     "https://platform.claude.com/docs"},
	{ID: "openrouter", Label: "OpenRouter", NeedsKey: true, DefaultBaseURL: "https://openrouter.ai/api/v1",
		Description: "One key for models from many companies, routed by OpenRouter.",
		KeyHelp:     "Create a key at openrouter.ai under Keys. It starts with sk-or-.",
		ModelHint:   "The model's OpenRouter name, for example anthropic/claude-sonnet-5.5.",
		DocsURL:     "https://openrouter.ai/docs"},
	{ID: "ollama", Label: "Ollama (local)", BaseURLEditable: true, Local: true,
		Description: "Models running on your own server with Ollama. Nothing is sent to an outside company.",
		KeyHelp:     "Ollama itself has no keys. Only fill this in if a proxy in front of Ollama asks for a bearer token.",
		ModelHint:   "A model you have pulled on that server, for example llama3.1:8b.",
		DocsURL:     "https://github.com/ollama/ollama/blob/main/docs/api.md"},
	{ID: "venice", Label: "Venice AI", NeedsKey: true, DefaultBaseURL: "https://api.venice.ai/api/v1",
		Description: "Venice AI's hosted open models.",
		KeyHelp:     "Create a key in Venice AI under Settings, API.",
		ModelHint:   "The model's Venice ID, as listed after a connection test.",
		DocsURL:     "https://docs.venice.ai"},
	{ID: "deepseek", Label: "DeepSeek", NeedsKey: true, DefaultBaseURL: "https://api.deepseek.com",
		Description: "DeepSeek's hosted models, through its OpenAI-compatible API.",
		KeyHelp:     "Create a key at platform.deepseek.com under API keys. It starts with sk-.",
		ModelHint:   "The model's DeepSeek ID, for example deepseek-chat or deepseek-reasoner.",
		DocsURL:     "https://api-docs.deepseek.com"},
}

// Providers lists the supported providers in display order.
func Providers() []Descriptor { return append([]Descriptor(nil), providers...) }

// Lookup returns the provider with the given ID.
func Lookup(id string) (Descriptor, bool) {
	for _, p := range providers {
		if p.ID == id {
			return p, true
		}
	}
	return Descriptor{}, false
}

// BaseURL is the address requests go to: the stored one for a provider whose address is set by the
// administrator, the provider's own otherwise.
func (d Descriptor) BaseURL(stored string) string {
	if d.BaseURLEditable {
		return stored
	}
	return d.DefaultBaseURL
}

var modelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+~\[\]-]{0,199}$`)

// ValidModel reports whether s looks like a model name of any of the providers.
func ValidModel(s string) bool { return modelRe.MatchString(s) }

// ValidateBaseURL checks an administrator-entered provider address: http or https, a host, nothing
// else that a request could carry by accident (credentials, query, fragment).
func ValidateBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("Enter the address Ollama listens on, for example http://192.168.1.20:11434.")
	}
	if len(raw) > 300 {
		return "", errors.New("The address is too long.")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" {
		return "", errors.New("Enter a full address that starts with http:// or https://, for example http://192.168.1.20:11434.")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", errors.New("The address cannot contain a user name, a password, a query or a fragment.")
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.EscapedPath(), "/"), nil
}

// LocalNetworks are the private ranges a local provider such as Ollama may be reached on, in
// addition to public addresses. Loopback and link-local addresses (cloud metadata) stay refused.
var LocalNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// Client returns the HTTP client for requests to provider d. Every connection goes through the
// outbound network policy, checked after DNS resolution, and redirects are never followed. Hosted
// providers: https to public addresses only. A local provider: http allowed, and the private ranges
// in LocalNetworks too.
func Client(d Descriptor, timeout time.Duration) *http.Client { return policyFor(d).Client(timeout) }

func policyFor(d Descriptor) *notify.Policy {
	if d.Local {
		return &notify.Policy{AllowHTTP: true, Allow: LocalNetworks}
	}
	return &notify.Policy{}
}

// Result is what a successful check learned.
type Result struct {
	Models []string
	Detail string
}

// Error is a failed check, worded for the administrator. It never contains the provider's response
// body: for an address the administrator typed, that could be another internal service's answer.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

const (
	maxBody   = 16 << 20 // the OpenRouter model list is a few megabytes
	maxModels = 2000
)

// Check asks the provider whether the key is accepted and which models it offers. client must
// enforce the outbound network policy; it is used for every request.
func Check(ctx context.Context, client *http.Client, d Descriptor, baseURL, key string) (Result, error) {
	baseURL = strings.TrimRight(baseURL, "/")
	if baseURL == "" {
		return Result{}, &Error{"No address is configured."}
	}
	if d.NeedsKey && key == "" {
		return Result{}, &Error{"No API key is stored."}
	}
	var (
		models []string
		detail string
		err    error
	)
	switch d.ID {
	case "claude":
		models, err = claudeModels(ctx, client, baseURL, key)
		detail = "The key was accepted."
	case "openrouter":
		if err = expectOK(ctx, client, baseURL+"/key", bearer(key)); err == nil {
			models, err = listIDs(ctx, client, baseURL+"/models", bearer(key), "data", "id")
		}
		detail = "The key was accepted."
	case "venice":
		var status struct {
			Data struct {
				AccessPermitted *bool `json:"accessPermitted"`
			} `json:"data"`
		}
		if err = getJSON(ctx, client, baseURL+"/api_keys/rate_limits", bearer(key), &status); err == nil {
			if status.Data.AccessPermitted != nil && !*status.Data.AccessPermitted {
				return Result{}, &Error{"Venice AI accepted the key but reports that it has no API access (check the account's balance or plan)."}
			}
			models, err = listIDs(ctx, client, baseURL+"/models?type=text", bearer(key), "data", "id")
		}
		detail = "The key was accepted."
	case "deepseek":
		models, err = listIDs(ctx, client, baseURL+"/models", bearer(key), "data", "id")
		detail = "The key was accepted."
	case "ollama":
		models, err = listIDs(ctx, client, baseURL+"/api/tags", bearer(key), "models", "name")
		detail = "Ollama answered."
	default:
		return Result{}, &Error{"Unknown provider."}
	}
	if err != nil {
		return Result{}, err
	}
	models = tidy(models)
	switch {
	case len(models) == 0 && d.ID == "ollama":
		detail += " No model is installed on it yet: run ollama pull <model> on that server."
	case len(models) == 1:
		detail += " 1 model is available."
	default:
		detail += fmt.Sprintf(" %d models are available.", len(models))
	}
	return Result{Models: models, Detail: detail}, nil
}

// claudeVersion is the Anthropic API version header; the value the official SDKs send.
const claudeVersion = "2023-06-01"

// claudeModels lists the models of the Anthropic API (GET /v1/models), following its paging. The
// request is made directly rather than through Anthropic's Go SDK: compiling that package needs
// about 2.5 GB of memory, more than a small server building Watchtower has.
func claudeModels(ctx context.Context, client *http.Client, baseURL, key string) ([]string, error) {
	auth := func(r *http.Request) {
		r.Header.Set("X-Api-Key", key)
		r.Header.Set("Anthropic-Version", claudeVersion)
	}
	var out []string
	after := ""
	for page := 0; page < 20 && len(out) < maxModels; page++ {
		u := baseURL + "/v1/models?limit=1000"
		if after != "" {
			u += "&after_id=" + url.QueryEscape(after)
		}
		var res struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
			HasMore bool   `json:"has_more"`
			LastID  string `json:"last_id"`
		}
		if err := getJSON(ctx, client, u, auth, &res); err != nil {
			return nil, err
		}
		for _, m := range res.Data {
			out = append(out, m.ID)
		}
		if !res.HasMore || res.LastID == "" || res.LastID == after {
			break
		}
		after = res.LastID
	}
	return out, nil
}

// authFn puts a provider's credentials on a request.
type authFn func(*http.Request)

// bearer sends key as a bearer token; no header when there is no key.
func bearer(key string) authFn {
	return func(r *http.Request) {
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
	}
}

func newRequest(ctx context.Context, rawURL string, auth authFn) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, &Error{"The address is not valid."}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Watchtower")
	auth(req)
	return req, nil
}

func do(ctx context.Context, client *http.Client, rawURL string, auth authFn) ([]byte, error) {
	req, err := newRequest(ctx, rawURL, auth)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, transportError(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, statusError(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, transportError(ctx, err)
	}
	if len(body) > maxBody {
		return nil, &Error{"The answer was larger than expected; this does not look like the provider's API."}
	}
	return body, nil
}

func expectOK(ctx context.Context, client *http.Client, rawURL string, auth authFn) error {
	_, err := do(ctx, client, rawURL, auth)
	return err
}

func getJSON(ctx context.Context, client *http.Client, rawURL string, auth authFn, into any) error {
	body, err := do(ctx, client, rawURL, auth)
	if err != nil {
		return err
	}
	if json.Unmarshal(body, into) != nil {
		return &Error{"The answer was not the JSON this provider's API returns; check the address."}
	}
	return nil
}

// listIDs reads {"<list>": [{"<field>": "..."}]}.
func listIDs(ctx context.Context, client *http.Client, rawURL string, auth authFn, list, field string) ([]string, error) {
	var raw map[string]json.RawMessage
	if err := getJSON(ctx, client, rawURL, auth, &raw); err != nil {
		return nil, err
	}
	var items []map[string]json.RawMessage
	if _, ok := raw[list]; !ok || json.Unmarshal(raw[list], &items) != nil {
		return nil, &Error{"The answer did not contain a model list; check the address."}
	}
	var out []string
	for _, it := range items {
		var s string
		if json.Unmarshal(it[field], &s) == nil && s != "" {
			out = append(out, s)
		}
	}
	return out, nil
}

func tidy(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, m := range in {
		if ValidModel(m) && !seen[m] && len(out) < maxModels {
			seen[m] = true
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

func statusError(code int) error {
	switch {
	case code == http.StatusUnauthorized:
		return &Error{"The provider rejected the API key (HTTP 401). Check that it was copied completely and is still active."}
	case code == http.StatusForbidden:
		return &Error{"The provider refused access (HTTP 403). Either the key lacks permission, or the provider does not accept requests from this server's address or country."}
	case code == http.StatusNotFound:
		return &Error{"The address answered, but not like this provider's API (HTTP 404). Check the address."}
	case code == http.StatusTooManyRequests:
		return &Error{"The provider is limiting requests right now (HTTP 429). Try again in a minute."}
	case code == http.StatusPaymentRequired:
		return &Error{"The provider reports that the account has no credit left (HTTP 402)."}
	case code >= 300 && code < 400:
		return &Error{fmt.Sprintf("The address redirects elsewhere (HTTP %d); enter the final address.", code)}
	case code >= 500:
		return &Error{fmt.Sprintf("The provider had an error (HTTP %d). Try again later.", code)}
	}
	return &Error{fmt.Sprintf("The provider answered with HTTP %d.", code)}
}

func transportError(ctx context.Context, err error) error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return &Error{"The provider did not answer in time."}
	}
	var refused *notify.BlockedError
	if errors.As(err, &refused) {
		return &Error{"Watchtower refused to connect: " + refused.Reason + "."}
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "no such host"):
		return &Error{"The provider's host name could not be resolved."}
	case strings.Contains(msg, "connection refused"):
		return &Error{"Nothing is listening at that address (connection refused)."}
	case strings.Contains(msg, "certificate"):
		return &Error{"The provider's TLS certificate was not accepted."}
	case strings.Contains(msg, "timeout"):
		return &Error{"The provider did not answer in time."}
	}
	return &Error{"Could not connect to the provider."}
}
