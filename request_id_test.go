package devicerisk

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"testing"
)

var generatedID = regexp.MustCompile(`^rq_[a-z2-7]{16}$`)

func (f *fakeAPI) sentRequestIDs() []string {
	var rows []struct {
		RequestID string `json:"requestId"`
	}
	f.getJSON("/__test/request-ids", &rows)
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.RequestID
	}
	return out
}

func TestA5xxCarriesTheCaseCodeAndTheContextsRequestID(t *testing.T) {
	api := startFakeAPI(t)
	api.opts(map[string]interface{}{"serverError": true})
	_, err := api.client(t).Check(WithRequestID(context.Background(), "mine-1"), CheckOptions{RequestID: "dre_flaggedaaaaaaaaaaaaaaa", Event: "sign_up"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 500 || apiErr.CaseCode != "OR-7K2P-9QXM" || apiErr.RequestID != "mine-1" {
		t.Fatalf("err = %#v", err)
	}
	if ids := api.sentRequestIDs(); len(ids) != 1 || ids[0] != "mine-1" {
		t.Fatalf("ids = %v", ids)
	}
}

func TestAGeneratedOrConfiguredRequestID(t *testing.T) {
	api := startFakeAPI(t)
	api.opts(map[string]interface{}{"serverError": true})
	ctx := context.Background()
	opts := CheckOptions{RequestID: "dre_flaggedaaaaaaaaaaaaaaa", Event: "sign_up"}
	_, _ = api.client(t).Check(ctx, opts)
	_, _ = api.client(t).Check(WithRequestID(ctx, "has space"), opts)
	cfg := &Config{APIKey: "tq_test_key", APISecret: "test_secret", BaseURL: api.baseURL, TimeoutMs: 5000,
		RequestID: func(context.Context) string { return "from-config" }}
	_, _ = NewClient(cfg).Check(ctx, opts)
	cfg.RequestID = func(context.Context) string { panic("no request in scope") }
	_, _ = NewClient(cfg).Check(ctx, opts)
	ids := api.sentRequestIDs()
	if len(ids) != 4 || !generatedID.MatchString(ids[0]) || !generatedID.MatchString(ids[1]) || ids[2] != "from-config" || !generatedID.MatchString(ids[3]) {
		t.Fatalf("ids = %v", ids)
	}
}

func TestA4xxBodysRequestIDIsNeverTheXRequestID(t *testing.T) {
	req, _ := http.NewRequest("GET", "http://x", nil)
	req.Header.Set(RequestIDHeader, "s1")
	resp := &http.Response{StatusCode: 404, Header: http.Header{}, Request: req}
	if got := answeredRequestID(resp, map[string]interface{}{"requestId": "dre_1"}); got != "s1" {
		t.Fatalf("got %q", got)
	}
	resp.StatusCode = 502
	if got := answeredRequestID(resp, map[string]interface{}{"requestId": "b1"}); got != "b1" {
		t.Fatalf("got %q", got)
	}
	resp.Header.Set(RequestIDHeader, "h1")
	if got := answeredRequestID(resp, map[string]interface{}{"requestId": "b1"}); got != "h1" {
		t.Fatalf("got %q", got)
	}
}

func TestANetworkErrorCarriesTheRequestIDSent(t *testing.T) {
	c := NewClient(&Config{APIKey: "tq_test_key", APISecret: "test_secret", BaseURL: "http://127.0.0.1:1", TimeoutMs: 2000})
	_, err := c.Check(WithRequestID(context.Background(), "mine-2"), CheckOptions{RequestID: "dre_flaggedaaaaaaaaaaaaaaa", Event: "sign_up"})
	var netErr *NetworkError
	if !errors.As(err, &netErr) || netErr.RequestID != "mine-2" {
		t.Fatalf("err = %#v", err)
	}
}
