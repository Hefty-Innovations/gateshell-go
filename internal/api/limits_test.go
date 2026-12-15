package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Hefty-Innovations/gateshell-go/internal/alerts"
	"github.com/Hefty-Innovations/gateshell-go/internal/collector"
)

// testBaseURL gives test requests a loopback Host header; httptest's
// default ("example.com") is exactly what the DNS-rebinding guard rejects.
const testBaseURL = "http://127.0.0.1:8443"

func TestRejectsNonLoopbackHostOnEveryRoute(t *testing.T) {
	srv := alertsServer(t)
	for _, path := range []string{"/healthz", "/api/v1/alerts"} {
		req := httptest.NewRequest(http.MethodGet, "http://attacker.example:8443"+path, nil)
		req.Header.Set("Authorization", "Bearer token")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s with a foreign Host: expected 403, got %d", path, rec.Code)
		}
	}
}

func TestAcceptsLoopbackHostForms(t *testing.T) {
	srv := alertsServer(t)
	for _, host := range []string{"127.0.0.1:8443", "127.0.0.1", "localhost:54213", "[::1]:8443", "LOCALHOST"} {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("Host %q: expected 200, got %d", host, rec.Code)
		}
	}
}

func TestAllowAnyHostDisablesHostCheck(t *testing.T) {
	srv := alertsServer(t)
	srv.AllowAnyHost()
	req := httptest.NewRequest(http.MethodGet, "http://agent.lan:8443/healthz", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with AllowAnyHost, got %d", rec.Code)
	}
}

func TestRejectsOversizedBody(t *testing.T) {
	srv := alertsServer(t)
	body := []byte(`{"rules":[{"name":"` + strings.Repeat("a", MaxRequestBodyBytes) + `"}]}`)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, authedRequest(http.MethodPatch, "/api/v1/alerts", body))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for a body over the limit, got %d", rec.Code)
	}
}

func TestPatchAlertsRejectsTooManyRules(t *testing.T) {
	srv := alertsServer(t)
	rules := make([]alerts.Rule, MaxRules+1)
	for i := range rules {
		rules[i] = alerts.Rule{Name: fmt.Sprintf("r%d", i), Metric: alerts.MetricCPUPercent, Comparator: alerts.ComparatorGreaterThan, Threshold: 90}
	}
	body, _ := json.Marshal(alertsPayload{Rules: rules})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, authedRequest(http.MethodPatch, "/api/v1/alerts", body))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for %d rules, got %d", MaxRules+1, rec.Code)
	}
}

func TestPatchAlertsRejectsOverlongNames(t *testing.T) {
	srv := alertsServer(t)
	cases := []alertsPayload{
		{Rules: []alerts.Rule{{Name: strings.Repeat("x", MaxRuleNameLength+1), Metric: alerts.MetricCPUPercent, Comparator: alerts.ComparatorGreaterThan}}},
		{ServiceRules: []alerts.ServiceRule{{Name: strings.Repeat("x", MaxRuleNameLength+1), ServiceName: "nginx"}}},
		{ServiceRules: []alerts.ServiceRule{{Name: "web", ServiceName: strings.Repeat("s", MaxServiceNameLength+1)}}},
	}
	for i, payload := range cases {
		body, _ := json.Marshal(payload)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, authedRequest(http.MethodPatch, "/api/v1/alerts", body))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("case %d: expected 400, got %d", i, rec.Code)
		}
	}
}

func TestPostPushTokenRejectsOverlongToken(t *testing.T) {
	srv := pushTokenServer(&fakePushTokenStore{})
	body, _ := json.Marshal(map[string]string{"token": strings.Repeat("a", MaxPushTokenLength+1)})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, authedRequest(http.MethodPost, "/api/v1/push-token", body))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestParseRangeClampsToMaxRange(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, testBaseURL+"/api/v1/metrics?from=0&to=2000000000", nil)
	from, to, err := parseRange(req)
	if err != nil {
		t.Fatalf("parseRange: %v", err)
	}
	if got := to.Sub(from); got != MaxMetricsRange {
		t.Fatalf("expected the range to be clamped to %s, got %s", MaxMetricsRange, got)
	}
	if to.Unix() != 2000000000 {
		t.Fatalf("expected 'to' to be preserved, got %d", to.Unix())
	}
}

func TestStreamRejectsSubscribersOverCap(t *testing.T) {
	srv := alertsServer(t)
	// Fill the subscriber set directly; the cap check is what's under test.
	for i := 0; i < MaxStreamSubscribers; i++ {
		srv.subscribers[make(chan collector.Sample, 1)] = struct{}{}
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, authedRequest(http.MethodGet, "/api/v1/stream", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 over the subscriber cap, got %d", rec.Code)
	}
}
