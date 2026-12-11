package providers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"gemini-web-to-api/internal/commons/configs"

	"go.uber.org/zap"
)

func newMultiAccountTestClient(t *testing.T, primary, fallback string, cooldownSec int, validate func(ctx context.Context, header string) error) *Client {
	t.Helper()
	t.Chdir(t.TempDir())

	cfg := &configs.Config{Gemini: configs.GeminiConfig{
		Cookies:         primary,
		Secure1PSID:     cookieHeaderValue(primary, "__Secure-1PSID"),
		Secure1PSIDTS:   cookieHeaderValue(primary, "__Secure-1PSIDTS"),
		RefreshInterval: 60,
		MaxRetries:      1,
		FallbackCooldownSec: cooldownSec,
	}}
	if fallback != "" {
		cfg.Gemini.FallbackCookies = []configs.FallbackCookieAccount{{
			Label:   "backup-1",
			Cookies: fallback,
		}}
	}

	c := NewClientWithSessionValidator(cfg, zap.NewNop(), validate)
	c.autoRefresh = false
	return c
}

func TestFallbackPoolPersistsAcrossRestart(t *testing.T) {
	primary := "__Secure-1PSID=psid-primary; __Secure-1PSIDTS=ts-primary"
	backup := "__Secure-1PSID=psid-backup; __Secure-1PSIDTS=ts-backup"

	c := newMultiAccountTestClient(t, primary, "", 300, func(context.Context, string) error { return nil })
	markHealthy(c)

	acc, created, err := c.SaveCookieAccount(context.Background(), backup, AccountSaveOptions{
		Label:    "backup-api",
		AuthUser: "2",
		Activate: false,
	})
	if err != nil {
		t.Fatalf("SaveCookieAccount failed: %v", err)
	}
	if !created || acc.Active || acc.Label != "backup-api" || acc.AuthUser != "2" {
		t.Fatalf("unexpected saved account status: %+v (created=%v)", acc, created)
	}

	restarted := newClient(&configs.Config{Gemini: configs.GeminiConfig{
		Cookies:       primary,
		Secure1PSID:   "psid-primary",
		Secure1PSIDTS: "ts-primary",
		MaxRetries:    1,
	}}, zap.NewNop(), nil)
	restarted.autoRefresh = false

	accounts := restarted.ListCookieAccounts()
	if len(accounts) != 2 {
		t.Fatalf("accounts after restart = %d, want 2 (%+v)", len(accounts), accounts)
	}
	found := false
	for _, item := range accounts {
		if item.Label == "backup-api" && item.AuthUser == "2" {
			found = true
		}
		raw, _ := json.Marshal(item)
		if strings.Contains(string(raw), "psid-backup") || strings.Contains(string(raw), "ts-backup") {
			t.Fatalf("redacted status leaked cookie material: %s", string(raw))
		}
	}
	if !found {
		t.Fatalf("saved API account missing after restart: %+v", accounts)
	}
	if _, err := os.Stat(accountsStoreFile); err != nil {
		t.Fatalf("expected persisted accounts store file: %v", err)
	}
}

func TestInitFallsBackToBackupAccountWhenPrimaryFails(t *testing.T) {
	primary := "__Secure-1PSID=psid-primary; __Secure-1PSIDTS=ts-primary"
	backup := "__Secure-1PSID=psid-backup; __Secure-1PSIDTS=ts-backup"

	c := newMultiAccountTestClient(t, primary, backup, 300, nil)
	c.rotateFn = func() error { return errors.New("rotate failed") }
	c.refreshSessionTokenFn = func(context.Context) error {
		if c.GetCookies().Secure1PSID == "psid-primary" {
			return errors.New("authentication failed: SNlM0e not found")
		}
		c.mu.Lock()
		c.at = "backup-token"
		c.cookieHeader = backup
		c.cachedModels = generationTestModels()
		c.healthy = true
		c.mu.Unlock()
		return nil
	}

	if err := c.Init(context.Background()); err != nil {
		t.Fatalf("Init() failed despite healthy backup: %v", err)
	}
	if got := c.GetCookies().Secure1PSID; got != "psid-backup" {
		t.Fatalf("active PSID = %q, want psid-backup", got)
	}
	if !c.IsHealthy() {
		t.Fatal("expected client to be healthy after fallback init")
	}
}

func TestGenerateContentFallsBackOnAccountError(t *testing.T) {
	primary := "__Secure-1PSID=psid-primary; __Secure-1PSIDTS=ts-primary"
	backup := "__Secure-1PSID=psid-backup; __Secure-1PSIDTS=ts-backup"

	c := newMultiAccountTestClient(t, primary, backup, 300, func(_ context.Context, header string) error {
		if strings.Contains(header, "psid-backup") {
			return nil
		}
		return errors.New("authentication failed")
	})
	c.mu.Lock()
	c.at = "token-primary"
	c.cookieHeader = primary
	c.cachedModels = generationTestModels()
	c.healthy = true
	c.mu.Unlock()

	var attempts atomic.Int32
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = generationTestTransport(func(r *http.Request) (*http.Response, error) {
		n := attempts.Add(1)
		if n == 1 {
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("rate limited")),
				Request:    r,
			}, nil
		}
		payload, _ := json.Marshal([]interface{}{nil, "conv-2", nil, nil,
			[]interface{}{[]interface{}{"choice-2", []interface{}{"ok from backup"}}}})
		body, _ := json.Marshal([]interface{}{[]interface{}{"wrb.fr", nil, string(payload)}})
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(string(body))),
			Request:    r,
		}, nil
	})

	resp, err := c.GenerateContent(context.Background(), "Hello", WithModel("gemini-flash"))
	if err != nil {
		t.Fatalf("GenerateContent failed after fallback: %v", err)
	}
	if resp.Text != "ok from backup" {
		t.Fatalf("response text = %q, want %q", resp.Text, "ok from backup")
	}
	if got := c.GetCookies().Secure1PSID; got != "psid-backup" {
		t.Fatalf("active PSID = %q, want psid-backup", got)
	}
	if attempts.Load() != 2 {
		t.Fatalf("upstream attempts = %d, want 2", attempts.Load())
	}
}

func TestGenerateContentDoesNotFailoverOnPromptTooLong(t *testing.T) {
	primary := "__Secure-1PSID=psid-primary; __Secure-1PSIDTS=ts-primary"
	backup := "__Secure-1PSID=psid-backup; __Secure-1PSIDTS=ts-backup"

	var checks atomic.Int32
	c := newMultiAccountTestClient(t, primary, backup, 300, func(context.Context, string) error {
		checks.Add(1)
		return nil
	})
	c.mu.Lock()
	c.at = "token-primary"
	c.cookieHeader = primary
	c.cachedModels = generationTestModels()
	c.healthy = true
	c.mu.Unlock()

	var attempts atomic.Int32
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = generationTestTransport(func(r *http.Request) (*http.Response, error) {
		attempts.Add(1)
		body, _ := json.Marshal([]interface{}{[]interface{}{"wrb.fr", nil, nil, nil, nil, []interface{}{3}}})
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(string(body))),
			Request:    r,
		}, nil
	})

	_, err := c.GenerateContent(context.Background(), "Too long", WithModel("gemini-flash"))
	var rejected *RequestRejectedError
	if !errors.As(err, &rejected) || rejected.Code != 3 {
		t.Fatalf("err = %v, want RequestRejectedError code 3", err)
	}
	if checks.Load() != 0 {
		t.Fatalf("fallback validation ran %d times on non-retryable rejection", checks.Load())
	}
	if attempts.Load() != 1 {
		t.Fatalf("upstream attempts = %d, want 1", attempts.Load())
	}
}

func TestConcurrentFailoverSwitchesOnce(t *testing.T) {
	primary := "__Secure-1PSID=psid-primary; __Secure-1PSIDTS=ts-primary"
	backup := "__Secure-1PSID=psid-backup; __Secure-1PSIDTS=ts-backup"

	var checks atomic.Int32
	c := newMultiAccountTestClient(t, primary, backup, 300, func(context.Context, string) error {
		checks.Add(1)
		return nil
	})
	markHealthy(c)
	primaryID := c.activeAccountID()

	var wg sync.WaitGroup
	results := make([]bool, 2)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			switched, _, _ := c.failoverFromAccount(context.Background(), primaryID, errors.New("429"), nil)
			results[idx] = switched
		}(i)
	}
	wg.Wait()

	if !results[0] || !results[1] {
		t.Fatalf("both concurrent callers should end up on the healthy backup: %v", results)
	}
	if checks.Load() != 1 {
		t.Fatalf("session checks = %d, want 1 (single-flight failover)", checks.Load())
	}
	if got := c.GetCookies().Secure1PSID; got != "psid-backup" {
		t.Fatalf("active PSID = %q, want psid-backup", got)
	}
}

func TestTestCookieAccountDoesNotSwitchActiveSession(t *testing.T) {
	primary := "__Secure-1PSID=psid-primary; __Secure-1PSIDTS=ts-primary"
	backup := "__Secure-1PSID=psid-backup; __Secure-1PSIDTS=ts-backup"

	c := newMultiAccountTestClient(t, primary, backup, 300, func(_ context.Context, header string) error {
		if strings.Contains(header, "psid-backup") {
			return nil
		}
		return errors.New("authentication failed")
	})
	markHealthy(c)

	res, err := c.TestCookieAccount(context.Background(), "backup-1", "", "")
	if err != nil {
		t.Fatalf("TestCookieAccount failed: %v", err)
	}
	if !res.OK || res.Account.Label != "backup-1" || res.Account.Active {
		t.Fatalf("unexpected test result: %+v", res)
	}
	if got := c.GetCookies().Secure1PSID; got != "psid-primary" {
		t.Fatalf("active PSID = %q, want primary unchanged", got)
	}
}
