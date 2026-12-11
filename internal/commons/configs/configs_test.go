package configs

import (
	"strings"
	"testing"
)

func TestNewVideoTimeoutMinutes(t *testing.T) {
	for value, want := range map[string]int{
		"":    defaultGeminiVideoTimeoutMinutes,
		"30":  30,
		"0":   defaultGeminiVideoTimeoutMinutes,
		"-5":  defaultGeminiVideoTimeoutMinutes,
		"abc": defaultGeminiVideoTimeoutMinutes,
		"60":  60,
		"500": maxGeminiVideoTimeoutMinutes,
	} {
		t.Run("value="+value, func(t *testing.T) {
			t.Setenv("GEMINI_COOKIES", "__Secure-1PSID=psid; __Secure-1PSIDTS=psidts")
			t.Setenv("GEMINI_VIDEO_TIMEOUT_MINUTES", value)
			cfg, err := New()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Gemini.VideoTimeoutMinutes != want {
				t.Fatalf("VideoTimeoutMinutes = %d, want %d", cfg.Gemini.VideoTimeoutMinutes, want)
			}
		})
	}
}

func TestCookieValueExtractsAuthFromFullHeader(t *testing.T) {
	header := "NID=rollout; __Secure-1PSID=account=value; __Secure-1PSIDTS=timestamp; SIDCC=flags"
	if got := cookieValue(header, "__Secure-1PSID"); got != "account=value" {
		t.Fatalf("1PSID = %q", got)
	}
	if got := cookieValue(header, "__Secure-1PSIDTS"); got != "timestamp" {
		t.Fatalf("1PSIDTS = %q", got)
	}
}

func TestNewRejectsInvalidGeminiAuthUser(t *testing.T) {
	t.Setenv("GEMINI_COOKIES", "__Secure-1PSID=psid; __Secure-1PSIDTS=psidts")
	t.Setenv("GEMINI_AUTH_USER", "account-two")
	if _, err := New(); err == nil || !strings.Contains(err.Error(), "GEMINI_AUTH_USER") {
		t.Fatalf("expected invalid account slot error, got %v", err)
	}
}

func TestNewRequiresCompleteGeminiCookiesHeader(t *testing.T) {
	t.Setenv("GEMINI_COOKIES", "")
	// Legacy variables must not create a second authentication path.
	t.Setenv("GEMINI_1PSID", "legacy-psid")
	t.Setenv("GEMINI_1PSIDTS", "legacy-psidts")
	if _, err := New(); err == nil || !strings.Contains(err.Error(), "GEMINI_COOKIES") {
		t.Fatalf("expected GEMINI_COOKIES requirement, got %v", err)
	}

	t.Setenv("GEMINI_COOKIES", "NID=rollout; __Secure-1PSID=psid")
	if _, err := New(); err == nil || !strings.Contains(err.Error(), "__Secure-1PSIDTS") {
		t.Fatalf("expected incomplete Cookie header error, got %v", err)
	}
}

func TestNewDerivesAuthenticationFromGeminiCookies(t *testing.T) {
	t.Setenv("GEMINI_COOKIES", "NID=rollout; __Secure-1PSID=psid; __Secure-1PSIDTS=psidts")
	t.Setenv("GEMINI_AUTH_USER", "2")
	cfg, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Gemini.Secure1PSID != "psid" || cfg.Gemini.Secure1PSIDTS != "psidts" || cfg.Gemini.AuthUser != "2" {
		t.Fatalf("incorrect Gemini config derived from full Cookie header: %#v", cfg.Gemini)
	}
}

func TestNewStreamTimeouts(t *testing.T) {
	cases := []struct {
		value     string
		wantFirst int
		wantIdle  int
	}{
		{"", defaultGeminiFirstResponseTimeoutSeconds, defaultGeminiStreamIdleTimeoutSeconds},
		{"abc", defaultGeminiFirstResponseTimeoutSeconds, defaultGeminiStreamIdleTimeoutSeconds},
		{"0", 0, 0},
		{"-5", 0, 0},
		{"30", 30, 30},
	}
	for _, c := range cases {
		t.Run(c.value, func(t *testing.T) {
			t.Setenv("GEMINI_COOKIES", "__Secure-1PSID=psid; __Secure-1PSIDTS=psidts")
			t.Setenv("GEMINI_FIRST_RESPONSE_TIMEOUT_SECONDS", c.value)
			t.Setenv("GEMINI_STREAM_IDLE_TIMEOUT_SECONDS", c.value)
			cfg, err := New()
			if err != nil {
				t.Fatalf("New() error: %v", err)
			}
			if cfg.Gemini.FirstResponseTimeoutSeconds != c.wantFirst {
				t.Errorf("FirstResponseTimeoutSeconds = %d, want %d", cfg.Gemini.FirstResponseTimeoutSeconds, c.wantFirst)
			}
			if cfg.Gemini.StreamIdleTimeoutSeconds != c.wantIdle {
				t.Errorf("StreamIdleTimeoutSeconds = %d, want %d", cfg.Gemini.StreamIdleTimeoutSeconds, c.wantIdle)
			}
		})
	}
}

func TestNewFallbackCookiesFormatsAndValidation(t *testing.T) {
	t.Run("json object array", func(t *testing.T) {
		t.Setenv("GEMINI_COOKIES", "__Secure-1PSID=primary; __Secure-1PSIDTS=primary-ts")
		t.Setenv("GEMINI_FALLBACK_COOKIES", `[{"label":"backup-1","cookies":"__Secure-1PSID=fb1; __Secure-1PSIDTS=fb1-ts","auth_user":"2"}]`)
		t.Setenv("GEMINI_FALLBACK_COOLDOWN_SECONDS", "120")
		cfg, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		if len(cfg.Gemini.FallbackCookies) != 1 {
			t.Fatalf("FallbackCookies len = %d, want 1", len(cfg.Gemini.FallbackCookies))
		}
		if cfg.Gemini.FallbackCookies[0].Label != "backup-1" || cfg.Gemini.FallbackCookies[0].AuthUser != "2" {
			t.Fatalf("unexpected fallback entry: %#v", cfg.Gemini.FallbackCookies[0])
		}
		if cfg.Gemini.FallbackCooldownSec != 120 {
			t.Fatalf("FallbackCooldownSec = %d, want 120", cfg.Gemini.FallbackCooldownSec)
		}
	})

	t.Run("pipe delimited", func(t *testing.T) {
		t.Setenv("GEMINI_COOKIES", "__Secure-1PSID=primary; __Secure-1PSIDTS=primary-ts")
		t.Setenv("GEMINI_FALLBACK_COOKIES", "__Secure-1PSID=fb1; __Secure-1PSIDTS=fb1-ts || __Secure-1PSID=fb2; __Secure-1PSIDTS=fb2-ts")
		cfg, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		if len(cfg.Gemini.FallbackCookies) != 2 {
			t.Fatalf("FallbackCookies len = %d, want 2", len(cfg.Gemini.FallbackCookies))
		}
	})

	t.Run("rejects incomplete fallback cookies", func(t *testing.T) {
		t.Setenv("GEMINI_COOKIES", "__Secure-1PSID=primary; __Secure-1PSIDTS=primary-ts")
		t.Setenv("GEMINI_FALLBACK_COOKIES", `[{"label":"bad","cookies":"__Secure-1PSID=only-psid"}]`)
		if _, err := New(); err == nil || !strings.Contains(err.Error(), "__Secure-1PSIDTS") {
			t.Fatalf("expected __Secure-1PSIDTS validation error, got %v", err)
		}
	})

	t.Run("rejects invalid fallback auth_user", func(t *testing.T) {
		t.Setenv("GEMINI_COOKIES", "__Secure-1PSID=primary; __Secure-1PSIDTS=primary-ts")
		t.Setenv("GEMINI_FALLBACK_COOKIES", `[{"cookies":"__Secure-1PSID=fb1; __Secure-1PSIDTS=fb1-ts","auth_user":"bad"}]`)
		if _, err := New(); err == nil || !strings.Contains(err.Error(), "auth_user") {
			t.Fatalf("expected auth_user validation error, got %v", err)
		}
	})
}
