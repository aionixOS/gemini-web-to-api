package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"gemini-web-to-api/internal/commons/configs"

	"go.uber.org/zap"
)

const (
	// CookieSourceFallbackEnv marks backup accounts loaded from GEMINI_FALLBACK_COOKIES.
	CookieSourceFallbackEnv = "fallback-env"

	defaultFallbackCooldown = 5 * time.Minute
	maxSanitizedErrorLen    = 240
)

var (
	// accountsStoreFile persists saved multi-account cookie pools across restarts.
	accountsStoreFile = filepath.Join(".cookies", "accounts.json")

	// ErrAccountNotFound reports an account lookup by ID or label that matched nothing.
	ErrAccountNotFound = errors.New("cookie account not found")
	// ErrActiveAccountDelete reports deleting the active account without force=true.
	ErrActiveAccountDelete = errors.New("cannot delete the currently active cookie account without force=true")
	// ErrNoFallbackAccount reports that no eligible backup account is available.
	ErrNoFallbackAccount = errors.New("no healthy fallback cookie account available")
)

// CookieAccount represents one saved Google Gemini Web account in the fallback pool.
type CookieAccount struct {
	ID                  string    `json:"id"`
	Label               string    `json:"label,omitempty"`
	CookieHeader        string    `json:"cookie_header"`
	AuthUser            string    `json:"auth_user,omitempty"`
	EnvHash             string    `json:"env_hash,omitempty"`
	Source              string    `json:"source"`
	AddedAt             time.Time `json:"added_at"`
	UpdatedAt           time.Time `json:"updated_at"`
	LastUsedAt          time.Time `json:"last_used_at,omitempty"`
	LastFailedAt        time.Time `json:"last_failed_at,omitempty"`
	CooldownUntil       time.Time `json:"cooldown_until,omitempty"`
	ConsecutiveFailures int       `json:"consecutive_failures,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
}

// CookieAccountStatus is the redacted view of a saved account exposed by APIs.
// It never carries raw cookie values.
type CookieAccountStatus struct {
	ID                  string    `json:"id"`
	Label               string    `json:"label,omitempty"`
	Fingerprint         string    `json:"psid_fingerprint"`
	AuthUser            string    `json:"auth_user,omitempty"`
	Source              string    `json:"source"`
	Active              bool      `json:"active"`
	Healthy             bool      `json:"healthy"`
	InCooldown          bool      `json:"in_cooldown"`
	UpdatedAt           time.Time `json:"updated_at"`
	LastUsedAt          time.Time `json:"last_used_at,omitempty"`
	LastFailedAt        time.Time `json:"last_failed_at,omitempty"`
	CooldownUntil       time.Time `json:"cooldown_until,omitempty"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
	LastError           string    `json:"last_error,omitempty"`
}

// AccountSaveOptions configures saving a cookie account into the pool.
type AccountSaveOptions struct {
	Label    string
	AuthUser string
	Activate bool
	Validate *bool
}

// AccountFailoverResult describes the outcome of switching accounts.
type AccountFailoverResult struct {
	Switched          bool                `json:"switched"`
	PreviousAccountID string              `json:"previous_account_id,omitempty"`
	ActiveAccount     CookieAccountStatus `json:"active_account"`
	Reason            string              `json:"reason,omitempty"`
}

// AccountTestResult describes the result of testing a saved account without
// interrupting the currently active session.
type AccountTestResult struct {
	OK        bool                `json:"ok"`
	Account   CookieAccountStatus `json:"account"`
	Models    []string            `json:"models,omitempty"`
	Model     string              `json:"model,omitempty"`
	Reply     string              `json:"reply,omitempty"`
	LatencyMs int64               `json:"latency_ms"`
}

type persistedAccountPool struct {
	ActiveID string           `json:"active_id,omitempty"`
	Accounts []*CookieAccount `json:"accounts"`
}

type cookieAccountPool struct {
	mu        sync.RWMutex
	fileMu    sync.Mutex
	lastSaved string
	cooldown  time.Duration
	activeID  string
	accounts  []*CookieAccount
}

func newCookieAccountPool(cfg *configs.Config, log *zap.Logger) *cookieAccountPool {
	cooldown := defaultFallbackCooldown
	if cfg != nil {
		cooldown = time.Duration(cfg.Gemini.FallbackCooldownSec) * time.Second
	}
	pool := &cookieAccountPool{
		cooldown: cooldown,
	}
	pool.loadFromDisk(log)
	if cfg != nil {
		pool.reconcileConfig(cfg)
	}
	pool.saveToDisk(log)
	return pool
}

func (p *cookieAccountPool) loadFromDisk(log *zap.Logger) {
	data, err := os.ReadFile(accountsStoreFile)
	if err != nil {
		if !os.IsNotExist(err) && log != nil {
			log.Warn("Failed to read saved cookie accounts file", zap.String("file", accountsStoreFile), zap.Error(err))
		}
		return
	}
	var saved persistedAccountPool
	if err := json.Unmarshal(data, &saved); err != nil {
		if log != nil {
			log.Warn("Failed to parse saved cookie accounts file", zap.String("file", accountsStoreFile), zap.Error(err))
		}
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.accounts = make([]*CookieAccount, 0, len(saved.Accounts))
	seen := make(map[string]bool, len(saved.Accounts))
	for _, acc := range saved.Accounts {
		if acc == nil {
			continue
		}
		psid := cleanCookie(cookieHeaderValue(acc.CookieHeader, "__Secure-1PSID"))
		psidts := cleanCookie(cookieHeaderValue(acc.CookieHeader, "__Secure-1PSIDTS"))
		if psid == "" || psidts == "" {
			continue
		}
		id := cookieFingerprint(psid)
		if seen[id] {
			continue
		}
		seen[id] = true
		acc.ID = id
		acc.CookieHeader = stripBlockedCookies(acc.CookieHeader)
		acc.AuthUser = strings.TrimSpace(acc.AuthUser)
		acc.Label = strings.TrimSpace(acc.Label)
		p.accounts = append(p.accounts, acc)
	}
	if seen[saved.ActiveID] {
		p.activeID = saved.ActiveID
	} else if len(p.accounts) > 0 {
		p.activeID = p.accounts[0].ID
	}
}

func (p *cookieAccountPool) reconcileConfig(cfg *configs.Config) {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()

	primaryRaw := strings.TrimSpace(cfg.Gemini.Cookies)
	primaryPSID := cleanCookie(cfg.Gemini.Secure1PSID)
	if primaryPSID == "" {
		primaryPSID = cleanCookie(cookieHeaderValue(primaryRaw, "__Secure-1PSID"))
	}
	primaryID := cookieFingerprint(primaryPSID)
	primaryHash := cookieHeaderHash(primaryRaw)

	if primaryID != "" && primaryRaw != "" {
		existing := p.findByIDLocked(primaryID)
		if existing == nil {
			acc := &CookieAccount{
				ID:           primaryID,
				Label:        "primary",
				CookieHeader: stripBlockedCookies(primaryRaw),
				AuthUser:     strings.TrimSpace(cfg.Gemini.AuthUser),
				EnvHash:      primaryHash,
				Source:       CookieSourceEnv,
				AddedAt:      now,
				UpdatedAt:    now,
			}
			// Keep primary at the head of the pool.
			p.accounts = append([]*CookieAccount{acc}, p.accounts...)
			p.activeID = primaryID
		} else {
			if existing.EnvHash != primaryHash {
				existing.CookieHeader = stripBlockedCookies(primaryRaw)
				existing.AuthUser = strings.TrimSpace(cfg.Gemini.AuthUser)
				existing.EnvHash = primaryHash
				existing.Source = CookieSourceEnv
				existing.UpdatedAt = now
				existing.CooldownUntil = time.Time{}
				existing.ConsecutiveFailures = 0
				existing.LastError = ""
				// An edited GEMINI_COOKIES explicitly selects the new primary.
				p.activeID = primaryID
			} else if existing.AuthUser == "" && strings.TrimSpace(cfg.Gemini.AuthUser) != "" {
				existing.AuthUser = strings.TrimSpace(cfg.Gemini.AuthUser)
			}
			if existing.Label == "" {
				existing.Label = "primary"
			}
		}
		if p.activeID == "" {
			p.activeID = primaryID
		}
	}

	for _, fb := range cfg.Gemini.FallbackCookies {
		raw := strings.TrimSpace(fb.Cookies)
		psid := cleanCookie(cookieHeaderValue(raw, "__Secure-1PSID"))
		id := cookieFingerprint(psid)
		if id == "" || raw == "" {
			continue
		}
		fbHash := cookieHeaderHash(raw)
		existing := p.findByIDLocked(id)
		if existing == nil {
			p.accounts = append(p.accounts, &CookieAccount{
				ID:           id,
				Label:        strings.TrimSpace(fb.Label),
				CookieHeader: stripBlockedCookies(raw),
				AuthUser:     strings.TrimSpace(fb.AuthUser),
				EnvHash:      fbHash,
				Source:       CookieSourceFallbackEnv,
				AddedAt:      now,
				UpdatedAt:    now,
			})
		} else if existing.EnvHash != fbHash {
			existing.CookieHeader = stripBlockedCookies(raw)
			existing.AuthUser = strings.TrimSpace(fb.AuthUser)
			if strings.TrimSpace(fb.Label) != "" {
				existing.Label = strings.TrimSpace(fb.Label)
			}
			existing.EnvHash = fbHash
			existing.Source = CookieSourceFallbackEnv
			existing.UpdatedAt = now
			existing.CooldownUntil = time.Time{}
			existing.ConsecutiveFailures = 0
			existing.LastError = ""
		} else if existing.Label == "" && strings.TrimSpace(fb.Label) != "" {
			existing.Label = strings.TrimSpace(fb.Label)
		}
	}

	if p.activeID == "" && len(p.accounts) > 0 {
		p.activeID = p.accounts[0].ID
	}
}

func (p *cookieAccountPool) saveToDisk(log *zap.Logger) {
	p.mu.RLock()
	snapshot := persistedAccountPool{
		ActiveID: p.activeID,
		Accounts: make([]*CookieAccount, 0, len(p.accounts)),
	}
	for _, acc := range p.accounts {
		cp := *acc
		snapshot.Accounts = append(snapshot.Accounts, &cp)
	}
	p.mu.RUnlock()

	data, err := json.Marshal(snapshot)
	if err != nil {
		if log != nil {
			log.Warn("Failed to encode saved cookie accounts", zap.Error(err))
		}
		return
	}

	p.fileMu.Lock()
	defer p.fileMu.Unlock()
	if string(data) == p.lastSaved {
		return
	}

	dir := filepath.Dir(accountsStoreFile)
	if err = os.MkdirAll(dir, 0o755); err == nil {
		var tmp *os.File
		if tmp, err = os.CreateTemp(dir, ".accounts-*.tmp"); err == nil {
			_, err = tmp.Write(data)
			if closeErr := tmp.Close(); err == nil {
				err = closeErr
			}
			if err == nil {
				err = os.Chmod(tmp.Name(), 0o600)
			}
			if err == nil {
				err = os.Rename(tmp.Name(), accountsStoreFile)
			}
			if err != nil {
				_ = os.Remove(tmp.Name())
			}
		}
	}
	if err != nil {
		if log != nil {
			log.Warn("Failed to persist saved cookie accounts", zap.String("file", accountsStoreFile), zap.Error(err))
		}
		return
	}
	p.lastSaved = string(data)
}

func (p *cookieAccountPool) findByIDLocked(id string) *CookieAccount {
	for _, acc := range p.accounts {
		if acc.ID == id {
			return acc
		}
	}
	return nil
}

func (p *cookieAccountPool) findByTargetLocked(target string) *CookieAccount {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil
	}
	for _, acc := range p.accounts {
		if acc.ID == target {
			return acc
		}
	}
	for _, acc := range p.accounts {
		if acc.Label != "" && strings.EqualFold(acc.Label, target) {
			return acc
		}
	}
	return nil
}

func (p *cookieAccountPool) activeAccountCopy() (CookieAccount, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.activeID == "" {
		return CookieAccount{}, false
	}
	acc := p.findByIDLocked(p.activeID)
	if acc == nil {
		return CookieAccount{}, false
	}
	return *acc, true
}

func (p *cookieAccountPool) activeIDValue() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.activeID
}

func (p *cookieAccountPool) hasOtherAccounts() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.accounts) > 1 || (len(p.accounts) == 1 && p.activeID == "")
}

func (p *cookieAccountPool) counts(clientHealthy bool) (total, ready int) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := time.Now()
	total = len(p.accounts)
	for _, acc := range p.accounts {
		if acc.ID == p.activeID {
			if clientHealthy {
				ready++
			}
			continue
		}
		if acc.CooldownUntil.IsZero() || now.After(acc.CooldownUntil) {
			ready++
		}
	}
	return total, ready
}

func (p *cookieAccountPool) statuses(clientHealthy bool) []CookieAccountStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := time.Now()
	out := make([]CookieAccountStatus, 0, len(p.accounts))
	for _, acc := range p.accounts {
		out = append(out, accountStatusFrom(acc, acc.ID == p.activeID, clientHealthy, now))
	}
	return out
}

func accountStatusFrom(acc *CookieAccount, active, clientHealthy bool, now time.Time) CookieAccountStatus {
	inCooldown := !acc.CooldownUntil.IsZero() && now.Before(acc.CooldownUntil)
	healthy := !inCooldown
	if active {
		healthy = clientHealthy && !inCooldown
	}
	return CookieAccountStatus{
		ID:                  acc.ID,
		Label:               acc.Label,
		Fingerprint:         acc.ID,
		AuthUser:            acc.AuthUser,
		Source:              acc.Source,
		Active:              active,
		Healthy:             healthy,
		InCooldown:          inCooldown,
		UpdatedAt:           acc.UpdatedAt,
		LastUsedAt:          acc.LastUsedAt,
		LastFailedAt:        acc.LastFailedAt,
		CooldownUntil:       acc.CooldownUntil,
		ConsecutiveFailures: acc.ConsecutiveFailures,
		LastError:           acc.LastError,
	}
}

func (p *cookieAccountPool) upsert(header, authUser, label, source string, setActive bool) (CookieAccountStatus, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	psid := cleanCookie(cookieHeaderValue(header, "__Secure-1PSID"))
	id := cookieFingerprint(psid)
	if id == "" {
		return CookieAccountStatus{}, false, &CookieValidationError{Reason: "cookies must include __Secure-1PSID"}
	}

	label = strings.TrimSpace(label)
	if label != "" {
		for _, other := range p.accounts {
			if other.ID != id && other.Label != "" && strings.EqualFold(other.Label, label) {
				return CookieAccountStatus{}, false, &CookieValidationError{
					Reason: fmt.Sprintf("label %q is already assigned to another account", label),
				}
			}
		}
	}

	now := time.Now()
	cleanHeader := stripBlockedCookies(header)
	existing := p.findByIDLocked(id)
	created := false
	if existing == nil {
		created = true
		existing = &CookieAccount{
			ID:           id,
			Label:        label,
			CookieHeader: cleanHeader,
			AuthUser:     strings.TrimSpace(authUser),
			Source:       source,
			AddedAt:      now,
			UpdatedAt:    now,
		}
		p.accounts = append(p.accounts, existing)
	} else {
		existing.CookieHeader = cleanHeader
		if authUser != "" || source == CookieSourceAdminAPI {
			existing.AuthUser = strings.TrimSpace(authUser)
		}
		if label != "" {
			existing.Label = label
		}
		if source != "" {
			existing.Source = source
		}
		existing.UpdatedAt = now
		existing.CooldownUntil = time.Time{}
		existing.ConsecutiveFailures = 0
		existing.LastError = ""
	}

	if setActive || p.activeID == "" {
		p.activeID = id
		existing.LastUsedAt = now
	}
	return accountStatusFrom(existing, existing.ID == p.activeID, true, now), created, nil
}

func (p *cookieAccountPool) syncActiveCookies(header, source string, updatedAt time.Time) {
	psid := cleanCookie(cookieHeaderValue(header, "__Secure-1PSID"))
	id := cookieFingerprint(psid)
	if id == "" {
		return
	}
	if updatedAt.IsZero() {
		updatedAt = time.Now()
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	acc := p.findByIDLocked(id)
	if acc == nil {
		acc = &CookieAccount{
			ID:           id,
			CookieHeader: stripBlockedCookies(header),
			Source:       source,
			AddedAt:      updatedAt,
			UpdatedAt:    updatedAt,
		}
		p.accounts = append(p.accounts, acc)
	} else {
		acc.CookieHeader = stripBlockedCookies(header)
		acc.UpdatedAt = updatedAt
		if source != "" {
			acc.Source = source
		}
	}
	if p.activeID == "" {
		p.activeID = id
	}
}

func (p *cookieAccountPool) markSuccess(id string) {
	if id == "" {
		return
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if acc := p.findByIDLocked(id); acc != nil {
		acc.LastUsedAt = now
		acc.ConsecutiveFailures = 0
		acc.CooldownUntil = time.Time{}
		acc.LastError = ""
	}
}

func (p *cookieAccountPool) markFailure(id string, err error) {
	if id == "" {
		return
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if acc := p.findByIDLocked(id); acc != nil {
		acc.LastFailedAt = now
		acc.ConsecutiveFailures++
		acc.LastError = sanitizeAccountError(err)
		if p.cooldown > 0 {
			acc.CooldownUntil = now.Add(p.cooldown)
		}
	}
}

func (p *cookieAccountPool) setActive(id string) {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.activeID = id
	if acc := p.findByIDLocked(id); acc != nil {
		acc.LastUsedAt = now
		acc.ConsecutiveFailures = 0
		acc.CooldownUntil = time.Time{}
		acc.LastError = ""
	}
}

func (p *cookieAccountPool) markTestedHealthy(id, header string) {
	if id == "" {
		return
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if acc := p.findByIDLocked(id); acc != nil {
		if strings.TrimSpace(header) != "" {
			acc.CookieHeader = stripBlockedCookies(header)
		}
		acc.UpdatedAt = now
		acc.ConsecutiveFailures = 0
		acc.CooldownUntil = time.Time{}
		acc.LastError = ""
	}
}

// candidateOrder returns accounts other than activeID/excluded that are eligible
// for failover, ordered starting after the currently active account (round-robin)
// and preferring accounts not in cooldown.
func (p *cookieAccountPool) candidateOrder(excluded map[string]bool) []CookieAccount {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.accounts) == 0 {
		return nil
	}

	now := time.Now()
	startIdx := 0
	for i, acc := range p.accounts {
		if acc.ID == p.activeID {
			startIdx = (i + 1) % len(p.accounts)
			break
		}
	}

	var candidates []CookieAccount
	for offset := 0; offset < len(p.accounts); offset++ {
		acc := p.accounts[(startIdx+offset)%len(p.accounts)]
		if excluded != nil && excluded[acc.ID] {
			continue
		}
		if !acc.CooldownUntil.IsZero() && now.Before(acc.CooldownUntil) {
			continue
		}
		candidates = append(candidates, *acc)
	}
	return candidates
}

func (p *cookieAccountPool) delete(target string, force bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	acc := p.findByTargetLocked(target)
	if acc == nil {
		return ErrAccountNotFound
	}
	if acc.ID == p.activeID && !force {
		return ErrActiveAccountDelete
	}
	filtered := make([]*CookieAccount, 0, len(p.accounts)-1)
	for _, item := range p.accounts {
		if item.ID != acc.ID {
			filtered = append(filtered, item)
		}
	}
	p.accounts = filtered
	if acc.ID == p.activeID {
		p.activeID = ""
	}
	return nil
}

func (c *Client) hasFallbackAccounts() bool {
	if c.accountPool == nil {
		return false
	}
	return c.accountPool.hasOtherAccounts()
}

func (c *Client) activeAccountID() string {
	if c.accountPool != nil {
		if id := c.accountPool.activeIDValue(); id != "" {
			return id
		}
	}
	if c.cookies != nil {
		c.cookies.mu.RLock()
		psid := c.cookies.Secure1PSID
		c.cookies.mu.RUnlock()
		return cookieFingerprint(psid)
	}
	return ""
}

// ListCookieAccounts returns redacted status snapshots for every saved account.
func (c *Client) ListCookieAccounts() []CookieAccountStatus {
	if c.accountPool == nil {
		status := c.CookieStatus()
		if status.Fingerprint == "" {
			return []CookieAccountStatus{}
		}
		c.mu.RLock()
		authUser := c.authUser
		healthy := c.healthy
		c.mu.RUnlock()
		return []CookieAccountStatus{{
			ID:          status.Fingerprint,
			Fingerprint: status.Fingerprint,
			AuthUser:    authUser,
			Source:      status.Source,
			Active:      true,
			Healthy:     healthy,
			UpdatedAt:   status.UpdatedAt,
		}}
	}
	return c.accountPool.statuses(c.IsHealthy())
}

// AccountPoolSummary returns aggregate counts and active account metadata for /admin/cookies.
func (c *Client) AccountPoolSummary() (active CookieAccountStatus, total int, ready int) {
	healthy := c.IsHealthy()
	if c.accountPool == nil {
		status := c.CookieStatus()
		if status.Fingerprint == "" {
			return CookieAccountStatus{}, 0, 0
		}
		c.mu.RLock()
		authUser := c.authUser
		c.mu.RUnlock()
		r := 0
		if healthy {
			r = 1
		}
		return CookieAccountStatus{
			ID:          status.Fingerprint,
			Fingerprint: status.Fingerprint,
			AuthUser:    authUser,
			Source:      status.Source,
			Active:      true,
			Healthy:     healthy,
			UpdatedAt:   status.UpdatedAt,
		}, 1, r
	}

	total, ready = c.accountPool.counts(healthy)
	statuses := c.accountPool.statuses(healthy)
	for _, s := range statuses {
		if s.Active {
			return s, total, ready
		}
	}
	return CookieAccountStatus{}, total, ready
}

// SaveCookieAccount validates (by default) and saves a cookie set to the pool.
// If opts.Activate is true, or no active account exists, it also activates the
// saved account immediately.
func (c *Client) SaveCookieAccount(ctx context.Context, cookieHeader string, opts AccountSaveOptions) (CookieAccountStatus, bool, error) {
	header := strings.TrimSpace(cookieHeader)
	psid := cleanCookie(cookieHeaderValue(header, "__Secure-1PSID"))
	psidts := cleanCookie(cookieHeaderValue(header, "__Secure-1PSIDTS"))
	if psid == "" {
		return CookieAccountStatus{}, false, &CookieValidationError{Reason: "cookies must include __Secure-1PSID"}
	}
	if psidts == "" {
		return CookieAccountStatus{}, false, &CookieValidationError{Reason: "cookies must include __Secure-1PSIDTS"}
	}

	authUser := strings.TrimSpace(opts.AuthUser)
	if authUser != "" {
		if n, err := strconv.Atoi(authUser); err != nil || n < 0 {
			return CookieAccountStatus{}, false, &CookieValidationError{Reason: "auth_user must be a non-negative integer"}
		}
	}

	validate := true
	if opts.Validate != nil {
		validate = *opts.Validate
	}

	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()

	activateNow := opts.Activate || c.activeAccountID() == ""
	if activateNow {
		// Never activate unvalidated cookies into the live session.
		validate = true
	}

	var probe *Client
	if validate {
		var err error
		probe, err = c.checkSessionWithAuthUser(ctx, header, psid, psidts, authUser)
		if err != nil {
			return CookieAccountStatus{}, false, err
		}
		if probe != nil {
			probe.mu.RLock()
			if probe.cookieHeader != "" {
				header = probe.cookieHeader
			}
			probe.mu.RUnlock()
		}
	}

	var (
		status  CookieAccountStatus
		created bool
		err     error
	)
	if c.accountPool != nil {
		status, created, err = c.accountPool.upsert(header, authUser, opts.Label, CookieSourceAdminAPI, activateNow)
		if err != nil {
			return CookieAccountStatus{}, false, err
		}
	} else {
		created = true
		status = CookieAccountStatus{
			ID:          cookieFingerprint(psid),
			Label:       strings.TrimSpace(opts.Label),
			Fingerprint: cookieFingerprint(psid),
			AuthUser:    authUser,
			Source:      CookieSourceAdminAPI,
			Active:      activateNow,
			Healthy:     true,
			UpdatedAt:   time.Now(),
		}
	}

	if activateNow {
		c.applyActivatedSessionLocked(header, psid, psidts, authUser, CookieSourceAdminAPI, probe)
		status.Active = true
		status.Healthy = true
	}
	if c.accountPool != nil {
		c.accountPool.saveToDisk(c.log)
	}

	return status, created, nil
}

// ActivateCookieAccount switches the live session to a saved account (matched by ID or label).
func (c *Client) ActivateCookieAccount(ctx context.Context, target string) (CookieAccountStatus, error) {
	if c.accountPool == nil {
		return CookieAccountStatus{}, ErrAccountNotFound
	}

	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()

	c.accountPool.mu.RLock()
	acc := c.accountPool.findByTargetLocked(target)
	var copyAcc CookieAccount
	if acc != nil {
		copyAcc = *acc
	}
	c.accountPool.mu.RUnlock()
	if acc == nil {
		return CookieAccountStatus{}, ErrAccountNotFound
	}

	psid := cleanCookie(cookieHeaderValue(copyAcc.CookieHeader, "__Secure-1PSID"))
	psidts := cleanCookie(cookieHeaderValue(copyAcc.CookieHeader, "__Secure-1PSIDTS"))
	probe, err := c.checkSessionWithAuthUser(ctx, copyAcc.CookieHeader, psid, psidts, copyAcc.AuthUser)
	if err != nil {
		c.accountPool.markFailure(copyAcc.ID, err)
		c.accountPool.saveToDisk(c.log)
		return CookieAccountStatus{}, err
	}

	header := copyAcc.CookieHeader
	if probe != nil {
		probe.mu.RLock()
		if probe.cookieHeader != "" {
			header = probe.cookieHeader
		}
		probe.mu.RUnlock()
	}

	c.applyActivatedSessionLocked(header, psid, psidts, copyAcc.AuthUser, copyAcc.Source, probe)
	c.accountPool.setActive(copyAcc.ID)
	c.accountPool.syncActiveCookies(header, copyAcc.Source, time.Now())
	c.accountPool.saveToDisk(c.log)

	for _, s := range c.accountPool.statuses(true) {
		if s.ID == copyAcc.ID {
			return s, nil
		}
	}
	return CookieAccountStatus{}, nil
}

// TestCookieAccount verifies a saved account against Google (and optionally
// runs a generation prompt on it) using a detached client so the live active
// session is left untouched.
func (c *Client) TestCookieAccount(ctx context.Context, target, prompt, model string) (AccountTestResult, error) {
	if c.accountPool == nil {
		return AccountTestResult{}, ErrAccountNotFound
	}

	c.accountPool.mu.RLock()
	acc := c.accountPool.findByTargetLocked(target)
	var copyAcc CookieAccount
	if acc != nil {
		copyAcc = *acc
	}
	c.accountPool.mu.RUnlock()
	if acc == nil {
		return AccountTestResult{}, ErrAccountNotFound
	}

	psid := cleanCookie(cookieHeaderValue(copyAcc.CookieHeader, "__Secure-1PSID"))
	psidts := cleanCookie(cookieHeaderValue(copyAcc.CookieHeader, "__Secure-1PSIDTS"))
	if psid == "" || psidts == "" {
		err := &CookieValidationError{Reason: "saved account is missing required cookies"}
		c.accountPool.markFailure(copyAcc.ID, err)
		c.accountPool.saveToDisk(c.log)
		return AccountTestResult{}, err
	}

	start := time.Now()
	probe, err := c.checkSessionWithAuthUser(ctx, copyAcc.CookieHeader, psid, psidts, copyAcc.AuthUser)
	if err != nil {
		c.accountPool.markFailure(copyAcc.ID, err)
		c.accountPool.saveToDisk(c.log)
		return AccountTestResult{}, err
	}

	header := copyAcc.CookieHeader
	var models []string
	var reply, usedModel string

	if probe != nil {
		probe.defaultTemporary = c.defaultTemporary
		probe.firstResponseTimeout = c.firstResponseTimeout
		probe.streamIdleTimeout = c.streamIdleTimeout
		probe.errorReplies = c.errorReplies
		models = probe.ListModelsIDs()

		if trimmedPrompt := strings.TrimSpace(prompt); trimmedPrompt != "" {
			var opts []GenerateOption
			if trimmedModel := strings.TrimSpace(model); trimmedModel != "" {
				opts = append(opts, WithModel(trimmedModel))
			} else if len(models) > 0 {
				opts = append(opts, WithModel(models[0]))
			}
			resp, genErr := probe.generateContent(ctx, trimmedPrompt, nil, opts...)
			if genErr != nil {
				var modelErr *ModelSelectionError
				if errors.As(genErr, &modelErr) && !modelErr.Unavailable {
					return AccountTestResult{}, &CookieValidationError{Reason: modelErr.Error()}
				}
				c.accountPool.markFailure(copyAcc.ID, genErr)
				c.accountPool.saveToDisk(c.log)
				return AccountTestResult{}, genErr
			}
			reply = resp.Text
			usedModel = resp.Model
		}

		probe.mu.RLock()
		if probe.cookieHeader != "" {
			header = probe.cookieHeader
		}
		probe.mu.RUnlock()
	}

	c.accountPool.markTestedHealthy(copyAcc.ID, header)
	c.accountPool.saveToDisk(c.log)

	var status CookieAccountStatus
	for _, s := range c.accountPool.statuses(c.IsHealthy()) {
		if s.ID == copyAcc.ID {
			status = s
			break
		}
	}

	return AccountTestResult{
		OK:        true,
		Account:   status,
		Models:    models,
		Model:     usedModel,
		Reply:     reply,
		LatencyMs: time.Since(start).Milliseconds(),
	}, nil
}

// DeleteCookieAccount deletes a saved account from the pool.
func (c *Client) DeleteCookieAccount(target string, force bool) error {
	if c.accountPool == nil {
		return ErrAccountNotFound
	}
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()

	wasActive := false
	c.accountPool.mu.RLock()
	if acc := c.accountPool.findByTargetLocked(target); acc != nil && acc.ID == c.accountPool.activeID {
		wasActive = true
	}
	c.accountPool.mu.RUnlock()

	if err := c.accountPool.delete(target, force); err != nil {
		return err
	}
	if wasActive {
		c.mu.Lock()
		c.healthy = false
		c.at = ""
		c.mu.Unlock()
	}
	c.accountPool.saveToDisk(c.log)
	return nil
}

// TriggerFallback manually switches to the next eligible saved fallback account.
func (c *Client) TriggerFallback(ctx context.Context, reason string) (AccountFailoverResult, error) {
	if c.accountPool == nil {
		return AccountFailoverResult{}, ErrNoFallbackAccount
	}
	prevID := c.activeAccountID()
	excluded := make(map[string]bool)
	if prevID != "" {
		excluded[prevID] = true
	}
	if strings.TrimSpace(reason) == "" {
		reason = "manual fallback triggered"
	}
	switched, _, err := c.failoverFromAccount(ctx, prevID, errors.New(reason), excluded)
	if !switched {
		if err != nil {
			return AccountFailoverResult{}, err
		}
		return AccountFailoverResult{}, ErrNoFallbackAccount
	}
	active, _, _ := c.AccountPoolSummary()
	return AccountFailoverResult{
		Switched:          true,
		PreviousAccountID: prevID,
		ActiveAccount:     active,
		Reason:            reason,
	}, nil
}

// applyActivatedSessionLocked swaps a validated account into the live Client.
// Caller must hold c.sessionMu.
func (c *Client) applyActivatedSessionLocked(header, psid, psidts, authUser, source string, probe *Client) {
	if source == "" {
		source = CookieSourceAdminAPI
	}
	now := time.Now()
	if c.cookies != nil {
		c.cookies.mu.Lock()
		c.cookies.Secure1PSID = psid
		c.cookies.Secure1PSIDTS = psidts
		c.cookies.UpdatedAt = now
		c.cookies.Source = source
		if saveErr := c.SaveCachedCookies(); saveErr != nil && c.log != nil {
			c.log.Warn("Failed to persist activated account cookies",
				zap.String("source", source),
				zap.Error(saveErr))
		}
		c.cookies.mu.Unlock()
	}

	c.mu.Lock()
	c.authUser = strings.TrimSpace(authUser)
	c.configuredCookieHeader = stripBlockedCookies(header)
	if probe != nil {
		probe.mu.RLock()
		c.configuredCookieHeader = probe.cookieHeader
		c.at = probe.at
		c.pushID = probe.pushID
		c.buildLabel = probe.buildLabel
		c.sessionID = probe.sessionID
		c.language = probe.language
		c.cachedModels = probe.cachedModels
		c.cookieHeader = probe.cookieHeader
		probe.mu.RUnlock()
	} else {
		c.cookieHeader = mergeCookieHeaders(header,
			fmt.Sprintf("__Secure-1PSID=%s; __Secure-1PSIDTS=%s", psid, psidts))
	}
	c.healthy = true
	c.mu.Unlock()

	if c.httpClient != nil && c.cookies != nil {
		c.httpClient.SetCommonCookies(c.cookies.ToHTTPCookies()...)
	}

	if probe != nil {
		c.syncCookiePair(c.liveCookieHeader())
	}
	c.saveLiveSession()
	c.ensureAutoRefresh()
}

func (c *Client) liveCookieHeader() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cookieHeader
}

// ensureHealthyOrFailover activates a healthy fallback account if the current
// client is uninitialized or unhealthy.
func (c *Client) ensureHealthyOrFailover(ctx context.Context, excluded map[string]bool) bool {
	if c.accountPool == nil {
		return false
	}
	c.mu.RLock()
	ready := c.healthy && c.at != ""
	c.mu.RUnlock()
	if ready {
		return true
	}
	switched, _, _ := c.failoverFromAccount(ctx, c.activeAccountID(), errors.New("active session unhealthy"), excluded)
	return switched
}

// failoverFromAccount switches to the next healthy fallback account in the pool.
// Concurrent callers that failed on the same failedAccountID observe the already
// switched healthy session without triggering a second switch.
func (c *Client) failoverFromAccount(ctx context.Context, failedAccountID string, cause error, excluded map[string]bool) (bool, string, error) {
	if c.accountPool == nil {
		return false, "", ErrNoFallbackAccount
	}

	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()

	currentActiveID := c.activeAccountID()
	if failedAccountID != "" && currentActiveID != "" && currentActiveID != failedAccountID && c.IsHealthy() {
		if excluded == nil || !excluded[currentActiveID] {
			return true, currentActiveID, nil
		}
	}

	if failedAccountID != "" {
		c.accountPool.markFailure(failedAccountID, cause)
	}

	skip := make(map[string]bool, len(excluded)+1)
	for id, v := range excluded {
		skip[id] = v
	}
	if failedAccountID != "" {
		skip[failedAccountID] = true
	}

	candidates := c.accountPool.candidateOrder(skip)
	if len(candidates) == 0 {
		c.mu.Lock()
		c.healthy = false
		c.mu.Unlock()
		c.accountPool.saveToDisk(c.log)
		return false, "", ErrNoFallbackAccount
	}

	var lastErr error
	for _, cand := range candidates {
		if ctx.Err() != nil {
			return false, "", ctx.Err()
		}
		psid := cleanCookie(cookieHeaderValue(cand.CookieHeader, "__Secure-1PSID"))
		psidts := cleanCookie(cookieHeaderValue(cand.CookieHeader, "__Secure-1PSIDTS"))
		if psid == "" || psidts == "" {
			err := &CookieValidationError{Reason: "saved account is missing required cookies"}
			c.accountPool.markFailure(cand.ID, err)
			lastErr = err
			continue
		}

		probe, err := c.checkSessionWithAuthUser(ctx, cand.CookieHeader, psid, psidts, cand.AuthUser)
		if err != nil {
			c.accountPool.markFailure(cand.ID, err)
			lastErr = err
			if c.log != nil {
				c.log.Warn("Fallback cookie account check failed",
					zap.String("account_id", cand.ID),
					zap.String("label", cand.Label),
					zap.Error(err))
			}
			continue
		}

		header := cand.CookieHeader
		if probe != nil {
			probe.mu.RLock()
			if probe.cookieHeader != "" {
				header = probe.cookieHeader
			}
			probe.mu.RUnlock()
		}

		c.applyActivatedSessionLocked(header, psid, psidts, cand.AuthUser, cand.Source, probe)
		c.accountPool.setActive(cand.ID)
		c.accountPool.syncActiveCookies(header, cand.Source, time.Now())
		c.accountPool.saveToDisk(c.log)

		if c.log != nil {
			c.log.Warn("Switched to fallback Gemini cookie account",
				zap.String("previous_account_id", failedAccountID),
				zap.String("active_account_id", cand.ID),
				zap.String("label", cand.Label),
				zap.String("reason", sanitizeAccountError(cause)))
		}
		return true, cand.ID, nil
	}

	c.mu.Lock()
	c.healthy = false
	c.mu.Unlock()
	c.accountPool.saveToDisk(c.log)
	if lastErr != nil {
		return false, "", lastErr
	}
	return false, "", ErrNoFallbackAccount
}

func (c *Client) markActiveAccountSucceeded() {
	if c.accountPool == nil {
		return
	}
	if id := c.activeAccountID(); id != "" {
		c.accountPool.markSuccess(id)
		c.accountPool.saveToDisk(c.log)
	}
}

func (c *Client) initFromFallbackAccounts(ctx context.Context, failedID string, configErr error) error {
	if c.accountPool == nil {
		return configErr
	}
	c.accountPool.markFailure(failedID, configErr)
	candidates := c.accountPool.candidateOrder(map[string]bool{failedID: true})
	if len(candidates) == 0 {
		c.accountPool.saveToDisk(c.log)
		return configErr
	}

	for _, cand := range candidates {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		psid := cleanCookie(cookieHeaderValue(cand.CookieHeader, "__Secure-1PSID"))
		psidts := cleanCookie(cookieHeaderValue(cand.CookieHeader, "__Secure-1PSIDTS"))
		if psid == "" || psidts == "" {
			continue
		}

		c.applyCandidateInputsLocked(cand.CookieHeader, psid, psidts, cand.AuthUser, cand.Source)
		if err := c.refreshSessionTokenCompat(ctx); err != nil {
			if rotErr := c.rotateCompat(); rotErr == nil {
				err = c.refreshSessionTokenCompat(ctx)
			}
			if err != nil {
				c.accountPool.markFailure(cand.ID, err)
				continue
			}
		}

		c.accountPool.setActive(cand.ID)
		c.mu.RLock()
		liveHeader := c.cookieHeader
		c.mu.RUnlock()
		c.syncCookiePair(liveHeader)
		_ = c.SaveCachedCookies()
		c.saveLiveSession()
		c.accountPool.syncActiveCookies(liveHeader, cand.Source, time.Now())
		c.accountPool.saveToDisk(c.log)

		if c.log != nil {
			c.log.Info("Initialized Gemini client using fallback cookie account",
				zap.String("account_id", cand.ID),
				zap.String("label", cand.Label))
		}
		c.ensureAutoRefresh()
		return nil
	}

	c.accountPool.saveToDisk(c.log)
	return configErr
}

func (c *Client) applyCandidateInputsLocked(header, psid, psidts, authUser, source string) {
	if c.cookies != nil {
		c.cookies.mu.Lock()
		c.cookies.Secure1PSID = psid
		c.cookies.Secure1PSIDTS = psidts
		c.cookies.UpdatedAt = time.Now()
		c.cookies.Source = source
		c.cookies.mu.Unlock()
	}
	c.mu.Lock()
	c.authUser = strings.TrimSpace(authUser)
	c.configuredCookieHeader = stripBlockedCookies(header)
	c.cookieHeader = ""
	c.at = ""
	c.healthy = false
	c.mu.Unlock()
	if c.httpClient != nil && c.cookies != nil {
		c.httpClient.SetCommonCookies(c.cookies.ToHTTPCookies()...)
	}
}

func isFallbackEligibleError(err error, ctx context.Context, isMediaTool bool) bool {
	if err == nil {
		return false
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var rejected *RequestRejectedError
	if errors.As(err, &rejected) && !rejected.Retryable() {
		return false
	}
	var modelErr *ModelSelectionError
	if errors.As(err, &modelErr) && !modelErr.Unavailable {
		return false
	}
	msg := err.Error()
	if strings.Contains(msg, "invalid thinking level") {
		return false
	}

	if isMediaTool {
		var be *bardError
		if errors.As(err, &be) {
			return true
		}
		return strings.Contains(msg, "client not initialized") ||
			strings.Contains(msg, "authentication failed") ||
			strings.Contains(msg, "status: 401") ||
			strings.Contains(msg, "status: 403") ||
			strings.Contains(msg, "status: 429")
	}

	return true
}

func sanitizeAccountError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(err.Error())
	// Strip anything resembling cookie assignments just in case an upstream message echoes headers.
	for _, secret := range []string{"__Secure-1PSID=", "__Secure-1PSIDTS=", "SAPISID=", "SID="} {
		if idx := strings.Index(msg, secret); idx >= 0 {
			msg = strings.TrimSpace(msg[:idx]) + " [redacted]"
			break
		}
	}
	if len(msg) > maxSanitizedErrorLen {
		msg = msg[:maxSanitizedErrorLen] + "..."
	}
	return msg
}
