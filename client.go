package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	errBudget  = errors.New("request budget used up (raise -budget)")
	errScope   = errors.New("out of scope")
	errBackoff = errors.New("host failed or rate limited us 3 times in a row, skipped")
)

// Client is the only way Daredevil talks to a target. It sends GETs only,
// checks scope on every request and never follows a redirect by itself. It
// sends a login only when the compare command passes one in.
type Client struct {
	scope  *Scope
	http   *http.Client
	gap    time.Duration
	budget int
	log    io.Writer

	mu   sync.Mutex
	next time.Time
	sent int
	bad  map[string]int
}

type Resp struct {
	URL       *url.URL
	Status    int
	Header    http.Header
	Body      []byte
	Truncated bool
}

func (r *Resp) html() bool {
	ct := r.Header.Get("Content-Type")
	return ct == "" || strings.Contains(ct, "html")
}

func newClient(s *Scope, rate float64, budget int, log io.Writer) *Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = 20 * time.Second
	return &Client{scope: s, gap: time.Duration(float64(time.Second) / rate), budget: budget, log: log, bad: map[string]int{},
		http: &http.Client{Timeout: 3 * time.Minute, Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *Client) reserve(ctx context.Context, host string) error {
	c.mu.Lock()
	if c.bad[host] >= 3 {
		c.mu.Unlock()
		return errBackoff
	}
	if c.sent >= c.budget {
		c.mu.Unlock()
		return errBudget
	}
	c.sent++
	now := time.Now()
	if c.next.Before(now) {
		c.next = now
	}
	wait := c.next.Sub(now)
	c.next = c.next.Add(c.gap)
	c.mu.Unlock()
	select {
	case <-time.After(wait):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) Get(ctx context.Context, raw string, hdr map[string]string, limit int64) (*Resp, error) {
	return c.send(ctx, http.MethodGet, raw, hdr, limit)
}

// send is for GET and HEAD only.
func (c *Client) send(ctx context.Context, method, raw string, hdr map[string]string, limit int64) (*Resp, error) {
	if method != http.MethodGet && method != http.MethodHead {
		return nil, errors.New("only GET and HEAD are allowed")
	}
	req, err := http.NewRequestWithContext(ctx, method, raw, nil)
	if err != nil {
		return nil, err
	}
	u := req.URL
	if !c.scope.AllowsURL(u) {
		return nil, fmt.Errorf("%w: %s", errScope, u.Hostname())
	}
	if err := c.reserve(ctx, u.Host); err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; security-research)")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() == nil { // being stopped is not the host's fault
			c.note(method, u, 0)
		}
		return nil, err
	}
	defer res.Body.Close()
	c.note(method, u, res.StatusCode)
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, err
	}
	r := &Resp{URL: u, Status: res.StatusCode, Header: res.Header, Body: b}
	if int64(len(b)) > limit {
		r.Body, r.Truncated = b[:limit], true
	}
	return r, nil
}

func (c *Client) note(method string, u *url.URL, status int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if status == 0 || status == 429 || status == 503 {
		c.bad[u.Host]++
	} else {
		c.bad[u.Host] = 0
	}
	fmt.Fprintf(c.log, "%s %d %s %s\n", time.Now().Format(time.RFC3339), status, method, redact(u.String()))
}

// Follow gets a page and follows redirects while they stay in scope. With
// errScope it also returns the last page that was in scope.
func (c *Client) Follow(ctx context.Context, raw string, limit int64) (*Resp, error) {
	var last *Resp
	for i := 0; i < 6; i++ {
		r, err := c.Get(ctx, raw, nil, limit)
		if errors.Is(err, errScope) {
			return last, err
		}
		if err != nil {
			return nil, err
		}
		last = r
		loc := r.Header.Get("Location")
		if r.Status < 300 || r.Status > 399 || loc == "" {
			return r, nil
		}
		n, err := r.URL.Parse(loc)
		if err != nil {
			return nil, err
		}
		raw = n.String()
	}
	return nil, errors.New("too many redirects")
}

var (
	secretParam = regexp.MustCompile(`(?i)^(.*token.*|code|hash|sig|signature|.*secret.*|.*password.*|pass|pwd|session.*|sid|jwt|auth|authorization|api_?key|key|email|x-amz-.*|otp|ticket|assertion|samlresponse)$`)
	uuidRe      = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	jwtRe       = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_.-]+`)
	kvRe        = regexp.MustCompile(`([?&#;])([^=&#?;]+)=([^&#;]*)`)
	jsonRe      = regexp.MustCompile(`(?i)("[^"]*(?:token|secret|password|passwd|jwt|api_?key|session)[^"]*"\s*:\s*)"[^"]*"?`)
	insideRe    = regexp.MustCompile(`(?i)(token|code|password|secret)=`)
)

func redact(s string) string {
	s = kvRe.ReplaceAllStringFunc(s, func(m string) string {
		p := kvRe.FindStringSubmatch(m)
		if secretParam.MatchString(p[2]) && !strings.Contains(p[3], markPrefix) {
			return p[1] + p[2] + "=[REDACTED]"
		}
		return m
	})
	s = jsonRe.ReplaceAllString(s, `${1}"[REDACTED]"`)
	return jwtRe.ReplaceAllString(s, "[JWT]")
}

// scrub makes an archived URL safe to request. Values that may be someone
// else's login or data are replaced, so the endpoint is still tested. It
// returns false if the path itself points at someone's data.
func scrub(u *url.URL) bool {
	if uuidRe.MatchString(u.Path) || strings.Contains(u.Path, "@") || jwtRe.MatchString(u.Path) {
		return false
	}
	q := u.Query()
	for k, vs := range q {
		for i, v := range vs {
			plainURL := strings.HasPrefix(v, "https://") && !strings.ContainsAny(v, "?#@")
			if v != "" && (secretParam.MatchString(k) && !plainURL || uuidRe.MatchString(v) || jwtRe.MatchString(v) || strings.Contains(v, "@") || insideRe.MatchString(v)) {
				vs[i] = "1"
			}
		}
	}
	u.RawQuery, u.Fragment = q.Encode(), ""
	return true
}

func writeFile(p string, b []byte) error { return os.WriteFile(p, b, 0o600) }

func (c *Client) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sent
}
