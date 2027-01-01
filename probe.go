package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	markPrefix = "dzq"
	markTail   = `'"<b>\z</script>` // harmless: it can show missing escaping but runs nothing
)

func nonce() string {
	b := make([]byte, 4)
	rand.Read(b)
	return markPrefix + hex.EncodeToString(b)
}

var (
	// Paths that could change something, even with a GET.
	riskyPath  = regexp.MustCompile(`(?i)(log-?out|sign-?out|delete|remove|destroy|purge|cancel|revoke|unsubscribe|activate|reset|confirm|verify|approve|accept|pay|checkout|send|invite)`)
	staticPath = regexp.MustCompile(`(?i)\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|pdf|zip|mp4|webp)$`)
	loginPath  = regexp.MustCompile(`(?i)/(auth|oauth2?|saml|sso|login|sign-?in|sign-?up|recovery)(/|$)`)
	publicPath = regexp.MustCompile(`(?i)(health|ping|status|version|public|config|providers|/me/?$|session|csrf|locale|i18n)`)
	rawScript  = regexp.MustCompile(`^[^\n]{0,14}<b>[^\n]{0,3}</script>`)
	rawTag     = regexp.MustCompile(`^[^<>\n]{0,14}<b>`)
	breakDbl   = regexp.MustCompile(`^(?:'|\\'|\\u0027|\\x27|&#0?39;|&#x27;|&apos;)?"`)
)

var (
	verbParam = regexp.MustCompile(`(?i)^(action|act|do|cmd|command|op|operation|method|task|mode|event|func|function|query|a|m)$`)
	verbValue = regexp.MustCompile(`(?i)(log-?off|disable|unlink|drop|wipe|refund|transfer|create|update|edit|insert|upload|mutation|^add|^set|^save|^write)`)
)

// risky reports whether a GET could change something, judging by the path,
// the parameter names and the values of action-like parameters.
func risky(u *url.URL) bool {
	if riskyPath.MatchString(u.Path) {
		return true
	}
	for k, vs := range u.Query() {
		if riskyPath.MatchString(k) {
			return true
		}
		for _, v := range vs {
			if verbParam.MatchString(k) && (riskyPath.MatchString(v) || verbValue.MatchString(v)) {
				return true
			}
		}
	}
	return false
}

// openQuote returns the quote character still open at the end of s, or 0.
func openQuote(s string) byte {
	var q byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case q != 0 && c == '\\':
			i++
		case q != 0 && c == q:
			q = 0
		case q == 0 && (c == '"' || c == '\'' || c == '`'):
			q = c
		}
	}
	return q
}

// reflection says how a marker came back, or "" if it was escaped or absent.
func reflection(body, mark string) (where, evidence string) {
	low := asciiLower(body)
	// The cap keeps a page that repeats the marker from costing n^2.
	for off, n := 0, 0; n < 200; n++ {
		i := strings.Index(body[off:], mark)
		if i < 0 {
			return "", ""
		}
		at := off + i
		off = at + len(mark)
		tail := body[off:min(len(body), off+80)]
		breaks := func(q byte) bool {
			return q == '\'' && strings.HasPrefix(tail, "'") || q == '"' && breakDbl.MatchString(tail)
		}
		open := strings.LastIndex(low[:at], "<script")
		if open >= 0 && open > strings.LastIndex(low[:at], "</script") {
			if gt := strings.IndexByte(body[open:at], '>'); gt >= 0 {
				q := openQuote(body[open+gt+1 : at])
				if rawScript.MatchString(tail) || breaks(q) || q == 0 && rawTag.MatchString(tail) {
					return "inside an inline script", clip(body, at, 100, 80)
				}
				continue
			}
		}
		if lt := strings.LastIndexByte(body[:at], '<'); lt > strings.LastIndexByte(body[:at], '>') {
			if breaks(openQuote(body[lt:at])) {
				return "inside an HTML attribute", clip(body, at, 100, 80)
			}
			continue
		}
		if rawTag.MatchString(tail) {
			return "in the page HTML", clip(body, at, 100, 80)
		}
	}
	return "", ""
}

// asciiLower keeps every byte in place. strings.ToLower does not: it can
// change the length of the text, and offsets would then point elsewhere.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// guessed returns, for each live page, the parameter names its code reads.
func (a *App) guessed(pages []*Page) (out []endpoint) {
	for _, p := range pages {
		set := map[string]bool{}
		for _, s := range p.Scripts {
			if b, err := os.ReadFile(a.hunt(s.File)); err == nil {
				for k := range jsParams(string(b)) {
					set[k] = true
				}
			}
		}
		names := sorted(set)
		sort.SliceStable(names, func(i, j int) bool {
			return redirectRe.MatchString(names[i]) && !redirectRe.MatchString(names[j])
		})
		if u, err := url.Parse(p.URL); err == nil && len(names) > 0 {
			names = names[:min(len(names), 25)]
			out = append(out, endpoint{u: u, params: names, guess: true, key: "code " + shape(u, names)})
		}
	}
	return out
}

func with(u *url.URL, kv map[string]string) string {
	c := *u
	q := c.Query()
	for k, v := range kv {
		q.Set(k, v)
	}
	c.RawQuery = q.Encode()
	return c.String()
}

func (a *App) stageProbe(ctx context.Context) error {
	pages, err := a.loadPages()
	if err != nil {
		return err
	}
	lines, err := readLines(a.hunt("routes.txt"))
	if err != nil {
		return fmt.Errorf("run the leads stage first: %w", err)
	}
	var found []*Finding
	t := a.loadTested("tested.json")
	complete := true
	failed, answered := false, map[string]bool{} // only an answered request counts as a test
	loaded := map[string]map[string]bool{}       // scripts seen while probing, by host
	get := func(raw string, hdr map[string]string) *Resp {
		r, err := a.client.Get(ctx, raw, hdr, 5<<20)
		if err != nil {
			if complete && !errors.Is(err, errScope) {
				a.warn("probe: %v", err)
			}
			complete = complete && errors.Is(err, errScope)
			failed = true
			return nil
		}
		if r.Status == 429 || r.Status == 503 {
			failed, complete = true, false
			return nil
		}
		answered[raw] = true
		if r.html() {
			for _, s := range scriptURLs(r) {
				if loaded[r.URL.Host] == nil {
					loaded[r.URL.Host] = map[string]bool{}
				}
				loaded[r.URL.Host][s] = true
			}
		}
		return r
	}
	stop := func() bool { return ctx.Err() != nil || a.client.count() >= a.client.budget }

	live, first := map[string]bool{}, map[string]*Page{}
	for _, p := range pages {
		if u, err := url.Parse(p.Live); err == nil {
			live[u.Host] = true
		}
		if first[p.Host] == nil {
			first[p.Host] = p
		}
	}

	// Routes first: there are few, and they find the bigger bugs.
	for h, p := range first {
		if key := "next " + h; !t.set[key] && !stop() {
			failed = false
			found = append(found, a.probeNext(p, get)...)
			t.set[key] = !stop() && !failed
		}
		var routes []string
		for _, l := range lines {
			if lh, r, ok := strings.Cut(l, " "); ok && lh == h && !riskyPath.MatchString(r) && !staticPath.MatchString(r) && !t.set["route "+l] {
				routes = append(routes, r)
			}
		}
		if len(routes) == 0 || stop() {
			continue
		}
		if len(routes) > a.perHost {
			a.warn("%s: %d of %d routes this run, run again for more", h, a.perHost, len(routes))
			routes = routes[:a.perHost]
		}
		fs, summary := probeRoutes(p, routes, get)
		found = append(found, fs...)
		a.say("probe  %-32s %s", h, summary)
		if base, err := url.Parse(p.URL); err == nil && !stop() {
			for _, r := range routes {
				if answered[base.Scheme+"://"+base.Host+r] {
					t.set["route "+h+" "+r] = true
				}
			}
		}
	}

	eps := append(append(a.guessed(pages), a.mined()...), a.archived(live)...)
	perHost, sent, left := map[string]int{}, 0, 0
	for _, e := range eps {
		if t.set[e.key] {
			continue
		}
		if stop() || perHost[e.u.Host] >= a.perHost {
			left++
			continue
		}
		perHost[e.u.Host]++
		sent++
		failed = false
		found = append(found, a.probeParams(e, get)...)
		t.set[e.key] = !stop() && !failed
	}
	a.say("probe  %d endpoints with parameters tested, %d left for later runs", sent, left)
	for k, v := range t.set {
		if !v {
			delete(t.set, k)
		}
	}
	// Findings first: an endpoint marked tested is not looked at again.
	a.store.Replace("probe", found, complete && a.retest && left == 0)
	if err := a.store.Save(); err != nil {
		return err
	}
	if err := t.save(); err != nil {
		return err
	}

	// Pages reached by probing may load scripts the first page did not.
	more := 0
	for h, set := range loaded {
		if p := first[h]; p != nil && !stop() {
			n := len(p.Scripts)
			a.store.Replace("js", a.addScripts(ctx, p, sorted(set), a.client.budget), false)
			more += len(p.Scripts) - n
		}
	}
	if more == 0 {
		return nil
	}
	a.say("probe  %d new scripts found on the way", more)
	if err := a.savePages(pages); err != nil {
		return err
	}
	return a.stageLeads(ctx)
}

// probeNext checks a Next.js site for CVE-2025-29927, where a header makes
// the server skip its login redirect.
func (a *App) probeNext(p *Page, get func(string, map[string]string) *Resp) (out []*Finding) {
	next := false
	for _, s := range p.Scripts {
		next = next || strings.Contains(s.URL, "/_next/")
	}
	if !next {
		return nil
	}
	base, err := url.Parse(p.URL)
	if err != nil {
		return nil
	}
	paths := map[string]bool{"/": true}
	lines, _ := readLines(filepath.Join(a.dir, "recon", "archives", "urls_all.txt"))
	for _, l := range lines {
		if u, err := url.Parse(l); err == nil && u.Host == base.Host && len(paths) < 6 && !uuidRe.MatchString(u.Path) &&
			!staticPath.MatchString(u.Path) && !riskyPath.MatchString(u.Path) && !loginPath.MatchString(u.Path) && !strings.HasPrefix(u.Path, "/_next") {
			paths[u.Path] = true
		}
	}
	toLogin := func(r *Resp) bool {
		return r != nil && r.Status >= 300 && r.Status < 400 && loginPath.MatchString(strings.SplitN(r.Header.Get("Location"), "?", 2)[0])
	}
	for _, path := range sorted(paths) {
		raw := base.Scheme + "://" + base.Host + path
		if !toLogin(get(raw, nil)) {
			continue
		}
		for _, m := range []string{"middleware", "src/middleware"} {
			v := strings.TrimSuffix(strings.Repeat(m+":", 5), ":")
			if r := get(raw, map[string]string{"x-middleware-subrequest": v}); r != nil && r.Status == 200 {
				return append(out, &Finding{Class: "auth-bypass", Rank: 1, Host: base.Host, URL: raw, Title: path + " opens without login using a header",
					Evidence: "Without the header: redirect to login\nWith x-middleware-subrequest: " + v + "\nHTTP 200",
					Next:     "CVE-2025-29927. Check whether the page holds real data, or only an empty shell that still asks the API for a login."})
			}
		}
	}
	return nil
}

func (a *App) probeParams(e endpoint, get func(string, map[string]string) *Resp) (out []*Finding) {
	check := func(marks map[string]string) {
		kv := map[string]string{}
		for p, m := range marks {
			kv[p] = m + markTail
		}
		raw := with(e.u, kv)
		r := get(raw, nil)
		if r == nil || !r.html() {
			return
		}
		for p, m := range marks {
			where, ev := reflection(string(r.Body), m)
			if where == "" {
				continue
			}
			out = append(out, &Finding{Class: "reflected-xss", Rank: 1, Host: e.u.Host, URL: raw,
				Title: fmt.Sprintf("%s: %s is not escaped %s", e.u.Path, p, where), Evidence: redact(ev),
				Next: "Open it in a browser and try to get alert(document.domain) to run. If the program excludes reflected XSS, check whether this origin holds tokens or logged-in actions."})
		}
	}
	if e.guess {
		marks := map[string]string{}
		for _, p := range e.params {
			marks[p] = nonce()
		}
		check(marks)
	} else {
		for _, p := range e.params {
			check(map[string]string{p: nonce()})
		}
	}
	for i, p := range e.params {
		if !redirectRe.MatchString(p) || e.guess && i >= 5 {
			continue
		}
		// Links that a weak check may take for this site. They are only worth
		// sending where the parameter really drives a redirect.
		self, redirects := e.u.Hostname(), false
		for n, form := range []string{"https://%s/", "//%s/", "HTTPS://" + self + "%%23@%s/", "https://" + self + "@%s/", "https://" + self + ".%s/", `/\%s/`} {
			if n == 2 && !redirects {
				break
			}
			host := nonce() + ".example.com"
			raw := with(e.u, map[string]string{p: fmt.Sprintf(form, host)})
			r := get(raw, nil)
			if r == nil || r.Status < 300 || r.Status > 399 {
				continue
			}
			redirects = true
			to := r.Header.Get("Location")
			if got := landsOn(r.URL, to); got == host || got == self+"."+host {
				f := &Finding{Class: "open-redirect", Rank: 4, Host: e.u.Host, URL: raw,
					Title: fmt.Sprintf("%s: %s redirects to any site", e.u.Path, p), Evidence: "Location: " + to,
					Next: "Low severity alone. Check whether a login code or token is ever added to this redirect."}
				if n >= 2 {
					f.Rank, f.Title = 3, fmt.Sprintf("%s: %s has a redirect check that can be bypassed", e.u.Path, p)
				}
				out = append(out, f)
				break
			}
		}
	}
	return out
}

// landsOn returns the host a browser would open for a Location header.
// Browsers read a backslash before the query as a slash.
func landsOn(base *url.URL, loc string) string {
	end := len(loc)
	if i := strings.IndexAny(loc, "?#"); i >= 0 {
		end = i
	}
	u, err := base.Parse(strings.ReplaceAll(loc[:end], `\`, "/") + loc[end:])
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func probeRoutes(p *Page, routes []string, get func(string, map[string]string) *Resp) (out []*Finding, summary string) {
	base, err := url.Parse(p.URL)
	if err != nil {
		return nil, "bad page URL"
	}
	abs := func(path string) string { return base.Scheme + "://" + base.Host + path }
	type res struct {
		route string
		r     *Resp
	}
	var open, early []res
	var guarded []string
	var control string
	if len(routes) > 0 {
		if c := get(abs("/api/"+nonce()), nil); c != nil && c.Status == 200 {
			control = string(c.Body)
		}
	}
	for _, rt := range routes {
		r := get(abs(rt), nil)
		if r == nil {
			continue
		}
		switch {
		case r.Status == 401 || r.Status == 403:
			guarded = append(guarded, rt)
		case r.Status == 200 && !r.html() && len(r.Body) > 0 && string(r.Body) != control:
			open = append(open, res{rt, r})
		case loginPath.MatchString(rt):
			// Login routes have to work before login.
		case r.Status == 400 || r.Status == 422 || r.Status == 500:
			early = append(early, res{rt, r})
		}
	}
	for _, x := range open {
		f := &Finding{Class: "no-auth", Rank: 2, Host: p.Host, URL: abs(x.route), Title: x.route + " answers without login",
			Evidence: clip(redact(clip(string(x.r.Body), 0, 0, 3000)), 0, 0, 300),
			Next:     "Decide whether this data is meant to be public. If it belongs to other people, stop and report it."}
		if publicPath.MatchString(x.route) {
			f.Status, f.Note = Ignored, "the name suggests it is public on purpose"
		}
		out = append(out, f)
	}
	if len(guarded) > 0 {
		for _, x := range early {
			out = append(out, &Finding{Class: "no-auth", Rank: 5, Host: p.Host, URL: abs(x.route), Title: x.route + " reads the request before asking for login",
				Evidence: fmt.Sprintf("HTTP %d, while %d other routes answer 401/403\n%s", x.r.Status, len(guarded), clip(redact(clip(string(x.r.Body), 0, 0, 3000)), 0, 0, 200)),
				Next:     "Send a valid request with your own account and IDs, then repeat it logged out and from a second account you own."})
		}
	}
	targets := []string{abs(base.Path)}
	for _, x := range open {
		targets = append(targets, abs(x.route))
	}
	for _, g := range guarded {
		targets = append(targets, abs(g))
	}
	for _, t := range targets[:min(len(targets), 6)] {
		for _, o := range []string{"https://" + nonce() + ".example.com", "null", "https://" + base.Hostname() + ".example.com"} {
			r := get(t, map[string]string{"Origin": o})
			if r != nil && r.Header.Get("Access-Control-Allow-Origin") == o && r.Header.Get("Access-Control-Allow-Credentials") == "true" {
				u, _ := url.Parse(t)
				out = append(out, &Finding{Class: "cors", Rank: 3, Host: p.Host, URL: t, Title: u.Path + " trusts other sites with credentials",
					Evidence: "Origin: " + o + "\nAccess-Control-Allow-Origin: " + o + "\nAccess-Control-Allow-Credentials: true",
					Next:     "Prove it from a page on another site, reading your own account's data in a real browser. Cookies must be sent cross-site for this to work."})
				break
			}
		}
	}
	return out, fmt.Sprintf("%d routes: %d need login, %d open, %d answer early", len(routes), len(guarded), len(open), len(early))
}
