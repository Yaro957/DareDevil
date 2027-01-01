package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// A HAR file is what the browser's Network tab exports.
type harFile struct {
	Log struct {
		Entries []struct {
			Request struct {
				Method, URL string
				Headers     []struct{ Name, Value string }
			}
			Response struct {
				Status  int
				Content struct{ MimeType, Text, Encoding string }
			}
		}
	}
}

type call struct {
	u     *url.URL
	hdr   map[string]string // without the login
	login map[string]string
	body  string
}

type account struct {
	name  string
	raw   string                       // everything the account saw
	login map[string]map[string]string // by host
	calls []call
}

var (
	loginHdr = regexp.MustCompile(`(?i)^(cookie|(x-)?sid|(x-|proxy-)?auth.*|.*(token|session|jwt|csrf|xsrf|api-?key|secret|credential|password|assertion).*)$`)
	// loginURL finds logins inside a URL. Such a request can never be sent
	// "without login", so comparing it would prove nothing.
	loginURL = regexp.MustCompile(`(?i)^(.*(token|jwt|session|signature|password|secret).*|sid|sig|auth|api_?key)$`)
	skipHdr  = regexp.MustCompile(`(?i)^(:.*|host|connection|content-.*|accept-encoding|if-.*|sec-.*|origin|referer|range|user-agent|priority|te|x-middleware.*)$`)
	dataMime = regexp.MustCompile(`(?i)(json|xml|text/plain|csv)`)
)

func (a *App) loadHAR(name, path string) (*account, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var h harFile
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, fmt.Errorf("%s is not a HAR file: %w", path, err)
	}
	ac := &account{name: name, login: map[string]map[string]string{}}
	var raw strings.Builder
	seen := map[string]bool{}
	for _, e := range h.Log.Entries {
		u, err := url.Parse(e.Request.URL)
		if err != nil || !a.scope.AllowsURL(u) {
			continue
		}
		c := call{u: u, hdr: map[string]string{}, login: map[string]string{}, body: e.Response.Content.Text}
		if e.Response.Content.Encoding == "base64" {
			d, _ := base64.StdEncoding.DecodeString(c.body)
			c.body = string(d)
		}
		for _, x := range e.Request.Headers {
			switch {
			case loginHdr.MatchString(x.Name):
				c.login[strings.ToLower(x.Name)] = x.Value
			case !skipHdr.MatchString(x.Name):
				c.hdr[x.Name] = x.Value
			}
		}
		if len(c.login) > 0 {
			if ac.login[u.Host] == nil {
				ac.login[u.Host] = map[string]string{}
			}
			for k, v := range c.login { // the latest value of each header
				ac.login[u.Host][k] = v
			}
		}
		inURL := false
		for k := range u.Query() {
			inURL = inURL || loginURL.MatchString(k)
		}
		raw.WriteString(e.Request.URL + "\n" + c.body + "\n")
		if e.Request.Method == "GET" && e.Response.Status == 200 && c.body != "" && dataMime.MatchString(e.Response.Content.MimeType) &&
			!inURL && !risky(u) && !loginPath.MatchString(u.Path) && !seen[u.String()] {
			seen[u.String()] = true
			ac.calls = append(ac.calls, c)
		}
	}
	ac.raw = raw.String()
	if len(ac.login) == 0 {
		return nil, fmt.Errorf("%s has no login in it. In Chrome, turn on DevTools > Settings > Network > \"Allow to generate HAR with sensitive data\", then export with sensitive data", path)
	}
	if len(ac.calls) == 0 {
		return nil, fmt.Errorf("%s has no in-scope API responses. Record it with the Network tab open while you click around", path)
	}
	return ac, nil
}

var wordRe = regexp.MustCompile(`"([^"\\]{5,200})"|\b(\d{5,})\b`)

// private returns values that only the owner's account ever saw. Values in
// the request itself are left out, since a server may just repeat them.
func private(c call, other string) (out []string) {
	req, _ := url.QueryUnescape(c.u.String())
	keys := map[string]bool{}
	for _, m := range wordRe.FindAllStringSubmatchIndex(c.body, -1) {
		isKey := m[2] >= 0 && strings.HasPrefix(strings.TrimLeft(c.body[m[1]:], " \n\r\t"), ":")
		var v string
		if m[2] >= 0 {
			v = c.body[m[2]:m[3]]
		} else {
			v = c.body[m[4]:m[5]]
		}
		if !isKey && !keys[v] && !strings.Contains(req, v) && !strings.Contains(other, v) {
			keys[v] = true
			out = append(out, v)
		}
	}
	return out
}

func ownsURL(u *url.URL, other string) bool {
	var parts []string
	parts = append(parts, strings.Split(u.Path, "/")...)
	for _, vs := range u.Query() {
		parts = append(parts, vs...)
	}
	for _, p := range parts {
		if len(p) >= 2 && !strings.Contains(other, p) {
			return true
		}
	}
	return false
}

func hits(body string, vals []string) (n int) {
	for _, v := range vals {
		if strings.Contains(body, v) {
			n++
		}
	}
	return
}

// compare replays each account's GETs with the other account's login, and
// with no login. Both accounts must be the user's own.
func (a *App) compare(ctx context.Context, args []string) (err error) {
	if len(args) != 2 {
		return errors.New("usage: daredevil compare A.har B.har (two accounts you own)")
	}
	A, err := a.loadHAR("A", args[0])
	if err != nil {
		return err
	}
	B, err := a.loadHAR("B", args[1])
	if err != nil {
		return err
	}
	for h, l := range A.login {
		for k, v := range l {
			if B.login[h][k] == v && (k == "authorization" || k == "cookie") {
				return errors.New("both files use the same login, so there is nothing to compare")
			}
		}
	}
	send := func(c call, login map[string]string) (*Resp, error) {
		hdr := map[string]string{}
		for k, v := range c.hdr {
			hdr[k] = v
		}
		for k, v := range login {
			hdr[k] = v
		}
		return a.client.Get(ctx, c.u.String(), hdr, 5<<20)
	}
	var found []*Finding
	// Whatever was found is kept, also when the run stops early. Leads from
	// other account pairs stay until ignored or confirmed.
	defer func() {
		a.store.Replace("compare", found, false)
		err = errors.Join(err, a.store.Save())
	}()
	skip := func(c call, err error) bool { // one bad request is no reason to stop
		if ctx.Err() != nil || errors.Is(err, errBudget) {
			return false
		}
		a.warn("%s: %v", c.u.Path, err)
		return true
	}
	for _, d := range [][2]*account{{A, B}, {B, A}} {
		me, owner := d[0], d[1]
		// Calls that returned something private say most about the login.
		check := slices.Clone(me.calls)
		personal := map[*url.URL]bool{}
		for _, c := range check {
			personal[c.u] = len(private(c, owner.raw)) > 0
		}
		sort.SliceStable(check, func(i, j int) bool { return personal[check[i].u] && !personal[check[j].u] })
		// A dead login would make everything look secure.
		alive := false
		for _, c := range check[:min(len(check), 5)] {
			own := private(c, owner.raw)
			r, err := send(c, me.login[c.u.Host])
			if err != nil {
				if skip(c, err) {
					continue
				}
				return err
			}
			anon, err := send(c, nil)
			if err != nil {
				if skip(c, err) {
					continue
				}
				return err
			}
			if r.Status == 200 && (anon.Status == 401 || anon.Status == 403 || hits(string(r.Body), own) > hits(string(anon.Body), own)) {
				alive = true
				break
			}
		}
		if !alive {
			return fmt.Errorf("account %s's login no longer works. Log in again, record a new HAR and run this straight away, without logging out", me.name)
		}
		tested, denied, unclear := 0, 0, 0
		for _, c := range owner.calls {
			login := me.login[c.u.Host]
			vals := private(c, me.raw)
			if len(login) == 0 || len(vals) == 0 || !ownsURL(c.u, me.raw) {
				unclear++
				continue
			}
			if tested >= a.perHost {
				a.warn("stopped at %d requests (raise -per-host)", a.perHost)
				break
			}
			tested++
			what := uuidRe.ReplaceAllString(c.u.Path, "{id}")
			anon, err := send(c, nil)
			if err != nil {
				if skip(c, err) {
					unclear++
					continue
				}
				return err
			}
			if n := hits(string(anon.Body), vals); anon.Status == 200 && n > 0 {
				found = append(found, &Finding{Class: "no-auth", Rank: 1, Host: c.u.Host, URL: c.u.String(), Title: what + " shows an account's data without login",
					Evidence: fmt.Sprintf("HTTP 200 without login, with %d of %d values that only account %s should see", n, len(vals), owner.name),
					Next:     "Check that this data is not meant to be public, then repeat it in a private window."})
				continue
			}
			r, err := send(c, login)
			if err != nil {
				if skip(c, err) {
					unclear++
					continue
				}
				return err
			}
			if n := hits(string(r.Body), vals); r.Status == 200 && n > 0 {
				found = append(found, &Finding{Class: "idor", Rank: 1, Host: c.u.Host, URL: c.u.String(), Title: what + " shows one account's data to another",
					Evidence: fmt.Sprintf("Account %s's login got HTTP 200, with %d of %d values that only account %s had seen", me.name, n, len(vals), owner.name),
					Next:     "Make sure the two accounts share no organization, project or invite. Then repeat it by hand and save both responses. Do not try IDs from anyone else."})
			} else {
				denied++
			}
		}
		a.say("compare  %s's login on %s's data: %d requests tested, %d gave nothing private, %d had nothing to compare", me.name, owner.name, tested, denied, unclear)
	}
	return nil
}
