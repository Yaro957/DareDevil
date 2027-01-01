package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func proj(t *testing.T, srv *httptest.Server, params string) string {
	d := t.TempDir()
	write(t, d+"/scope/scope.txt", "127.0.0.1\n")
	write(t, d+"/scope/out_of_scope.txt", "")
	write(t, d+"/recon/live/live.jsonl", `{"url":"`+srv.URL+`"}`+"\n")
	write(t, d+"/recon/filtered/urls_params.txt", params)
	return d
}

type rec struct {
	sync.Mutex
	urls []string
}

func (r *rec) add(s string) { r.Lock(); r.urls = append(r.urls, s); r.Unlock() }
func (r *rec) has(s string) bool {
	r.Lock()
	defer r.Unlock()
	return strings.Contains(strings.Join(r.urls, "\n"), s)
}

// D1: state-changing verbs in the query string.
func TestAuditRiskyQuery(t *testing.T) {
	var got rec
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.add(r.URL.String())
		w.Header().Set("Content-Type", "text/html")
	}))
	defer srv.Close()
	d := proj(t, srv, srv.URL+"/index.php?action=delete&id=5\n"+srv.URL+"/ok.php?q=5\n")
	if err := run([]string{"-dir", d, "-rate", "50"}); err != nil {
		t.Fatal(err)
	}
	if got.has("action=delete") {
		t.Error("requested a URL whose query says delete")
	}
	if !got.has("/ok.php") {
		t.Error("harmless endpoint was not tested")
	}
}

type he struct{ url, hdr, body string }

func mkhar(t *testing.T, p string, es []he) string {
	var out []string
	for _, e := range es {
		out = append(out, fmt.Sprintf(`{"request":{"method":"GET","url":%q,"headers":[%s]},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, e.url, e.hdr, e.body))
	}
	write(t, p, `{"log":{"entries":[`+strings.Join(out, ",")+`]}}`)
	return p
}
func h(n, v string) string { return fmt.Sprintf(`{"name":%q,"value":%q}`, n, v) }

// D1b: compare replays with a live login.
func TestAuditRiskyQueryCompare(t *testing.T) {
	d := t.TempDir()
	write(t, d+"/scope/scope.txt", "127.0.0.1\n")
	write(t, d+"/scope/out_of_scope.txt", "")
	sc, _ := loadScope(d)
	a := &App{dir: d, scope: sc}
	p := mkhar(t, d+"/a.har", []he{{"http://127.0.0.1/x?action=deleteProject&id=77", h("Cookie", "s=A"), `{"v":"something"}`}, {"http://127.0.0.1/y", h("Cookie", "s=A"), `{"v":"something"}`}})
	ac, err := a.loadHAR("A", p)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range ac.calls {
		if strings.Contains(c.u.RawQuery, "delete") {
			t.Error("compare would replay", c.u)
		}
	}
}

// D2: endpoints marked tested though no request was sent.
func TestAuditBackoffMarkedTested(t *testing.T) {
	var got rec
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.add(r.URL.Path)
		if r.URL.Path != "/" {
			w.WriteHeader(429)
		}
	}))
	defer srv.Close()
	var l []string
	for _, c := range "abcdefghij" {
		l = append(l, srv.URL+"/page"+strings.ToUpper(string(c))+"?q=1")
	}
	d := proj(t, srv, strings.Join(l, "\n"))
	if err := run([]string{"-dir", d, "-rate", "50"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(d + "/hunt/tested.json")
	var keys []string
	json.Unmarshal(b, &keys)
	n := 0
	for _, k := range keys {
		if strings.Contains(k, "/page") {
			n++
		}
	}
	if n > 0 {
		t.Errorf("%d of 10 endpoints recorded as tested; none got a usable answer", n)
	}
}

// D3: IDN mapping walks round an exclusion.
func TestAuditUnicodeHost(t *testing.T) {
	s := &Scope{in: []string{"*.target.test"}, out: []string{"router.target.test"}}
	var dialed string
	c := newClient(s, 50, 10, io.Discard)
	c.http.Transport = &http.Transport{DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = addr
		return nil, fmt.Errorf("stop")
	}}
	c.Get(context.Background(), "http://\uff52outer.target.test/", nil, 10)
	if dialed != "" {
		t.Error("excluded host was dialed:", dialed)
	}
}

func TestAuditScopeSyntax(t *testing.T) {
	for _, l := range []string{"*.com", "a..target.test"} {
		d := t.TempDir()
		write(t, d+"/scope/scope.txt", "x.target.test\n"+l+"\n")
		write(t, d+"/scope/out_of_scope.txt", "")
		if _, err := loadScope(d); err == nil {
			t.Errorf("accepted %q, which Subastra refuses", l)
		}
	}
	d := t.TempDir()
	write(t, d+"/scope/scope.txt", "x.target.test # main app\n")
	write(t, d+"/scope/out_of_scope.txt", "")
	if _, err := loadScope(d); err != nil {
		t.Error("refused a comment Subastra allows:", err)
	}
}

// D4: last request wins, so a cookie-only image drops the bearer token.
func TestAuditLoginMerge(t *testing.T) {
	d := t.TempDir()
	write(t, d+"/scope/scope.txt", "127.0.0.1\n")
	write(t, d+"/scope/out_of_scope.txt", "")
	sc, _ := loadScope(d)
	a := &App{dir: d, scope: sc}
	ac, err := a.loadHAR("A", mkhar(t, d+"/a.har", []he{
		{"http://127.0.0.1/api/me1", h("Authorization", "Bearer A") + "," + h("Cookie", "c=1"), `{"v":"something"}`},
		{"http://127.0.0.1/logo", h("Cookie", "c=1"), `{}`}}))
	if err != nil {
		t.Fatal(err)
	}
	if ac.login["127.0.0.1"]["authorization"] == "" {
		t.Error("Authorization was lost:", ac.login)
	}
}

// D5: five public calls first, login is fine.
func TestAuditLiveness(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/pub") {
			io.WriteString(w, `{"v":"public text"}`)
			return
		}
		c := r.Header.Get("Cookie")
		if c == "" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprintf(w, `{"v":"private-of-%s"}`, strings.TrimPrefix(c, "s="))
	}))
	defer srv.Close()
	d := proj(t, srv, "")
	mk := func(n string) string {
		var es []he
		for i := range 5 {
			es = append(es, he{fmt.Sprintf("%s/pub%d", srv.URL, i), h("Cookie", "s="+n), `{"v":"public text"}`})
		}
		return mkhar(t, d+"/"+n+".har", append(es, he{srv.URL + "/obj/id-" + n, h("Cookie", "s="+n), `{"v":"private-of-` + n + `"}`}))
	}
	if err := run([]string{"-dir", d, "-rate", "50", "compare", mk("aaaaa"), mk("bbbbb")}); err != nil {
		t.Error("working logins rejected:", err)
	}
}

// D6: custom login header is sent in the "no login" request.
func TestAuditCustomAuthHeader(t *testing.T) {
	d := t.TempDir()
	write(t, d+"/scope/scope.txt", "127.0.0.1\n")
	write(t, d+"/scope/out_of_scope.txt", "")
	sc, _ := loadScope(d)
	a := &App{dir: d, scope: sc}
	for _, n := range []string{"Access-Token", "X-Session-Id", "Private-Token", "Api-Key", "X-JWT-Assertion", "Session"} {
		ac, err := a.loadHAR("A", mkhar(t, d+"/a.har", []he{{"http://127.0.0.1/api/o1", h("Cookie", "c=1") + "," + h(n, "SECRET-A"), `{"v":"something"}`}}))
		if err != nil {
			t.Fatal(err)
		}
		if ac.calls[0].hdr[n] != "" {
			t.Errorf("%s would be sent in the request meant to have no login", n)
		}
	}
}

// D7: an error midway loses leads already found; a second compare erases the first.
func TestAuditCompareKeepsLeads(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/slow") && r.Header.Get("Cookie") == "" {
			hj, _, _ := w.(http.Hijacker).Hijack()
			hj.Close()
			return
		}
		if r.Header.Get("Cookie") == "" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		p := strings.Split(r.URL.Path, "/")
		fmt.Fprintf(w, `{"v":"private-of-%s"}`, p[len(p)-1])
	}))
	defer srv.Close()
	d := proj(t, srv, "")
	mk := func(n string, paths ...string) string {
		var es []he
		for _, p := range paths {
			es = append(es, he{srv.URL + p + n, h("Cookie", "s="+n), `{"v":"private-of-` + n + `"}`})
		}
		return mkhar(t, d+"/"+n+".har", es)
	}
	count := func() int { s, _ := openStore(d); return len(s.All) }
	run([]string{"-dir", d, "-rate", "50", "compare", mk("aaaaa", "/one/", "/slow/"), mk("bbbbb", "/one/", "/slow/")})
	if count() == 0 {
		t.Error("one dropped connection lost the IDOR already found")
	}
	if err := run([]string{"-dir", d, "-rate", "50", "compare", mk("aaaaa", "/one/"), mk("bbbbb", "/one/")}); err != nil {
		t.Fatal(err)
	}
	n := count()
	if err := run([]string{"-dir", d, "-rate", "50", "compare", mk("ccccc", "/two/"), mk("ddddd", "/two/")}); err != nil {
		t.Fatal(err)
	}
	if count() <= n {
		t.Errorf("second compare replaced the first one's leads: %d then %d", n, count())
	}
}

// D8: ignoring one key silences every later key of that type on the host.
func TestAuditSecretIdentity(t *testing.T) {
	s := &Store{notPaid: map[string]bool{}}
	k := func(c string) string { return `x="sk_live_` + strings.Repeat(c, 24) + `"` }
	s.Replace("leads", merge(scanJS("h.test", "https://h.test/a.js", k("a"))), true)
	s.All[0].Status, s.All[0].Manual = Ignored, true
	s.Replace("leads", merge(scanJS("h.test", "https://h.test/a.js", k("a")+";"+k("b"))), true)
	if s.Count(Lead) != 1 {
		t.Errorf("a different key was hidden by the earlier ignore: %d leads, %d findings", s.Count(Lead), len(s.All))
	}
}

// D9: login redirect to an out-of-scope identity provider hides the host.
func TestAuditSSOHostSkipped(t *testing.T) {
	var got rec
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.add(r.URL.String())
		if r.URL.Path == "/" {
			http.Redirect(w, r, "https://idp.invalid/login", 302)
		}
	}))
	defer srv.Close()
	d := proj(t, srv, srv.URL+"/search?q=1\n")
	if err := run([]string{"-dir", d, "-rate", "50"}); err != nil {
		t.Fatal(err)
	}
	if !got.has("/search") {
		t.Error("host with an out-of-scope login redirect was skipped without a word")
	}
}

// D10: escape codes and newlines from an archived URL.
func TestAuditControlChars(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, r.URL.Query().Get("q"))
	}))
	defer srv.Close()
	d := proj(t, srv, srv.URL+"/a%1b%5B2J%0A%0A%23%23%20Forged%20(9)%0Ax?q=1\n")
	if err := run([]string{"-dir", d, "-rate", "50"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(d + "/hunt/report.md")
	if strings.Contains(string(b), "\x1b") || strings.Contains(string(b), "\n## Forged (9)") {
		t.Error("remote text reached report.md as an escape code and a forged heading")
	}
}

// D11: tokens in evidence and finding URLs.
func TestAuditSecretsInReport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `<script>var routesForThisApplication="/api/v1/thing";</script>`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/thing" {
			io.WriteString(w, `{"access_token":"SUPERSECRETVALUE"}`)
		}
	}))
	defer srv.Close()
	d := proj(t, srv, "")
	if err := run([]string{"-dir", d, "-rate", "50"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(d + "/hunt/report.md")
	if !strings.Contains(string(b), "answers without login") {
		t.Fatal("setup: no finding")
	}
	if strings.Contains(string(b), "SUPERSECRETVALUE") {
		t.Error("a JSON access token was saved in report.md")
	}
}

// D12: probe findings lost when the follow-up step fails.
func TestAuditProbeCrashLosesFindings(t *testing.T) {
	d0 := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `<script src="/a.js"></script>`)
		case "/a.js", "/b.js":
			w.Header().Set("Content-Type", "text/javascript")
			io.WriteString(w, "var a=1")
		case "/x":
			os.RemoveAll(d0 + "/hunt/js") // stand-in for any disk error
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `<script src="/b.js"></script>`+r.URL.Query().Get("q"))
		}
	}))
	defer srv.Close()
	d := proj(t, srv, srv.URL+"/x?q=1\n")
	d0 = d
	err := run([]string{"-dir", d, "-rate", "50"})
	t.Log("run:", err)
	b, _ := os.ReadFile(d + "/hunt/tested.json")
	s, _ := openStore(d)
	if strings.Contains(string(b), "/x?q") && len(s.All) == 0 {
		t.Error("endpoint is marked tested but its XSS lead was never saved")
	}
}

// D13: hostile page makes reflection() quadratic.
func TestAuditReflectionCost(t *testing.T) {
	for _, n := range []int{5000, 10000, 20000} {
		body := strings.Repeat("dzq12345678", n)
		s := time.Now()
		reflection(body, "dzq12345678")
		el := time.Since(s)
		t.Logf("%d KB: %v", len(body)>>10, el)
		if n == 20000 && el > 500*time.Millisecond {
			t.Error("cost grows with the square of the body size")
		}
	}
	_ = url.Parse
}
