package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScope(t *testing.T) {
	s := &Scope{in: []string{"a.tld", "*.b.tld"}, out: []string{"*.x.b.tld"}}
	for h, want := range map[string]bool{"a.tld": true, "A.TLD.": true, "c.a.tld": false, "b.tld": false, "c.b.tld": true,
		"evilb.tld": false, "x.b.tld": false, "y.x.b.tld": false, "a.tld.evil.com": false} {
		if s.Allows(h) != want {
			t.Errorf("%s: want %v", h, want)
		}
	}
	u, _ := url.Parse("https://a.tld@evil.com/")
	if s.AllowsURL(u) {
		t.Error("userinfo trick allowed")
	}
}

func TestReflection(t *testing.T) {
	m := "dzq1"
	raw := m + markTail
	for name, c := range map[string]struct{ body, want string }{
		"js single quote": {`<script>var s='` + raw + `';</script>`, "script"},
		"js only quotes":  {`<script>var s="` + m + `'"\u003cb\u003e";</script>`, "script"},
		"js wrong quote":  {`<script>var s="` + m + `'\"\u003cb\u003e";</script>`, ""},
		"next.js":         {`<script>self.p.push([1,"{\"q\":\"` + m + `'\\\"\u003cb\u003e"])</script>`, ""},
		"html":            {`<p>` + raw + `</p>`, "HTML"},
		"html escaped":    {`<p>` + m + `&#39;&quot;&lt;b&gt;</p>`, ""},
		"attribute":       {`<input value="` + m + `&#39;"<b>">`, "attribute"},
		"attribute safe":  {`<input value="` + m + `&#39;&quot;<b>">`, ""},
		"absent":          {`<p>hi</p>`, ""},
	} {
		got, _ := reflection(c.body, m)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestScanJS(t *testing.T) {
	get := func(s string) map[string]string {
		o := map[string]string{}
		for _, f := range scanJS("h", "u", s) {
			o[f.Class] = f.Status + f.Title
		}
		return o
	}
	if g := get(`x="ASAIKAKIASAIKAKUASAIKAKEASAIK"`); g["secret"] != "ignoredAWS access key pattern inside encoded data" {
		t.Errorf("base64 noise: %v", g)
	}
	if g := get(`k="AKIAABCDEFGHIJKLMNOP"`); g["secret"] != "AWS access key in public JavaScript" {
		t.Errorf("real key: %v", g)
	}
	pad := strings.Repeat("a", 900)
	if g := get(pad + `onClick:()=>window.open(s.support_link,"_blank")`); !strings.Contains(g["dom-xss"], "support_link") {
		t.Errorf("support link: %v", g)
	}
	if g := get(pad + `;c={docs_url:"https://d.tld"},x={href:c.docs_url,a:1}`); !strings.HasPrefix(g["dom-xss"], Ignored) {
		t.Errorf("hard-coded link: %v", g)
	}
	if g := get(pad + `location.href=t;window.open(e.url)`); g["dom-xss"] != "" {
		t.Errorf("minified noise: %v", g)
	}
	g := get("if (host.toUpperCase().indexOf(\"JAVASCRIPT\") === 0) {\n return;\n}\nwindow.location.href = url;\n")
	if g["weak-filter"] == "" || g["dom-xss"] == "" {
		t.Errorf("synology callback.js: %v", g)
	}
}

func TestRoutesAndParams(t *testing.T) {
	r := jsRoutes(`iam:{base_url:"/api/iam",endpoints:{me:"/accounts/me",g:"/groups"},endpoint_prefix:process.env.X||"/v1"},z="/api/other/list"`)
	if got := strings.Join(sorted(r), " "); got != "/api/iam/v1/accounts/me /api/iam/v1/groups /api/other/list" {
		t.Error(got)
	}
	if !jsParams(`(0,V.useSearchParams)().get("callbackUrl")`)["callbackUrl"] {
		t.Error("callbackUrl missed")
	}
	if p := jsParams(`e.get("animation");e.get("callbackUrl")`); p["animation"] || !p["callbackUrl"] {
		t.Error("minified parameters:", p)
	}
}

func TestScrubAndRedact(t *testing.T) {
	for s, want := range map[string]string{
		"https://a.tld/x?access_token=abc&q=2":                     "https://a.tld/x?access_token=1&q=2",
		"https://a.tld/p/17cb79bb-6e11-40e4-8e5c-602fb0d8360d?a=1": "",
		"https://a.tld/x?r=ext%3A%2F%2Fy%3Faccess_token%3Dabc":     "https://a.tld/x?r=1",
		"https://a.tld/x?u=me%40b.c":                               "https://a.tld/x?u=1",
		"https://a.tld/x?token_service=https%3A%2F%2Fl.tld%2Ft":    "https://a.tld/x?token_service=https%3A%2F%2Fl.tld%2Ft",
	} {
		u, _ := url.Parse(s)
		got := ""
		if scrub(u) {
			got = u.String()
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", s, got, want)
		}
	}
	if got := redact("https://a.tld/x?code=abc&q=1"); got != "https://a.tld/x?code=[REDACTED]&q=1" {
		t.Error(got)
	}
}

func TestLazyChunks(t *testing.T) {
	got := strings.Join(sorted(lazyChunks(`r.u=e=>"static/chunks/"+(({7:"named"})[e]||e)+"."+{7:"aa11",42:"bb22"}[e]+".js";x="static/chunks/app/%5Blang%5D/page-1.js"`)), " ")
	if got != "static/chunks/42.bb22.js static/chunks/app/%5Blang%5D/page-1.js static/chunks/named.aa11.js" {
		t.Error(got)
	}
}

func TestShape(t *testing.T) {
	a, _ := url.Parse("https://kb.tld/en-us/DSM/help/some_long_article_name")
	b, _ := url.Parse("https://kb.tld/de/DSM/help/another-long-article-x")
	if shape(a, []string{"v"}) != shape(b, []string{"v"}) || shape(a, []string{"v"}) == shape(a, []string{"w"}) {
		t.Error("template pages not grouped")
	}
}

func write(t *testing.T, p, s string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A small site with one copy of each bug, and a safe twin for most of them.
func TestEndToEnd(t *testing.T) {
	var bad []string
	mux := http.NewServeMux()
	html := func(w http.ResponseWriter, f string, v ...any) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, f, v...)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { html(w, `<script src="/app.js"></script>`) })
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		io.WriteString(w, `a={base_url:"/api/x",endpoints:{o:"/orders",m:"/me",e:"/meta",l:"/logout"},endpoint_prefix:"/v1"};`+"\n//# sourceMappingURL=app.js.map")
	})
	mux.HandleFunc("/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"version":3,"sources":["src/a.ts"]}`)
	})
	mux.HandleFunc("/api/x/v1/orders", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		io.WriteString(w, `[{"id":1}]`)
	})
	mux.HandleFunc("/api/x/v1/me", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) })
	mux.HandleFunc("/api/x/v1/meta", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(400) })
	mux.HandleFunc("/onedrive.php", func(w http.ResponseWriter, r *http.Request) {
		html(w, `<script>go('%s')</script>`, r.URL.Query().Get("state"))
	})
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		html(w, `<p>%s</p>`, strings.NewReplacer("<", "&lt;", `"`, "&quot;").Replace(r.URL.Query().Get("q")))
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.URL.Query().Get("next"))
		w.WriteHeader(302)
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || strings.Contains(r.URL.Path, "logout") || strings.Contains(r.URL.RawQuery, "SOMEONES") || r.Header.Get("Cookie") != "" {
			bad = append(bad, r.Method+" "+r.URL.String())
		}
		mux.ServeHTTP(w, r)
	}))
	defer srv.Close()
	d := t.TempDir()
	write(t, d+"/scope/scope.txt", "127.0.0.1\n")
	write(t, d+"/scope/out_of_scope.txt", "")
	write(t, d+"/recon/live/live.jsonl", `{"url":"`+srv.URL+`"}`+"\n"+`{"url":"https://not-in-scope.example"}`+"\n")
	write(t, d+"/recon/filtered/urls_params.txt", strings.Join([]string{srv.URL + "/onedrive.php?state=1", srv.URL + "/safe?q=1",
		srv.URL + "/go?next=/home", srv.URL + "/onedrive.php?state=u%40SOMEONES&token_service=x", srv.URL + "/cb?access_token=SOMEONES"}, "\n"))
	base := []string{"-dir", d, "-rate", "50"}
	if err := run(base); err != nil {
		t.Fatal(err)
	}
	s, err := openStore(d)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range s.All {
		got[f.Title] = f.Status
	}
	want := map[string]string{
		"/onedrive.php: state is not escaped inside an inline script": Lead,
		"/go: next redirects to any site":                             Lead,
		"/api/x/v1/orders answers without login":                      Lead,
		"/api/x/v1/orders trusts other sites with credentials":        Lead,
		"/api/x/v1/meta reads the request before asking for login":    Lead,
		"Public source map app.js.map":                                Ignored,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%q: got %q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unexpected extra findings: %v", got)
	}
	if len(bad) > 0 {
		t.Errorf("sent forbidden requests: %v", bad)
	}

	// Decisions survive a new run, and confirming needs a real proof file.
	id := func(title string) string {
		for _, f := range s.All {
			if f.Title == title {
				return f.ID
			}
		}
		return ""
	}
	x, g := id("/onedrive.php: state is not escaped inside an inline script"), id("/go: next redirects to any site")
	if run(append(base, "confirm", x, d+"/missing.png")) == nil {
		t.Error("confirmed without proof")
	}
	write(t, d+"/shot.png", "img")
	write(t, d+"/poc/03-old/report.md", "keep")
	for _, args := range [][]string{{"confirm", x, d + "/shot.png"}, {"ignore", g, "intended"}, nil} {
		if err := run(append(base[:4:4], args...)); err != nil {
			t.Fatal(args, err)
		}
	}
	s, _ = openStore(d)
	if s.Find(x).Status != Confirmed || s.Find(g).Status != Ignored {
		t.Error("manual decisions were lost")
	}
	if m, _ := filepath.Glob(d + "/poc/04-*/shot.png"); len(m) != 1 {
		t.Error("poc folder 04 with proof not created")
	}
}

func TestClientLimits(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if r.URL.Path == "/r" {
			http.Redirect(w, r, "http://localhost:1/x", 302)
			return
		}
		w.WriteHeader(429)
	}))
	defer srv.Close()
	c := newClient(&Scope{in: []string{"127.0.0.1"}}, 50, 2, io.Discard)
	if _, err := c.Follow(context.Background(), srv.URL+"/r", 100); err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Error("followed a redirect out of scope:", err)
	}
	c.Get(context.Background(), srv.URL, nil, 100)
	if _, err := c.Get(context.Background(), srv.URL, nil, 100); err != errBudget || n != 2 {
		t.Error("budget not enforced", err, n)
	}
	c.budget, n = 100, 0
	for range 6 {
		c.Get(context.Background(), srv.URL, nil, 100)
	}
	if n > 3 {
		t.Error("kept going after 429s:", n)
	}
}

func TestCompare(t *testing.T) {
	const idA, idB = "aaaaaaaa-0000-4000-8000-000000000001", "bbbbbbbb-0000-4000-8000-000000000002"
	secret := map[string]string{idA: "alpha-private", idB: "bravo-private"}
	owner := map[string]string{"s=A": idA, "s=B": idB}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		me := owner[r.Header.Get("Cookie")]
		p := strings.Split(r.URL.Path, "/")
		if len(p) < 3 || r.Method != "GET" {
			t.Error("unexpected request", r.Method, r.URL)
			return
		}
		id := p[2]
		if p[1] != "open" && me == "" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch p[1] {
		case "safe":
			if me != id {
				w.WriteHeader(403)
				return
			}
		case "echo": // repeats the ID but shows nothing private
			fmt.Fprintf(w, `{"id":%q,"note":"shared text"}`, id)
			return
		}
		fmt.Fprintf(w, `{"id":%q,"name":%q}`, id, secret[id])
	}))
	defer srv.Close()
	d := t.TempDir()
	write(t, d+"/scope/scope.txt", "127.0.0.1\n")
	write(t, d+"/scope/out_of_scope.txt", "")
	har := func(name, cookie, id string) string {
		var es []string
		for _, k := range []string{"safe", "bug", "echo", "open"} {
			body := fmt.Sprintf(`{"id":%q,"name":%q}`, id, secret[id])
			if k == "echo" {
				body = fmt.Sprintf(`{"id":%q,"note":"shared text"}`, id)
			}
			h := `[]`
			if cookie != "" {
				h = `[{"name":"Cookie","value":"` + cookie + `"}]`
			}
			es = append(es, fmt.Sprintf(`{"request":{"method":"GET","url":"%s/%s/%s","headers":%s},"response":{"status":200,"content":{"mimeType":"application/json","text":%q}}}`, srv.URL, k, id, h, body))
		}
		es = append(es, fmt.Sprintf(`{"request":{"method":"DELETE","url":"%s/bug/%s","headers":[]},"response":{"status":200,"content":{"mimeType":"application/json","text":"{}"}}}`, srv.URL, id))
		write(t, d+"/"+name, `{"log":{"entries":[`+strings.Join(es, ",")+`]}}`)
		return d + "/" + name
	}
	cmp := func(x, y string) error { return run([]string{"-dir", d, "-rate", "50", "compare", x, y}) }
	a, b := har("a.har", "s=A", idA), har("b.har", "s=B", idB)
	if err := cmp(a, b); err != nil {
		t.Fatal(err)
	}
	s, _ := openStore(d)
	got := map[string]string{}
	for _, f := range s.All {
		got[f.Title] = f.Class + f.Status
		if strings.Contains(f.Evidence, "private-") || strings.Contains(f.Evidence, "s=") {
			t.Error("evidence holds private data:", f.Evidence)
		}
	}
	if len(got) != 2 || got["/bug/{id} shows one account's data to another"] != "idor"+Lead || got["/open/{id} shows an account's data without login"] != "no-auth"+Lead {
		t.Errorf("findings: %v", got)
	}
	for name, e := range map[string]error{"same login": cmp(a, a), "no login": cmp(har("c.har", "", idA), b), "expired": cmp(har("d.har", "s=old", idA), b)} {
		if e == nil {
			t.Error(name + ": should have failed")
		} else {
			t.Log(name, "->", e)
		}
	}
	for _, f := range []string{"findings.json", "report.md", "requests.log"} {
		if x, _ := os.ReadFile(d + "/hunt/" + f); strings.Contains(string(x), "s=A") || strings.Contains(string(x), "bravo-private") {
			t.Error(f, "contains a login or private data")
		}
	}
}

func TestNextBypass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-middleware-subrequest") == "" {
			http.Redirect(w, r, "/en/sign-in?next=/", 307)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	a := &App{dir: t.TempDir(), client: newClient(&Scope{in: []string{u.Hostname()}}, 50, 9, io.Discard)}
	get := func(raw string, h map[string]string) *Resp {
		r, _ := a.client.Get(context.Background(), raw, h, 100)
		return r
	}
	p := &Page{URL: srv.URL + "/en/sign-in", Scripts: []Script{{URL: srv.URL + "/_next/static/chunks/a.js"}}}
	if f := a.probeNext(p, get); len(f) != 1 {
		t.Error("bypass not found", f)
	}
}

func TestReports(t *testing.T) {
	ev := map[string]string{"cors": "Origin: null\nAccess-Control-Allow-Origin: null", "open-redirect": "Location: https://x.example.com",
		"auth-bypass": "With x-middleware-subrequest: a:a", "secret": "AKIAABCD... (rest hidden)"}
	for c := range classes {
		f := &Finding{Class: c, Host: "a.tld", URL: "https://a.tld/x?q=it's", Title: "/x: q is wrong", Evidence: ev[c]}
		r, form := reportText(f, "", []string{"shot.png", "reply.txt"}), formText(f, "")
		for _, want := range []string{"## Steps to reproduce", "\n1. ", "\n2. ", "## Expected result", "![shot.png](<shot.png>)", "`reply.txt`", "## Impact", "## Suggested fix"} {
			if !strings.Contains(r, want) {
				t.Errorf("%s report lacks %q", c, want)
			}
		}
		if !strings.Contains(form, "Steps to reproduce:\n1. ") || strings.Contains(form, "`") || strings.Contains(form, "**") || strings.Contains(r+form, "TODO") {
			t.Errorf("%s form is wrong:\n%s", c, form)
		}
		if strings.Contains(r, "curl") && c != "cors" && !strings.Contains(r, `it'\''s`) {
			t.Errorf("%s: command is not quoted safely", c)
		}
	}
	f := &Finding{Class: "reflected-xss", Host: "a.tld", URL: "https://a.tld/marker", Title: "/x: q is not escaped"}
	if r := reportText(f, "https://a.tld/works", nil); !strings.Contains(r, "https://a.tld/works") || strings.Contains(r, "marker") {
		t.Error("the working link is not used")
	}
}

// The patterns behind our own proved bugs, each with a safe twin.
func TestPastBugs(t *testing.T) {
	has := func(s, class string) bool {
		for _, f := range scanJS("id.a.tld", "u", s) {
			if f.Class == class && f.Status == "" {
				return true
			}
		}
		return false
	}
	for _, c := range []struct {
		class, js string
		want      bool
	}{
		{"token-leak", "var url = data.host + '?token='+ data.resp.access_token;", true},
		{"token-leak", "var url = data.host + '/web/index.php?access_token=' + t;", true},
		{"token-leak", "var url = '/me?token=' + t;", false},
		{"token-leak", "var url = data.host + '?page=' + t;", false},
		{"url-confusion", `n=e=>{try{let t=decodeURIComponent(e),r=new URL(t,location.origin);return r.origin===o}catch{return!1}}`, true},
		{"url-confusion", `const ok = new URL(decodeURIComponent(next)).host === "a.tld"`, true},
		{"url-confusion", `let t=decodeURIComponent(e),r=new URL(q,location.origin)`, false},
		{"url-confusion", `let r=new URL(e);return r.host`, false},
	} {
		if has(c.js, c.class) != c.want {
			t.Errorf("%s: want %v for %s", c.class, c.want, c.js)
		}
	}
}

func TestRedirectBypass(t *testing.T) {
	plain := 0
	// strict: a naive check that lets one kind of link through.
	site := func(ok func(string) bool) []*Finding {
		u, _ := url.Parse("https://a.tld/go?next=1")
		return (&App{}).probeParams(endpoint{u: u, params: []string{"next"}}, func(raw string, _ map[string]string) *Resp {
			plain++
			r, _ := url.Parse(raw)
			to := r.Query().Get("next")
			if !ok(to) {
				to = "/home"
			}
			return &Resp{URL: r, Status: 302, Header: http.Header{"Location": {to}}}
		})
	}
	for name, ok := range map[string]func(string) bool{
		"userinfo": func(s string) bool { return strings.HasPrefix(s, "https://a.tld@") },
		"encoded":  func(s string) bool { return strings.HasPrefix(s, "HTTPS://a.tld%23@") },
		"suffix":   func(s string) bool { return strings.HasPrefix(s, "https://a.tld.") },
		"slash":    func(s string) bool { return strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") },
	} {
		if f := site(ok); len(f) != 1 || !strings.Contains(f[0].Title, "bypassed") {
			t.Errorf("%s: %v", name, f)
		}
	}
	if f := site(func(string) bool { return false }); len(f) != 0 {
		t.Error("safe redirect reported", f[0])
	}
	if f := site(func(string) bool { return true }); len(f) != 1 || !strings.Contains(f[0].Title, "any site") {
		t.Error("plain open redirect", f)
	}
	plain = 0
	u, _ := url.Parse("https://a.tld/p?next=1")
	(&App{}).probeParams(endpoint{u: u, params: []string{"next"}}, func(raw string, _ map[string]string) *Resp {
		plain++
		return &Resp{URL: u, Status: 200, Header: http.Header{}}
	})
	if plain != 3 {
		t.Errorf("%d requests for a page that does not redirect, want 3", plain)
	}
}

func TestSkills(t *testing.T) {
	all, err := loadSkills()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 786 {
		t.Errorf("%d skills, want 786", len(all))
	}
	for n, s := range all {
		if s.files["SKILL.md"] == nil {
			t.Errorf("%s has no SKILL.md", n)
		}
		if err := showSkill(io.Discard, []string{n}); err != nil {
			t.Error(err)
		}
	}
	for c := range classes {
		if len(classSkills[c]) == 0 {
			t.Errorf("no skill for class %s", c)
		}
	}
	for _, names := range classSkills {
		for _, n := range names {
			if all[n] == nil {
				t.Errorf("unknown skill %s", n)
			}
		}
	}
	for _, n := range reportSkills {
		if all[n] == nil {
			t.Errorf("unknown skill %s", n)
		}
	}
	var b strings.Builder
	if err := listSkills(&b, []string{"IDOR"}); err != nil || !strings.Contains(b.String(), "bughunter/hunt-idor ") {
		t.Error("search failed", err)
	}
	if showSkill(io.Discard, []string{"web3-audit"}) == nil {
		t.Error("a name used by two sources was not refused")
	}
	b.Reset()
	if err := showSkill(&b, []string{"triage-validation"}); err != nil || !strings.HasPrefix(b.String(), "[mine/") {
		t.Error("your own skill does not come first", err)
	}
	if showSkill(io.Discard, []string{"hunt-idor", "../hunt-xss/SKILL.md"}) == nil {
		t.Error("read a file outside the skill")
	}
}

func TestSeparateServices(t *testing.T) {
	one := `a={iam:{base_url:"/api/iam",endpoints:{me:"/me"},endpoint_prefix:p||"/v1"}`
	two := one + `,store:{base_url:"/api/store",endpoints:{metadata:"/metadata"},endpoint_prefix:p||"/v1"}}`
	if got := scanJS("x.example.com", "a.js", one); len(got) != 0 {
		t.Fatalf("one service should give no lead, got %d", len(got))
	}
	got := scanJS("x.example.com", "a.js", two)
	if len(got) != 1 || got[0].Class != "idor" || got[0].Evidence != "/api/iam\n/api/store" {
		t.Fatalf("want one idor lead naming both services, got %+v", got)
	}
}
