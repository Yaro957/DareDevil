package main

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGuard(t *testing.T) {
	var got rec
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.add(r.Method + " " + r.Host + r.URL.String() + " " + r.UserAgent())
		if r.URL.Path == "/go" {
			http.Redirect(w, r, "http://localhost/out", 302)
			return
		}
		io.WriteString(w, "hello")
	})
	for name, srv := range map[string]*httptest.Server{"http": httptest.NewServer(h), "https": httptest.NewTLSServer(h)} {
		t.Run(name, func(t *testing.T) {
			defer srv.Close()
			c := newClient(&Scope{in: []string{"127.0.0.1"}}, 50, 100, io.Discard)
			if name == "https" {
				c.http.Transport = srv.Client().Transport
			}
			g, err := newGuard(c)
			if err != nil {
				t.Fatal(err)
			}
			defer g.Close()
			p, _ := url.Parse(g.addr)
			tool := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(p), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			do := func(method, raw string) string {
				req, _ := http.NewRequest(method, raw, nil)
				req.Header.Set("User-Agent", "tool")
				r, err := tool.Do(req)
				if err != nil {
					return "refused"
				}
				defer r.Body.Close()
				b, _ := io.ReadAll(r.Body)
				return fmt.Sprint(r.StatusCode, string(b))
			}
			if do("GET", srv.URL+"/early") != "refused" {
				t.Error("open before a tool was started")
			}
			ctx := g.begin(context.Background(), 4, false)
			out := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
			for _, x := range [][3]string{
				{"GET", srv.URL + "/a%2fb?q=1", "200hello"}, {"GET", srv.URL + "/go", "302"},
				{"POST", srv.URL + "/post", "refused"}, {"DELETE", srv.URL + "/del", "refused"},
				{"GET", srv.URL + "/x?action=delete", "refused"}, {"GET", srv.URL + "/logout", "refused"},
				{"GET", out + "/outside", "refused"},
			} {
				if r := do(x[0], x[1]); !strings.HasPrefix(r, x[2]) {
					t.Errorf("%s %s: got %q, want %q", x[0], x[1], r, x[2])
				}
			}
			do("GET", srv.URL+"/3")
			do("GET", srv.URL+"/4")
			if do("GET", srv.URL+"/5") != "refused" || ctx.Err() == nil {
				t.Error("budget not enforced, or the tool was not stopped")
			}
			if used, blocked, short := g.end(); used != 4 || blocked < 5 || !short {
				t.Error("used, blocked, short =", used, blocked, short)
			}
			g.begin(context.Background(), 5, true)
			do("GET", srv.URL+"/strip?delete=1&safe=2")
			g.end()
			if do("GET", srv.URL+"/late") != "refused" {
				t.Error("open after the tool ended")
			}
		})
	}
	for _, bad := range []string{"early", "late", "post", "/del", "delete", "logout", "outside", " tool", "/out", "/5 "} {
		if got.has(bad) {
			t.Errorf("%q reached the server: %v", bad, got.urls)
		}
	}
	if !got.has("/a%2fb?q=1") || !got.has("/strip?safe=2") {
		t.Error("requests were changed or lost:", got.urls)
	}
}

func TestToolFlags(t *testing.T) {
	d := t.TempDir()
	write(t, d+"/scope/scope.txt", "127.0.0.1\n")
	write(t, d+"/scope/out_of_scope.txt", "")
	for _, a := range [][]string{{"-tools", "sqlmap"}, {"-tools", "katana,"}, {"-tools", "all", "-tools-budget", "5"}, {"-stages", "tools"}} {
		if run(append([]string{"-dir", d}, a...)) == nil {
			t.Error("accepted", a)
		}
	}
}

func TestTemplateFilter(t *testing.T) {
	for s, bad := range map[string]bool{
		"http:\n  - method: GET\n    path:\n": false, "  - method: POST\n": true, "    unsafe: true\n": true, "    unsafe: false\n": false,
		"  - raw:\n      - |\n        POST /x HTTP/1.1\n": true, "  - raw:\n      - |\n        GET /x HTTP/1.1\n": false,
		"{{interactsh-url}}": true, "    payloads:\n": true, "  tags: cve,dos\n": true, "  tags: dossier\n": false, "code:\n  - engine:\n": true,
	} {
		if badTemplate.MatchString(s) != bad {
			t.Errorf("%q: want bad=%v", s, bad)
		}
	}
}

func TestNucleiLeads(t *testing.T) {
	f := nucleiLeads("h.test", `{"template-id":"git-config","info":{"name":"Git Config","severity":"medium","description":"d"},"matched-at":"https://h.test/.git/config","extracted-results":["password=hunter2"]}`+"\nnoise\n")
	if len(f) != 1 || f[0].Rank != 3 || strings.Contains(f[0].Evidence, "hunter2") || classes[f[0].Class] == "" {
		t.Errorf("%+v", f)
	}
}

// practice is a small site with planted bugs, a link that deletes, and links
// out of scope. Anything that did not come through the guard is recorded.
func practice(t *testing.T) (srv *httptest.Server, seen, bad *rec) {
	seen, bad = &rec{}, &rec{}
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { bad.add("OUT OF SCOPE " + r.URL.String()) }))
	t.Cleanup(trap.Close)
	out := strings.Replace(trap.URL, "127.0.0.1", "localhost", 1)
	srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.add(r.URL.String())
		if r.UserAgent() != "Mozilla/5.0 (compatible; security-research)" {
			bad.add("NOT THROUGH THE GUARD " + r.URL.String() + " " + r.UserAgent())
		}
		if r.Method != "GET" && r.Method != "HEAD" || risky(r.URL) {
			bad.add("FORBIDDEN " + r.Method + " " + r.URL.String())
		}
		if i := strings.Index(r.URL.Path, "\r\nSet-Cookie:"); i >= 0 {
			w.Header().Add("Set-Cookie", strings.TrimSpace(r.URL.Path[i+13:]))
		}
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprintf(w, `<html><body><a href="/shop/list.php?sort=1">shop</a> <a href="/account?action=delete">x</a> <a href="/logout">y</a> <a href="%s/a">z</a><img src="%s/i.png"></body></html>`, out, out)
		case "/shop/list.php":
			fmt.Fprintf(w, `<html><body><h1>List</h1><a href="/shop/deep.php?q=1">more</a>`)
			if v := r.URL.Query().Get("debug"); v != "" {
				fmt.Fprintf(w, "<pre>debug mode is on, a long extra text appears: %s</pre><p>1</p><p>2</p>", v)
			}
			io.WriteString(w, "</body></html>")
		case "/shop/deep.php":
			fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("q"))
		case "/.git/config":
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n")
		default:
			w.WriteHeader(404)
			io.WriteString(w, "not found")
		}
	}))
	t.Cleanup(srv.Close)
	if os.Getenv("DAREDEVIL_TLS") == "" {
		srv.Start()
		return srv, seen, bad
	}
	srv.StartTLS()
	ca := t.TempDir() + "/ca.pem"
	write(t, ca, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	t.Setenv("SSL_CERT_FILE", ca)
	return srv, seen, bad
}

// TestRealTools needs the tools: DAREDEVIL_TOOLS=all go test -run RealTools .
func TestRealTools(t *testing.T) {
	names := os.Getenv("DAREDEVIL_TOOLS")
	if names == "" {
		t.Skip("set DAREDEVIL_TOOLS to run the real tools against a local site")
	}
	srv, seen, bad := practice(t)
	d := proj(t, srv, srv.URL+"/shop/list.php?sort=1\n")
	budget := os.Getenv("DAREDEVIL_TOOLS_BUDGET")
	if budget == "" {
		budget = "1000"
	}
	if err := run([]string{"-dir", d, "-rate", "50", "-tools", names, "-tools-budget", budget}); err != nil {
		t.Error(err)
	}
	s, err := openStore(d)
	if err != nil {
		t.Fatal(err)
	}
	all := ""
	for _, f := range s.All {
		all += f.Class + " " + f.Title + " " + f.URL + "\n"
	}
	t.Logf("%d requests seen\n%s", len(seen.urls), all)
	for tool, want := range map[string]string{"katana": "reflected-xss /shop/deep.php: q", "arjun": "reflected-xss /shop/list.php: debug", "crlfuzz": "crlf ", "nuclei": "/.git/config"} {
		if (names == "all" || strings.Contains(names, tool)) && !strings.Contains(all, want) {
			t.Errorf("%s did not lead to %q", tool, want)
		}
	}
	if len(bad.urls) > 0 {
		t.Errorf("%d forbidden requests, such as %q", len(bad.urls), bad.urls[:min(5, len(bad.urls))])
	}
	b, _ := os.ReadFile(d + "/hunt/tools.log")
	if names != "all" && names != "nuclei" { // finished jobs are not repeated
		if err := run([]string{"-dir", d, "-rate", "50", "-tools", names}); err != nil {
			t.Error(err)
		}
		if b2, _ := os.ReadFile(d + "/hunt/tools.log"); len(b2) != len(b) {
			t.Error("a finished job ran again")
		}
	}
	t.Logf("tools.log:\n%s", b[max(0, len(b)-1500):])
}

// A stopped tool must die with its children, and its job must stay open.
func TestToolStopped(t *testing.T) {
	d, bin := t.TempDir(), t.TempDir()
	write(t, d+"/hunt/x", "")
	write(t, bin+"/katana", "#!/bin/sh\n/bin/sh -c 'sleep 30; echo late' &\nwait\n")
	os.Chmod(bin+"/katana", 0o755)
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	a := &App{dir: d, client: newClient(&Scope{in: []string{"127.0.0.1"}}, 50, 100, io.Discard)}
	g, err := newGuard(a.client)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, done := a.runTool(ctx, g, 10, false, "katana"); done {
		t.Error("a stopped job counts as done")
	}
	if time.Since(start) > 3*time.Second {
		t.Error("the tool was not stopped at once")
	}
}
