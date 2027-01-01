package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
)

// toolNames are the outside tools, in the order they run.
var toolNames = []string{"katana", "arjun", "crlfuzz", "nuclei"}

const (
	crawlMax   = 150 // requests for crawling one host
	arjunCost  = 80  // about what one page costs
	arjunPages = 3   // per host
	crlfCost   = 110
	nucleiSet  = 50 // templates per start of nuclei
)

func parseTools(s string) ([]string, error) {
	if s == "all" {
		return toolNames, nil
	}
	var out []string
	for _, n := range strings.Split(s, ",") {
		if n = strings.TrimSpace(n); !slices.Contains(toolNames, n) {
			return nil, fmt.Errorf("unknown tool %q (have all, %s)", n, strings.Join(toolNames, ", "))
		}
		out = append(out, n)
	}
	return out, nil
}

func findTool(name string) string {
	dirs := filepath.SplitList(os.Getenv("PATH"))
	if h, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(h, "go", "bin"), filepath.Join(h, ".local", "bin"))
	}
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); filepath.IsAbs(d) && err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// capped keeps the first part of a tool's output.
type capped struct{ bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if room := 32<<20 - c.Len(); room > 0 {
		c.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// runTool starts a tool that can only reach the network through the guard.
// done is false if it was cut off or failed, so the job is tried again.
func (a *App) runTool(ctx context.Context, g *guard, requests int, strip bool, name string, args ...string) (out string, done bool) {
	dir, err := os.MkdirTemp("", "daredevil-")
	if err != nil {
		a.warn("%s: %v", name, err)
		return "", false
	}
	defer os.RemoveAll(dir)
	logf, err := os.OpenFile(a.hunt("tools.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		a.warn("%s: %v", name, err)
		return "", false
	}
	defer logf.Close()
	line := strings.Join(args, " ")
	if len(line) > 400 { // nuclei gets a long list of templates
		line = line[:400] + "..."
	}
	fmt.Fprintf(logf, "\n### %s %s %s\n", time.Now().Format(time.RFC3339), name, line)

	tctx := g.begin(ctx, requests, strip)
	limit := 5*time.Minute + 3*time.Duration(requests)*a.client.gap
	tctx, cancel := context.WithTimeout(tctx, limit)
	defer cancel()
	cmd := exec.CommandContext(tctx, findTool(name), args...)
	cmd.Dir = dir
	for _, e := range os.Environ() {
		if k, _, _ := strings.Cut(e, "="); !strings.HasSuffix(strings.ToLower(k), "_proxy") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	for _, k := range []string{"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"} {
		cmd.Env = append(cmd.Env, k+"="+g.addr)
	}
	var buf capped
	cmd.Stdout, cmd.Stderr = &buf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	timedOut := errors.Is(tctx.Err(), context.DeadlineExceeded)
	used, blocked, short := g.end()
	fmt.Fprintf(logf, "### %d requests sent, %d refused, cut off: %v, %v\n", used, blocked, short || timedOut, err)
	if err != nil && !short && ctx.Err() == nil {
		a.warn("%s: %v (see hunt/tools.log)", name, err)
	}
	return buf.String(), err == nil && !short && !timedOut && ctx.Err() == nil
}

// stageTools runs the chosen outside tools on hosts the js stage has loaded.
func (a *App) stageTools(ctx context.Context) error {
	pages, err := a.loadPages()
	if err != nil {
		return err
	}
	g, err := newGuard(a.client)
	if err != nil {
		return err
	}
	defer g.Close()

	// The tools have a budget of their own, so the probe stage keeps its.
	before, start := a.client.budget, a.client.count()
	a.client.budget = start + a.toolsBudget
	defer func() { a.client.budget = before + a.client.count() - start }()

	t := a.loadTested("tools.json")
	first := map[string]*Page{}
	var hosts []string
	for _, p := range pages {
		if first[p.Host] == nil {
			first[p.Host] = p
			hosts = append(hosts, p.Host)
		}
	}
	best := map[string]int{}
	for _, e := range a.archived(nil) {
		best[e.u.Host] = max(best[e.u.Host], e.score)
	}
	sort.SliceStable(hosts, func(i, j int) bool { return best[hosts[i]] > best[hosts[j]] })

	// Each tool gets an equal share. What one does not use goes to the next.
	var ready []string
	for _, n := range a.tools {
		if findTool(n) == "" {
			a.warn("%s is not installed, skipped", n)
			continue
		}
		ready = append(ready, n)
	}
	for i, name := range ready {
		share := (start + a.toolsBudget - a.client.count()) / (len(ready) - i)
		end := a.client.count() + share
		room := func() int { return end - a.client.count() }
		var found []*Finding
		var left int
		switch name {
		case "katana":
			left, err = a.katana(ctx, g, t, hosts, first, pages, room)
		case "arjun":
			left, err = a.arjun(ctx, g, t, hosts, first, room)
		case "crlfuzz":
			found, left = a.crlfuzz(ctx, g, t, hosts, first, room)
		case "nuclei":
			found, left, err = a.nuclei(ctx, g, t, hosts, first, room)
		}
		// Findings first: a finished job is not done again.
		a.store.Replace("tools", found, false)
		err = errors.Join(err, a.store.Save(), t.save())
		a.say("tools  %-8s %d requests, %d leads, %d jobs left for later runs", name, share-room(), len(found), left)
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return nil
}

// katana crawls each host. New links go to crawl.txt, which the probe stage
// reads like an archive, and new scripts are read for leads.
func (a *App) katana(ctx context.Context, g *guard, t *tested, hosts []string, first map[string]*Page, pages []*Page, room func() int) (left int, err error) {
	links := map[string]bool{}
	old, err := readLines(a.hunt("crawl.txt"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	for _, l := range old {
		links[l] = true
	}
	for _, h := range hosts {
		key := "katana " + h
		if t.set[key] {
			continue
		}
		if ctx.Err() != nil || room() < 10 {
			left++
			continue
		}
		cap := min(crawlMax, room())
		out, _ := a.runTool(ctx, g, cap, false, "katana", "-u", first[h].URL, "-proxy", g.addr, "-config", os.DevNull, "-d", "3", "-jc",
			"-fs", "fqdn", "-dr", "-c", "2", "-p", "1", "-retry", "0", "-timeout", "60", "-s", "breadth-first", "-duc", "-silent", "-nc")
		var scripts []string
		for l := range strings.Lines(out) {
			l = strings.TrimSpace(l)
			u, err := url.Parse(l)
			if err != nil || u.Host != h || !a.scope.AllowsURL(u) || risky(u) || !scrub(u) {
				continue
			}
			links[u.String()] = true
			if strings.HasSuffix(u.Path, ".js") {
				scripts = append(scripts, u.String())
			}
		}
		if len(scripts) > 0 && ctx.Err() == nil {
			a.store.Replace("js", a.addScripts(ctx, first[h], scripts, a.client.count()+max(room(), 0)), false)
		}
		// A crawl has no natural end, so reaching the limit counts as done.
		t.set[key] = ctx.Err() == nil && out != ""
		if !t.set[key] {
			delete(t.set, key)
		}
	}
	if err := writeFile(a.hunt("crawl.txt"), []byte(strings.Join(sorted(links), "\n")+"\n")); err != nil {
		return left, err
	}
	if err := a.savePages(pages); err != nil {
		return left, err
	}
	return left, a.stageLeads(ctx)
}

// arjunWords is Arjun's short list without names that could change something.
func arjunWords() ([]string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	var files []string
	for _, base := range []string{h + "/.local/share/pipx/venvs/arjun", h + "/.local", "/usr/lib/python3", "/usr/local"} {
		for _, mid := range []string{"/lib/python3*/site-packages", "/lib/python3*/dist-packages", "/dist-packages"} {
			m, _ := filepath.Glob(base + mid + "/arjun/db/small.txt")
			files = append(files, m...)
		}
	}
	if len(files) == 0 {
		return nil, errors.New("arjun: its word list db/small.txt was not found")
	}
	all, err := readLines(files[0])
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, riskyPath.MatchString), nil
}

// arjun looks for hidden parameters on the best pages of each host. What it
// finds goes to params.json, which the probe stage tests.
func (a *App) arjun(ctx context.Context, g *guard, t *tested, hosts []string, first map[string]*Page, room func() int) (left int, err error) {
	words, err := arjunWords()
	if err != nil {
		a.warn("%v", err)
		return 0, nil
	}
	dir, err := os.MkdirTemp("", "daredevil-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(dir)
	list, res := filepath.Join(dir, "words.txt"), filepath.Join(dir, "out.json")
	if err := writeFile(list, []byte(strings.Join(words, "\n")+"\n")); err != nil {
		return 0, err
	}
	targets := map[string][]string{}
	add := func(u url.URL) {
		u.RawQuery, u.Fragment = "", ""
		if s := u.String(); !slices.Contains(targets[u.Host], s) && len(targets[u.Host]) < arjunPages && !risky(&u) {
			targets[u.Host] = append(targets[u.Host], s)
		}
	}
	for _, e := range a.archived(nil) {
		add(*e.u)
	}
	for _, h := range hosts {
		if u, err := url.Parse(first[h].URL); err == nil {
			add(*u)
		}
	}
	params := a.loadParams()
	for i := range arjunPages { // the best page of every host, then the second
		for _, h := range hosts {
			if i >= len(targets[h]) || t.set["arjun "+targets[h][i]] {
				continue
			}
			raw := targets[h][i]
			if ctx.Err() != nil || room() < arjunCost {
				left++
				continue
			}
			os.Remove(res)
			_, done := a.runTool(ctx, g, room(), true, "arjun", "-u", raw, "-m", "GET", "-w", list, "-t", "2", "-T", "60", "--disable-redirects", "-oJ", res)
			var got map[string]struct{ Params []string }
			if b, err := os.ReadFile(res); err == nil && json.Unmarshal(b, &got) == nil {
				for _, r := range got {
					for _, p := range r.Params {
						if !riskyPath.MatchString(p) && !slices.Contains(params[raw], p) {
							params[raw] = append(params[raw], p)
						}
					}
				}
			}
			if done {
				t.set["arjun "+raw] = true
			}
		}
	}
	b, err := json.MarshalIndent(params, "", " ")
	if err != nil {
		return left, err
	}
	return left, writeFile(a.hunt("params.json"), b)
}

func (a *App) loadParams() map[string][]string {
	m := map[string][]string{}
	if b, err := os.ReadFile(a.hunt("params.json")); err == nil {
		if json.Unmarshal(b, &m) != nil || m == nil {
			m = map[string][]string{}
		}
	}
	return m
}

// mined returns the pages whose hidden parameters Arjun found.
func (a *App) mined() (out []endpoint) {
	m := a.loadParams()
	set := map[string]bool{}
	for k := range m {
		set[k] = true
	}
	for _, raw := range sorted(set) {
		u, err := url.Parse(raw)
		if err != nil || !a.scope.AllowsURL(u) || len(m[raw]) == 0 {
			continue
		}
		names := slices.Clone(m[raw])
		sort.Strings(names)
		out = append(out, endpoint{u: u, params: names[:min(len(names), 25)], key: "arjun " + raw + " " + strings.Join(names, "&")})
	}
	return out
}

// crlfuzz tries each host's front page. Every hit is asked for once more.
func (a *App) crlfuzz(ctx context.Context, g *guard, t *tested, hosts []string, first map[string]*Page, room func() int) (found []*Finding, left int) {
	for _, h := range hosts {
		key := "crlfuzz " + h
		if t.set[key] {
			continue
		}
		u, err := url.Parse(first[h].URL)
		if err != nil {
			continue
		}
		if ctx.Err() != nil || room() < crlfCost {
			left++
			continue
		}
		out, done := a.runTool(ctx, g, crlfCost, false, "crlfuzz", "-u", u.Scheme+"://"+u.Host+"/", "-x", g.addr, "-c", "2", "-s")
		for l := range strings.Lines(out) {
			l = strings.TrimSpace(l)
			r, err := a.client.Get(ctx, l, nil, 1<<20)
			if err != nil || !strings.Contains(strings.Join(r.Header.Values("Set-Cookie"), "\n"), "param=crlfuzz") {
				continue
			}
			found = append(found, &Finding{Class: "crlf", Rank: 2, Host: h, URL: l, Title: "A line break in the path adds a header to the reply",
				Evidence: "Set-Cookie: param=crlfuzz",
				Next:     "Low value alone. See whether you can set a login cookie, add Location, or end the headers and write HTML (two line breaks)."})
			break
		}
		if done {
			t.set[key] = true
		}
	}
	return found, left
}

var (
	// badTemplate leaves out templates that send more than plain GETs, guess
	// logins, or need an outside server.
	badTemplate = regexp.MustCompile(`(?mi)^\s*(?:-\s*)?(?:unsafe|race|pipeline|self-contained|headless|code|javascript|network|tcp|dns|ssl|websocket)\s*:\s*(?:true\b|$)` +
		`|interactsh|method:\s*(?:P|DEL|OPT|TRA|CON|DEB)\w+|^\s*(?:-\s*\|?\s*)?(?:POST|PUT|DELETE|PATCH|OPTIONS|TRACE|CONNECT|PROPFIND|DEBUG)\s+\S` +
		`|payloads:|^\s*fuzzing:|^\s*tags:.*\b(?:dos|intrusive|fuzz|brute-?force|default-login)\b`)
	sevRe  = regexp.MustCompile(`(?m)^\s+severity:\s*(\w+)`)
	pathRe = regexp.MustCompile(`\{\{(?:BaseURL|RootURL)\}\}`)
)

type template struct {
	path      string
	sev, cost int
}

func templates(root string) (out []template, err error) {
	sev := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}
	for _, d := range []string{"takeovers", "exposures", "misconfiguration"} {
		err = filepath.WalkDir(filepath.Join(root, "http", d), func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || filepath.Ext(p) != ".yaml" {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			m := sevRe.FindSubmatch(b)
			if m == nil || badTemplate.Match(b) {
				return nil
			}
			if s, ok := sev[string(m[1])]; ok {
				out = append(out, template{p, s, max(1, len(pathRe.FindAll(b, -1)))})
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("nuclei templates: %w (run: nuclei -update-templates)", err)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].sev < out[j].sev }) // worst first
	return out, nil
}

func (a *App) nuclei(ctx context.Context, g *guard, t *tested, hosts []string, first map[string]*Page, room func() int) (found []*Finding, left int, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, 0, err
	}
	all, err := templates(filepath.Join(home, "nuclei-templates"))
	if err != nil {
		a.warn("%v", err)
		return nil, 0, nil
	}
	for len(all) > 0 { // the worst problems on every host, then the next set
		set := all[:min(nucleiSet, len(all))]
		all = all[len(set):]
		cost, names := 0, make([]string, len(set))
		for i, x := range set {
			cost += x.cost
			names[i] = x.path
		}
		id := sha256.Sum256([]byte(strings.Join(names, "\n")))
		for _, h := range hosts {
			key := fmt.Sprintf("nuclei %s %x", h, id[:6])
			if t.set[key] {
				continue
			}
			u, err := url.Parse(first[h].URL)
			if err != nil {
				continue
			}
			if ctx.Err() != nil || room() < cost {
				left++
				continue
			}
			out, done := a.runTool(ctx, g, room(), false, "nuclei", "-u", u.Scheme+"://"+u.Host, "-t", strings.Join(names, ","), "-p", g.addr, "-pt", "http",
				"-config", os.DevNull, "-ni", "-dr", "-duc", "-nmhe", "-c", "2", "-bs", "1", "-retries", "0", "-timeout", "60", "-silent", "-nc", "-jsonl", "-or", "-ot")
			found = append(found, nucleiLeads(h, out)...)
			if done {
				t.set[key] = true
			}
		}
	}
	return found, left, nil
}

func nucleiLeads(host, out string) (found []*Finding) {
	for l := range strings.Lines(out) {
		var r struct {
			ID      string   `json:"template-id"`
			Matched string   `json:"matched-at"`
			Name    string   `json:"matcher-name"`
			Results []string `json:"extracted-results"`
			Info    struct{ Name, Severity, Description string }
		}
		if json.Unmarshal([]byte(l), &r) != nil || r.ID == "" {
			continue
		}
		rank := map[string]int{"critical": 1, "high": 2, "medium": 3}[r.Info.Severity]
		if rank == 0 {
			rank = 5
		}
		title := r.Info.Name
		if r.Name != "" {
			title += " (" + r.Name + ")"
		}
		ev := "Template: " + r.ID + "\nSeverity in the template: " + r.Info.Severity + "\nMatched: " + r.Matched
		if len(r.Results) > 0 {
			ev += fmt.Sprintf("\n%d value(s) extracted, not stored here", len(r.Results))
		}
		found = append(found, &Finding{Class: "known-issue", Rank: rank, Host: host, URL: r.Matched, Title: title, Evidence: redact(ev),
			Next: clip(strings.Join(strings.Fields(r.Info.Description), " "), 0, 0, 300) + " Open it yourself first: templates are often wrong. Then show what real harm it does."})
	}
	return found
}
