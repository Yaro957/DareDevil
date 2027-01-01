package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
)

const maxScripts = 200 // per host

type Script struct {
	URL  string `json:"url"`
	File string `json:"file"`
	Map  string `json:"map,omitempty"`
}

type Page struct {
	Live    string   `json:"live"` // the URL Subastra found
	Host    string   `json:"host"` // the host that answered, after redirects
	URL     string   `json:"url"`
	Scripts []Script `json:"scripts"`
}

var (
	scriptRe = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+)["']`)
	inlineRe = regexp.MustCompile(`(?is)<script(?:\s[^>]*)?>(.*?)</script>`)
	mapRe    = regexp.MustCompile(`//[#@]\s*sourceMappingURL=([^\s*]+)\s*$`)
	unsafeFn = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	vendorRe = regexp.MustCompile(`(?i)(jquery|bootstrap|lodash|moment|polyfill|modernizr|swiper|slick|gtm|analytics|recaptcha|vendor)`)
)

func (a *App) hunt(p ...string) string {
	return filepath.Join(append([]string{a.dir, "hunt"}, p...)...)
}

// liveURLs reads the hosts Subastra found alive, in scope only.
func (a *App) liveURLs() ([]string, error) {
	lines, err := readLines(filepath.Join(a.dir, "recon", "live", "live.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("run subastra first: %w", err)
	}
	var out []string
	for _, l := range lines {
		var h struct{ URL string }
		if json.Unmarshal([]byte(l), &h) != nil {
			continue
		}
		if u, err := url.Parse(h.URL); err == nil && a.scope.AllowsURL(u) {
			out = append(out, h.URL)
		}
	}
	return out, nil
}

func (a *App) loadPages() (ps []*Page, err error) {
	b, err := os.ReadFile(a.hunt("pages.json"))
	if err != nil {
		return nil, fmt.Errorf("run the js stage first: %w", err)
	}
	return ps, json.Unmarshal(b, &ps)
}

func (a *App) savePages(ps []*Page) error {
	b, err := json.MarshalIndent(ps, "", " ")
	if err != nil {
		return err
	}
	return writeFile(a.hunt("pages.json"), b)
}

// archivedJS lists each host's old script URLs, the target's own code first.
func (a *App) archivedJS() map[string][]string {
	lines, _ := readLines(filepath.Join(a.dir, "recon", "filtered", "urls_js.txt"))
	out, seen := map[string][]string{}, map[string]bool{}
	for _, l := range lines {
		u, err := url.Parse(l)
		if err != nil || !a.scope.AllowsURL(u) || !strings.HasSuffix(u.Path, ".js") || seen[u.Host+u.Path] || risky(u) || !scrub(u) {
			continue
		}
		seen[u.Host+u.Path] = true
		out[u.Host] = append(out[u.Host], u.String())
	}
	for _, v := range out {
		sort.SliceStable(v, func(i, j int) bool { return !vendorRe.MatchString(v[i]) && vendorRe.MatchString(v[j]) })
	}
	return out
}

func scriptURLs(r *Resp) (out []string) {
	for _, m := range scriptRe.FindAllSubmatch(r.Body, -1) {
		if su, err := r.URL.Parse(strings.ReplaceAll(string(m[1]), "&amp;", "&")); err == nil {
			su.Fragment = ""
			out = append(out, su.String())
		}
	}
	return out
}

// stageJS collects scripts: those each live page loads, inline ones, old ones
// from the archive, and Next.js scripts named in the code. Hosts done in an
// earlier run are skipped, so a big target can be covered over several runs.
func (a *App) stageJS(ctx context.Context) error {
	urls, err := a.liveURLs()
	if err != nil {
		return err
	}
	done := map[string]*Page{}
	if old, err := a.loadPages(); err == nil && !a.refresh {
		for _, p := range old {
			done[p.Live] = p
		}
	}
	// Hosts with the most promising archived URLs go first.
	best := map[string]int{}
	for _, e := range a.archived(nil) {
		best[e.u.Host] = max(best[e.u.Host], e.score)
	}
	host := func(raw string) string { u, _ := url.Parse(raw); return u.Host }
	sort.SliceStable(urls, func(i, j int) bool { return best[host(urls[i])] > best[host(urls[j])] })

	old := a.archivedJS()
	limit := a.client.budget * 6 / 10 // leave the rest for probing
	found, pages, left := []*Finding(nil), []*Page(nil), 0
	for _, lu := range urls {
		if p := done[lu]; p != nil {
			pages = append(pages, p)
			continue
		}
		if a.client.sent >= limit || ctx.Err() != nil {
			left++
			continue
		}
		r, err := a.client.Follow(ctx, lu, 5<<20)
		if errors.Is(err, errScope) && r != nil {
			// Often a login at an outside provider. The host itself is still
			// in scope, so keep it for its archived scripts and endpoints.
			a.warn("%s redirects out of scope: not followed, host kept", lu)
		} else if err != nil {
			a.warn("%s: %v", lu, err)
			continue
		}
		p := &Page{Live: lu, Host: r.URL.Host, URL: r.URL.String()}
		var inline bytes.Buffer
		for _, m := range inlineRe.FindAllSubmatch(r.Body, -1) {
			if len(bytes.TrimSpace(m[1])) > 40 {
				inline.Write(append(m[1], '\n'))
			}
		}
		if inline.Len() > 0 {
			s, err := a.saveScript(p.Host, p.URL, "inline.js", inline.Bytes())
			if err != nil {
				return err
			}
			p.Scripts = append(p.Scripts, *s)
		}
		todo := scriptURLs(r)
		if h := host(lu); h == p.Host {
			todo = append(todo, old[h][:min(len(old[h]), 20)]...)
		}
		for round := 0; round < 3 && len(todo) > 0; round++ {
			from := len(p.Scripts)
			if round == 0 {
				from = 0
			}
			found = append(found, a.addScripts(ctx, p, todo, limit)...)
			todo = nil
			for _, s := range p.Scripts[from:] {
				todo = append(todo, a.chunksOf(p, s)...)
			}
		}
		a.say("js     %-32s %d scripts", p.Host, len(p.Scripts))
		pages = append(pages, p)
	}
	if left > 0 {
		a.warn("%d of %d hosts are left for the next run (or raise -budget)", left, len(urls))
	}
	a.store.Replace("js", found, false)
	return a.savePages(pages)
}

func (a *App) chunksOf(p *Page, s Script) (out []string) {
	b, err := os.ReadFile(a.hunt(s.File))
	if err != nil {
		return nil
	}
	base, err := url.Parse(s.URL)
	if err != nil {
		return nil
	}
	pre := "/_next/"
	if i := strings.Index(base.Path, pre); i > 0 {
		pre = base.Path[:i] + pre
	}
	for _, c := range sorted(lazyChunks(string(b))) {
		out = append(out, base.Scheme+"://"+base.Host+pre+c)
	}
	return out
}

// addScripts downloads scripts that the page does not have yet.
func (a *App) addScripts(ctx context.Context, p *Page, urls []string, limit int) (found []*Finding) {
	have := map[string]bool{}
	for _, s := range p.Scripts {
		have[s.URL] = true
	}
	room := maxScripts - len(p.Scripts)
	var todo []string
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err == nil && !have[raw] && a.scope.AllowsURL(u) && len(todo) < room {
			have[raw] = true
			todo = append(todo, raw)
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	sem := make(chan struct{}, 4)
	for _, su := range todo {
		sem <- struct{}{}
		if a.client.count() >= limit || ctx.Err() != nil {
			<-sem
			break
		}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			s, f, err := a.fetchScript(ctx, p.Host, su)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if !errors.Is(err, errNotScript) {
					a.warn("%s: %v", su, err)
				}
				return
			}
			p.Scripts = append(p.Scripts, *s)
			if f != nil {
				found = append(found, f)
			}
		}()
	}
	wg.Wait()
	return found
}

var errNotScript = errors.New("not a script")

func (a *App) saveScript(host, raw, name string, b []byte) (*Script, error) {
	sum := sha256.Sum256([]byte(raw))
	rel := filepath.Join("js", unsafeFn.ReplaceAllString(host, "_"), fmt.Sprintf("%x-%s", sum[:4], unsafeFn.ReplaceAllString(name, "_")))
	if err := os.MkdirAll(filepath.Dir(a.hunt(rel)), 0o700); err != nil {
		return nil, err
	}
	return &Script{URL: raw, File: rel}, writeFile(a.hunt(rel), b)
}

func (a *App) fetchScript(ctx context.Context, host, raw string) (*Script, *Finding, error) {
	r, err := a.client.Get(ctx, raw, nil, 60<<20)
	if err != nil {
		return nil, nil, err
	}
	if ct := r.Header.Get("Content-Type"); r.Status != 200 || strings.Contains(ct, "text/html") {
		return nil, nil, errNotScript
	}
	if r.Truncated {
		a.warn("%s: over 60 MB, only the start was kept", raw)
	}
	s, err := a.saveScript(host, raw, path.Base(r.URL.Path), r.Body)
	if err != nil {
		return nil, nil, err
	}
	m := mapRe.FindSubmatch(bytes.TrimSpace(r.Body[max(0, len(r.Body)-2048):]))
	if m == nil {
		return s, nil, nil
	}
	mu, err := r.URL.Parse(string(m[1]))
	if err != nil || !a.scope.AllowsURL(mu) {
		return s, nil, nil
	}
	mr, err := a.client.Get(ctx, mu.String(), nil, 80<<20)
	if err != nil {
		a.warn("%s: %v", mu, err)
		return s, nil, nil
	}
	s.Map = mu.String()
	return s, checkMap(host, mr), nil
}

func checkMap(host string, r *Resp) *Finding {
	var m struct {
		Sources        []string
		SourcesContent []*string
	}
	if r.Status != 200 || json.Unmarshal(r.Body, &m) != nil {
		return nil
	}
	own := 0
	for i, c := range m.SourcesContent {
		if c != nil && *c != "" && i < len(m.Sources) && !strings.Contains(m.Sources[i], "node_modules") {
			own++
		}
	}
	f := &Finding{Class: "source-map", Rank: 6, Host: host, URL: r.URL.String(), Title: "Public source map " + path.Base(r.URL.Path),
		Evidence: fmt.Sprintf("%d files listed, %d of the target's own files include code", len(m.Sources), own),
		Next:     "Usually not a bug by itself. Read the original code for routes and checks."}
	if own == 0 {
		f.Status, f.Note = Ignored, "lists file names only, no source code"
	}
	return f
}

// stageLeads reads the downloaded scripts. It sends nothing.
func (a *App) stageLeads(context.Context) error {
	pages, err := a.loadPages()
	if err != nil {
		return err
	}
	var found []*Finding
	routes, read := map[string]bool{}, map[string]bool{}
	for _, p := range pages {
		for _, s := range p.Scripts {
			if read[s.File] {
				continue
			}
			read[s.File] = true
			b, err := os.ReadFile(a.hunt(s.File))
			if err != nil {
				return err
			}
			found = append(found, scanJS(p.Host, s.URL, string(b))...)
			for r := range jsRoutes(string(b)) {
				routes[p.Host+" "+r] = true
			}
		}
	}
	a.say("leads  %d scripts read, %d API routes in code", len(read), len(routes))
	slices.SortStableFunc(found, func(x, y *Finding) int { return strings.Compare(x.URL, y.URL) })
	a.store.Replace("leads", merge(found), true)
	return writeFile(a.hunt("routes.txt"), []byte(strings.Join(sorted(routes), "\n")+"\n"))
}
