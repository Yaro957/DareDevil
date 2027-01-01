package main

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type endpoint struct {
	u      *url.URL
	params []string
	guess  bool // parameter names come from code, so they are sent together
	score  int
	key    string
}

var (
	localeSeg = regexp.MustCompile(`^[a-z]{2}([-_][A-Za-z]{2,4})?$`)
	numberSeg = regexp.MustCompile(`\d+`)
	authPath  = regexp.MustCompile(`(?i)(oauth|sso|login|sign-?in|auth|callback|redirect|consent|connect|saml)`)
	dynPath   = regexp.MustCompile(`(?i)\.(php|cgi|jsp|aspx?|do|action)$`)
	echoParam = regexp.MustCompile(`(?i)^(state|msg|message|error|error_description|q|query|search|keyword|title|name|text|lang|ref|callback|cb|jsonp)$`)
	docsHost  = regexp.MustCompile(`(?i)^(kb|docs?|help|support|blog|download|archive|status)\.`)
)

// shape groups pages built from the same template, so thousands of articles
// count as one endpoint.
func shape(u *url.URL, params []string) string {
	segs := strings.Split(u.Path, "/")
	for i, s := range segs {
		switch {
		case localeSeg.MatchString(s):
			segs[i] = "~"
		case len(s) > 12 && strings.ContainsAny(s, "-_") && !strings.Contains(s, "."):
			segs[i] = "*"
		default:
			segs[i] = numberSeg.ReplaceAllString(s, "0")
		}
	}
	return u.Host + strings.Join(segs, "/") + "?" + strings.Join(params, "&")
}

func score(u *url.URL, params []string) (n int) {
	if authPath.MatchString(u.Path) {
		n += 4
	}
	if dynPath.MatchString(u.Path) {
		n += 2
	}
	redir, echo := false, false
	for _, p := range params {
		redir = redir || redirectRe.MatchString(p)
		echo = echo || echoParam.MatchString(p)
		// A full URL as a value is as good as a redirect-like name.
		redir = redir || strings.HasPrefix(u.Query().Get(p), "http")
	}
	if authPath.MatchString(u.Hostname()) {
		n += 3
	}
	if redir {
		n += 3
	}
	if echo {
		n += 2
	}
	if docsHost.MatchString(u.Host) {
		n -= 4
	}
	return n
}

// archived returns Subastra's and the crawler's URLs with parameters: one per template,
// scrubbed, best first, taking turns between hosts.
func (a *App) archived(live map[string]bool) (out []endpoint) {
	lines, _ := readLines(filepath.Join(a.dir, "recon", "filtered", "urls_params.txt"))
	crawled, _ := readLines(a.hunt("crawl.txt")) // from the tools stage
	lines = append(lines, crawled...)
	seen, hosts := map[string]bool{}, map[string][]endpoint{}
	for _, l := range lines {
		u, err := url.Parse(l)
		if err != nil || live != nil && !live[u.Host] || !a.scope.AllowsURL(u) || staticPath.MatchString(u.Path) || risky(u) || !scrub(u) {
			continue
		}
		set := map[string]bool{}
		for k := range u.Query() {
			set[k] = true
		}
		names := sorted(set)
		key := shape(u, names)
		if len(names) == 0 || seen[key] {
			continue
		}
		seen[key] = true
		hosts[u.Host] = append(hosts[u.Host], endpoint{u: u, params: names, score: score(u, names), key: key})
	}
	// Each five endpoints on one host cost a point, so a single host cannot
	// use up the budget but its best ones still go early.
	worth := map[string]int{}
	for _, es := range hosts {
		sort.SliceStable(es, func(i, j int) bool { return es[i].score > es[j].score })
		for i, e := range es {
			worth[e.key] = e.score - i/5
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		x, y := out[i].key, out[j].key
		return worth[x] > worth[y] || worth[x] == worth[y] && x < y
	})
	return out
}

// tested remembers what was probed, so each run continues where the last
// one stopped.
type tested struct {
	path string
	set  map[string]bool
}

func (a *App) loadTested(file string) *tested {
	t := &tested{path: a.hunt(file), set: map[string]bool{}}
	if b, err := os.ReadFile(t.path); err == nil && !a.retest {
		var keys []string
		if json.Unmarshal(b, &keys) == nil {
			for _, k := range keys {
				t.set[k] = true
			}
		}
	}
	return t
}

func (t *tested) save() error {
	b, err := json.MarshalIndent(sorted(t.set), "", " ")
	if err != nil {
		return err
	}
	return writeFile(t.path, b)
}
