package main

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Scope follows Subastra's rules: "host" is that host only, "*.d" is any
// subdomain of d but not d itself. Exclusions always win, and there "*.d"
// also covers d.
type Scope struct{ in, out []string }

// At least two labels and none empty, as Subastra demands: "*.com" or "a..b"
// is a typo, and an exclusion that can never match is worse than an error.
var hostRe = regexp.MustCompile(`^(\*\.)?([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$`)

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out, sc.Err()
}

func loadScope(dir string) (*Scope, error) {
	s := &Scope{}
	for name, dst := range map[string]*[]string{"scope.txt": &s.in, "out_of_scope.txt": &s.out} {
		p := filepath.Join(dir, "scope", name)
		lines, err := readLines(p)
		if err != nil {
			return nil, fmt.Errorf("refusing to run: %w", err)
		}
		for _, l := range lines {
			l, _, _ = strings.Cut(l, "#")
			l = strings.ToLower(strings.TrimSpace(l))
			if !hostRe.MatchString(l) {
				return nil, fmt.Errorf("refusing to run: bad line in %s: %q", p, l)
			}
			*dst = append(*dst, l)
		}
	}
	if len(s.in) == 0 {
		return nil, fmt.Errorf("refusing to run: scope.txt is empty")
	}
	return s, nil
}

func (s *Scope) Allows(host string) bool {
	// net/http maps look-alike letters to ASCII after this check, so only
	// plain ASCII names (xn--... for the rest) can be judged here.
	for i := range len(host) {
		if host[i] >= 0x80 {
			return false
		}
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, p := range s.out {
		if d, wild := strings.CutPrefix(p, "*."); host == d || wild && strings.HasSuffix(host, "."+d) {
			return false
		}
	}
	for _, p := range s.in {
		d, wild := strings.CutPrefix(p, "*.")
		if wild && strings.HasSuffix(host, "."+d) || !wild && host == d {
			return true
		}
	}
	return false
}

func (s *Scope) AllowsURL(u *url.URL) bool {
	return (u.Scheme == "https" || u.Scheme == "http") && u.User == nil && s.Allows(u.Hostname())
}
