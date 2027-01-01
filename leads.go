package main

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var classes = map[string]string{
	"reflected-xss": "input written into a page without escaping",
	"dom-xss":       "page code navigates to a value that may be attacker-controlled",
	"weak-filter":   "a javascript: check that compares text, which whitespace can bypass",
	"url-confusion": "a URL check that reads the link differently from the browser",
	"token-leak":    "a login token is sent to an address that may be attacker-controlled",
	"open-redirect": "a redirect to any site",
	"cors":          "other sites can read logged-in responses",
	"idor":          "one account can read another account's data",
	"auth-bypass":   "a login check that a header can skip",
	"no-auth":       "an API route that answers, or reads input, before login",
	"crlf":          "a line break in the input adds headers to the reply",
	"known-issue":   "a known flaw or exposed file, matched by a nuclei template",
	"secret":        "a private key or token in public code",
	"source-map":    "original source code is public",
}

var secretRules = []struct {
	name string
	re   *regexp.Regexp
}{
	{"AWS access key", regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`)},
	{"Private key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----(?:\\[nr]|\s)+[A-Za-z0-9+/]{40}`)},
	{"GitHub token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36}`)},
	{"Slack token", regexp.MustCompile(`xox[bporas]-[0-9]{8,}-[A-Za-z0-9-]{10,}`)},
	{"GitHub token", regexp.MustCompile(`github_pat_[A-Za-z0-9_]{60,}`)},
	{"GitLab token", regexp.MustCompile(`glpat-[A-Za-z0-9_-]{20}`)},
	{"SendGrid key", regexp.MustCompile(`SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`)},
	{"Shopify token", regexp.MustCompile(`shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}`)},
	{"OpenAI key", regexp.MustCompile(`sk-proj-[A-Za-z0-9_-]{48,}`)},
	{"Anthropic key", regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{80,}`)},
	{"Database login", regexp.MustCompile(`(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis)://[^\s"'<>:@/${}]+:[^\s"'<>@/${}]{4,}@[a-z0-9.-]+`)},
	{"Stripe secret key", regexp.MustCompile(`[sr]k_live_[A-Za-z0-9]{20,}`)},
}

func b64char(c byte) bool {
	return c == '+' || c == '/' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

var (
	navRes = []*regexp.Regexp{
		regexp.MustCompile(`\b(?:window|globalThis|self|top|parent)\.open\(\s*([A-Za-z_$][\w$.?]{0,90})\s*[,)]`),
		regexp.MustCompile(`\blocation(?:\.href)?\s*=\s*([A-Za-z_$][\w$.?]{0,90})\s*[;,)}\n]`),
		regexp.MustCompile(`\blocation\.(?:assign|replace)\(\s*([A-Za-z_$][\w$.?]{0,90})\s*\)`),
		regexp.MustCompile(`\bhref:\s*([A-Za-z_$][\w$.?]{0,90})\s*[,}]`),
	}
	navName   = regexp.MustCompile(`(?i)(link|url|uri|host|redirect|redirect_to|callback|return_?to|next|website|homepage|terms_of_service|data_privacy)$`)
	ownerName = regexp.MustCompile(`(?i)(settings|config|tenant|project|profile|account|assets|branding|customer)`)
	filterRe  = regexp.MustCompile(`(?i)(?:indexOf|startsWith)\(\s*["']javascript:?["']\s*\)`)
	prefixRe  = regexp.MustCompile(`(?:startsWith|indexOf)\(\s*["'](https?://[a-z0-9-]+(?:\.[a-z0-9-]+)+)["']\s*\)`)
	// tokenURLRe finds host + '?token=': a token added to a changeable address.
	tokenURLRe = regexp.MustCompile(`(?i)\b((?:[\w$]+\.)*(?:host|url|uri|origin|redirect(?:_?ur[il])?|return_?(?:to|url)|callback(?:_?url)?))\s*\+\s*["'][^"'\n]{0,120}[?&](?:access_?|refresh_?|id_?|auth_?)?token=["']\s*\+`)
	decodeRe   = regexp.MustCompile(`([\w$]+)\s*=\s*decodeURI(?:Component)?\(\s*([\w$]+)\s*\)\s*[,;]\s*(?:(?:let|const|var)\s+)?[\w$]+\s*=\s*new URL\(\s*([\w$]+)\s*[,)]`)
	decodeInRe = regexp.MustCompile(`new URL\(\s*decodeURI(?:Component)?\(\s*[\w$]+\s*\)\s*[,)]`)
	paramRe    = regexp.MustCompile(`([sS]earchParams\)?(?:\(\))?|URLSearchParams\([^()]{0,40}\)|\b[a-z])\.get\(["']([A-Za-z_][\w.-]{1,40})["']\)`)
	routeRe    = regexp.MustCompile("[\"'`](/(?:api|rest|graphql|internal|admin|v[0-9]+)(?:/[A-Za-z0-9_.-]+){1,10})/?[\"'`]")
	routeMapRe = regexp.MustCompile(`base_?[uU][rR][lL]:\s*"(/[^"]*)",\s*endpoints:\s*\{([^{}]*)\}(?:,\s*endpoint_?[pP]refix:[^,}]*?"([^"]+)")?`)
	routeValRe = regexp.MustCompile(`:\s*"(/[A-Za-z0-9_./-]+)"`)
	minRedirRe = regexp.MustCompile(`(?i)^(redirect|callback|return|next|continue|goto|forward)`)
	redirectRe = regexp.MustCompile(`(?i)(redirect|callback|return|next|dest|continue|target|url|uri|host|goto|forward)`)
)

func clip(s string, at, before, after int) string {
	return strings.ToValidUTF8(strings.TrimSpace(s[max(0, at-before):min(len(s), at+after)]), "")
}

// scanJS reads one JavaScript file for leads. It sends nothing.
func scanJS(host, src, s string) (out []*Finding) {
	for _, r := range secretRules {
		noise := 0
		for _, m := range r.re.FindAllStringIndex(s, -1) {
			v := s[m[0]:m[1]]
			// Surrounded by base64 text, this is binary data and not a key.
			if r.name != "Private key" && r.name != "Database login" && (m[0] > 0 && b64char(s[m[0]-1]) || m[1] < len(s) && b64char(s[m[1]])) {
				noise++
			} else if !strings.HasSuffix(v, "EXAMPLE") {
				out = append(out, &Finding{Class: "secret", Rank: 1, Host: host, URL: src,
					Title: r.name + " in public JavaScript", Evidence: v[:8] + "... (rest hidden)", key: fmt.Sprintf("|%x", sha256.Sum256([]byte(v))),
					Next: "Check whether it is a real secret or a documented public value. Do not use it against any service."})
			}
		}
		if noise > 0 {
			out = append(out, &Finding{Class: "secret", Rank: 9, Host: host, URL: src, Status: Ignored,
				Title: r.name + " pattern inside encoded data", Note: fmt.Sprintf("%d random matches", noise)})
		}
	}
	minified := len(s)/(strings.Count(s, "\n")+1) > 400
	type hit struct{ at, n int }
	hits := map[string]*hit{}
	for _, re := range navRes {
		for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
			parts := strings.Split(strings.ReplaceAll(s[m[2]:m[3]], "?", ""), ".")
			key := parts[len(parts)-1]
			owner := strings.Join(parts[:len(parts)-1], ".")
			if !navName.MatchString(key) || strings.HasPrefix(owner, "window") || strings.HasPrefix(owner, "document") {
				continue
			}
			// In minified code, only names like settings.support_link say
			// anything about where the value comes from.
			if minified && !ownerName.MatchString(owner) && !(owner != "" && strings.Contains(key, "_")) {
				continue
			}
			if hits[key] == nil {
				hits[key] = &hit{at: m[0]}
			}
			hits[key].n++
		}
	}
	for k, h := range hits {
		if regexp.MustCompile(`\b` + regexp.QuoteMeta(k) + `:\s*["']https?://`).MatchString(s) {
			out = append(out, &Finding{Class: "dom-xss", Rank: 9, Host: host, URL: src, Status: Ignored,
				Title: "Page navigates to " + k, Note: "the link is hard-coded in the same file"})
			continue
		}
		out = append(out, &Finding{Class: "dom-xss", Rank: 3, Host: host, URL: src,
			Title: "Page navigates to " + k, Evidence: clip(s, h.at, 160, 200),
			Next: fmt.Sprintf("Seen %d time(s) in this file. Find out who can set this value. On your own account, set it to javascript:alert(document.domain) and click it. "+
				"It is a bug only if the alert shows the target's domain in another user's session.", h.n)})
	}
	if m := filterRe.FindStringIndex(s); m != nil {
		out = append(out, &Finding{Class: "weak-filter", Rank: 2, Host: host, URL: src,
			Title: "javascript: is blocked by comparing text", Evidence: clip(s, m[0], 200, 260),
			Next: "Browsers drop tabs and newlines in URLs. Try java%09script: and, if the value passes through a second URL, java%2509script:. Some libraries contain this check, so first see where the value goes."})
	}
	if m := tokenURLRe.FindStringSubmatchIndex(s); m != nil {
		name := s[m[2]:m[3]]
		out = append(out, &Finding{Class: "token-leak", Rank: 1, Host: host, URL: src,
			Title: "A login token is added to " + name, Evidence: clip(s, m[0], 200, 260),
			Next: "Find out whether a link can set " + name + ". If so, point it at a server you own, with your own test account. If the page shows the address first, try https://192.168.1.10:5001@YOUR-SERVER/, which may be shown as 192.168.1.10."})
	}
	at := -1
	for _, m := range decodeRe.FindAllStringSubmatchIndex(s, -1) {
		// The decoded copy must be the one that is parsed.
		if s[m[2]:m[3]] == s[m[6]:m[7]] && s[m[2]:m[3]] != s[m[4]:m[5]] {
			at = m[0]
			break
		}
	}
	if m := decodeInRe.FindStringIndex(s); at < 0 && m != nil {
		at = m[0]
	}
	if at >= 0 {
		out = append(out, &Finding{Class: "url-confusion", Rank: 2, Host: host, URL: src,
			Title: "A URL is decoded before it is checked", Evidence: clip(s, at, 400, 400),
			Next: "See whether the code goes on to use the original value. If it does, HTTPS://" + host + "%23@example.org/ is read as " + host + " by the check, and as example.org by the browser. Encode it again inside the redirect parameter, and test while logged in too."})
	}
	services := map[string]bool{}
	for _, m := range routeMapRe.FindAllStringSubmatch(s, -1) {
		services[m[1]] = true
	}
	if len(services) > 1 {
		out = append(out, &Finding{Class: "idor", Rank: 2, Host: host, URL: src,
			Title: fmt.Sprintf("%d separate API services behind one site", len(services)), Evidence: strings.Join(sorted(services), "\n"),
			Next: "Each service may check access by itself, so one that refuses you says nothing about the others. With two accounts you own, use A's login on B's object in every service: GET, POST, PATCH and DELETE, by ID and by name. See case 6 in daredevil cases."})
	}
	for _, m := range prefixRe.FindAllStringSubmatchIndex(s, -1) {
		site := s[m[2]:m[3]]
		out = append(out, &Finding{Class: "weak-filter", Rank: 3, Host: host, URL: src,
			Title: "URL is trusted if it starts with " + site, Evidence: clip(s, m[0], 200, 260),
			Next: "There is no slash after the domain, so " + site + ".example.com passes. See what the page does with a trusted URL."})
	}
	return out
}

func jsParams(s string) map[string]bool {
	set := map[string]bool{}
	for _, m := range paramRe.FindAllStringSubmatch(s, -1) {
		// Minified code hides what x.get("name") reads from, and chart
		// libraries use it for settings. Keep only redirect-like names there.
		if len(m[1]) > 1 || minRedirRe.MatchString(m[2]) {
			set[m[2]] = true
		}
	}
	return set
}

func jsRoutes(s string) map[string]bool {
	set, bases := map[string]bool{}, map[string]bool{}
	for _, m := range routeMapRe.FindAllStringSubmatch(s, -1) {
		bases[m[1]] = true
		for _, v := range routeValRe.FindAllStringSubmatch(m[2], -1) {
			set[strings.TrimSuffix(m[1], "/")+m[3]+v[1]] = true
		}
	}
	for _, m := range routeRe.FindAllStringSubmatch(s, -1) {
		if !bases[m[1]] {
			set[m[1]] = true
		}
	}
	return set
}

func sorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var (
	chunkLit = regexp.MustCompile(`static/chunks/[A-Za-z0-9_./()%@~-]+\.js`)
	chunkMap = regexp.MustCompile(`"static/chunks/"\s*\+\s*(?:\(+\{([^{}]*)\}\)?\[\w\]\s*\|\|\s*\w\)|\w)\s*\+\s*"([.-])"\s*\+\s*\(?\{([^{}]+)\}\)?\[\w\]\s*\+\s*"\.js"`)
	mapPair  = regexp.MustCompile(`(\d+):"([A-Za-z0-9_-]+)"`)
)

// lazyChunks finds Next.js scripts that are named in the code but not loaded
// by the first page, such as pages behind login.
func lazyChunks(s string) map[string]bool {
	set := map[string]bool{}
	for _, m := range chunkLit.FindAllString(s, -1) {
		if !strings.Contains(m, "..") {
			set[m] = true
		}
	}
	for _, m := range chunkMap.FindAllStringSubmatch(s, -1) {
		names := map[string]string{}
		for _, p := range mapPair.FindAllStringSubmatch(m[1], -1) {
			names[p[1]] = p[2]
		}
		for _, p := range mapPair.FindAllStringSubmatch(m[3], -1) {
			id := p[1]
			if n := names[id]; n != "" {
				id = n
			}
			set["static/chunks/"+id+m[2]+p[2]+".js"] = true
		}
	}
	return set
}

// merge folds the same lead from many files into one.
func merge(in []*Finding) (out []*Finding) {
	first, files := map[string]*Finding{}, map[*Finding][]string{}
	for _, f := range in {
		k := f.Class + f.Host + f.Title + f.Status + f.key
		if o := first[k]; o != nil {
			if f.URL != o.URL {
				files[o] = append(files[o], f.URL)
			}
			continue
		}
		first[k] = f
		out = append(out, f)
	}
	for f, more := range files {
		f.Evidence += fmt.Sprintf("\n\nAlso in %d other file(s): %s", len(more), strings.Join(more[:min(len(more), 10)], "\n"))
	}
	return out
}
