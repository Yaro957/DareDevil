package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// guide holds the wording for one bug class. In steps, a line starting with
// "$ " is shown as a command and one starting with "> " as a link. FILL IN
// marks what the tool cannot know.
type guide struct {
	summary string
	steps   []string
	expect  string
	impact  string
	cause   string
	fix     string
}

const fill = "**FILL IN:** "

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func field(evidence, name string) string {
	m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name) + `: ?(.+)$`).FindStringSubmatch(evidence)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

// guideFor writes the steps for a finding. poc is the working link the user
// proved it with, or "".
func guideFor(f *Finding, poc string) guide {
	link := poc
	if link == "" {
		link = f.URL
	}
	curl := "$ curl -i " + shq(link)
	name := strings.TrimPrefix(f.Title, "Page navigates to ")
	param := "the parameter"
	if _, rest, ok := strings.Cut(f.Title, ": "); ok {
		param = "`" + strings.Fields(rest)[0] + "`"
	}
	switch f.Class {
	case "reflected-xss":
		g := guide{
			summary: fmt.Sprintf("%s on `%s` is written into the page without escaping, so a link can run JavaScript on that site.", param, f.Host),
			expect:  "An alert box appears and shows `" + f.Host + "`. No other click is needed.",
			impact:  "An attacker can run JavaScript as `" + f.Host + "` in the browser of anyone who opens the link. " + fill + "what that gives them here (a login token, an action, private data).",
			cause:   fmt.Sprintf("The server puts %s into the page without encoding it for that place.", param),
			fix:     "Encode the value for the place it is written to (HTML, attribute or JavaScript string). Add a Content Security Policy as a second layer.",
		}
		if poc != "" {
			g.steps = []string{"Open a private browser window. You do not need to log in.", "Open this link:", "> " + link}
		} else {
			g.steps = []string{"Open a private browser window.", "Open this link. It only shows that the characters `'\"<>` come back unescaped:", "> " + link,
				"View the page source and search for `" + markPrefix + "`.", fill + "the link that makes `alert(document.domain)` run."}
		}
		return g
	case "open-redirect":
		target := field(f.Evidence, "Location")
		return guide{
			summary: fmt.Sprintf("%s on `%s` sends visitors to any website.", param, f.Host),
			steps:   []string{"Run this command, or open the link in a browser:", curl, "Look at the `Location` header in the reply."},
			expect:  "The server replies with a redirect to `" + target + "`, a site outside `" + f.Host + "`.",
			impact:  "A link on the real domain can lead to an attacker's page. " + fill + "whether a login code or token is sent along. Without that, most programs do not pay for this.",
			cause:   "The redirect target is not checked against a list of allowed sites.",
			fix:     "Allow only relative paths or an exact list of hosts. Parse the URL before checking it.",
		}
	case "cors":
		origin := field(f.Evidence, "Origin")
		return guide{
			summary: "`" + link + "` lets other websites read its replies using the visitor's login.",
			steps: []string{"Send a request that claims to come from another site:", "$ curl -i -H " + shq("Origin: "+origin) + " " + shq(link),
				"Check the reply for the two `Access-Control` headers below.",
				fill + "open a test page on another site, while logged in to your own account, that reads this URL with `fetch(url, {credentials: 'include'})`."},
			expect: "The reply contains:\n\n" + fenced("Access-Control-Allow-Origin: "+origin+"\nAccess-Control-Allow-Credentials: true") + "\n\nThe test page can then read your own account's data.",
			impact: "If a logged-in user visits an attacker's page, that page can read this data. " + fill + "which data it returned for your own account.",
			cause:  "The server trusts an `Origin` it should not, and also allows credentials.",
			fix:    "Compare `Origin` with an exact list of trusted sites. Do not allow `null`.",
		}
	case "no-auth":
		return guide{
			summary: "`" + link + "` answers without a login.",
			steps:   []string{"Use a terminal with no cookies or tokens, or a private browser window.", "Run:", curl, "Read the status and the body of the reply."},
			expect:  "**FILL IN:** the status and the data returned. The same request should ask for a login.",
			impact:  "Anyone on the internet can make this request. " + fill + "what private data or action it exposes.",
			cause:   "The route does not check for a login before it handles the request.",
			fix:     "Require a valid login on this route, and check that the user may see the object.",
		}
	case "idor":
		return guide{
			summary: "One account can read another account's data at `" + f.Host + "`. Both accounts used here are mine.",
			steps: []string{"Create two accounts, A and B, that share no organization, project or invite.", "Log in as B and create test data. " + fill + "what you created.",
				"Log in as A in a different browser profile. Copy A's `Cookie` or `Authorization` header from the Network tab.", "Request B's data with A's login:",
				"$ curl -i -H " + shq("Cookie: [ACCOUNT-A-COOKIE]") + " " + shq(link), "Compare the reply with what B sees."},
			expect: "The server returns HTTP 200 with B's data. It should return 403 or 404.",
			impact: "Any user can read other users' data if they have the ID. " + fill + "which fields are exposed, and how an attacker would get the ID.",
			cause:  "The server checks that the user is logged in, but not that the object belongs to them.",
			fix:    "Check ownership on the server for every request that takes an ID.",
		}
	case "auth-bypass":
		h := field(f.Evidence, "With x-middleware-subrequest")
		return guide{
			summary: "A request header skips the login check on `" + f.Host + "` (CVE-2025-29927, Next.js).",
			steps: []string{"Request the page without a login. It redirects to the login page:", curl, "Send the same request with one extra header:",
				"$ curl -i -H " + shq("x-middleware-subrequest: "+h) + " " + shq(link)},
			expect: "The first reply redirects to login. The second returns HTTP 200 with the protected page.",
			impact: "Anyone can open pages meant for logged-in users. " + fill + "what the page shows. An empty shell is not enough.",
			cause:  "This Next.js version trusts an internal header that visitors can send.",
			fix:    "Update Next.js to a fixed version. Until then, drop the `x-middleware-subrequest` header at the proxy.",
		}
	case "dom-xss":
		steps := []string{fill + "the account type that can change `" + name + "`, and the page where you change it.",
			"Set `" + name + "` to this value and save:", "$ javascript:alert(document.domain)",
			"Log in as a second user you own, in a different browser profile.", fill + "the page to open and the link or button to click."}
		if poc != "" {
			steps = []string{"Open this link:", "> " + poc, fill + "any click that is needed."}
		}
		return guide{
			summary: "The page at `" + f.Host + "` opens the value of `" + name + "` without checking that it is a web link.",
			steps:   steps,
			expect:  "An alert box appears in the second user's browser and shows `" + f.Host + "`.",
			impact:  "The person who sets this value can run JavaScript in the session of a user who clicks it. " + fill + "what they gain that they could not already do.",
			cause:   "The code navigates to the value directly:\n\n" + fenced(f.Evidence),
			fix:     "Parse the URL on the server and allow only `http:` and `https:`. Repeat the check in the page.",
		}
	case "weak-filter":
		steps := []string{fill + "the page and parameter that reach this check.", "Use a value that passes the check, for example a tab inside the word:", "$ java%09script:alert(document.domain)//", fill + "any click that is needed."}
		if poc != "" {
			steps = []string{"Open this link:", "> " + poc, fill + "any click that is needed."}
		}
		return guide{
			summary: "A URL check on `" + f.Host + "` compares text and can be bypassed.",
			steps:   steps,
			expect:  fill + "what happens, for example an alert showing `" + f.Host + "`.",
			impact:  fill + "what an attacker gets once the check is bypassed.",
			cause:   "The code compares the start of the text, but the browser cleans up the URL before using it:\n\n" + fenced(f.Evidence),
			fix:     "Parse the value with `new URL()` and compare its protocol and hostname exactly.",
		}
	case "token-leak":
		steps := []string{fill + "the login flow and the parameter that sets this address.", "Run a web server you own that logs requests, reachable over HTTPS.",
			"Start the flow with the address set to your server. If the page shows the address first, use this form:", "$ https://192.168.1.10:5001@YOUR-SERVER/",
			"Log in with your own test account. " + fill + "any click that is needed.", "Read your server's log."}
		if poc != "" {
			steps = []string{"Run a web server you own that logs requests.", "Open this link, with your own server in it:", "> " + poc, "Log in with your own test account. " + fill + "any click that is needed.", "Read your server's log."}
		}
		return guide{
			summary: "A login flow on `" + f.Host + "` sends the user's token to an address that is not checked.",
			steps:   steps,
			expect:  "Your server receives a request that contains the test account's token. Black out its value.",
			impact:  "An attacker who gets a user to follow the link receives their token. " + fill + "what the token allows, and for how long.",
			cause:   "The code adds the token to an address it was given:\n\n" + fenced(f.Evidence),
			fix:     "Accept only registered addresses, compared exactly after parsing. Reject addresses with `@`, show the real hostname, and keep tokens out of URLs.",
		}
	case "url-confusion":
		steps := []string{fill + "the page and parameter that reach this check.", "Set the parameter to this value, encoded once more:", "$ HTTPS://" + f.Host + "%23@example.org/",
			fill + "whether you must be logged in, and any click that is needed.", "Repeat with `https://example.org/` to show that the check normally works."}
		if poc != "" {
			steps = []string{"Open this link:", "> " + poc, fill + "whether you must be logged in, and any click that is needed.", "Repeat with a plain `https://example.org/` to show that the check normally works."}
		}
		return guide{
			summary: "A URL check on `" + f.Host + "` reads the link differently from the browser, so an outside link passes.",
			steps:   steps,
			expect:  "The browser opens `example.org`. The plain link is refused.",
			impact:  "A link on the real domain can lead to an attacker's page. " + fill + "whether a login code or token is sent along. Do not claim account takeover without one.",
			cause:   "The code checks a decoded copy of the link but uses the original:\n\n" + fenced(f.Evidence),
			fix:     "Parse the link once, compare its hostname with an exact list, and navigate to the parsed result.",
		}
	case "secret":
		return guide{
			summary: "A public script on `" + f.Host + "` contains what looks like a private key or token.",
			steps:   []string{"Open this public script. No login is needed:", "> " + link, "Search it for `" + strings.TrimSuffix(f.Evidence, "... (rest hidden)") + "`."},
			expect:  "The key is visible in the file. I did not use it.",
			impact:  "Anyone can copy the key. " + fill + "what the code around it uses the key for.",
			cause:   "The key was included in code sent to every visitor.",
			fix:     "Revoke the key, then keep the new one on the server.",
		}
	}
	return guide{
		summary: f.Title + " on `" + f.Host + "`.",
		steps:   []string{"Run:", curl, fill + "the remaining steps."},
		expect:  fill + "what you see.",
		impact:  fill + "what an attacker gets.",
		cause:   fill + "why it happens.",
		fix:     fill + "how to fix it.",
	}
}

// numbered renders steps. A command or link belongs to the step above it.
func numbered(steps []string, markdown bool) string {
	var b strings.Builder
	n := 0
	for _, s := range steps {
		code, isCmd := strings.CutPrefix(s, "$ ")
		if !isCmd {
			code, isCmd = strings.CutPrefix(s, "> ")
		}
		switch {
		case isCmd && markdown:
			fmt.Fprintf(&b, "\n   %s\n\n", strings.ReplaceAll(fenced(code), "\n", "\n   "))
		case isCmd:
			fmt.Fprintf(&b, "   %s\n", code)
		default:
			n++
			fmt.Fprintf(&b, "%d. %s\n", n, s)
		}
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

var imageRe = regexp.MustCompile(`(?i)\.(png|jpe?g|gif|webp)$`)

func reportText(f *Finding, poc string, proof []string) string {
	g := guideFor(f, poc)
	var b strings.Builder
	fmt.Fprintf(&b, "# %s (%s)\n\n## Summary\n%s\n\n- **Affected:** `%s`\n- **Bug type:** %s\n", f.Title, f.Host, g.summary, f.Host, classes[f.Class])
	fmt.Fprintf(&b, "\n## Steps to reproduce\nTested on %s with only my own accounts and data.\n\n%s\n## Expected result\n%s\n\n## Proof\n", time.Now().Format("2006-01-02"), numbered(g.steps, true), g.expect)
	for _, p := range proof {
		if imageRe.MatchString(p) {
			fmt.Fprintf(&b, "![%s](<%s>)\n\n", p, p)
		} else {
			fmt.Fprintf(&b, "- Attached: `%s`\n", p)
		}
	}
	fmt.Fprintf(&b, "\n## Impact\n%s\n\n%swhat the victim has to do, if anything.\n\n## Limits of my testing\n%swhat you did not prove.\n\n## Root cause\n%s\n\n## Suggested fix\n%s\n", g.impact, fill, fill, g.cause, g.fix)
	return b.String()
}

func formText(f *Finding, poc string) string {
	g := guideFor(f, poc)
	plain := func(s string) string {
		return strings.NewReplacer("**", "", "```\n", "", "\n```", "", "`", "").Replace(s)
	}
	return fmt.Sprintf("=== Affected Product & Version ===\n%s (web service). No version number; tested on the live service on %s.\n\n=== Problem Explanation ===\n%s\n\nSteps to reproduce:\n%s\nExpected result:\n%s\n\nImpact:\n%s\n\nOnly my own accounts and data were used. The attached report has the proof, root cause and suggested fix.\n",
		f.Host, time.Now().Format("2006-01-02"), plain(g.summary), plainSteps(g.steps, plain), plain(g.expect), plain(g.impact))
}

// plainSteps leaves commands and links untouched, since they may contain
// the characters that plain removes.
func plainSteps(steps []string, plain func(string) string) string {
	out := make([]string, len(steps))
	for i, s := range steps {
		if out[i] = s; !strings.HasPrefix(s, "$ ") && !strings.HasPrefix(s, "> ") {
			out[i] = plain(s)
		}
	}
	return numbered(out, false)
}
