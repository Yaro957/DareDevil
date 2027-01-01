// Daredevil turns Subastra's recon into a short list of leads worth testing.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
)

type App struct {
	dir         string
	scope       *Scope
	client      *Client
	store       *Store
	refresh     bool
	retest      bool
	perHost     int
	tools       []string // outside tools to run
	toolsBudget int
	mu          sync.Mutex
}

func (a *App) say(f string, v ...any)  { a.print(os.Stdout, "", f, v...) }
func (a *App) warn(f string, v ...any) { a.print(os.Stderr, "!  ", f, v...) }
func (a *App) print(w io.Writer, pre, f string, v ...any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fmt.Fprintf(w, pre+"%s\n", controlRe.ReplaceAllString(redact(fmt.Sprintf(f, v...)), ""))
}

const usage = `Daredevil finds leads in Subastra's recon. Only use it on targets you may test.

  daredevil [flags]                      run in a target folder
  daredevil compare A.har B.har          can one of your accounts read the other's data?
  daredevil list                         show the leads
  daredevil confirm ID [LINK] PROOF...   you proved it: write its report in poc/
  daredevil ignore ID REASON             you ruled it out
  daredevil classes                      bug classes, for scope/not_paid.txt
  daredevil cases                        what our own past bugs taught us
  daredevil skills [WORD...]             search the built-in skills
  daredevil skill NAME [FILE]            read one

Flags:
`

func main() {
	if err := run(os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "daredevil:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fl := flag.NewFlagSet("daredevil", flag.ContinueOnError)
	dir := fl.String("dir", ".", "target folder holding scope/ and recon/")
	stages := fl.String("stages", "js,leads,probe", "stages to run; leads sends nothing")
	rate := fl.Float64("rate", 2, "requests per second, for all hosts together")
	budget := fl.Int("budget", 400, "most requests to send in one run")
	perHost := fl.Int("per-host", 40, "most endpoints, and most routes, to test per host in one run")
	refresh := fl.Bool("refresh", false, "load pages and scripts again")
	retest := fl.Bool("retest", false, "probe again what earlier runs already probed")
	tools := fl.String("tools", "", "also run outside tools: all, or some of "+strings.Join(toolNames, ","))
	toolsBudget := fl.Int("tools-budget", 1000, "most requests the outside tools may send in one run, on top of -budget")
	fl.Usage = func() { fmt.Fprint(fl.Output(), usage); fl.PrintDefaults() }
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *rate <= 0 || *rate > 50 {
		return errors.New("-rate must be above 0 and at most 50")
	}
	var chosen []string
	if *tools != "" {
		var err error
		if chosen, err = parseTools(*tools); err != nil {
			return err
		}
		if *toolsBudget < 200 {
			return errors.New("-tools-budget must be at least 200")
		}
	}
	cmd := fl.Arg(0)
	if cmd == "classes" {
		set := map[string]bool{}
		for k := range classes {
			set[k] = true
		}
		for _, k := range sorted(set) {
			fmt.Printf("%-14s %s\n", k, classes[k])
		}
		return nil
	}
	switch cmd {
	case "cases":
		fmt.Print(casesText)
		return nil
	case "skills":
		return listSkills(os.Stdout, fl.Args()[1:])
	case "skill":
		return showSkill(os.Stdout, fl.Args()[1:])
	}
	if !slices.Contains([]string{"", "compare", "list", "confirm", "ignore"}, cmd) {
		return fmt.Errorf("unknown command %q (see daredevil -h)", cmd)
	}
	a := &App{dir: *dir, refresh: *refresh, retest: *retest, perHost: *perHost, tools: chosen, toolsBudget: *toolsBudget}
	var err error
	if a.scope, err = loadScope(*dir); err != nil {
		return err
	}
	if err := os.MkdirAll(a.hunt(), 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(a.hunt(".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another daredevil is already running in this folder")
	}
	if a.store, err = openStore(*dir); err != nil {
		return err
	}
	switch cmd {
	case "list":
		a.list()
		return nil
	case "confirm":
		return a.confirm(fl.Args()[1:])
	case "ignore":
		return a.ignore(fl.Args()[1:])
	}
	log, err := os.OpenFile(a.hunt("requests.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	a.client = newClient(a.scope, *rate, *budget, log)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cmd == "compare" {
		if err := a.compare(ctx, fl.Args()[1:]); err != nil {
			return err
		}
		return a.finish()
	}
	all := map[string]func(context.Context) error{"js": a.stageJS, "leads": a.stageLeads, "tools": a.stageTools, "probe": a.stageProbe}
	want := strings.Split(*stages, ",")
	for _, s := range want {
		if all[s] == nil || s == "tools" { // it has its own flag
			return fmt.Errorf("unknown stage %q", s)
		}
	}
	if len(chosen) > 0 {
		want = append(want, "tools")
	}
	for _, s := range []string{"js", "leads", "tools", "probe"} {
		if !slices.Contains(want, s) {
			continue
		}
		if err := all[s](ctx); err != nil {
			a.store.Save()
			return fmt.Errorf("%s: %w", s, err)
		}
		if err := a.store.Save(); err != nil {
			return err
		}
	}
	return a.finish()
}

func (a *App) finish() error {
	if err := a.store.Save(); err != nil {
		return err
	}
	a.say("")
	a.list()
	a.say("\n%d requests sent. Details: %s", a.client.sent, a.hunt("report.md"))
	return nil
}

func (a *App) list() {
	for _, st := range []string{Confirmed, Lead} {
		for _, f := range a.store.All {
			if f.Status == st {
				a.say("%-9s %s  %-13s %s  %s", st, f.ID, f.Class, f.Host, f.Title)
			}
		}
	}
	a.say("%d confirmed, %d leads, %d ignored", a.store.Count(Confirmed), a.store.Count(Lead), a.store.Count(Ignored))
}

func (a *App) ignore(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: daredevil ignore ID REASON")
	}
	f := a.store.Find(args[0])
	if f == nil {
		return fmt.Errorf("no finding %q", args[0])
	}
	f.Status, f.Note, f.Manual = Ignored, strings.Join(args[1:], " "), true
	return a.store.Save()
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

// confirm creates poc/NN-name/ with the proof, a report draft and the form
// text, the layout used for the Synology reports.
func (a *App) confirm(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: daredevil confirm ID [WORKING-LINK] PROOF-FILE... (a screenshot, video or saved response)")
	}
	f := a.store.Find(args[0])
	if f == nil {
		return fmt.Errorf("no finding %q", args[0])
	}
	if f.Status == Confirmed {
		return fmt.Errorf("%s is already confirmed: %s", f.ID, f.Note)
	}
	proof := map[string][]byte{}
	poc := ""
	for _, p := range args[1:] {
		if strings.HasPrefix(p, "https://") || strings.HasPrefix(p, "http://") {
			u, err := url.Parse(p)
			if err != nil || !a.scope.AllowsURL(u) || poc != "" {
				return fmt.Errorf("give one working link, on an in-scope host: %s", p)
			}
			poc = redact(p)
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		name := filepath.Base(p)
		if len(b) == 0 || proof[name] != nil || name == "report.md" || name == "form.txt" {
			return fmt.Errorf("%s is empty, or its name is already used", p)
		}
		proof[name] = b
	}
	if len(proof) == 0 {
		return errors.New("a link is not proof by itself: add a screenshot, video or saved response")
	}
	n := 1
	old, _ := filepath.Glob(filepath.Join(a.dir, "poc", "[0-9][0-9]-*"))
	for _, o := range old {
		var x int
		if fmt.Sscanf(filepath.Base(o), "%d-", &x); x >= n {
			n = x + 1
		}
	}
	slug := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(f.Class+"-"+f.Title), "-"), "-")
	rel := filepath.Join("poc", fmt.Sprintf("%02d-%s", n, strings.Trim(slug[:min(len(slug), 50)], "-")))
	dir := filepath.Join(a.dir, rel)
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	for name, b := range proof {
		if err := writeFile(filepath.Join(dir, name), b); err != nil {
			return err
		}
	}
	names := map[string]bool{}
	for name := range proof {
		names[name] = true
	}
	report, form := reportText(f, poc, sorted(names)), formText(f, poc)
	if err := writeFile(filepath.Join(dir, "report.md"), []byte(report)); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, "form.txt"), []byte(form)); err != nil {
		return err
	}
	f.Status, f.Note, f.Manual = Confirmed, rel, true
	if err := a.store.Save(); err != nil {
		return err
	}
	a.say("created %s", dir)
	if n := strings.Count(report, "FILL IN"); n > 0 {
		a.say("%d parts of report.md say FILL IN, because only you know them. form.txt has some too.", n)
	}
	if poc == "" && f.Class == "reflected-xss" {
		a.say("No working link was given, so the steps only show missing escaping. That is rarely accepted as XSS.")
	}
	a.say("Before you submit, read: %s", strings.ReplaceAll(readNext(reportSkills), "`", ""))
	a.say("Black out tokens, codes and emails in the proof, and repeat the steps once in a private window before you submit.")
	return nil
}
