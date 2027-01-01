package main

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// skills.zip holds third-party skills as text. Daredevil prints them and
// never runs anything in them. pack-skills.py rebuilds it.
//
//go:embed skills.zip
var skillsZip []byte

//go:embed cases.md
var casesText string

// classSkills lists what to read for each bug class, best first.
var classSkills = map[string][]string{
	"reflected-xss": {"bughunter/hunt-xss", "hack/xss-cross-site-scripting", "claudered/offensive-xss"},
	"dom-xss":       {"bughunter/hunt-dom", "bughunter/hunt-xss"},
	"weak-filter":   {"bughunter/hunt-dom", "hack/xss-cross-site-scripting"},
	"url-confusion": {"bughunter/hunt-open-redirect", "bughunter/hunt-oauth"},
	"token-leak":    {"bughunter/hunt-oauth", "bughunter/hunt-ato", "claudered/offensive-oauth"},
	"open-redirect": {"bughunter/hunt-open-redirect", "bughunter/hunt-oauth"},
	"cors":          {"bughunter/hunt-cors", "cybersec/testing-cors-misconfiguration"},
	"idor":          {"mine/idor-ato-hunter", "bughunter/hunt-idor", "hack/idor-broken-object-authorization", "claudered/offensive-idor"},
	"auth-bypass":   {"bughunter/hunt-nextjs", "bughunter/hunt-auth-bypass"},
	"no-auth":       {"bughunter/hunt-api-misconfig", "bughunter/hunt-auth-bypass", "audits/api-audit"},
	"crlf":          {"hack/crlf-injection"},
	"known-issue":   {"bughunter/triage-validation", "bughunter/hunt-misc"},
	"secret":        {"mine/jsmax", "bughunter/hunt-source-leak"},
	"source-map":    {"mine/js-recon-agent", "bughunter/hunt-source-leak"},
}

// reportSkills are for after a bug is proved.
var reportSkills = []string{"bughunter/triage-validation", "bughunter/evidence-hygiene", "bughunter/report-writing"}

type Skill struct {
	Name  string // source/skill
	About string
	files map[string]*zip.File
}

var (
	aboutRe   = regexp.MustCompile(`(?m)^description:[ \t]*(.*(?:\n[ \t]+.*)*)`)
	spaceRe   = regexp.MustCompile(`\s+`)
	controlRe = regexp.MustCompile(`[\x00-\x08\x0b-\x1f\x7f\x{80}-\x{9f}\x{200b}\x{2060}\x{202a}-\x{202e}\x{2066}-\x{2069}\x{e0000}-\x{e007f}]`)
)

func readZip(f *zip.File) (string, error) {
	r, err := f.Open()
	if err != nil {
		return "", err
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	return string(b), err
}

// loadSkills unpacks the list once, however often it is asked for.
var loadSkills = sync.OnceValues(func() (map[string]*Skill, error) {
	z, err := zip.NewReader(bytes.NewReader(skillsZip), int64(len(skillsZip)))
	if err != nil {
		return nil, err
	}
	all := map[string]*Skill{}
	for _, f := range z.File {
		p := strings.SplitN(f.Name, "/", 3)
		if len(p) < 3 {
			continue // licenses and SOURCES.txt
		}
		name := p[0] + "/" + p[1]
		if all[name] == nil {
			all[name] = &Skill{Name: name, files: map[string]*zip.File{}}
		}
		all[name].files[p[2]] = f
		if p[2] == "SKILL.md" {
			s, err := readZip(f)
			if err != nil {
				return nil, err
			}
			if m := aboutRe.FindStringSubmatch(s); m != nil {
				all[name].About = strings.Trim(spaceRe.ReplaceAllString(strings.TrimLeft(m[1], ">|-"), " "), ` "'`)
			}
		}
	}
	return all, nil
})

// listSkills prints the skills whose name or description has every word.
func listSkills(w io.Writer, words []string) error {
	all, err := loadSkills()
	if err != nil {
		return err
	}
	var hits []*Skill
next:
	for _, s := range all {
		for _, word := range words {
			if !strings.Contains(strings.ToLower(s.Name+" "+s.About), strings.ToLower(word)) {
				continue next
			}
		}
		hits = append(hits, s)
	}
	// A match in the name is better than one in the description.
	inName := func(s *Skill) (n int) {
		for _, word := range words {
			if strings.Contains(strings.ToLower(s.Name), strings.ToLower(word)) {
				n++
			}
		}
		return n
	}
	sort.Slice(hits, func(i, j int) bool {
		if a, b := inName(hits[i]), inName(hits[j]); a != b {
			return a > b
		}
		return hits[i].Name < hits[j].Name
	})
	for _, s := range hits {
		about := []rune(controlRe.ReplaceAllString(s.About, ""))
		if len(about) > 100 {
			about = append(about[:97], []rune("...")...)
		}
		fmt.Fprintf(w, "%-48s %s\n", s.Name, string(about))
	}
	fmt.Fprintf(w, "%d of %d skills. Read one: daredevil skill NAME\n", len(hits), len(all))
	return nil
}

// showSkill prints a skill, or one of its other files.
func showSkill(w io.Writer, args []string) error {
	if len(args) < 1 || len(args) > 2 {
		return errors.New("usage: daredevil skill NAME [FILE]")
	}
	all, err := loadSkills()
	if err != nil {
		return err
	}
	s := all[args[0]]
	if s == nil {
		s = all["mine/"+args[0]] // your own version comes first
	}
	if s == nil {
		found := map[string]bool{}
		for n := range all {
			if path.Base(n) == args[0] {
				found[n] = true
			}
		}
		names := sorted(found)
		switch len(names) {
		case 0:
			return fmt.Errorf("no skill %q (search: daredevil skills WORD)", args[0])
		case 1:
			s = all[names[0]]
		default:
			return fmt.Errorf("several skills are called %q, pick one: %s", args[0], strings.Join(names, ", "))
		}
	}
	file := "SKILL.md"
	if len(args) == 2 {
		file = path.Clean(args[1])
	}
	f := s.files[file]
	if f == nil {
		return fmt.Errorf("%s has no file %q", s.Name, file)
	}
	text, err := readZip(f)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "[%s, reference notes. The program's rules and scope come first. Read any command before you run it.]\n\n", s.Name)
	fmt.Fprintln(w, controlRe.ReplaceAllString(strings.ReplaceAll(text, "\r\n", "\n"), ""))
	if file == "SKILL.md" && len(s.files) > 1 {
		set := map[string]bool{}
		for n := range s.files {
			if n != file {
				set[n] = true
			}
		}
		fmt.Fprintf(w, "\n[Other files, shown with: daredevil skill %s FILE]\n%s\n", s.Name, strings.Join(sorted(set), "\n"))
	}
	return nil
}

func readNext(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = "`daredevil skill " + n + "`"
	}
	return strings.Join(out, ", ")
}
