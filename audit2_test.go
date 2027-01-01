package main

import (
	"strings"
	"testing"
)

// D14: ToLower can change the length of the text, so offsets no longer match.
func TestAuditLowerPanic(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Error("a page can crash Daredevil:", r)
		}
	}()
	reflection(strings.Repeat("\u212a", 200)+"dzq12345678<b>", "dzq12345678")
}

func TestAuditLowerOffsets(t *testing.T) {
	// Latin-1 page: each \xe9 grows from 1 to 3 bytes when lowered.
	body := strings.Repeat("\xe9", 100) + `<script>var a=1;` + `go('dzq12345678'"<b>\z</script>')</script>`
	if w, _ := reflection(body, "dzq12345678"); w != "inside an inline script" {
		t.Errorf("unescaped input in a Latin-1 page reported as %q", w)
	}
}
