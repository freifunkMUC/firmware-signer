package webui

import (
	"fmt"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"html/template"
	"regexp"
	"strings"
	"time"
	"unicode"
)

var funcs = template.FuncMap{
	"clean":      clean,
	"date":       formatDate,
	"age":        age,
	"groups":     groups,
	"size":       formatSize,
	"kind":       alertKind,
	"plural":     plural,
	"linked":     linked,
	"signatures": signatures,
	"source":     sourceLink,
}

// maxShown bounds one foreign string on a page.
const maxShown = 300

// clean makes characters visible that could reorder or hide text, such as right-to-left overrides.
func clean(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == maxShown {
			b.WriteString("… (cut off)")
			break
		}
		n++
		if r != ' ' && (!unicode.IsGraphic(r) || unicode.IsSpace(r)) {
			fmt.Fprintf(&b, "[U+%04X]", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func formatDate(t time.Time) string {
	if t.IsZero() {
		return "no date"
	}
	return t.UTC().Format("2006-01-02 15:04") + " UTC"
}

func age(t time.Time) string {
	if t.IsZero() {
		return "age unknown"
	}
	d := now().Sub(t)
	switch {
	case d < -time.Hour:
		return "in the future"
	case d < 24*time.Hour:
		return "less than a day old"
	}
	return plural(int(d/(24*time.Hour)), "day") + " old"
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// groups splits a hash so that people can compare it.
func groups(s string) []string {
	var out []string
	for len(s) > 8 {
		out, s = append(out, s[:8]), s[8:]
	}
	return append(out, s)
}

func formatSize(n int64) string {
	if n < 1<<20 {
		return fmt.Sprintf("%d bytes", n)
	}
	return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
}

// alertKind keeps foreign values out of class names.
func alertKind(k string) string {
	switch k {
	case "success", "warning", "danger":
		return k
	}
	return "info"
}

var sourceURL = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._-]+){2,}/(releases/tag|tags|compare|commit)/[A-Za-z0-9._+-]+$`)

// sourceLink lets only plain addresses of tags, comparisons and commits into the page, whoever built them.
func sourceLink(s string) string {
	if !sourceURL.MatchString(s) {
		return ""
	}
	return s
}

// signatures counts for people. Status.Needed is what is still missing, not the threshold.
func signatures(st manifest.Status) string {
	have := len(st.SignedBy)
	switch {
	case st.Needed > 0:
		return fmt.Sprintf("%d of %d signatures, %d more needed", have, have+st.Needed, st.Needed)
	case st.Complete:
		return plural(have, "valid signature")
	case have > 0:
		return plural(have, "valid signature") + ", but not every destination is complete"
	}
	return "no rule for this branch"
}
