// Package webui renders the pages of the local signing interface.
//
// Everything that comes from a manifest or a destination is hostile: it only reaches html/template
// text and attribute contexts, and control characters are made visible before they are shown.
package webui

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/catalog"
	"github.com/freifunkMUC/firmware-signer/internal/changes"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
)

// Page is the frame of every page.
type Page struct {
	Title, Active, CSRF, KeyName, KeyFingerprint string
	Flash                                        []Flash
	Data                                         any
	Build                                        BuildInfo
}

// Flash is a one-off notice; Kind is success, warning, danger or info.
type Flash struct{ Kind, Text string }

// OverviewData is the data of "overview". Mine and Others are all releases, the page filters them.
// Filter is a URL query with the keys branch and missing.
type OverviewData struct {
	Catalog *catalog.Catalog
	Mine    []catalog.Release
	Others  []catalog.Release
	Filter  string
	// Source adds a link to each version.
	Source changes.Source
}

// SourceChange is the step that a group of models takes with this manifest.
type SourceChange struct {
	From, To string // From is empty for models without a complete release before
	Models   int
	Rebuilt  bool          // the version is the same, the images are not
	Info     *changes.Info // nil if nothing changes or GitHub did not answer
	Error    string
	// The Gluon version the make files name; empty if unknown.
	GluonFrom, GluonTo string
	MakeChanged        bool // so the line that names the Gluon version may not count any more
	// Routers judges the signatures with the rules in From: routers use the ones they were built with.
	Routers *manifest.Status
}

// ReviewData is the data of "review".
type ReviewData struct {
	// Sources says what the source repository knows, per version step. Empty if no repository is configured.
	Sources []SourceChange
	// Trust lists changed signers and update servers; NeedTrust asks for a separate confirmation.
	Trust                   []string
	TrustError              string
	NeedTrust               bool
	Release                 catalog.Release
	Manifest                *manifest.Manifest
	Previous                *manifest.Manifest
	Added, Removed, Changed []manifest.Entry
	ReviewID                string
	CanSign                 bool
	WhyNot                  string
}

// ResultData is the data of "result".
type ResultData struct {
	Release      catalog.Release
	Signature    string
	Destinations []DestinationResult
	ReviewID     string
	AllGood      bool
}

// ByHand is the result of a destination that cannot store signatures.
const ByHand = "by hand"

// DestinationResult says what happened on one destination.
type DestinationResult struct {
	Name, Result, Error string
	Verified            bool
}

//go:embed templates static
var files embed.FS

// now is replaced in tests.
var now = time.Now

var pages = parsePages("overview", "review", "result", "message", "login")

func parsePages(names ...string) map[string]*template.Template {
	m := make(map[string]*template.Template, len(names))
	for _, n := range names {
		m[n] = template.Must(template.New(n).Funcs(funcs).ParseFS(files,
			"templates/base.html", "templates/parts.html", "templates/"+n+".html"))
	}
	return m
}

// view is what the templates see.
type view struct {
	Page
	D any
	B build
	// NoticeInline is set when the page places the safety notice itself.
	NoticeInline bool
}

// Render writes the page named overview, review, result, message or login. On an error nothing is written.
func Render(w io.Writer, page string, p Page) error {
	t, ok := pages[page]
	if !ok {
		return fmt.Errorf("render: unknown page %q", page)
	}
	d, err := pageData(page, p.Data)
	if err != nil {
		return fmt.Errorf("render %s: %w", page, err)
	}
	v := view{Page: p, D: d, B: newBuild(p.Build)}
	if r, ok := d.(review); ok {
		v.NoticeInline = r.Signable
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "base", v); err != nil {
		return fmt.Errorf("render %s: %w", page, err)
	}
	if _, err := w.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("render %s: write: %w", page, err)
	}
	return nil
}

func pageData(page string, data any) (any, error) {
	switch page {
	case "overview":
		d, err := as[OverviewData](data)
		return newOverview(d), err
	case "review":
		d, err := as[ReviewData](data)
		return newReview(d), err
	case "result":
		d, err := as[ResultData](data)
		return d, err
	}
	s, err := as[string](data)
	return s, err
}

// as accepts T, *T or nil.
func as[T any](data any) (T, error) {
	var zero T
	switch v := data.(type) {
	case nil:
		return zero, nil
	case T:
		return v, nil
	case *T:
		if v != nil {
			return *v, nil
		}
		return zero, nil
	}
	return zero, fmt.Errorf("unexpected data type %T", data)
}

// Static serves the embedded files below /static/.
func Static() http.Handler {
	sub, err := fs.Sub(files, "static")
	if err != nil {
		panic(err) // the directory is embedded at build time
	}
	server := http.StripPrefix("/static/", http.FileServerFS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/") { // no directory listings
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		server.ServeHTTP(w, r)
	})
}
