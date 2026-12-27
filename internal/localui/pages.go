package localui

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/catalog"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/webui"
)

const fetchTimeout = 2 * time.Minute

const unknownKey = "unknown key"

func (s *Server) keyName() string {
	for _, p := range s.policies {
		for _, signer := range p.Signers {
			if signer.Key == s.pub && signer.Name != "" {
				return signer.Name
			}
		}
	}
	return unknownKey
}

func (s *Server) page(w http.ResponseWriter, status int, name, title string, data any, flash ...webui.Flash) {
	csrf := s.auth.csrf
	if name == "login" {
		csrf = "" // not logged in yet
	}
	var buf bytes.Buffer
	err := s.render(&buf, name, webui.Page{
		Title: title, Active: active(name, title), CSRF: csrf,
		KeyName: s.keyName(), KeyFingerprint: s.pub.String()[:16],
		Flash: flash, Data: data, Build: s.buildInfo(),
	})
	if err != nil {
		s.log.Error("page could not be rendered", "page", name, "error", err)
		http.Error(w, "page could not be rendered", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

// active names the navigation entry of a page.
func active(name, title string) string {
	if title == quitTitle {
		return "quit"
	}
	return name
}

const quitTitle = "Stopped"

func (s *Server) message(w http.ResponseWriter, status int, kind, text string) {
	s.page(w, status, "message", "Message", nil, webui.Flash{Kind: kind, Text: text})
}

// catalogNow returns the cached catalog, or reads all destinations again.
func (s *Server) catalogNow(ctx context.Context, fresh bool) *catalog.Catalog {
	s.catMu.Lock()
	defer s.catMu.Unlock()
	if s.cat == nil || fresh {
		// Detached: a closed tab must not leave a half-read catalog in the cache.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		defer cancel()
		s.cat = catalog.Build(ctx, s.dests, s.policies, s.ignore)
	}
	return s.cat
}

func (s *Server) forgetCatalog() {
	s.catMu.Lock()
	defer s.catMu.Unlock()
	s.cat = nil
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	c := s.catalogNow(r.Context(), false)
	branch, missing := s.filters(r.URL.Query())
	mine := c.MissingFor(s.pub)
	others := slices.DeleteFunc(slices.Clone(c.Incomplete()), func(rel catalog.Release) bool {
		return slices.ContainsFunc(mine, func(m catalog.Release) bool { return m.Path == rel.Path })
	})
	var flash []webui.Flash
	if s.hint != "" {
		flash = append(flash, webui.Flash{Kind: "info", Text: s.hint})
	}
	if s.keyName() == unknownKey {
		flash = append(flash, webui.Flash{Kind: "info", Text: "Your key is not in the site.conf of your configuration, so no release waits for you. " +
			"Send the public key to whoever maintains it. If it was added there since, update your copy."})
	}
	for _, e := range c.Errors {
		flash = append(flash, webui.Flash{Kind: "warning", Text: "Destination " + e.Destination + " could not be read: " + short(e.Err)})
	}
	s.page(w, http.StatusOK, "overview", "Overview", webui.OverviewData{
		Catalog: c, Mine: matching(mine, branch, missing), Others: matching(others, branch, missing),
		Filter: url.Values{"branch": {branch}, "missing": {missing}}.Encode(),
		Source: s.source,
	}, flash...)
}

// filters accepts only names from the policies, so that nothing typed into the URL is echoed.
func (s *Server) filters(q url.Values) (branch, missing string) {
	if _, ok := s.policies[q.Get("branch")]; ok {
		branch = q.Get("branch")
	}
	for _, p := range s.policies {
		for _, signer := range p.Signers {
			if signer.Name == q.Get("missing") {
				missing = signer.Name
			}
		}
	}
	return branch, missing
}

func matching(releases []catalog.Release, branch, missing string) []catalog.Release {
	return slices.DeleteFunc(slices.Clone(releases), func(r catalog.Release) bool {
		lacks := slices.ContainsFunc(r.Status.Missing, func(x manifest.Signer) bool { return x.Name == missing })
		return branch != "" && r.Branch != branch || missing != "" && !lacks
	})
}

// short keeps foreign error texts from filling a page or a log.
func short(err error) string {
	text := err.Error()
	if len(text) > 300 {
		text = text[:300] + "..."
	}
	return strings.ToValidUTF8(text, "?")
}

func (s *Server) refresh(w http.ResponseWriter, r *http.Request) {
	s.catalogNow(r.Context(), true)
	http.Redirect(w, r, s.base+"/", http.StatusSeeOther)
}

func (s *Server) quit(w http.ResponseWriter, _ *http.Request) {
	// Not with Clear-Site-Data, which would log out other programs on 127.0.0.1 as well.
	http.SetCookie(w, s.cookie("", -1))
	// Active "quit" hides the navigation: there is nothing left to go to.
	s.page(w, http.StatusOK, "message", quitTitle, nil,
		webui.Flash{Kind: "info", Text: "firmware-signer has stopped. Close this tab: another program could use this address now."})
	time.AfterFunc(time.Second, s.stop) // the browser still has to load the style of this page
}
