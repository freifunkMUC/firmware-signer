package localui

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/dest"
	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
	"github.com/freifunkMUC/firmware-signer/internal/webui"
	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

const (
	deliverTimeout = time.Minute
	retryLife      = time.Hour
)

// claim reserves the review for one signature, if the confirmation matches what was shown.
func (s *Server) claim(form url.Values, build webui.BuildInfo) (*review, error) {
	s.revMu.Lock()
	defer s.revMu.Unlock()
	rev, ok := s.find(form.Get("review_id"))
	switch {
	case !ok:
		return nil, errors.New("this review is unknown or has expired, open the manifest again")
	case rev.claimed:
		return nil, errors.New("this review was already signed")
	case !rev.data.CanSign:
		return nil, errors.New("this manifest must not be signed: " + rev.data.WhyNot)
	case form.Get("body_sha256") != rev.data.Release.BodySHA256:
		return nil, errors.New("the confirmed hash is not the one of this review")
	case form.Get("confirm") == "":
		return nil, errors.New("tick the box that you have checked the manifest")
	case rev.needUnreachable && form.Get("allow_unreachable") == "":
		return nil, errors.New("a destination could not be read: open the manifest again and confirm that separately")
	case rev.needOlder && form.Get("allow_older") == "":
		return nil, errors.New("this is a downgrade: open the manifest again and confirm that separately")
	case rev.data.NeedTrust && form.Get("allow_trust") == "":
		return nil, errors.New("signers or update servers changed, or could not be compared: open the manifest again and confirm that separately")
	case build.State == buildModified && form.Get("allow_modified") == "":
		return nil, errors.New("this program was modified: open the manifest again and confirm that separately")
	}
	rev.claimed = true
	return rev, nil
}

func (s *Server) sign(w http.ResponseWriter, r *http.Request) {
	build, err := s.finalBuildInfo(r.Context())
	if err != nil {
		return
	}
	rev, err := s.claim(r.PostForm, build)
	if err != nil {
		s.message(w, http.StatusConflict, "danger", err.Error())
		return
	}
	// Exactly the bytes of the review, never fetched again.
	sig, err := s.signOnce(r.Context(), rev)
	if err != nil {
		s.revMu.Lock()
		rev.claimed = false // nothing was signed
		s.revMu.Unlock()
		s.log.Error("signing failed", "path", rev.data.Release.Path, "error", err)
		s.message(w, http.StatusInternalServerError, "danger", "Signing failed: "+err.Error())
		return
	}
	s.log.Info("signed", "path", rev.data.Release.Path, "body_sha256", rev.data.Release.BodySHA256)
	results := make([]webui.DestinationResult, len(s.dests))
	var wg sync.WaitGroup
	for i, d := range s.dests {
		wg.Go(func() { results[i] = s.deliver(r.Context(), d, rev, sig) })
	}
	wg.Wait()
	s.revMu.Lock()
	rev.signature, rev.results = &sig, results
	rev.expires = s.now().Add(retryLife)
	s.revMu.Unlock()
	s.forgetCatalog()
	s.result(w, rev, sig, results)
}

func (s *Server) signOnce(ctx context.Context, rev *review) (gluonsig.Signature, error) {
	s.signMu.Lock()
	defer s.signMu.Unlock()
	hash := rev.data.Manifest.BodySHA256()
	if sig, ok := s.signed[hash]; ok {
		return sig, nil
	}
	sig, err := s.keys.Sign(ctx, rev.data.Manifest.Body)
	if err == nil {
		s.signed[hash] = sig
	}
	return sig, err
}

// deliver appends the signature and then looks itself whether it arrived.
func (s *Server) deliver(ctx context.Context, d dest.Destination, rev *review, sig gluonsig.Signature) webui.DestinationResult {
	// A closed tab must not stop a delivery halfway.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), deliverTimeout)
	defer cancel()
	rel := rev.data.Release
	out := webui.DestinationResult{Name: d.Name()}
	resp, err := d.Append(ctx, wire.AppendRequest{Path: rel.Path, BodySHA256: rel.BodySHA256, Signature: sig.String()})
	manual := errors.Is(err, dest.ErrReadOnly)
	switch {
	case manual:
		out.Result = webui.ByHand
	case err != nil:
		out.Error = short(err)
	case resp.Result == wire.Appended || resp.Result == wire.Already:
		out.Result = resp.Result
	default:
		out.Error = "unexpected answer"
	}
	m, err := fetchParsed(ctx, d, rel.Path)
	switch {
	case err != nil:
		out.Error = joined(out.Error, "could not check: "+short(err))
	case m.BodySHA256() != rel.BodySHA256:
		out.Error = joined(out.Error, "the manifest there is a different one now")
	case manual && !signedBy(m, s.pub): // not yet, "check again" asks once more
	case !signedBy(m, s.pub):
		out.Error = joined(out.Error, "your signature is not in the file")
	default:
		out.Verified = true
	}
	if !out.Verified {
		s.log.Warn("delivery failed", "destination", out.Name, "path", rel.Path, "error", out.Error)
	}
	return out
}

func joined(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

func (s *Server) result(w http.ResponseWriter, rev *review, sig gluonsig.Signature, results []webui.DestinationResult) {
	good := !slices.ContainsFunc(results, func(r webui.DestinationResult) bool { return !r.Verified })
	s.page(w, http.StatusOK, "result", "Result", webui.ResultData{
		Release: rev.data.Release, Signature: sig.String(), Destinations: results,
		ReviewID: rev.data.ReviewID, AllGood: good,
	})
}

// retry delivers an existing signature again; it does not touch the key.
func (s *Server) retry(w http.ResponseWriter, r *http.Request) {
	name := r.PostForm.Get("destination")
	i := slices.IndexFunc(s.dests, func(d dest.Destination) bool { return d.Name() == name })
	s.revMu.Lock()
	rev, ok := s.find(r.PostForm.Get("review_id"))
	ok = ok && rev.signature != nil
	s.revMu.Unlock()
	if !ok || i < 0 {
		s.message(w, http.StatusConflict, "danger", "There is no signature to send again for this destination.")
		return
	}
	// signature is set once, before anyone can see it here.
	out := s.deliver(r.Context(), s.dests[i], rev, *rev.signature)
	s.revMu.Lock()
	results := slices.Clone(rev.results)
	results[i] = out
	rev.results = results
	s.revMu.Unlock()
	s.forgetCatalog()
	s.result(w, rev, *rev.signature, results)
}
