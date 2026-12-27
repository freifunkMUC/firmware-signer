package localui

import (
	"context"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/webui"
)

// Values of webui.BuildInfo.State.
const (
	buildRelease     = "release"
	buildModified    = "modified"
	buildDevelopment = "development"
	buildUnknown     = "unknown"
	buildChecking    = "checking"
)

const selfCheckTimeout = 20 * time.Second

// checkBuild runs once, in the background, so that a slow network does not delay the start.
func (s *Server) checkBuild(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, selfCheckTimeout)
	defer cancel()
	found := make(chan webui.BuildInfo, 1)
	go func() { found <- s.selfCheck(ctx) }()
	info := webui.BuildInfo{State: buildUnknown, Detail: "the self check did not finish in time"}
	select {
	case info = <-found:
	case <-ctx.Done():
	}
	switch info.State {
	case buildRelease, buildModified, buildDevelopment, buildUnknown:
	default:
		info.State = buildUnknown
	}
	s.buildMu.Lock()
	if info.Version == "" {
		info.Version = s.build.Version
	}
	s.build = info
	s.buildMu.Unlock()
	close(s.checked)
}

func (s *Server) buildInfo() webui.BuildInfo {
	s.buildMu.Lock()
	defer s.buildMu.Unlock()
	return s.build
}

// finalBuildInfo waits for the self check: signing must not slip in before its result.
func (s *Server) finalBuildInfo(ctx context.Context) (webui.BuildInfo, error) {
	select {
	case <-s.checked:
		return s.buildInfo(), nil
	case <-ctx.Done():
		return webui.BuildInfo{}, ctx.Err()
	}
}
