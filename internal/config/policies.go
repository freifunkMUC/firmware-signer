package config

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/manifest"
)

const (
	maxSiteConfSize = 1 << 20
	siteConfTimeout = 30 * time.Second
	maxRedirects    = 5
)

// LoadPolicies reads site.conf from an https URL or a local file.
// The environment's HTTPS proxy is honoured; TLS stays end to end.
func LoadPolicies(ctx context.Context, siteConf string) (map[string]manifest.Policy, error) {
	_, policies, err := FetchSiteConf(ctx, siteConf)
	return policies, err
}

// FetchSiteConf also returns the text, for keeping a copy.
func FetchSiteConf(ctx context.Context, siteConf string) ([]byte, map[string]manifest.Policy, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	defer transport.CloseIdleConnections()
	return readPolicies(ctx, siteConf, transport)
}

func loadPolicies(ctx context.Context, siteConf string, rt http.RoundTripper) (map[string]manifest.Policy, error) {
	_, policies, err := readPolicies(ctx, siteConf, rt)
	return policies, err
}

func readPolicies(ctx context.Context, siteConf string, rt http.RoundTripper) ([]byte, map[string]manifest.Policy, error) {
	if err := checkSiteConf(siteConf); err != nil {
		return nil, nil, fmt.Errorf("site_conf: %w", err)
	}
	var data []byte
	var err error
	if strings.Contains(siteConf, "://") {
		data, err = fetchSiteConf(ctx, siteConf, rt)
	} else {
		data, err = readLimited(siteConf, maxSiteConfSize)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read site.conf: %w", err)
	}
	policies, err := manifest.ParseSiteConf(data)
	if err != nil {
		return nil, nil, fmt.Errorf("parse site.conf: %w", err)
	}
	if len(policies) == 0 {
		return nil, nil, errors.New("site.conf defines no branches")
	}
	return data, policies, nil
}

// sameHost keeps a redirect from moving the trust in site.conf elsewhere.
func sameHost(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return errors.New("too many redirects")
	}
	if req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host {
		return errors.New("redirect to another host or scheme refused")
	}
	return nil
}

func fetchSiteConf(ctx context.Context, address string, rt http.RoundTripper) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, siteConfTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: rt, CheckRedirect: sameHost}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server answered with status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSiteConfSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSiteConfSize {
		return nil, fmt.Errorf("larger than %d bytes", maxSiteConfSize)
	}
	return data, nil
}
