// Package manifest reads, extends and judges Gluon autoupdater manifests.
package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
)

// Entry is one image line of a manifest.
type Entry struct {
	Model, Version string
	// SHA256 holds 128 digits (SHA-512) for the legacy lines of older Gluon releases.
	SHA256 string
	Size   int64 // 0 for legacy lines without a size
	File   string
}

// Manifest is a parsed manifest. Raw starts with Body.
type Manifest struct {
	Raw, Body      []byte
	Branch         string
	Date           time.Time
	Priority       string
	Entries        []Entry
	Legacy         int // lines without a size, which current routers ignore
	SignatureLines []string
}

const (
	maxSize = 4 << 20
	// The autoupdater reads into 512 bytes and stops at a line that does not fit with its newline.
	maxLine = 511
	// Verification costs lines times keys, so a foreign file must not choose the number freely.
	maxSignatureLines = 256
	separator         = "---"
	// Days to roll out; with absurd values the chance of an update is zero on every router.
	maxPriority, maxPriorityLen = 365, 16
	maxImageSize                = 1<<31 - 1 // routers with 32 bits skip larger ones
	dateLayout                  = "2006-01-02 15:04:05-07:00"
)

var (
	branchRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`)
	// time.Parse also takes fractions of a second, on which routers reject the manifest.
	dateRE     = regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d[+-]\d\d:\d\d$`)
	priorityRE = regexp.MustCompile(`^([0-9]*\.)?[0-9]+$`)
	// A leading dot is refused, which also rules out "." and "..".
	tokenRE = regexp.MustCompile(`^[A-Za-z0-9_+~-][A-Za-z0-9._+~-]*$`)
	sizeRE  = regexp.MustCompile(`^[1-9][0-9]*$`)
)

// Parse reads a manifest strictly. The result does not share memory with raw.
func Parse(raw []byte) (*Manifest, error) {
	if len(raw) > maxSize {
		return nil, fmt.Errorf("manifest is larger than %d bytes", maxSize)
	}
	if err := checkBytes(raw); err != nil {
		return nil, err
	}
	m := &Manifest{Raw: bytes.Clone(raw)}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	sep, offset := -1, 0
	for i, l := range lines {
		if len(l) > maxLine {
			return nil, fmt.Errorf("line %d is longer than %d characters", i+1, maxLine)
		}
		if l != separator {
			if sep < 0 {
				offset += len(l) + 1
			}
			continue
		}
		if sep >= 0 {
			return nil, fmt.Errorf("line %d: second %q line", i+1, separator)
		}
		sep = i
	}
	if sep < 0 {
		return nil, fmt.Errorf("no %q line: add it below the entries before the first signature", separator)
	}
	m.Body = m.Raw[:offset:offset]
	if err := m.parseBody(lines[:sep]); err != nil {
		return nil, err
	}
	for _, l := range lines[sep+1:] {
		if l != "" {
			m.SignatureLines = append(m.SignatureLines, l)
		}
	}
	if len(m.SignatureLines) > maxSignatureLines {
		return nil, fmt.Errorf("more than %d signature lines", maxSignatureLines)
	}
	return m, nil
}

// checkBytes allows printable ASCII and newlines only, so that what is shown is what is signed.
func checkBytes(raw []byte) error {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return errors.New("manifest does not end with a newline")
	}
	for i, c := range raw {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			return fmt.Errorf("forbidden byte 0x%02x at offset %d", c, i)
		}
	}
	return nil
}

func (m *Manifest) parseBody(lines []string) error {
	n, err := m.parseHeader(lines)
	if err != nil {
		return err
	}
	models := map[string]Entry{}
	for i := n; i < len(lines); i++ {
		l := lines[i]
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		e, err := parseEntry(l)
		if err != nil {
			return fmt.Errorf("line %d: %w", i+1, err)
		}
		// Routers take the first sized line of their model, a differing second one would mislead.
		if e.Size > 0 {
			if old, ok := models[e.Model]; ok && old != e {
				return fmt.Errorf("line %d: conflicting entries for model %s", i+1, e.Model)
			}
			models[e.Model] = e
		}
		if e.Size == 0 {
			m.Legacy++
			continue
		}
		m.Entries = append(m.Entries, e)
	}
	if len(m.Entries)+m.Legacy == 0 {
		return errors.New("manifest has no entries")
	}
	return nil
}

// parseHeader returns the number of lines up to and including the empty line.
func (m *Manifest) parseHeader(lines []string) (int, error) {
	seen := map[string]bool{}
	for i, l := range lines {
		if l == "" {
			for _, k := range []string{"BRANCH", "DATE", "PRIORITY"} {
				if !seen[k] {
					return 0, fmt.Errorf("header %s is missing", k)
				}
			}
			return i + 1, nil
		}
		if strings.HasPrefix(l, "#") {
			continue
		}
		key, value, _ := strings.Cut(l, "=")
		if seen[key] {
			return 0, fmt.Errorf("line %d: header %s appears twice", i+1, key)
		}
		seen[key] = true
		if err := m.setHeader(key, value); err != nil {
			return 0, fmt.Errorf("line %d: %w", i+1, err)
		}
	}
	return 0, errors.New("no empty line after the header")
}

func (m *Manifest) setHeader(key, value string) error {
	switch key {
	case "BRANCH":
		if !branchRE.MatchString(value) {
			return errors.New("invalid BRANCH")
		}
		m.Branch = value
	case "DATE":
		d, err := time.Parse(dateLayout, value)
		if err != nil {
			return fmt.Errorf("invalid DATE: %w", err)
		}
		if !dateRE.MatchString(value) {
			return errors.New("invalid DATE")
		}
		m.Date = d
	case "PRIORITY":
		days, err := strconv.ParseFloat(value, 32)
		if err != nil || !priorityRE.MatchString(value) || len(value) > maxPriorityLen || days > maxPriority {
			return errors.New("invalid PRIORITY")
		}
		m.Priority = value
	default:
		return errors.New("unknown header line")
	}
	return nil
}

// parseEntry accepts "model version sha256 size file" and the legacy "model version sum file".
func parseEntry(line string) (Entry, error) {
	f := strings.Fields(line)
	if len(f) != 4 && len(f) != 5 {
		return Entry{}, errors.New("an entry has four or five fields")
	}
	e := Entry{Model: f[0], Version: f[1], SHA256: f[2], File: f[len(f)-1]}
	for _, t := range []string{e.Model, e.Version, e.File} {
		if !tokenRE.MatchString(t) {
			return Entry{}, fmt.Errorf("invalid model, version or file name %q", t)
		}
	}
	sized := len(f) == 5
	if _, err := hex.DecodeString(e.SHA256); err != nil || (len(e.SHA256) != 64 && (sized || len(e.SHA256) != 128)) {
		return Entry{}, errors.New("invalid checksum")
	}
	if !sized {
		return e, nil
	}
	size, err := strconv.ParseInt(f[3], 10, 64)
	if err != nil || !sizeRE.MatchString(f[3]) || size > maxImageSize {
		return Entry{}, errors.New("invalid size")
	}
	e.Size = size
	return e, nil
}

// BodySHA256 is the hash that gets signed, in hex.
func (m *Manifest) BodySHA256() string {
	sum := sha256.Sum256(m.Body)
	return hex.EncodeToString(sum[:])
}

// Append returns a copy of the manifest with one more signature line. It does not judge the signature.
func Append(raw []byte, s gluonsig.Signature) ([]byte, error) {
	m, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("append signature: %w", err)
	}
	line := s.String() + "\n"
	if len(m.SignatureLines) >= maxSignatureLines || len(raw)+len(line) > maxSize {
		return nil, errors.New("append signature: manifest is full")
	}
	return append(m.Raw, line...), nil
}

// Versions lists the versions of the images, the one with most models first. One manifest may mix several:
// older hardware often stays on an older Gluon release.
func (m *Manifest) Versions() []string {
	count := map[string]int{}
	var out []string
	for _, e := range m.Entries {
		if count[e.Version] == 0 {
			out = append(out, e.Version)
		}
		count[e.Version]++
	}
	slices.SortStableFunc(out, func(a, b string) int { return count[b] - count[a] })
	return out
}
