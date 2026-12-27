package manifest

import "github.com/freifunkMUC/firmware-signer/internal/gluonsig"

// Signer is a key of the site configuration.
type Signer struct {
	Name string
	Key  gluonsig.PublicKey
}

// Policy is what routers of a branch require.
type Policy struct {
	Build     string // what the make files do, without release names
	Gluon     string // the Gluon version the make files name
	Versioned bool   // read with the files around it, so Build is known
	Default   bool   // routers follow this branch unless told otherwise
	Branch    string
	Good      int
	Signers   []Signer
	Unusable  []string // keys that routers skip, shortened
	Mirrors   []string // where routers of the branch look for updates
}

// Status is the judgement of a manifest under a policy.
type Status struct {
	SignedBy, Missing           []Signer
	Unknown, Duplicates, Needed int
	Complete                    bool
}

// Evaluate counts like Gluon's autoupdater: every configured key once, other lines not at all.
// A manifest of another branch gets no signature counted.
func Evaluate(m *Manifest, p Policy) Status {
	signers := uniqueSigners(p.Signers)
	// Routers require a positive number, so zero never means "nothing needed".
	good := max(p.Good, 1)
	if m.Branch != p.Branch {
		return Status{Missing: signers, Unknown: len(m.SignatureLines), Needed: good}
	}
	var st Status
	used := make([]bool, len(signers))
	for _, line := range m.SignatureLines {
		sig, err := gluonsig.ParseSignature(line)
		if err != nil {
			st.Unknown++
			continue
		}
		switch i := match(signers, used, m.Body, sig); {
		case i < 0:
			st.Unknown++
		case used[i]:
			st.Duplicates++
		default:
			used[i] = true
		}
	}
	for i, s := range signers {
		if used[i] {
			st.SignedBy = append(st.SignedBy, s)
		} else {
			st.Missing = append(st.Missing, s)
		}
	}
	st.Needed = max(good-len(st.SignedBy), 0)
	st.Complete = st.Needed == 0
	return st
}

// match tries unused keys first, as the autoupdater does, then used ones to tell duplicates apart.
func match(signers []Signer, used []bool, body []byte, sig gluonsig.Signature) int {
	for _, wantUsed := range []bool{false, true} {
		for i, s := range signers {
			if used[i] == wantUsed && gluonsig.Verify(s.Key, body, sig) {
				return i
			}
		}
	}
	return -1
}

func uniqueSigners(in []Signer) []Signer {
	seen := map[gluonsig.PublicKey]bool{}
	var out []Signer
	for _, s := range in {
		if !seen[s.Key] {
			seen[s.Key] = true
			out = append(out, s)
		}
	}
	return out
}
