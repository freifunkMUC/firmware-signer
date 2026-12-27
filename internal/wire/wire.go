// Package wire holds the types shared by the receiver and its clients.
package wire

import "time"

// Item is one manifest below the firmware root of a destination.
type Item struct {
	Path     string    `json:"path"` // relative, slash separated, e.g. v2026.1.0/sysupgrade/stable.manifest
	SHA256   string    `json:"sha256"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
	Linked   bool      `json:"linked,omitempty"` // a symbolic link: named, but neither read nor signed
}

// List answers GET /v1/manifests.
type List struct {
	Manifests []Item `json:"manifests"`
}

// AppendRequest is the body of POST /v1/signatures.
type AppendRequest struct {
	Path       string `json:"path"`
	BodySHA256 string `json:"body_sha256"` // of the part above ---
	Signature  string `json:"signature"`   // 128 lower case hex digits
}

// Results of an append.
const (
	Appended = "appended"
	Already  = "already" // a valid signature of the same key is there
)

// AppendResponse is sent with status 200.
type AppendResponse struct {
	Result string `json:"result"`
	SHA256 string `json:"sha256"` // of the whole file afterwards
}

// Error is sent with every other status.
type Error struct {
	Error string `json:"error"`
}
