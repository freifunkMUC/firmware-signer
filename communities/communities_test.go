package communities

import (
	"strings"
	"testing"
)

// Every file in this directory has to pass, so CI checks a new community.
func TestAll(t *testing.T) {
	all, err := All()
	if err != nil || len(all) == 0 {
		t.Fatal(all, err)
	}
}

func TestRefuses(t *testing.T) {
	good := `{"name":"A","website":"https://a.example/","config":{"site_conf":"https://a.example/site.conf","destinations":[` +
		`{"name":"a","type":"web","url":"https://a.example","manifests":["stable/sysupgrade/stable.manifest"]}]}}`
	if _, err := parse("a", []byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][2]string{
		{`"site_conf":`, `"key_command":["sh"],"site_conf":`}, {`"site_conf":`, `"key_file":"/x","site_conf":`},
		{`"site_conf":`, `"listen":"0.0.0.0:1","site_conf":`}, {`"https://a.example/site.conf"`, `"/etc/passwd"`},
		{`"https://a.example"`, `"http://localhost"`}, {`"type":"web"`, `"type":"ssh","host":"x"`},
		{`"manifests"`, `"connect":"127.0.0.1","manifests"`}, {`"name":"A"`, `"name":" "`}, {`"https://a.example/"`, `"javascript:x"`},
		{`"name":"A"`, `"name":"A","extra":1`}, {`]}}`, `]}} {}`},
	} {
		bad := strings.Replace(good, r[0], r[1], 1)
		if _, err := parse("a", []byte(bad)); bad == good || err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := parse("../a", []byte(good)); err == nil {
		t.Error("accepted the name")
	}
}

func TestSameDomain(t *testing.T) {
	const url = "https://signer.example.org"
	for _, good := range []string{"web1.example.org", "Web1.dc.Example.org"} {
		if !sameDomain(url, good) {
			t.Error("refused", good)
		}
	}
	for _, bad := range []string{"example.org", "web1.example.org:22", "127.0.0.1", "localhost", "web1.example.com", "xexample.org", ""} {
		if sameDomain(url, bad) {
			t.Error("accepted", bad)
		}
	}
	if sameDomain("https://10.1.2.3", "9.1.2.3") {
		t.Error("accepted an address")
	}
	if sameDomain("https://example.org", "web1.org") {
		t.Error("accepted another domain")
	}
}
