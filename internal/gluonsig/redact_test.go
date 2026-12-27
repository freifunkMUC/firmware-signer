package gluonsig

import (
	"bytes"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"
)

func TestPrivateKeyNeverLeaks(t *testing.T) {
	const secretHex = "a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a707"
	k := testKey(t, secretHex)
	raw, _ := hex.DecodeString(secretHex)
	// Every way the raw bytes or the scalar could show up.
	var needles []string
	for _, b := range [][]byte{raw, scalarFrom(raw).Bytes()} {
		needles = append(needles, hex.EncodeToString(b[:4]), strings.ToUpper(hex.EncodeToString(b[:4])), string(b[:4]))
		var dec, hexed []string
		for _, c := range b[:4] {
			dec = append(dec, strconv.Itoa(int(c)))
			hexed = append(hexed, fmt.Sprintf("0x%x", c))
		}
		needles = append(needles, strings.Join(dec, " "), strings.Join(dec, ","), strings.Join(hexed, ", "))
	}
	check := func(what, out string, wantRedacted bool) {
		t.Helper()
		for _, n := range needles {
			if strings.Contains(out, n) {
				t.Errorf("%s leaks the key (%q)", what, n)
			}
		}
		if wantRedacted && !strings.Contains(out, redacted) {
			t.Errorf("%s: no %q in %q", what, redacted, out)
		}
	}

	type exported struct{ Key *PrivateKey }
	type byValue struct{ Key PrivateKey }
	type hidden struct {
		key   *PrivateKey
		value PrivateKey
	}
	values := map[string]any{
		"pointer": k, "value": *k, "field": exported{k}, "value field": byValue{*k},
		"slice": []*PrivateKey{k}, "map": map[string]PrivateKey{"k": *k},
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%X", "%q", "%d", "%10.3v"} {
		for name, v := range values {
			// JSON-like containers keep the marker readable; hex verbs never reach the fields.
			check(verb+" "+name, fmt.Sprintf(verb, v), true)
		}
	}
	// These bypass the methods, so only the absence of the secret is checked.
	for _, v := range []any{k, *k, hidden{k, *k}, &hidden{k, *k}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d", "%p", "%T"} {
			check(fmt.Sprintf("reflective %q %T", verb, v), fmt.Sprintf(verb, v), false)
		}
	}
	check("Sprint", fmt.Sprint(k, *k), true)
	check("String", k.String()+k.GoString(), true)

	for name, v := range values {
		out, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		check("json "+name, string(out), true)
	}
	text, _ := k.MarshalText()
	binary, _ := k.MarshalBinary()
	check("text", string(text), true)
	check("binary", string(binary), true)
	out, err := xml.Marshal(exported{k})
	if err != nil {
		t.Fatal(err)
	}
	check("xml", string(out), true)

	for _, v := range []any{k, *k, exported{k}, byValue{*k}} {
		var b bytes.Buffer
		if err := gob.NewEncoder(&b).Encode(v); err != nil {
			t.Fatal(err)
		}
		check("gob", b.String(), true)
	}
	for name, v := range values {
		var text, js bytes.Buffer
		slog.New(slog.NewTextHandler(&text, nil)).Info("m", "k", v, slog.Group("g", "k", v))
		slog.New(slog.NewJSONHandler(&js, nil)).Info("m", "k", v)
		check("slog text "+name, text.String(), true)
		check("slog json "+name, js.String(), true)
	}
	k.Sign([]byte("x"))
	k.Wipe()
	check("after wipe", fmt.Sprintf("%+v", k), true)
}
