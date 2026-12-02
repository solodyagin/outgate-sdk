package v1

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func userRevocationFixtures(t testing.TB) ([]json.RawMessage, []struct{ Name, JSON string }) {
	t.Helper()
	data, err := os.ReadFile("../../tests/fixtures/revocations/v1/responses.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Positive []json.RawMessage
		Negative []struct{ Name, JSON string }
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f.Positive, f.Negative
}

func TestUserRevocationGoldenAndStrictCodec(t *testing.T) {
	positive, negative := userRevocationFixtures(t)
	for _, raw := range positive {
		r, err := DecodeUserRevocationsResponse(raw)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := EncodeUserRevocationsResponse(r)
		if err != nil {
			t.Fatal(err)
		}
		var compact bytes.Buffer
		if json.Compact(&compact, raw) != nil || !bytes.Equal(encoded, compact.Bytes()) {
			t.Fatal("golden bytes changed")
		}
		again, err := DecodeUserRevocationsResponse(encoded)
		if err != nil || !reflect.DeepEqual(r, again) {
			t.Fatal("round trip", err)
		}
	}
	for _, c := range negative {
		t.Run(c.Name, func(t *testing.T) {
			if _, err := DecodeUserRevocationsResponse([]byte(c.JSON)); err == nil {
				t.Fatal("accepted negative")
			}
		})
	}
	// Every required field is checked independently, including bool zero values.
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(positive[0], &fields)
	for name, value := range fields {
		fields[name] = json.RawMessage("null")
		b, _ := json.Marshal(fields)
		if _, err := DecodeUserRevocationsResponse(b); err == nil {
			t.Fatalf("accepted null %s", name)
		}
		delete(fields, name)
		b, _ = json.Marshal(fields)
		if _, err := DecodeUserRevocationsResponse(b); err == nil {
			t.Fatalf("accepted missing %s", name)
		}
		fields[name] = value
	}
	var canonical bytes.Buffer
	_ = json.Compact(&canonical, positive[0])
	padded := append(canonical.Bytes(), bytes.Repeat([]byte(" "), MaxRevocationBytes-canonical.Len())...)
	if _, err := DecodeUserRevocationsResponse(padded); err != nil {
		t.Fatal("rejected exact byte boundary", err)
	}
	if _, err := DecodeUserRevocationsResponse(append(padded, ' ')); err == nil {
		t.Fatal("accepted oversized body")
	}
	base := string(positive[0])
	for _, raw := range []string{string([]byte{0xff}), strings.Replace(base, `"full"`, `"Full"`, 1), strings.Replace(base, `"kind"`, `"Kind"`, 1), strings.Replace(base, `"sid"`, `null`, 1), strings.Replace(base, `"sid"`, `"sid", "kind":"jti"`, 1), strings.Replace(base, `"session-1"`, `"\ud800"`, 1), strings.Repeat(`{"x":`, 33) + `0` + strings.Repeat(`}`, 33)} {
		if _, err := DecodeUserRevocationsResponse([]byte(raw)); err == nil {
			t.Fatal("accepted malformed response")
		}
	}
	r, _ := DecodeUserRevocationsResponse(positive[0])
	entry := r.Entries[0]
	r.Entries = make([]UserRevocationEntry, MaxRevocationEntries+1)
	if r.Validate() == nil {
		t.Fatal("entry bound ignored")
	}
	r.Entries = []UserRevocationEntry{entry}
	r.Entries[0].Issuer = string([]byte{0xff})
	if _, err := EncodeUserRevocationsResponse(r); err == nil {
		t.Fatal("encoder replaced invalid UTF-8")
	}
	r.Entries[0] = entry
	// Legal semantics may still exceed the body byte budget; encoder must reject.
	r.Entries = nil
	for i := 0; i < 100; i++ {
		e := entry
		e.Issuer = strings.Repeat("a", 2048)
		e.Value = strings.Repeat("a", i+1)
		r.Entries = append(r.Entries, e)
	}
	if r.Validate() != nil {
		t.Fatal("unexpected semantic failure")
	}
	if _, err := EncodeUserRevocationsResponse(r); err == nil {
		t.Fatal("encoder ignored byte budget")
	}
}

func TestUserRevocationTimestampBoundary(t *testing.T) {
	positive, _ := userRevocationFixtures(t)
	r, _ := DecodeUserRevocationsResponse(positive[0])
	r.ObservedAt = MaxRevocationTime - 1
	r.ValidUntil = MaxRevocationTime
	r.Entries[0].ExpiresAt = MaxRevocationTime
	b, err := EncodeUserRevocationsResponse(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeUserRevocationsResponse(b); err != nil {
		t.Fatal(err)
	}
	r.Entries[0].ExpiresAt++
	if r.Validate() == nil {
		t.Fatal("nanosecond overflow accepted")
	}
}

func FuzzDecodeUserRevocationsResponse(f *testing.F) {
	positive, negative := userRevocationFixtures(f)
	for _, raw := range positive {
		f.Add([]byte(raw))
	}
	for _, c := range negative {
		if len(c.JSON) <= MaxRevocationBytes {
			f.Add([]byte(c.JSON))
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := DecodeUserRevocationsResponse(b)
		if err != nil {
			return
		}
		encoded, err := EncodeUserRevocationsResponse(r)
		if err != nil {
			// Canonical encoding may expand HTML/Unicode escapes beyond the
			// accepted input length. Its independent byte cap still applies.
			canonical, marshalErr := json.Marshal(r)
			if marshalErr != nil || len(canonical) <= MaxRevocationBytes {
				t.Fatal("unexpected encode failure", err)
			}
			return
		}
		again, err := DecodeUserRevocationsResponse(encoded)
		if err != nil || !reflect.DeepEqual(r, again) {
			t.Fatal("round trip", err)
		}
	})
}
