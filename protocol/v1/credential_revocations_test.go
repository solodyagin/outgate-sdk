package v1

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func credentialRevocationFixtures(t testing.TB) ([]json.RawMessage, []struct{ Name, JSON string }) {
	t.Helper()
	data, err := os.ReadFile("../../tests/fixtures/credential-revocations/v1/responses.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures struct {
		Positive []json.RawMessage
		Negative []struct{ Name, JSON string }
	}
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	return fixtures.Positive, fixtures.Negative
}

func TestCredentialRevocationGoldenAndStrictCodec(t *testing.T) {
	positive, negative := credentialRevocationFixtures(t)
	for _, raw := range positive {
		result, err := DecodeCredentialRevocationsResponse(raw)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := EncodeCredentialRevocationsResponse(result)
		if err != nil {
			t.Fatal(err)
		}
		var compact bytes.Buffer
		if json.Compact(&compact, raw) != nil || !bytes.Equal(encoded, compact.Bytes()) {
			t.Fatal("golden bytes changed")
		}
		again, err := DecodeCredentialRevocationsResponse(encoded)
		if err != nil || !reflect.DeepEqual(result, again) {
			t.Fatal("round trip", err)
		}
		if _, err := DecodeUserRevocationsResponse(encoded); err == nil {
			t.Fatal("credential scope became user allow")
		}
	}
	for _, test := range negative {
		t.Run(test.Name, func(t *testing.T) {
			if _, err := DecodeCredentialRevocationsResponse([]byte(test.JSON)); err == nil {
				t.Fatal("accepted negative")
			}
		})
	}
	// Each required entry field is checked, including the empty service value.
	var fields map[string]json.RawMessage
	raw, _ := json.Marshal(CredentialRevocationEntry{Kind: "service", ServiceID: "reports", Value: ""})
	_ = json.Unmarshal(raw, &fields)
	result, _ := DecodeCredentialRevocationsResponse(positive[0])
	for name, value := range fields {
		fields[name] = json.RawMessage("null")
		entry, _ := json.Marshal(fields)
		envelope := map[string]any{"service_id": result.ServiceID, "scope": result.Scope, "epoch": result.Epoch, "full": true, "gap": false, "base_cursor": result.BaseCursor, "cursor": result.Cursor, "observed_at": result.ObservedAt, "valid_until": result.ValidUntil, "entries": []json.RawMessage{entry}}
		body, _ := json.Marshal(envelope)
		if _, err := DecodeCredentialRevocationsResponse(body); err == nil {
			t.Fatalf("accepted null entry %s", name)
		}
		fields[name] = value
	}
	for _, raw := range [][]byte{{0xff}, []byte(`{"service_id":"\ud800"}`)} {
		if _, err := DecodeCredentialRevocationsResponse(raw); err == nil {
			t.Fatal("accepted invalid UTF-8/surrogate")
		}
	}
}

func TestCredentialRevocationBoundsAndScopeIsolation(t *testing.T) {
	positive, _ := credentialRevocationFixtures(t)
	var compact bytes.Buffer
	_ = json.Compact(&compact, positive[0])
	exact := append(compact.Bytes(), bytes.Repeat([]byte(" "), MaxRevocationBytes-compact.Len())...)
	if _, err := DecodeCredentialRevocationsResponse(exact); err != nil {
		t.Fatal("rejected exact body boundary", err)
	}
	if _, err := DecodeCredentialRevocationsResponse(append(exact, ' ')); err == nil {
		t.Fatal("accepted oversized body")
	}
	result, _ := DecodeCredentialRevocationsResponse(positive[0])
	result.Scope = "user"
	if result.Validate() == nil {
		t.Fatal("accepted user scope")
	}
	user, _ := userRevocationFixtures(t)
	for _, raw := range user {
		if _, err := DecodeCredentialRevocationsResponse(raw); err == nil {
			t.Fatal("user scope became credential allow")
		}
	}
	result, _ = DecodeCredentialRevocationsResponse(positive[0])
	result.Entries = make([]CredentialRevocationEntry, MaxRevocationEntries)
	for n := range result.Entries {
		result.Entries[n] = CredentialRevocationEntry{Kind: "hmac_key_id", ServiceID: "reports", Value: "key-" + strconv.Itoa(n)}
	}
	if result.Validate() != nil {
		t.Fatal("rejected exact entry count")
	}
	if _, err := EncodeCredentialRevocationsResponse(result); err == nil {
		t.Fatal("encoder ignored body bound")
	}
	result.Entries = append(result.Entries, CredentialRevocationEntry{Kind: "service", ServiceID: "reports"})
	if result.Validate() == nil {
		t.Fatal("accepted excess entries")
	}
	result, _ = DecodeCredentialRevocationsResponse(positive[0])
	result.ObservedAt = MaxRevocationTime - 1
	result.ValidUntil = MaxRevocationTime
	if result.Validate() != nil {
		t.Fatal("rejected timestamp boundary")
	}
	result.ValidUntil++
	if result.Validate() == nil {
		t.Fatal("accepted nanosecond timestamp overflow")
	}
	result, _ = DecodeCredentialRevocationsResponse(positive[0])
	result.Entries[0].ServiceID = strings.Repeat("a", 65)
	if result.Validate() == nil {
		t.Fatal("accepted long owner service")
	}
	result.Entries[0].ServiceID = string([]byte{0xff})
	if _, err := EncodeCredentialRevocationsResponse(result); err == nil {
		t.Fatal("encoder replaced invalid UTF-8")
	}
}

func TestCredentialRevocationEncoderExactBodyBoundary(t *testing.T) {
	positive, _ := credentialRevocationFixtures(t)
	result, _ := DecodeCredentialRevocationsResponse(positive[0])
	result.Entries = []CredentialRevocationEntry{}
	var raw []byte
	for n := 0; ; n++ {
		result.Entries = append(result.Entries, CredentialRevocationEntry{Kind: "certificate_serial", ServiceID: "owner-" + strconv.Itoa(n), Value: strings.Repeat("a", 256)})
		raw, _ = json.Marshal(result)
		if len(raw) > MaxRevocationBytes {
			break
		}
	}
	excess := len(raw) - MaxRevocationBytes
	for n := len(result.Entries) - 1; excess > 0; n-- {
		amount := min(excess, len(result.Entries[n].Value)-1)
		result.Entries[n].Value = result.Entries[n].Value[:len(result.Entries[n].Value)-amount]
		excess -= amount
	}
	encoded, err := EncodeCredentialRevocationsResponse(result)
	if err != nil || len(encoded) != MaxRevocationBytes {
		t.Fatal("rejected exact encoder boundary", len(encoded), err)
	}
	if _, err := DecodeCredentialRevocationsResponse(encoded); err != nil {
		t.Fatal(err)
	}
	result.Entries[0].Value = result.Entries[0].Value[:255]
	result.ServiceID += "ab" // net body size +1, with every field still in bounds.
	if result.Validate() != nil {
		t.Fatal("unexpected semantic failure")
	}
	if _, err := EncodeCredentialRevocationsResponse(result); err == nil {
		t.Fatal("accepted body boundary +1")
	}
}

func FuzzDecodeCredentialRevocationsResponse(f *testing.F) {
	positive, negative := credentialRevocationFixtures(f)
	for _, raw := range positive {
		f.Add([]byte(raw))
	}
	for _, test := range negative {
		f.Add([]byte(test.JSON))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		result, err := DecodeCredentialRevocationsResponse(raw)
		if err != nil {
			return
		}
		encoded, err := EncodeCredentialRevocationsResponse(result)
		if err != nil {
			t.Fatal("valid credential response could not encode", err)
		}
		again, err := DecodeCredentialRevocationsResponse(encoded)
		if err != nil || !reflect.DeepEqual(result, again) {
			t.Fatal("round trip mismatch", err)
		}
	})
}
