package v1

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

type sessionFixtureCase struct{ Name, Kind, JSON string }

func sessionRevocationFixtures(t testing.TB) ([]sessionFixtureCase, []sessionFixtureCase, []string, []string) {
	t.Helper()
	data, err := os.ReadFile("../../tests/fixtures/session-revocations/v1/documents.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures struct {
		Positive, Negative []sessionFixtureCase
		Keys               struct{ Positive, Negative []string }
	}
	if json.Unmarshal(data, &fixtures) != nil {
		t.Fatal("invalid fixture corpus")
	}
	return fixtures.Positive, fixtures.Negative, fixtures.Keys.Positive, fixtures.Keys.Negative
}
func sessionRoundTrip(kind string, raw []byte) ([]byte, error) {
	switch kind {
	case "request":
		r, err := DecodeSessionRevocationRequest(raw)
		if err != nil {
			return nil, err
		}
		return EncodeSessionRevocationRequest(r)
	case "receipt":
		r, err := DecodeSessionRevocationReceipt(raw)
		if err != nil {
			return nil, err
		}
		return EncodeSessionRevocationReceipt(r)
	case "error":
		r, err := DecodeSessionRevocationError(raw)
		if err != nil {
			return nil, err
		}
		return EncodeSessionRevocationError(r)
	default:
		return nil, ErrProtocol
	}
}
func TestSessionRevocationGoldenAndStrictCodec(t *testing.T) {
	positive, negative, keys, badKeys := sessionRevocationFixtures(t)
	for _, c := range positive {
		t.Run(c.Kind+"/"+c.Name, func(t *testing.T) {
			encoded, err := sessionRoundTrip(c.Kind, []byte(c.JSON))
			if err != nil {
				t.Fatal(err)
			}
			var compact bytes.Buffer
			if json.Compact(&compact, []byte(c.JSON)) != nil || !bytes.Equal(encoded, compact.Bytes()) {
				t.Fatal("golden bytes changed")
			}
			again, err := sessionRoundTrip(c.Kind, encoded)
			if err != nil || !bytes.Equal(again, encoded) {
				t.Fatal("round trip", err)
			}
		})
	}
	for _, c := range negative {
		t.Run(c.Kind+"/"+c.Name, func(t *testing.T) {
			if _, err := sessionRoundTrip(c.Kind, []byte(c.JSON)); err == nil {
				t.Fatal("accepted negative")
			}
		})
	}
	for _, key := range keys {
		if ValidateSessionRevocationKey(key) != nil {
			t.Fatal("valid UUIDv7 syntax rejected")
		}
	}
	for _, key := range badKeys {
		if ValidateSessionRevocationKey(key) == nil {
			t.Fatal("invalid UUIDv7 syntax accepted")
		}
	}
	for _, c := range positive {
		var fields map[string]json.RawMessage
		_ = json.Unmarshal([]byte(c.JSON), &fields)
		names := make([]string, 0, len(fields))
		for name := range fields {
			names = append(names, name)
		}
		for _, name := range names {
			original := fields[name]
			fields[name] = json.RawMessage("null")
			raw, _ := json.Marshal(fields)
			if _, err := sessionRoundTrip(c.Kind, raw); err == nil {
				t.Fatal("accepted null field", name)
			}
			delete(fields, name)
			raw, _ = json.Marshal(fields)
			if _, err := sessionRoundTrip(c.Kind, raw); err == nil {
				t.Fatal("accepted missing field", name)
			}
			fields[name] = original
		}
		padded := []byte(c.JSON + strings.Repeat(" ", MaxSessionRevocationBytes-len(c.JSON)))
		if _, err := sessionRoundTrip(c.Kind, padded); err != nil {
			t.Fatal("rejected exact byte boundary", err)
		}
		if _, err := sessionRoundTrip(c.Kind, append(padded, ' ')); err == nil {
			t.Fatal("oversized body accepted")
		}
		if _, err := sessionRoundTrip(c.Kind, []byte{0xff}); err == nil {
			t.Fatal("invalid UTF-8 accepted")
		}
	}
}

func TestSessionRevocationEncodingBoundsAndSemanticOnlyValidation(t *testing.T) {
	positive, _, _, _ := sessionRevocationFixtures(t)
	request, err := DecodeSessionRevocationRequest([]byte(positive[0].JSON))
	if err != nil {
		t.Fatal(err)
	}
	// Codec accepts historical expiry/window values: now, authenticated scope,
	// safe retention, CAS and actual commit are the adapter/store's obligations.
	request.ExpiresAt = 1
	encoded, err := EncodeSessionRevocationRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeSessionRevocationRequest(encoded)
	if err != nil || !reflect.DeepEqual(request, decoded) {
		t.Fatal("codec confused wire syntax with current authority")
	}
	request.Reason = string([]byte{0xff})
	if _, err := EncodeSessionRevocationRequest(request); err == nil {
		t.Fatal("encoder replaced invalid UTF-8")
	}
	request.Reason = strings.Repeat("<", 512)
	request.Issuer = strings.Repeat("&", 2048)
	request.Value = strings.Repeat(">", 256)
	if request.Validate() != nil {
		t.Fatal("expected semantically bounded document")
	}
	if _, err := EncodeSessionRevocationRequest(request); err == nil {
		t.Fatal("HTML expansion ignored body cap")
	}
	if _, err := EncodeSessionRevocationError(SessionRevocationError{Code: "sql_error"}); err == nil {
		t.Fatal("arbitrary error text accepted")
	}
	request.Reason = "quotes\"\\\u2028\u2029 &<>😀"
	request.Issuer = "https://issuer.example"
	request.Value = "会话"
	encoded, err = EncodeSessionRevocationRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeSessionRevocationRequest(encoded); err != nil {
		t.Fatal(err)
	}
	if sessionDocumentSize([][2]string{{"value", strings.Repeat("a", MaxSessionRevocationBytes)}}) {
		t.Fatal("size accounting ignored quotes/keys")
	}
}

func FuzzDecodeSessionRevocationDocuments(f *testing.F) {
	positive, negative, _, _ := sessionRevocationFixtures(f)
	for _, c := range append(positive, negative...) {
		f.Add(c.Kind, []byte(c.JSON))
	}
	f.Fuzz(func(t *testing.T, kind string, raw []byte) {
		// Decode may accept non-HTML-escaped input whose canonical encoder expands
		// past the output cap; encoding may reject that case without rejecting decode.
		var value any
		var err error
		switch kind {
		case "request":
			value, err = DecodeSessionRevocationRequest(raw)
		case "receipt":
			value, err = DecodeSessionRevocationReceipt(raw)
		case "error":
			value, err = DecodeSessionRevocationError(raw)
		default:
			return
		}
		if err != nil {
			return
		}
		canonical, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		encoded, err := sessionRoundTrip(kind, raw)
		if len(canonical) > MaxSessionRevocationBytes {
			if err == nil {
				t.Fatal("encoding exceeded body cap")
			}
			return
		}
		if err != nil || !bytes.Equal(encoded, canonical) {
			t.Fatal("valid bounded document could not encode", err)
		}
		again, err := sessionRoundTrip(kind, encoded)
		if err != nil || !bytes.Equal(again, encoded) {
			t.Fatal("round trip", err)
		}
	})
}

func TestSessionRevocationEncoderExactEscapedBoundary(t *testing.T) {
	positive, _, _, _ := sessionRevocationFixtures(t)
	r, err := DecodeSessionRevocationRequest([]byte(positive[0].JSON))
	if err != nil {
		t.Fatal(err)
	}
	r.Issuer = strings.Repeat("a", 2048)
	r.Reason = strings.Repeat("a", 512)
	r.Value = strings.Repeat("a", 256)
	baseline, _ := json.Marshal(r)
	needed := MaxSessionRevocationBytes - len(baseline)
	html := (needed + 4) / 5 // '<' adds five bytes under encoding/json's HTML escaping
	r.Issuer = strings.Repeat("<", html) + strings.Repeat("a", 2048-html)
	r.Reason = r.Reason[:512-(html*5-needed)]
	canonical, _ := json.Marshal(r)
	if len(canonical) != MaxSessionRevocationBytes {
		t.Fatal("fixture is not at exact encoded boundary")
	}
	encoded, err := EncodeSessionRevocationRequest(r)
	if err != nil || !bytes.Equal(encoded, canonical) {
		t.Fatal("rejected exact encoder boundary", err)
	}
	r.Value = r.Value[:len(r.Value)-1] + "<"
	if _, err := EncodeSessionRevocationRequest(r); err == nil {
		t.Fatal("accepted expanded body beyond exact cap")
	}
}
