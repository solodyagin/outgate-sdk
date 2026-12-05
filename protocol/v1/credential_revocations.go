package v1

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// CredentialRevocationsResponse is an independent filtered HTTPS scope. Its
// permanent tombstones never expire with this snapshot's <=5s freshness lease.
// A codec proves no authentication, completeness, local freshness or authority.
type CredentialRevocationsResponse struct {
	ServiceID  string                      `json:"service_id"`
	Scope      string                      `json:"scope"`
	Epoch      string                      `json:"epoch"`
	Full       bool                        `json:"full"`
	Gap        bool                        `json:"gap"`
	BaseCursor U64                         `json:"base_cursor"`
	Cursor     U64                         `json:"cursor"`
	ObservedAt U64                         `json:"observed_at"`
	ValidUntil U64                         `json:"valid_until"`
	Entries    []CredentialRevocationEntry `json:"entries"`
}

// CredentialRevocationEntry targets an owner service, which may differ from the
// authenticated recipient. Value is required, including empty for kind=service.
// There is deliberately no TTL/expiry/un-revoke field.
type CredentialRevocationEntry struct {
	Kind      string `json:"kind"`
	ServiceID string `json:"service_id"`
	Value     string `json:"value"`
}

func DecodeCredentialRevocationsResponse(data []byte) (CredentialRevocationsResponse, error) {
	var r CredentialRevocationsResponse
	if len(data) > MaxRevocationBytes || ValidateControlJSON(data) != nil {
		return r, ErrProtocol
	}
	fields, err := controlObject(data, []string{"service_id", "scope", "epoch", "full", "gap", "base_cursor", "cursor", "observed_at", "valid_until", "entries"}, nil, "")
	if err != nil {
		return r, ErrProtocol
	}
	// Count/validate one entry at a time before allocating the typed slice.
	// Even an array of tiny malformed elements cannot allocate an oversize
	// RawMessage slice just to discover that the entry count is invalid.
	decoder := json.NewDecoder(bytes.NewReader(fields["entries"]))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('[') {
		return r, ErrProtocol
	}
	for count := 0; decoder.More(); count++ {
		if count >= MaxRevocationEntries {
			return r, ErrProtocol
		}
		var entry json.RawMessage
		if decoder.Decode(&entry) != nil {
			return r, ErrProtocol
		}
		if _, err := controlObject(entry, []string{"kind", "service_id", "value"}, nil, ""); err != nil {
			return r, ErrProtocol
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
		return r, ErrProtocol
	}
	if json.Unmarshal(data, &r) != nil || r.Validate() != nil {
		return CredentialRevocationsResponse{}, ErrProtocol
	}
	return r, nil
}

func EncodeCredentialRevocationsResponse(r CredentialRevocationsResponse) ([]byte, error) {
	if r.Validate() != nil {
		return nil, ErrProtocol
	}
	header := r
	header.Entries = []CredentialRevocationEntry{}
	head, err := json.Marshal(header)
	if err != nil {
		return nil, ErrProtocol
	}
	size := len(head)
	for n, entry := range r.Entries {
		// Each entry is individually bounded. Refuse oversize before allocating the
		// complete document; JSON escaping also counts against the wire byte limit.
		encoded, err := json.Marshal(entry)
		if err != nil {
			return nil, ErrProtocol
		}
		size += len(encoded)
		if n > 0 {
			size++
		}
		if size > MaxRevocationBytes {
			return nil, ErrProtocol
		}
	}
	result, err := json.Marshal(r)
	if err != nil || len(result) > MaxRevocationBytes {
		return nil, ErrProtocol
	}
	return result, nil
}

func (r CredentialRevocationsResponse) Validate() error {
	if len(r.Epoch) != 64 {
		return ErrProtocol
	}
	epoch, err := hex.DecodeString(r.Epoch)
	if len(r.ServiceID) > 64 || !idPattern.MatchString(r.ServiceID) || r.Scope != "credential" || err != nil || len(epoch) != 32 || r.Epoch != strings.ToLower(r.Epoch) || r.Epoch == strings.Repeat("0", 64) || r.Entries == nil || len(r.Entries) > MaxRevocationEntries || r.ObservedAt == 0 || r.ObservedAt > MaxRevocationTime || r.ValidUntil > MaxRevocationTime {
		return ErrProtocol
	}
	if r.Gap {
		if r.Full || len(r.Entries) != 0 || r.ValidUntil != r.ObservedAt {
			return ErrProtocol
		}
	} else {
		if r.ValidUntil <= r.ObservedAt || r.ValidUntil-r.ObservedAt > 5 {
			return ErrProtocol
		}
		if r.Full {
			if r.BaseCursor != 0 {
				return ErrProtocol
			}
		} else if r.Cursor < r.BaseCursor || r.Cursor == r.BaseCursor && len(r.Entries) != 0 {
			return ErrProtocol
		}
	}
	seen := make(map[[3]string]struct{}, len(r.Entries))
	for _, entry := range r.Entries {
		if entry.Validate() != nil {
			return ErrProtocol
		}
		key := [3]string{entry.Kind, entry.ServiceID, entry.Value}
		if _, ok := seen[key]; ok {
			return ErrProtocol
		}
		seen[key] = struct{}{}
	}
	return nil
}

// Validate checks target syntax only. It grants no right to revoke a credential.
func (e CredentialRevocationEntry) Validate() error {
	if len(e.ServiceID) > 64 || !idPattern.MatchString(e.ServiceID) {
		return ErrProtocol
	}
	switch e.Kind {
	case "service":
		if e.Value != "" {
			return ErrProtocol
		}
	case "spki_sha256":
		if len(e.Value) != 64 || e.Value != strings.ToLower(e.Value) {
			return ErrProtocol
		}
		if _, err := hex.DecodeString(e.Value); err != nil {
			return ErrProtocol
		}
	case "certificate_serial":
		if len(e.Value) == 0 || len(e.Value) > 256 || e.Value[0] == '0' {
			return ErrProtocol
		}
		for _, c := range e.Value {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return ErrProtocol
			}
		}
	case "grant_id":
		if len(e.Value) < 22 || len(e.Value) > 128 {
			return ErrProtocol
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(e.Value)
		if err != nil || len(raw) < 16 || base64.RawURLEncoding.EncodeToString(raw) != e.Value {
			return ErrProtocol
		}
	case "hmac_key_id":
		if len(e.Value) > 128 || !idPattern.MatchString(e.Value) {
			return ErrProtocol
		}
	default:
		return ErrProtocol
	}
	return nil
}
