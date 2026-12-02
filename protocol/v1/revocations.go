package v1

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxRevocationBytes   = 65536
	MaxRevocationEntries = 4096
	// MaxRevocationTime is the last whole Unix second representable by SQLite's
	// signed nanosecond timestamps. No float or platform-sized integer is used.
	MaxRevocationTime U64 = 9223372036
)

// UserRevocationsResponse is a filtered HTTPS document, not a tunnel message.
// A codec proves neither authentication, completeness nor freshness at local time.
// Consumers must independently bind service, provisioned epoch and exact cursor.
type UserRevocationsResponse struct {
	ServiceID  string                `json:"service_id"`
	Scope      string                `json:"scope"`
	Epoch      string                `json:"epoch"`
	Full       bool                  `json:"full"`
	Gap        bool                  `json:"gap"`
	BaseCursor U64                   `json:"base_cursor"`
	Cursor     U64                   `json:"cursor"`
	ObservedAt U64                   `json:"observed_at"`
	ValidUntil U64                   `json:"valid_until"`
	Entries    []UserRevocationEntry `json:"entries"`
}

type UserRevocationEntry struct {
	Kind      string `json:"kind"`
	Issuer    string `json:"issuer"`
	Value     string `json:"value"`
	ExpiresAt U64    `json:"expires_at"`
}

func DecodeUserRevocationsResponse(data []byte) (UserRevocationsResponse, error) {
	var r UserRevocationsResponse
	if len(data) > MaxRevocationBytes || ValidateControlJSON(data) != nil {
		return r, ErrProtocol
	}
	fields, err := controlObject(data, []string{"service_id", "scope", "epoch", "full", "gap", "base_cursor", "cursor", "observed_at", "valid_until", "entries"}, nil, "")
	if err != nil {
		return r, ErrProtocol
	}
	var entries []json.RawMessage
	if json.Unmarshal(fields["entries"], &entries) != nil || entries == nil || len(entries) > MaxRevocationEntries {
		return r, ErrProtocol
	}
	for _, e := range entries {
		if _, err := controlObject(e, []string{"kind", "issuer", "value", "expires_at"}, nil, ""); err != nil {
			return r, ErrProtocol
		}
	}
	if json.Unmarshal(data, &r) != nil || r.Validate() != nil {
		return UserRevocationsResponse{}, ErrProtocol
	}
	return r, nil
}

// EncodeUserRevocationsResponse enforces the same semantic and byte bounds.
func EncodeUserRevocationsResponse(r UserRevocationsResponse) ([]byte, error) {
	if r.Validate() != nil {
		return nil, ErrProtocol
	}
	// Preflight serialized size using individually bounded entries before
	// allocating the complete body. Escapes can expand UTF-8/HTML input.
	header := r
	header.Entries = []UserRevocationEntry{}
	head, err := json.Marshal(header)
	if err != nil {
		return nil, ErrProtocol
	}
	size := len(head)
	for i, entry := range r.Entries {
		encoded, err := json.Marshal(entry)
		if err != nil {
			return nil, ErrProtocol
		}
		size += len(encoded)
		if i > 0 {
			size++
		}
		if size > MaxRevocationBytes {
			return nil, ErrProtocol
		}
	}
	b, err := json.Marshal(r)
	if err != nil || len(b) > MaxRevocationBytes {
		return nil, ErrProtocol
	}
	return b, nil
}

func (r UserRevocationsResponse) Validate() error {
	if len(r.Epoch) != 64 {
		return ErrProtocol
	}
	epoch, err := hex.DecodeString(r.Epoch)
	if len(r.ServiceID) > 64 || !idPattern.MatchString(r.ServiceID) || r.Scope != "user" || err != nil || len(epoch) != 32 || r.Epoch != strings.ToLower(r.Epoch) || r.Epoch == strings.Repeat("0", 64) || r.Entries == nil || len(r.Entries) > MaxRevocationEntries || r.ObservedAt == 0 || r.ObservedAt > MaxRevocationTime || r.ValidUntil > MaxRevocationTime {
		return ErrProtocol
	}
	if r.Gap {
		// Gap never carries a partial snapshot or a usable lease.
		if r.Full || len(r.Entries) != 0 || r.ValidUntil != r.ObservedAt {
			return ErrProtocol
		}
	} else {
		if r.ValidUntil <= r.ObservedAt || r.ValidUntil-r.ObservedAt > 30 {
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
	for _, e := range r.Entries {
		if e.Kind != "sid" && e.Kind != "jti" && e.Kind != "issuer_key" || !revocationText(e.Issuer, 2048) || !revocationText(e.Value, 256) || e.ExpiresAt <= r.ObservedAt || e.ExpiresAt > MaxRevocationTime {
			return ErrProtocol
		}
		key := [3]string{e.Kind, e.Issuer, e.Value}
		if _, ok := seen[key]; ok {
			return ErrProtocol
		}
		seen[key] = struct{}{}
	}
	return nil
}

func revocationText(s string, max int) bool {
	if len(s) == 0 || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}
