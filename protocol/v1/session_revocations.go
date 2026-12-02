package v1

import (
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf8"
)

const MaxSessionRevocationBytes = 8192

// SessionRevocationRequest is one issuer ingestion command, not authentication
// or permission to mutate state. Actor and operation key are NOT body fields.
// Adapters must bind verified mTLS/grant/current issuer+kind scope, provisioned
// epoch, UUIDv7 time window, current CAS, retention and durable atomic commit.
type SessionRevocationRequest struct {
	Epoch            string `json:"epoch"`
	ExpectedRevision U64    `json:"expected_revision"`
	Reason           string `json:"reason"`
	Kind             string `json:"kind"`
	Issuer           string `json:"issuer"`
	Value            string `json:"value"`
	RecipientService string `json:"recipient_service"`
	ExpiresAt        U64    `json:"expires_at"`
}

// SessionRevocationReceipt contains only safe durable operation metadata.
// Revision is the original operation revision, not a current snapshot cursor.
type SessionRevocationReceipt struct {
	OperationID string `json:"operation_id"`
	Epoch       string `json:"epoch"`
	Revision    U64    `json:"revision"`
}

// SessionRevocationError never carries supplied claims, scope or store errors.
// The HTTP adapter must additionally enforce the normative code/status mapping.
type SessionRevocationError struct {
	Code string `json:"code"`
}

func sessionEpoch(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s || s == strings.Repeat("0", 64) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (r SessionRevocationRequest) Validate() error {
	if !sessionEpoch(r.Epoch) || r.ExpectedRevision == 0 || !revocationText(r.Reason, 512) || !revocationText(r.Issuer, 2048) || !revocationText(r.Value, 256) || r.ExpiresAt == 0 || r.ExpiresAt > MaxRevocationTime {
		return ErrProtocol
	}
	switch r.Kind {
	case "sid", "issuer_key":
		if r.RecipientService != "" {
			return ErrProtocol
		}
	case "jti":
		if len(r.RecipientService) > 64 || !idPattern.MatchString(r.RecipientService) {
			return ErrProtocol
		}
	default:
		return ErrProtocol
	}
	return nil
}

// ValidateSessionRevocationKey checks canonical UUIDv7 syntax only. The caller
// MUST enforce timestamp<=now+30s and age<=30days before deduplication on every
// attempt, including authenticated retries. This helper grants no authority.
func ValidateSessionRevocationKey(key string) error {
	if len(key) != 36 || key[14] != '7' || !strings.ContainsRune("89ab", rune(key[19])) {
		return ErrProtocol
	}
	for i, c := range key {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return ErrProtocol
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ErrProtocol
		}
	}
	return nil
}
func (r SessionRevocationReceipt) Validate() error {
	if ValidateSessionRevocationKey(r.OperationID) != nil || !sessionEpoch(r.Epoch) || r.Revision == 0 {
		return ErrProtocol
	}
	return nil
}
func (r SessionRevocationError) Validate() error {
	switch r.Code {
	case "invalid_request", "unauthenticated", "forbidden", "epoch_mismatch", "revision_conflict", "operation_conflict", "operation_expired", "unavailable", "rate_limited", "method_not_allowed", "unsupported_media_type", "body_too_large":
		return nil
	default:
		return ErrProtocol
	}
}

func decodeSessionDocument(data []byte, required []string, result any) error {
	if len(data) > MaxSessionRevocationBytes || ValidateControlJSON(data) != nil {
		return ErrProtocol
	}
	if _, err := controlObject(data, required, nil, ""); err != nil {
		return ErrProtocol
	}
	if json.Unmarshal(data, result) != nil {
		return ErrProtocol
	}
	return nil
}
func DecodeSessionRevocationRequest(data []byte) (SessionRevocationRequest, error) {
	var r SessionRevocationRequest
	if decodeSessionDocument(data, []string{"epoch", "expected_revision", "reason", "kind", "issuer", "value", "recipient_service", "expires_at"}, &r) != nil || r.Validate() != nil {
		return SessionRevocationRequest{}, ErrProtocol
	}
	return r, nil
}
func DecodeSessionRevocationReceipt(data []byte) (SessionRevocationReceipt, error) {
	var r SessionRevocationReceipt
	if decodeSessionDocument(data, []string{"operation_id", "epoch", "revision"}, &r) != nil || r.Validate() != nil {
		return SessionRevocationReceipt{}, ErrProtocol
	}
	return r, nil
}
func DecodeSessionRevocationError(data []byte) (SessionRevocationError, error) {
	var r SessionRevocationError
	if decodeSessionDocument(data, []string{"code"}, &r) != nil || r.Validate() != nil {
		return SessionRevocationError{}, ErrProtocol
	}
	return r, nil
}

// Count exact encoding/json string expansion without allocating a full document.
// All values have already passed bounded UTF-8/control/type validation.
func sessionDocumentSize(fields [][2]string) bool {
	size := 2
	for i, pair := range fields {
		if i > 0 {
			size++
		}
		size += len(pair[0]) + 3 // quoted fixed key and colon
		size += 2                // value quotes
		for _, c := range pair[1] {
			switch c {
			case '"', '\\':
				size += 2
			case '<', '>', '&', '\u2028', '\u2029':
				size += 6
			default:
				size += utf8.RuneLen(c)
			}
			if size > MaxSessionRevocationBytes {
				return false
			}
		}
	}
	return size <= MaxSessionRevocationBytes
}
func encodeSessionDocument(value any, fields [][2]string) ([]byte, error) {
	if !sessionDocumentSize(fields) {
		return nil, ErrProtocol
	}
	data, err := json.Marshal(value)
	if err != nil || len(data) > MaxSessionRevocationBytes {
		return nil, ErrProtocol
	}
	return data, nil
}
func EncodeSessionRevocationRequest(r SessionRevocationRequest) ([]byte, error) {
	if r.Validate() != nil {
		return nil, ErrProtocol
	}
	return encodeSessionDocument(r, [][2]string{{"epoch", r.Epoch}, {"expected_revision", strconv.FormatUint(uint64(r.ExpectedRevision), 10)}, {"reason", r.Reason}, {"kind", r.Kind}, {"issuer", r.Issuer}, {"value", r.Value}, {"recipient_service", r.RecipientService}, {"expires_at", strconv.FormatUint(uint64(r.ExpiresAt), 10)}})
}
func EncodeSessionRevocationReceipt(r SessionRevocationReceipt) ([]byte, error) {
	if r.Validate() != nil {
		return nil, ErrProtocol
	}
	return encodeSessionDocument(r, [][2]string{{"operation_id", r.OperationID}, {"epoch", r.Epoch}, {"revision", strconv.FormatUint(uint64(r.Revision), 10)}})
}
func EncodeSessionRevocationError(r SessionRevocationError) ([]byte, error) {
	if r.Validate() != nil {
		return nil, ErrProtocol
	}
	return encodeSessionDocument(r, [][2]string{{"code", r.Code}})
}
