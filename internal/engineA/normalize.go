package enginea

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// ExtractResultPayload removes HTTP/SSE transport framing and JSON-RPC
// envelope wrapping from a response body, returning the canonical JSON of the
// response's "result" or "error" field.
//
// For text/event-stream bodies it parses SSE frames (joining the data: lines of
// each frame), then decodes the JSON-RPC response object(s) carried by those
// frames. The pinned go-current target emits one "event: message" frame with a
// single JSON-RPC object in its data line; several frames, or a JSON-RPC batch
// array in a frame, produce a canonically ordered JSON array of payloads.
// For application/json bodies the body is decoded directly as a JSON-RPC
// response object or batch array.
//
// Keys are sorted recursively, numeric literals are preserved, a false isError
// default is omitted from a tool result, and JSON embedded in text content is
// canonicalized. An error is returned for empty, malformed, or unexpected
// response shapes so the caller can flag the observation as unextractable.
func ExtractResultPayload(rawBody []byte, contentType string) ([]byte, error) {
	payloads := [][]byte{rawBody}
	if isSSEContentType(contentType) {
		payloads = sseData(rawBody)
		if len(payloads) == 0 {
			return nil, errors.New("enginea: SSE response contains no data frames")
		}
	}

	extracted := make([]string, 0, len(payloads))
	for _, payload := range payloads {
		value, ok := decodeJSONValue(payload)
		if !ok {
			return nil, fmt.Errorf("enginea: invalid JSON in response payload: %q", truncated(string(payload)))
		}

		switch v := value.(type) {
		case map[string]any:
			canonical, err := extractEnvelopePayload(v)
			if err != nil {
				return nil, err
			}
			extracted = append(extracted, canonical)

		case []any:
			if len(v) == 0 {
				return nil, errors.New("enginea: empty JSON-RPC batch response")
			}
			batch := make([]string, 0, len(v))
			for _, item := range v {
				envelope, ok := item.(map[string]any)
				if !ok {
					return nil, errors.New("enginea: JSON-RPC batch element is not an object")
				}
				canonical, err := extractEnvelopePayload(envelope)
				if err != nil {
					return nil, err
				}
				batch = append(batch, canonical)
			}
			sort.Strings(batch) // batch response order is not significant
			extracted = append(extracted, "["+strings.Join(batch, ",")+"]")

		default:
			return nil, fmt.Errorf("enginea: unexpected JSON-RPC response shape: %T", value)
		}
	}

	if len(extracted) == 1 {
		return []byte(extracted[0]), nil
	}
	sort.Strings(extracted) // multiple SSE frames are also order-independent
	return []byte("[" + strings.Join(extracted, ",") + "]"), nil
}

// StripVolatileFields removes server-identifying fields from an extracted
// result/error payload before cross-target comparison. The stripped field names
// are exactly:
//
//   - "_meta": any object member with this name, at any depth, is removed whole.
//     The two reference targets attach implementation-specific metadata here
//     (notably _meta.serverInfo), which differs by design and carries no request
//     semantics.
//   - "serverInfo": any object member with this literal name, at any depth, is
//     removed. It identifies the SDK version/host and is volatile across the Go
//     and Python implementations.
//
// Everything else in the payload is kept, including content, structuredContent,
// isError=true, error codes/messages, and numeric literals. JSON embedded in a
// tool's text content is stripped with the same rules. Input that is not valid
// JSON is returned unchanged rather than guessed at.
func StripVolatileFields(payload []byte) []byte {
	value, ok := decodeJSONValue(payload)
	if !ok {
		return payload
	}

	stripped := stripVolatileFields(value, true)
	encoded, err := json.Marshal(stripped)
	if err != nil {
		return payload
	}
	return encoded
}

// isSSEContentType reports whether contentType declares an event stream.
func isSSEContentType(contentType string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "text/event-stream")
}

func extractEnvelopePayload(envelope map[string]any) (string, error) {
	result, hasResult := envelope["result"]
	errField, hasError := envelope["error"]
	switch {
	case hasResult && hasError:
		return "", errors.New("enginea: JSON-RPC response has both result and error")
	case !hasResult && !hasError:
		return "", errors.New("enginea: JSON-RPC response has neither result nor error")
	}

	var payload any
	var isResult bool
	if hasResult {
		payload, isResult = result, true
	} else {
		payload, isResult = errField, false
	}

	encoded, err := json.Marshal(canonicalizePayload(payload, isResult))
	if err != nil {
		return "", fmt.Errorf("enginea: encode extracted payload: %w", err)
	}
	return string(encoded), nil
}

// canonicalizePayload sorts JSON object keys recursively (json.Marshal does
// this for maps) while preserving json.Number literals, and removes SDK-default
// serialization differences from tool results.
func canonicalizePayload(value any, isToolResult bool) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, child := range v {
			out[key] = canonicalizePayload(child, false)
		}
		if isToolResult {
			normalizeToolResult(out)
		}
		return out

	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = canonicalizePayload(child, false)
		}
		return out

	default:
		return value
	}
}

// normalizeToolResult removes SDK-default shape noise from a JSON-RPC result:
// isError=false is the default and is omitted by some SDKs, and text content
// often embeds JSON whose key order or indentation is SDK-specific.
func normalizeToolResult(result map[string]any) {
	if isError, ok := result["isError"].(bool); ok && !isError {
		delete(result, "isError")
	}

	content, ok := result["content"].([]any)
	if !ok {
		return
	}
	for _, item := range content {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if kind, _ := entry["type"].(string); kind != "text" {
			continue
		}
		text, ok := entry["text"].(string)
		if !ok {
			continue
		}
		if canonical, ok := canonicalizeEmbeddedJSON(text); ok {
			entry["text"] = canonical
		}
	}
}

func canonicalizeEmbeddedJSON(text string) (string, bool) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return "", false
	}

	value, ok := decodeJSONValue([]byte(trimmed))
	if !ok {
		return "", false
	}
	encoded, err := json.Marshal(canonicalizePayload(value, false))
	if err != nil {
		return "", false
	}
	return string(encoded), true
}

// stripVolatileFields walks a decoded JSON value and drops the audited volatile
// field names listed on StripVolatileFields.
func stripVolatileFields(value any, inToolResult bool) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, child := range v {
			if key == "_meta" || key == "serverInfo" {
				continue
			}
			out[key] = stripVolatileFields(child, false)
		}
		if inToolResult {
			stripEmbeddedJSON(out)
		}
		return out

	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = stripVolatileFields(child, false)
		}
		return out

	default:
		return value
	}
}

func stripEmbeddedJSON(result map[string]any) {
	content, ok := result["content"].([]any)
	if !ok {
		return
	}
	for _, item := range content {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if kind, _ := entry["type"].(string); kind != "text" {
			continue
		}
		text, ok := entry["text"].(string)
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(text)
		if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
			continue
		}
		value, ok := decodeJSONValue([]byte(trimmed))
		if !ok {
			continue
		}
		encoded, err := json.Marshal(stripVolatileFields(value, false))
		if err != nil {
			continue
		}
		entry["text"] = string(encoded)
	}
}

func sseData(body []byte) [][]byte {
	var payloads [][]byte
	var event []string

	flush := func() {
		if len(event) == 0 {
			return
		}
		data := strings.TrimSpace(strings.Join(event, "\n"))
		event = nil
		if data == "" {
			return
		}
		payloads = append(payloads, []byte(data))
	}

	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue // SSE comment
		}

		field, value, found := strings.Cut(line, ":")
		if !found {
			field, value = line, ""
		}
		if field != "data" {
			continue // event, id, retry, or an unknown field
		}
		event = append(event, strings.TrimPrefix(value, " "))
	}
	flush()

	return payloads
}

// decodeJSONValue parses exactly one JSON value while preserving numeric
// literals so normalization does not round IDs or tool values through float64.
func decodeJSONValue(payload []byte) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()

	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}

	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return value, true
}
