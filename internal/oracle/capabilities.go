package oracle

// SDK names used as the first component of a CapabilityKey.
const (
	SDKGoV180     = "go-sdk-v1.8.0"
	SDKPythonV230 = "python-sdk-v2.3.0"
)

// Behavior keys used as the second component of a CapabilityKey.
const (
	BehaviorDuplicateJSONKeyHandling    = "duplicate-json-key-handling"
	BehaviorStructFieldCaseMatching     = "struct-field-case-matching"
	BehaviorUnknownObjectMemberHandling = "unknown-object-member-handling"
	BehaviorObjectKeyCaseSensitivity    = "object-key-case-sensitivity"
	BehaviorNonStandardNumberConstants  = "non-standard-number-constants"
)

// CapabilityKey identifies a documented behavior of one pinned SDK.
type CapabilityKey struct {
	SDKName     string
	BehaviorKey string
}

// CapabilityMatrix maps a documented (SDK, behavior) pair to a description of
// the behavior. Only documented benign behaviors belong in this matrix; an
// entry means "this divergence is expected and explained by the SDK/runtime
// documentation", not "ignore every difference in this area".
type CapabilityMatrix map[CapabilityKey]string

// DefaultCapabilityMatrix returns the seeded matrix. It returns a fresh map on
// every call so callers cannot mutate shared global state.
//
// Documentation citations:
//
// Go (go-sdk v1.8.0, module go 1.27.0):
//   - Go 1.27 encoding/json.Unmarshal: "Incoming object members are processed
//     in the order observed. If an object includes duplicate keys, later
//     duplicates will replace or be merged into prior values."
//     https://pkg.go.dev/encoding/json#Unmarshal
//   - Go 1.27 encoding/json.Unmarshal also documents exact-match-preferred,
//     case-insensitive struct-field matching and that unknown object keys are
//     ignored by default for structs.
//   - The go-sdk v1.8.0 internal/json.NewDecoder wrapper calls
//     (*segmentio/encoding/json.Decoder).DontMatchCaseInsensitiveStructFields
//     (internal/json/json.go:30-33), so the SDK's actual struct-field matching
//     is case-sensitive. That method is defined in
//     segmentio/encoding@v0.5.4/json/json.go:471-476. This intentionally
//     overrides the stdlib v1 default above.
//   - Go 1.27 encoding/json package docs, "Migrating to v2", confirm that v1
//     permits duplicate names while v2 rejects them.
//     https://pkg.go.dev/encoding/json
//
// Python (python-sdk v2.3.0, Python 3.14.11):
//   - Python 3.14 json docs, "Repeated Names Within an Object": duplicate names
//     are accepted and only the last name-value pair is used by default.
//     https://docs.python.org/3.14/library/json.html#repeated-names-within-an-object
//   - Python 3.14 json docs, json.JSONDecoder conversion table: JSON objects
//     become dicts. Dict keys are exact str values, so object names are
//     case-sensitive and "x" and "X" are distinct keys.
//     https://docs.python.org/3.14/library/json.html#json.JSONDecoder
//   - Python 3.14 json docs, "Infinite and NaN Number Values": NaN, Infinity,
//     and -Infinity are accepted by default.
//     https://docs.python.org/3.14/library/json.html#infinite-and-nan-number-values
func DefaultCapabilityMatrix() CapabilityMatrix {
	return CapabilityMatrix{
		{
			SDKName:     SDKGoV180,
			BehaviorKey: BehaviorDuplicateJSONKeyHandling,
		}: "last-key-wins/merge: Go 1.27 encoding/json v1 permits duplicate names and processes members in order, so later duplicates replace or merge prior values (documented Go behavior, not a bug)",
		{
			SDKName:     SDKGoV180,
			BehaviorKey: BehaviorStructFieldCaseMatching,
		}: "case-sensitive struct-field matching: go-sdk v1.8.0 internal/json.NewDecoder calls segmentio/encoding's DontMatchCaseInsensitiveStructFields, overriding stdlib v1's exact-preferred case-insensitive default (documented SDK behavior, not a bug)",
		{
			SDKName:     SDKGoV180,
			BehaviorKey: BehaviorUnknownObjectMemberHandling,
		}: "unknown object members are ignored by default when decoding into structs (documented Go behavior, not a bug)",
		{
			SDKName:     SDKPythonV230,
			BehaviorKey: BehaviorDuplicateJSONKeyHandling,
		}: "last-key-wins: Python 3.14 json ignores all but the last name-value pair for a repeated object name by default (documented Python behavior, not a bug)",
		{
			SDKName:     SDKPythonV230,
			BehaviorKey: BehaviorObjectKeyCaseSensitivity,
		}: "case-sensitive object keys: json decodes objects to dict, whose keys are exact str values, so 'x' and 'X' are distinct (documented Python behavior, not a bug)",
		{
			SDKName:     SDKPythonV230,
			BehaviorKey: BehaviorNonStandardNumberConstants,
		}: "NaN, Infinity, and -Infinity are accepted by default (documented Python behavior, not a bug)",
	}
}

// IsDocumentedBenign reports whether matrix contains the given SDK/behavior
// pair. A nil matrix is valid and always returns false.
func IsDocumentedBenign(sdkName, behaviorKey string, matrix CapabilityMatrix) bool {
	_, ok := matrix[CapabilityKey{SDKName: sdkName, BehaviorKey: behaviorKey}]
	return ok
}
