// Package hcloud is a small client for the DNS part of the Hetzner Cloud API
// (https://api.hetzner.cloud/v1, paths /zones and /zones/{id_or_name}/rrsets).
//
// Shapes follow the official OpenAPI document (tags "Zones", "Zone RRSets",
// "Zone Actions", "Zone RRSet Actions").
package hcloud

import "encoding/json"

// Zone is a DNS zone. Spec: components of GET /zones/{id_or_name} -> "zone".
type Zone struct {
	ID                       int64                    `json:"id" yaml:"id"`
	Name                     string                   `json:"name" yaml:"name"`
	Mode                     string                   `json:"mode" yaml:"mode"`
	Created                  string                   `json:"created" yaml:"created"`
	TTL                      int                      `json:"ttl" yaml:"ttl"`
	Status                   string                   `json:"status" yaml:"status"`
	RecordCount              int                      `json:"record_count" yaml:"record_count"`
	Registrar                string                   `json:"registrar,omitempty" yaml:"registrar,omitempty"`
	Labels                   map[string]string        `json:"labels" yaml:"labels"`
	Protection               ZoneProtection           `json:"protection" yaml:"protection"`
	AuthoritativeNameservers AuthoritativeNameservers `json:"authoritative_nameservers" yaml:"authoritative_nameservers"`
	PrimaryNameservers       []PrimaryNameserver      `json:"primary_nameservers,omitempty" yaml:"primary_nameservers,omitempty"`
}

// ZoneProtection is the zone protection configuration.
type ZoneProtection struct {
	Delete bool `json:"delete" yaml:"delete"`
}

// AuthoritativeNameservers holds the Hetzner NS assigned to a zone and the NS
// the parent zone currently delegates to.
//
// Spec: "delegated: Authoritative nameservers currently delegated to by the
// parent DNS zone. If these don't match the assigned authoritative
// nameservers, the DNS zone is currently not being served by Hetzner."
type AuthoritativeNameservers struct {
	Assigned            []string `json:"assigned" yaml:"assigned"`
	Delegated           []string `json:"delegated" yaml:"delegated"`
	DelegationLastCheck *string  `json:"delegation_last_check" yaml:"delegation_last_check"`
	DelegationStatus    string   `json:"delegation_status,omitempty" yaml:"delegation_status,omitempty"`
}

// PrimaryNameserver is only set for zones in secondary mode.
type PrimaryNameserver struct {
	Address       string `json:"address" yaml:"address"`
	Port          int    `json:"port,omitempty" yaml:"port,omitempty"`
	TSIGKey       string `json:"tsig_key,omitempty" yaml:"tsig_key,omitempty"`
	TSIGAlgorithm string `json:"tsig_algorithm,omitempty" yaml:"tsig_algorithm,omitempty"`
}

// RRSet is a resource record set identified by name and type.
//
// Spec (RRSet.name): "The name must be in lower case, and must not end with a
// dot or the Zone name. [...] For the Zone apex, use `@`."
// Spec (RRSet.ttl): "If not set, the Zone's Default TTL is used." -> null.
type RRSet struct {
	ID         string            `json:"id" yaml:"id"`
	Name       string            `json:"name" yaml:"name"`
	Type       string            `json:"type" yaml:"type"`
	TTL        *int              `json:"ttl" yaml:"ttl"`
	Labels     map[string]string `json:"labels" yaml:"labels"`
	Protection RRSetProtection   `json:"protection" yaml:"protection"`
	Records    []Record          `json:"records" yaml:"records"`
	Zone       int64             `json:"zone" yaml:"zone"`
}

// RRSetProtection is the RRSet protection configuration.
type RRSetProtection struct {
	Change bool `json:"change" yaml:"change"`
}

// Record is one RR of an RRSet.
//
// Spec: "The `value` is used to identify the record in an RRSet."
// Values use zone file presentation format, e.g. the spec's own example
// `(name: @, type: MX, value: 10 smtp.example.com.)` (absolute target with a
// trailing dot). TXT values are one or more quoted character-strings of at
// most 255 octets each (see FormatTXT in package zonefile).
type Record struct {
	Value   string `json:"value" yaml:"value"`
	Comment string `json:"comment,omitempty" yaml:"comment,omitempty"`
}

// Action is an asynchronous task. Spec: "An action should be waited upon,
// until it reaches either the `success` or `error` state."
type Action struct {
	ID        int64            `json:"id" yaml:"id"`
	Command   string           `json:"command" yaml:"command"`
	Status    string           `json:"status" yaml:"status"`
	Progress  int              `json:"progress" yaml:"progress"`
	Started   string           `json:"started" yaml:"started"`
	Finished  *string          `json:"finished" yaml:"finished"`
	Resources []ActionResource `json:"resources" yaml:"resources"`
	Error     *ActionErrorInfo `json:"error" yaml:"error"`
}

// Action status values (spec enum: running, success, error).
const (
	ActionRunning = "running"
	ActionSuccess = "success"
	ActionError   = "error"
)

// ActionResource is a resource an action relates to.
type ActionResource struct {
	ID   int64  `json:"id" yaml:"id"`
	Type string `json:"type" yaml:"type"`
}

// ActionErrorInfo is the error of a failed action.
type ActionErrorInfo struct {
	Code    string `json:"code" yaml:"code"`
	Message string `json:"message" yaml:"message"`
}

// Pagination is meta.pagination of list responses. previous_page,
// next_page, last_page and total_entries may be null.
type Pagination struct {
	Page         int  `json:"page"`
	PerPage      int  `json:"per_page"`
	PreviousPage *int `json:"previous_page"`
	NextPage     *int `json:"next_page"`
	LastPage     *int `json:"last_page"`
	TotalEntries *int `json:"total_entries"`
}

// Meta is the meta object of list responses.
type Meta struct {
	Pagination *Pagination `json:"pagination"`
}

// errorBody is the error response shape:
// {"error": {"code": "...", "message": "...", "details": {...}|null}}
type errorBody struct {
	Error struct {
		Code    string          `json:"code"`
		Message string          `json:"message"`
		Details json.RawMessage `json:"details"`
	} `json:"error"`
}

// CreateZoneOpts is the body of POST /zones.
//
// Spec (zonefile): "If provided, `rrsets` must be empty."
type CreateZoneOpts struct {
	Name     string            `json:"name"`
	Mode     string            `json:"mode"`
	TTL      *int              `json:"ttl,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
	RRSets   []RRSetCreateOpts `json:"rrsets,omitempty"`
	Zonefile string            `json:"zonefile,omitempty"`
}

// RRSetCreateOpts is the body of POST /zones/{id_or_name}/rrsets and the
// items of CreateZoneOpts.RRSets.
type RRSetCreateOpts struct {
	Name    string            `json:"name"`
	Type    string            `json:"type"`
	TTL     *int              `json:"ttl,omitempty"`
	Records []Record          `json:"records"`
	Labels  map[string]string `json:"labels,omitempty"`
}

// MaxRecordsPerAction is the "maxItems" of records in set_records,
// add_records, remove_records and update_records.
const MaxRecordsPerAction = 50

// SupportedTypes is the RRSet type enum from the spec.
var SupportedTypes = []string{
	"A", "AAAA", "CAA", "CNAME", "DS", "HINFO", "HTTPS", "MX", "NS", "PTR",
	"RP", "SOA", "SRV", "SVCB", "TLSA", "TXT",
}

// IsSupportedType reports whether t is in the spec's RRSet type enum.
func IsSupportedType(t string) bool {
	for _, s := range SupportedTypes {
		if s == t {
			return true
		}
	}
	return false
}

// Ptr returns a pointer to v.
func Ptr[T any](v T) *T { return &v }
