// Package mockapi is an in-memory fake of the DNS part of the Hetzner Cloud
// API, built from the official OpenAPI document. It is only used by tests:
// nothing in hdnsctl talks to the real API in tests.
package mockapi

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/nicolasacchi/hdnsctl/internal/hcloud"
)

// DefaultAssignedNS mirrors the spec's example assigned nameservers.
var DefaultAssignedNS = []string{"hydrogen.ns.hetzner.com.", "oxygen.ns.hetzner.com.", "helium.ns.hetzner.de."}

// Action modes.
const (
	ActionsSucceed = "success" // actions are returned already finished
	ActionsRun     = "running" // running, success after PollsToFinish polls
	ActionsFail    = "error"   // running, error after PollsToFinish polls
	ActionsStuck   = "stuck"   // never finish
)

// Request is one recorded request.
type Request struct {
	Method string
	Path   string
	Query  url.Values
	Body   []byte
	Auth   string
}

type zoneState struct {
	zone   hcloud.Zone
	rrsets map[string]*hcloud.RRSet // key name/TYPE
}

// Server is the fake API. Its base URL for clients is URL + "/v1".
type Server struct {
	*httptest.Server
	Token         string
	ActionMode    string
	PollsToFinish int
	AssignedNS    []string
	// Hook, when set, may handle a request itself (return true).
	Hook func(w http.ResponseWriter, r *http.Request, body []byte) bool

	mu       sync.Mutex
	zones    map[int64]*zoneState
	actions  map[int64]*hcloud.Action
	polls    map[int64]int
	nextZone int64
	nextAct  int64
	requests []Request
}

// New starts a fake API that accepts the given bearer token.
func New(token string) *Server {
	s := &Server{
		Token:         token,
		ActionMode:    ActionsSucceed,
		PollsToFinish: 2,
		AssignedNS:    append([]string(nil), DefaultAssignedNS...),
		zones:         map[int64]*zoneState{},
		actions:       map[int64]*hcloud.Action{},
		polls:         map[int64]int{},
		nextZone:      100,
		nextAct:       1000,
	}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// Endpoint returns the base URL clients should use.
func (s *Server) Endpoint() string { return s.URL + "/v1" }

// Requests returns a copy of every request received.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

// MutatingRequests returns every non-GET request received.
func (s *Server) MutatingRequests() []Request {
	var out []Request
	for _, r := range s.Requests() {
		if r.Method != http.MethodGet {
			out = append(out, r)
		}
	}
	return out
}

// ResetRequests clears the request log.
func (s *Server) ResetRequests() {
	s.mu.Lock()
	s.requests = nil
	s.mu.Unlock()
}

// AddZone creates a primary zone with the default SOA and assigned NS and
// returns its ID.
func (s *Server) AddZone(name string, ttl int) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addZoneLocked(name, ttl).zone.ID
}

// AddRRSet stores an RRSet directly (no action). ttl nil = zone default.
func (s *Server) AddRRSet(zone, name, typ string, ttl *int, values ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	z := s.findZoneLocked(zone)
	if z == nil {
		panic("mockapi: unknown zone " + zone)
	}
	rs := &hcloud.RRSet{ID: name + "/" + typ, Name: name, Type: typ, TTL: ttl, Labels: map[string]string{}, Zone: z.zone.ID}
	for _, v := range values {
		rs.Records = append(rs.Records, hcloud.Record{Value: v})
	}
	z.rrsets[name+"/"+typ] = rs
}

// RRSet returns a copy of a stored RRSet, or nil.
func (s *Server) RRSet(zone, name, typ string) *hcloud.RRSet {
	s.mu.Lock()
	defer s.mu.Unlock()
	z := s.findZoneLocked(zone)
	if z == nil {
		return nil
	}
	rs, ok := z.rrsets[name+"/"+typ]
	if !ok {
		return nil
	}
	c := *rs
	c.Records = append([]hcloud.Record(nil), rs.Records...)
	return &c
}

// RRSets returns copies of all RRSets of a zone sorted by id.
func (s *Server) RRSets(zone string) []hcloud.RRSet {
	s.mu.Lock()
	defer s.mu.Unlock()
	z := s.findZoneLocked(zone)
	if z == nil {
		return nil
	}
	return sortedRRSets(z)
}

// SetRRSetProtection sets change protection directly.
func (s *Server) SetRRSetProtection(zone, name, typ string, change bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if z := s.findZoneLocked(zone); z != nil {
		if rs, ok := z.rrsets[name+"/"+typ]; ok {
			rs.Protection.Change = change
		}
	}
}

func (s *Server) addZoneLocked(name string, ttl int) *zoneState {
	if ttl == 0 {
		ttl = 3600
	}
	s.nextZone++
	z := &zoneState{
		zone: hcloud.Zone{
			ID: s.nextZone, Name: name, Mode: "primary", Created: "2026-01-01T00:00:00Z",
			TTL: ttl, Status: "ok", Registrar: "other", Labels: map[string]string{},
			AuthoritativeNameservers: hcloud.AuthoritativeNameservers{
				Assigned:         append([]string(nil), s.AssignedNS...),
				Delegated:        []string{},
				DelegationStatus: "unknown",
			},
		},
		rrsets: map[string]*hcloud.RRSet{},
	}
	z.rrsets["@/SOA"] = &hcloud.RRSet{ID: "@/SOA", Name: "@", Type: "SOA", Labels: map[string]string{}, Zone: z.zone.ID,
		Records: []hcloud.Record{{Value: s.AssignedNS[0] + " dns.hetzner.com. 2026010100 86400 10800 3600000 3600"}}}
	ns := &hcloud.RRSet{ID: "@/NS", Name: "@", Type: "NS", Labels: map[string]string{}, Zone: z.zone.ID}
	for _, n := range s.AssignedNS {
		ns.Records = append(ns.Records, hcloud.Record{Value: n})
	}
	z.rrsets["@/NS"] = ns
	s.zones[z.zone.ID] = z
	return z
}

func (s *Server) findZoneLocked(idOrName string) *zoneState {
	if id, err := strconv.ParseInt(idOrName, 10, 64); err == nil {
		return s.zones[id]
	}
	for _, z := range s.zones {
		if z.zone.Name == idOrName {
			return z
		}
	}
	return nil
}

func sortedRRSets(z *zoneState) []hcloud.RRSet {
	keys := make([]string, 0, len(z.rrsets))
	for k := range z.rrsets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]hcloud.RRSet, 0, len(keys))
	for _, k := range keys {
		c := *z.rrsets[k]
		c.Records = append([]hcloud.Record(nil), z.rrsets[k].Records...)
		out = append(out, c)
	}
	return out
}

// ---- HTTP handling ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// WriteError writes the spec error shape.
func WriteError(w http.ResponseWriter, status int, code, msg string, details any) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": code, "message": msg, "details": details}})
}

func invalidInput(w http.ResponseWriter, field, msg string) {
	WriteError(w, http.StatusUnprocessableEntity, "invalid_input",
		fmt.Sprintf("invalid input in field '%s': %s", field, msg),
		map[string]any{"fields": []map[string]any{{"name": field, "messages": []string{msg}}}})
}

// TTL bounds of every ttl field in the spec ("minimum": 60,
// "maximum": 2147483647).
const (
	minTTL = 60
	maxTTL = 2147483647
)

func badTTL(ttl *int) bool { return ttl != nil && (*ttl < minTTL || *ttl > maxTTL) }

func ttlInvalid(w http.ResponseWriter, field string) {
	invalidInput(w, field, fmt.Sprintf("must be in between %ds and %ds", minTTL, maxTTL))
}

func notFound(w http.ResponseWriter, what string) {
	WriteError(w, http.StatusNotFound, "not_found", what+" not found", nil)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.requests = append(s.requests, Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), Body: body, Auth: r.Header.Get("Authorization")})
	hook := s.Hook
	s.mu.Unlock()

	if hook != nil && hook(w, r, body) {
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+s.Token {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "unable to authenticate", nil)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || parts[0] != "zones" {
		notFound(w, "endpoint")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		s.listZones(w, r)
	case len(parts) == 1 && r.Method == http.MethodPost:
		s.createZone(w, body)
	case len(parts) == 3 && parts[1] == "actions" && r.Method == http.MethodGet:
		s.getAction(w, parts[2])
	case len(parts) >= 2:
		z := s.findZoneLocked(parts[1])
		if z == nil {
			notFound(w, "zone")
			return
		}
		s.zoneRoutes(w, r, z, parts[2:], body)
	default:
		notFound(w, "endpoint")
	}
}

func (s *Server) zoneRoutes(w http.ResponseWriter, r *http.Request, z *zoneState, rest []string, body []byte) {
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"zone": z.zone})
	case len(rest) == 0 && r.Method == http.MethodDelete:
		if z.zone.Protection.Delete {
			WriteError(w, http.StatusLocked, "protected", "zone is delete protected", nil)
			return
		}
		delete(s.zones, z.zone.ID)
		writeJSON(w, http.StatusCreated, map[string]any{"action": s.newAction("delete_zone", z.zone.ID)})
	case len(rest) == 1 && rest[0] == "zonefile" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"zonefile": exportZone(z)})
	case len(rest) == 2 && rest[0] == "actions" && r.Method == http.MethodPost:
		s.zoneAction(w, z, rest[1], body)
	case len(rest) == 1 && rest[0] == "rrsets" && r.Method == http.MethodGet:
		s.listRRSets(w, r, z)
	case len(rest) == 1 && rest[0] == "rrsets" && r.Method == http.MethodPost:
		s.createRRSet(w, z, body)
	case len(rest) == 3 && rest[0] == "rrsets":
		s.rrsetRoute(w, r, z, rest[1], rest[2])
	case len(rest) == 5 && rest[0] == "rrsets" && rest[3] == "actions" && r.Method == http.MethodPost:
		s.rrsetAction(w, z, rest[1], rest[2], rest[4], body)
	default:
		notFound(w, "endpoint")
	}
}

func pageParams(r *http.Request) (int, int) {
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 {
		page = 1 // spec: "For invalid values, page 1 is fetched."
	}
	per, err := strconv.Atoi(r.URL.Query().Get("per_page"))
	if err != nil || per < 1 || per > hcloud.MaxPerPage {
		per = 25 // spec: "For invalid values, the default is used."
	}
	return page, per
}

func paginate[T any](items []T, page, per int) ([]T, map[string]any) {
	total := len(items)
	last := (total + per - 1) / per
	if last == 0 {
		last = 1
	}
	start := (page - 1) * per
	end := start + per
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}
	var prev, next any
	if page > 1 {
		prev = page - 1
	}
	if page < last {
		next = page + 1
	}
	meta := map[string]any{"pagination": map[string]any{
		"page": page, "per_page": per, "previous_page": prev, "next_page": next,
		"last_page": last, "total_entries": total,
	}}
	return items[start:end], meta
}

func (s *Server) listZones(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	ids := make([]int64, 0, len(s.zones))
	for id := range s.zones {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var zones []hcloud.Zone
	for _, id := range ids {
		if name != "" && s.zones[id].zone.Name != name {
			continue
		}
		zones = append(zones, s.zones[id].zone)
	}
	if zones == nil {
		zones = []hcloud.Zone{}
	}
	page, per := pageParams(r)
	items, meta := paginate(zones, page, per)
	writeJSON(w, http.StatusOK, map[string]any{"zones": items, "meta": meta})
}

func validZoneName(n string) bool {
	return n != "" && n == strings.ToLower(n) && !strings.HasSuffix(n, ".") && strings.Contains(n, ".")
}

func (s *Server) createZone(w http.ResponseWriter, body []byte) {
	var req hcloud.CreateZoneOpts
	if err := json.Unmarshal(body, &req); err != nil {
		WriteError(w, http.StatusBadRequest, "json_error", "invalid JSON", nil)
		return
	}
	if !validZoneName(req.Name) {
		invalidInput(w, "name", "is invalid")
		return
	}
	if req.Mode != "primary" && req.Mode != "secondary" {
		invalidInput(w, "mode", "is invalid")
		return
	}
	if req.Zonefile != "" && len(req.RRSets) > 0 {
		invalidInput(w, "rrsets", "must be empty when zonefile is provided")
		return
	}
	if s.findZoneLocked(req.Name) != nil {
		WriteError(w, http.StatusConflict, "uniqueness_error", "zone already exists", map[string]any{"fields": []map[string]any{{"name": "name"}}})
		return
	}
	if badTTL(req.TTL) {
		ttlInvalid(w, "ttl")
		return
	}
	for _, o := range req.RRSets {
		if badTTL(o.TTL) {
			ttlInvalid(w, "rrsets.ttl")
			return
		}
	}
	ttl := 3600
	if req.TTL != nil {
		ttl = *req.TTL
	}
	z := s.addZoneLocked(req.Name, ttl)
	for _, o := range req.RRSets {
		if msg, field := validateRRSet(z, o.Name, o.Type, o.Records); msg != "" {
			delete(s.zones, z.zone.ID)
			invalidInput(w, field, msg)
			return
		}
		z.rrsets[o.Name+"/"+o.Type] = &hcloud.RRSet{ID: o.Name + "/" + o.Type, Name: o.Name, Type: o.Type, TTL: o.TTL, Labels: map[string]string{}, Records: o.Records, Zone: z.zone.ID}
	}
	if req.Zonefile != "" {
		if field, msg := s.importLocked(z, req.Zonefile); msg != "" {
			delete(s.zones, z.zone.ID)
			invalidInput(w, field, msg)
			return
		}
	}
	z.zone.RecordCount = countRecords(z)
	writeJSON(w, http.StatusCreated, map[string]any{"zone": z.zone, "action": s.newAction("create_zone", z.zone.ID)})
}

func countRecords(z *zoneState) int {
	n := 0
	for _, rs := range z.rrsets {
		n += len(rs.Records)
	}
	return n
}

func validateRRSet(z *zoneState, name, typ string, records []hcloud.Record) (msg, field string) {
	if name == "" || name != strings.ToLower(name) || strings.HasSuffix(name, ".") ||
		name == z.zone.Name || strings.HasSuffix(name, "."+z.zone.Name) {
		return "is invalid", "name"
	}
	if !hcloud.IsSupportedType(typ) {
		return "is invalid", "type"
	}
	if len(records) == 0 {
		return "must not be empty", "records"
	}
	seen := map[string]bool{}
	for _, rec := range records {
		if rec.Value == "" {
			return "value must not be empty", "records"
		}
		if seen[rec.Value] {
			return "must only contain distinct record values", "records"
		}
		seen[rec.Value] = true
	}
	return "", ""
}

func (s *Server) zoneAction(w http.ResponseWriter, z *zoneState, action string, body []byte) {
	switch action {
	case "change_protection":
		var req map[string]json.RawMessage
		if json.Unmarshal(body, &req) != nil {
			WriteError(w, http.StatusBadRequest, "json_error", "invalid JSON", nil)
			return
		}
		if raw, ok := req["delete"]; ok {
			json.Unmarshal(raw, &z.zone.Protection.Delete)
		}
		writeJSON(w, http.StatusCreated, map[string]any{"action": s.newAction("change_protection", z.zone.ID)})
	case "change_ttl":
		var req struct {
			TTL *int `json:"ttl"`
		}
		if json.Unmarshal(body, &req) != nil || req.TTL == nil {
			invalidInput(w, "ttl", "is required")
			return
		}
		if badTTL(req.TTL) {
			ttlInvalid(w, "ttl")
			return
		}
		z.zone.TTL = *req.TTL
		writeJSON(w, http.StatusCreated, map[string]any{"action": s.newAction("change_ttl", z.zone.ID)})
	case "import_zonefile":
		var req struct {
			Zonefile string `json:"zonefile"`
		}
		if json.Unmarshal(body, &req) != nil || req.Zonefile == "" {
			invalidInput(w, "zonefile", "is required")
			return
		}
		for _, rs := range z.rrsets {
			if rs.Protection.Change {
				WriteError(w, http.StatusLocked, "protected", "rrset is change protected", nil)
				return
			}
		}
		if field, msg := s.importLocked(z, req.Zonefile); msg != "" {
			invalidInput(w, field, msg)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"action": s.newAction("import_zonefile", z.zone.ID)})
	default:
		notFound(w, "action")
	}
}

// importLocked applies the spec's "Zone file import" rules and replaces all
// RRSets.
func (s *Server) importLocked(z *zoneState, content string) (field, msg string) {
	origin := z.zone.Name + "."
	zoneTTL := z.zone.TTL
	// Spec: "A `$TTL` directive may be present, it is used as new default
	// Zone Time To Live (TTL)".
	if m := ttlDirective.FindStringSubmatch(content); m != nil {
		v, err := strconv.Atoi(m[1])
		if err != nil || badTTL(&v) {
			return "zonefile", "$TTL must be in between 60s and 2147483647s"
		}
		zoneTTL = v
	}
	zp := dns.NewZoneParser(strings.NewReader(content), origin, "")
	zp.SetDefaultTTL(uint32(zoneTTL))
	next := map[string]*hcloud.RRSet{}
	hasSOA := false
	ns := map[string]bool{}
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		h := rr.Header()
		if h.Class != dns.ClassINET {
			return "zonefile", "only IN class records are allowed"
		}
		owner := strings.ToLower(h.Name)
		if !dns.IsSubDomain(origin, owner) {
			return "zonefile", "record outside of zone: " + owner
		}
		name := "@"
		if owner != origin {
			name = strings.TrimSuffix(owner, "."+origin)
		}
		typ := dns.TypeToString[h.Rrtype]
		value := strings.TrimPrefix(rr.String(), h.String())
		if typ == "SOA" && name == "@" {
			hasSOA = true
		}
		if typ == "NS" && name == "@" {
			ns[strings.ToLower(rr.(*dns.NS).Ns)] = true
		}
		key := name + "/" + typ
		rs := next[key]
		if rs == nil {
			ttl := int(h.Ttl)
			rs = &hcloud.RRSet{ID: key, Name: name, Type: typ, TTL: &ttl, Labels: map[string]string{}, Zone: z.zone.ID}
			next[key] = rs
		}
		rs.Records = append(rs.Records, hcloud.Record{Value: value})
	}
	if err := zp.Err(); err != nil {
		return "zonefile", err.Error()
	}
	if !hasSOA {
		return "zonefile", "a SOA record must be present"
	}
	for _, a := range z.zone.AuthoritativeNameservers.Assigned {
		if !ns[strings.ToLower(a)] {
			return "zonefile", "assigned nameserver " + a + " must be present as NS record"
		}
	}
	z.rrsets = next
	z.zone.TTL = zoneTTL
	z.zone.RecordCount = countRecords(z)
	return "", ""
}

var ttlDirective = regexp.MustCompile(`(?m)^\$TTL[ \t]+([0-9]+)[ \t]*(;.*)?$`)

func exportZone(z *zoneState) string {
	var b strings.Builder
	fmt.Fprintf(&b, "$ORIGIN\t%s.\n$TTL\t%d\n\n", z.zone.Name, z.zone.TTL)
	for _, rs := range sortedRRSets(z) {
		for _, rec := range rs.Records {
			if rs.TTL != nil {
				fmt.Fprintf(&b, "%s\tIN\t%d\t%s\t%s\n", rs.Name, *rs.TTL, rs.Type, rec.Value)
			} else {
				fmt.Fprintf(&b, "%s\tIN\t%s\t%s\n", rs.Name, rs.Type, rec.Value)
			}
		}
	}
	return b.String()
}

func (s *Server) listRRSets(w http.ResponseWriter, r *http.Request, z *zoneState) {
	name := r.URL.Query().Get("name")
	types := r.URL.Query()["type"]
	var out []hcloud.RRSet
	for _, rs := range sortedRRSets(z) {
		if name != "" && rs.Name != name {
			continue
		}
		if len(types) > 0 {
			match := false
			for _, t := range types {
				if t == rs.Type {
					match = true
				}
			}
			if !match {
				continue
			}
		}
		out = append(out, rs)
	}
	if out == nil {
		out = []hcloud.RRSet{}
	}
	page, per := pageParams(r)
	items, meta := paginate(out, page, per)
	writeJSON(w, http.StatusOK, map[string]any{"rrsets": items, "meta": meta})
}

func (s *Server) createRRSet(w http.ResponseWriter, z *zoneState, body []byte) {
	var req hcloud.RRSetCreateOpts
	if err := json.Unmarshal(body, &req); err != nil {
		WriteError(w, http.StatusBadRequest, "json_error", "invalid JSON", nil)
		return
	}
	if msg, field := validateRRSet(z, req.Name, req.Type, req.Records); msg != "" {
		invalidInput(w, field, msg)
		return
	}
	if badTTL(req.TTL) {
		ttlInvalid(w, "ttl")
		return
	}
	key := req.Name + "/" + req.Type
	if _, ok := z.rrsets[key]; ok {
		WriteError(w, http.StatusConflict, "uniqueness_error", "rrset already exists", nil)
		return
	}
	rs := &hcloud.RRSet{ID: key, Name: req.Name, Type: req.Type, TTL: req.TTL, Labels: map[string]string{}, Records: req.Records, Zone: z.zone.ID}
	z.rrsets[key] = rs
	z.zone.RecordCount = countRecords(z)
	writeJSON(w, http.StatusCreated, map[string]any{"rrset": rs, "action": s.newAction("create_rrset", z.zone.ID)})
}

func (s *Server) rrsetRoute(w http.ResponseWriter, r *http.Request, z *zoneState, name, typ string) {
	key := name + "/" + typ
	rs, ok := z.rrsets[key]
	if !ok {
		notFound(w, "rrset")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"rrset": rs})
	case http.MethodDelete:
		if rs.Protection.Change {
			WriteError(w, http.StatusLocked, "protected", "rrset is change protected", nil)
			return
		}
		delete(z.rrsets, key)
		z.zone.RecordCount = countRecords(z)
		writeJSON(w, http.StatusCreated, map[string]any{"action": s.newAction("delete_rrset", z.zone.ID)})
	default:
		WriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed", nil)
	}
}

func (s *Server) rrsetAction(w http.ResponseWriter, z *zoneState, name, typ, action string, body []byte) {
	key := name + "/" + typ
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		WriteError(w, http.StatusBadRequest, "json_error", "invalid JSON", nil)
		return
	}
	var records []hcloud.Record
	if r, ok := raw["records"]; ok {
		json.Unmarshal(r, &records)
	}
	rs, exists := z.rrsets[key]
	if action != "add_records" && !exists {
		notFound(w, "rrset")
		return
	}
	if exists && rs.Protection.Change && action != "change_protection" {
		WriteError(w, http.StatusLocked, "protected", "rrset is change protected", nil)
		return
	}
	switch action {
	case "set_records", "add_records", "remove_records", "update_records":
		// Spec: records {"minItems": 1, "maxItems": 50}.
		if len(records) > hcloud.MaxRecordsPerAction {
			invalidInput(w, "records", fmt.Sprintf("must not contain more than %d items", hcloud.MaxRecordsPerAction))
			return
		}
	}
	switch action {
	case "set_records":
		if msg, field := validateRRSet(z, name, typ, records); msg != "" {
			invalidInput(w, field, msg)
			return
		}
		rs.Records = records
	case "add_records":
		if msg, field := validateRRSet(z, name, typ, records); msg != "" {
			invalidInput(w, field, msg)
			return
		}
		var ttl *int
		if r, ok := raw["ttl"]; ok && string(r) != "null" {
			var v int
			json.Unmarshal(r, &v)
			ttl = &v
		}
		if badTTL(ttl) {
			ttlInvalid(w, "ttl")
			return
		}
		if !exists {
			rs = &hcloud.RRSet{ID: key, Name: name, Type: typ, TTL: ttl, Labels: map[string]string{}, Zone: z.zone.ID}
			z.rrsets[key] = rs
		} else if ttl != nil && rs.TTL != nil && *ttl != *rs.TTL {
			invalidInput(w, "ttl", "must match the existing TTL")
			return
		}
		for _, rec := range records {
			dup := false
			for _, e := range rs.Records {
				if e.Value == rec.Value {
					dup = true
				}
			}
			if !dup {
				rs.Records = append(rs.Records, rec)
			}
		}
	case "remove_records":
		if len(records) == 0 {
			invalidInput(w, "records", "must not be empty")
			return
		}
		var kept []hcloud.Record
		for _, e := range rs.Records {
			drop := false
			for _, rec := range records {
				if rec.Value == e.Value {
					drop = true
				}
			}
			if !drop {
				kept = append(kept, e)
			}
		}
		rs.Records = kept
		if len(kept) == 0 {
			delete(z.rrsets, key)
		}
	case "change_ttl":
		r, ok := raw["ttl"]
		if !ok {
			invalidInput(w, "ttl", "is required")
			return
		}
		if string(r) == "null" {
			rs.TTL = nil
		} else {
			var v int
			if err := json.Unmarshal(r, &v); err != nil || badTTL(&v) {
				ttlInvalid(w, "ttl")
				return
			}
			rs.TTL = &v
		}
	case "change_protection":
		var v struct {
			Change *bool `json:"change"`
		}
		json.Unmarshal(body, &v)
		if v.Change == nil {
			invalidInput(w, "change", "is required")
			return
		}
		rs.Protection.Change = *v.Change
	default:
		notFound(w, "action")
		return
	}
	z.zone.RecordCount = countRecords(z)
	writeJSON(w, http.StatusCreated, map[string]any{"action": s.newAction(action, z.zone.ID)})
}

func (s *Server) newAction(command string, zoneID int64) *hcloud.Action {
	s.nextAct++
	a := &hcloud.Action{
		ID: s.nextAct, Command: command, Status: hcloud.ActionRunning,
		Started:   time.Now().UTC().Format(time.RFC3339),
		Resources: []hcloud.ActionResource{{ID: zoneID, Type: "zone"}},
	}
	if s.ActionMode == ActionsSucceed || s.ActionMode == "" {
		finish(a, nil)
	}
	s.actions[a.ID] = a
	c := *a
	return &c
}

func finish(a *hcloud.Action, e *hcloud.ActionErrorInfo) {
	now := time.Now().UTC().Format(time.RFC3339)
	a.Finished = &now
	a.Progress = 100
	if e != nil {
		a.Status = hcloud.ActionError
		a.Error = e
		return
	}
	a.Status = hcloud.ActionSuccess
}

func (s *Server) getAction(w http.ResponseWriter, idStr string) {
	id, err := strconv.ParseInt(idStr, 10, 64)
	a, ok := s.actions[id]
	if err != nil || !ok {
		notFound(w, "action")
		return
	}
	if a.Status == hcloud.ActionRunning {
		s.polls[id]++
		if s.polls[id] >= s.PollsToFinish {
			switch s.ActionMode {
			case ActionsRun:
				finish(a, nil)
			case ActionsFail:
				finish(a, &hcloud.ActionErrorInfo{Code: "action_failed", Message: "Action failed"})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"action": a})
}
