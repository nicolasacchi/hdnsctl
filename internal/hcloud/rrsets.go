package hcloud

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

func rrsetPath(zone, name, typ string) string {
	return "/zones/" + seg(zone) + "/rrsets/" + seg(name) + "/" + seg(typ)
}

// ListRRSets returns all RRSets of a zone (every page), optionally filtered by
// exact name and by types. GET /zones/{id_or_name}/rrsets?name=&type=&type=
func (c *Client) ListRRSets(ctx context.Context, zone, name string, types []string) ([]RRSet, error) {
	q := url.Values{}
	if name != "" {
		q.Set("name", name)
	}
	for _, t := range types {
		q.Add("type", t)
	}
	return listAll[RRSet](ctx, c, "/zones/"+seg(zone)+"/rrsets", q, "rrsets")
}

// GetRRSet returns one RRSet. GET /zones/{id_or_name}/rrsets/{rr_name}/{rr_type}
func (c *Client) GetRRSet(ctx context.Context, zone, name, typ string) (*RRSet, error) {
	var out struct {
		RRSet *RRSet `json:"rrset"`
	}
	if err := c.do(ctx, http.MethodGet, rrsetPath(zone, name, typ), nil, nil, &out); err != nil {
		return nil, err
	}
	if out.RRSet == nil {
		return nil, fmt.Errorf("get rrset %s/%s: empty response", name, typ)
	}
	return out.RRSet, nil
}

// CreateRRSet creates an RRSet. POST /zones/{id_or_name}/rrsets -> 201 {rrset, action}.
func (c *Client) CreateRRSet(ctx context.Context, zone string, opts RRSetCreateOpts) (*RRSet, *Action, error) {
	var out struct {
		RRSet  *RRSet  `json:"rrset"`
		Action *Action `json:"action"`
	}
	if err := c.do(ctx, http.MethodPost, "/zones/"+seg(zone)+"/rrsets", nil, opts, &out); err != nil {
		return nil, nil, err
	}
	return out.RRSet, out.Action, nil
}

// DeleteRRSet deletes an RRSet. DELETE .../rrsets/{rr_name}/{rr_type} -> 201 {action}.
func (c *Client) DeleteRRSet(ctx context.Context, zone, name, typ string) (*Action, error) {
	return c.action(ctx, http.MethodDelete, rrsetPath(zone, name, typ), nil)
}

// SetRRSetRecords overwrites the records of an existing RRSet.
// POST .../actions/set_records {records} -> 201 {action}.
func (c *Client) SetRRSetRecords(ctx context.Context, zone, name, typ string, records []Record) (*Action, error) {
	body := struct {
		Records []Record `json:"records"`
	}{records}
	return c.action(ctx, http.MethodPost, rrsetPath(zone, name, typ)+"/actions/set_records", body)
}

// AddRRSetRecords appends records, creating the RRSet if missing.
// POST .../actions/add_records {ttl?, records} -> 201 {action}.
//
// Spec (ttl): "If set, and the RRSet being updated already has a TTL, the
// values must be the same." so ttl is omitted when nil.
func (c *Client) AddRRSetRecords(ctx context.Context, zone, name, typ string, ttl *int, records []Record) (*Action, error) {
	body := struct {
		TTL     *int     `json:"ttl,omitempty"`
		Records []Record `json:"records"`
	}{ttl, records}
	return c.action(ctx, http.MethodPost, rrsetPath(zone, name, typ)+"/actions/add_records", body)
}

// RemoveRRSetRecords removes records. Spec: "the RRSet will be automatically
// deleted if it doesn't contain any RRs afterwards."
// POST .../actions/remove_records {records} -> 201 {action}.
func (c *Client) RemoveRRSetRecords(ctx context.Context, zone, name, typ string, records []Record) (*Action, error) {
	body := struct {
		Records []Record `json:"records"`
	}{records}
	return c.action(ctx, http.MethodPost, rrsetPath(zone, name, typ)+"/actions/remove_records", body)
}

// ChangeRRSetTTL changes the TTL of an RRSet.
// POST .../actions/change_ttl {ttl} -> 201 {action}.
//
// Spec: "ttl" is required and nullable ("If not set, the Zone's Default TTL
// is used."), so the key is always sent: a number, or null for the zone
// default.
func (c *Client) ChangeRRSetTTL(ctx context.Context, zone, name, typ string, ttl *int) (*Action, error) {
	body := struct {
		TTL *int `json:"ttl"`
	}{ttl}
	return c.action(ctx, http.MethodPost, rrsetPath(zone, name, typ)+"/actions/change_ttl", body)
}

// ChangeRRSetProtection sets change protection of an RRSet.
// POST .../actions/change_protection {change} -> 201 {action}.
func (c *Client) ChangeRRSetProtection(ctx context.Context, zone, name, typ string, change bool) (*Action, error) {
	body := map[string]bool{"change": change}
	return c.action(ctx, http.MethodPost, rrsetPath(zone, name, typ)+"/actions/change_protection", body)
}
