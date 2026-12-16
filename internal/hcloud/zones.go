package hcloud

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// ListZones returns all zones (every page), optionally filtered by exact name.
// GET /zones?name=...
func (c *Client) ListZones(ctx context.Context, name string) ([]Zone, error) {
	q := url.Values{}
	if name != "" {
		q.Set("name", name)
	}
	return listAll[Zone](ctx, c, "/zones", q, "zones")
}

// ListZonesPage returns a single page of zones and its pagination meta.
// Used by auth login/test, which validate the token with GET /zones?per_page=1.
func (c *Client) ListZonesPage(ctx context.Context, page, perPage int) ([]Zone, *Pagination, error) {
	return listPage[Zone](ctx, c, "/zones", nil, "zones", page, perPage)
}

// GetZone returns a zone by ID or name. GET /zones/{id_or_name}
func (c *Client) GetZone(ctx context.Context, idOrName string) (*Zone, error) {
	var out struct {
		Zone *Zone `json:"zone"`
	}
	if err := c.do(ctx, http.MethodGet, "/zones/"+seg(idOrName), nil, nil, &out); err != nil {
		return nil, err
	}
	if out.Zone == nil {
		return nil, fmt.Errorf("get zone %s: empty response", idOrName)
	}
	return out.Zone, nil
}

// CreateZone creates a zone. POST /zones -> 201 {zone, action}.
//
// Spec: "A default SOA and three NS resource records with the assigned
// Hetzner nameservers are created automatically."
func (c *Client) CreateZone(ctx context.Context, opts CreateZoneOpts) (*Zone, *Action, error) {
	if opts.Mode == "" {
		opts.Mode = "primary"
	}
	var out struct {
		Zone   *Zone   `json:"zone"`
		Action *Action `json:"action"`
	}
	if err := c.do(ctx, http.MethodPost, "/zones", nil, opts, &out); err != nil {
		return nil, nil, err
	}
	return out.Zone, out.Action, nil
}

// DeleteZone deletes a zone. DELETE /zones/{id_or_name} -> 201 {action}.
func (c *Client) DeleteZone(ctx context.Context, idOrName string) (*Action, error) {
	return c.action(ctx, http.MethodDelete, "/zones/"+seg(idOrName), nil)
}

// ExportZonefile returns the generated BIND zone file.
// GET /zones/{id_or_name}/zonefile -> 200 {zonefile}.
func (c *Client) ExportZonefile(ctx context.Context, idOrName string) (string, error) {
	var out struct {
		Zonefile string `json:"zonefile"`
	}
	if err := c.do(ctx, http.MethodGet, "/zones/"+seg(idOrName)+"/zonefile", nil, nil, &out); err != nil {
		return "", err
	}
	return out.Zonefile, nil
}

// ImportZonefile imports a zone file.
// POST /zones/{id_or_name}/actions/import_zonefile {zonefile} -> 201 {action}.
//
// Spec: "Imports a zone file, replacing all resource record sets (RRSets)."
// and, for the file itself: "The assigned authoritative Hetzner nameservers
// must be present as NS records" and "A SOA record must be present".
func (c *Client) ImportZonefile(ctx context.Context, idOrName, zonefile string) (*Action, error) {
	body := map[string]string{"zonefile": zonefile}
	return c.action(ctx, http.MethodPost, "/zones/"+seg(idOrName)+"/actions/import_zonefile", body)
}

// ChangeZoneProtection sets delete protection.
// POST /zones/{id_or_name}/actions/change_protection {delete} -> 201 {action}.
func (c *Client) ChangeZoneProtection(ctx context.Context, idOrName string, protectDelete bool) (*Action, error) {
	body := map[string]bool{"delete": protectDelete}
	return c.action(ctx, http.MethodPost, "/zones/"+seg(idOrName)+"/actions/change_protection", body)
}

// ChangeZoneTTL changes the zone default TTL.
// POST /zones/{id_or_name}/actions/change_ttl {ttl} -> 201 {action}.
func (c *Client) ChangeZoneTTL(ctx context.Context, idOrName string, ttl int) (*Action, error) {
	body := map[string]int{"ttl": ttl}
	return c.action(ctx, http.MethodPost, "/zones/"+seg(idOrName)+"/actions/change_ttl", body)
}

func (c *Client) action(ctx context.Context, method, path string, body any) (*Action, error) {
	var out struct {
		Action *Action `json:"action"`
	}
	if err := c.do(ctx, method, path, nil, body, &out); err != nil {
		return nil, err
	}
	return out.Action, nil
}

// GetAction returns a zone action. GET /zones/actions/{id} -> 200 {action}.
func (c *Client) GetAction(ctx context.Context, id int64) (*Action, error) {
	var out struct {
		Action *Action `json:"action"`
	}
	if err := c.do(ctx, http.MethodGet, "/zones/actions/"+strconv.FormatInt(id, 10), nil, nil, &out); err != nil {
		return nil, err
	}
	if out.Action == nil {
		return nil, fmt.Errorf("get action %d: empty response", id)
	}
	return out.Action, nil
}

// WaitForAction polls the action until it reaches "success" or "error",
// with exponential backoff (pollInterval x1.5 up to pollMaxInterval) and an
// overall timeout. Spec: "Avoid polling the action's state too frequently to
// reduce the risk of exhausting your API requests".
func (c *Client) WaitForAction(ctx context.Context, a *Action) (*Action, error) {
	if a == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, c.pollTimeout)
	defer cancel()
	interval := c.pollInterval
	for {
		switch a.Status {
		case ActionSuccess:
			return a, nil
		case ActionError:
			e := &ActionFailedError{ID: a.ID, Command: a.Command}
			if a.Error != nil {
				e.Code, e.Message = a.Error.Code, a.Error.Message
			}
			return a, e
		}
		if err := c.sleep(ctx, interval); err != nil {
			return a, &ActionTimeoutError{ID: a.ID, Command: a.Command, Timeout: c.pollTimeout}
		}
		next, err := c.GetAction(ctx, a.ID)
		if err != nil {
			if ctx.Err() != nil {
				return a, &ActionTimeoutError{ID: a.ID, Command: a.Command, Timeout: c.pollTimeout}
			}
			return a, fmt.Errorf("poll action %d: %w", a.ID, err)
		}
		a = next
		interval = time.Duration(float64(interval) * 1.5)
		if interval > c.pollMaxInterval {
			interval = c.pollMaxInterval
		}
	}
}
