package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	"github.com/libdns/libdns"
)

func init() {
	caddy.RegisterModule(ElektrineDNSProvider{})
}

// ElektrineDNSProvider implements libdns.RecordAppender and libdns.RecordDeleter
// against Elektrine's per-site /_edge/site/v1/acme/txt endpoint so multi-edge
// Confidential Edge nodes can issue on-demand custom-domain TLS certificates
// via DNS-01 without HTTP-01/TLS-ALPN-01 multi-edge split-brain.
type ElektrineDNSProvider struct {
	ControlPlaneURL string `json:"control_plane_url,omitempty"`
	SiteToken       string `json:"site_token,omitempty"`
	PinnedMeshIP    string `json:"pinned_mesh_ip,omitempty"`
	client          *http.Client
}

func (ElektrineDNSProvider) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "dns.providers.elektrine",
		New: func() caddy.Module { return new(ElektrineDNSProvider) },
	}
}

func (p *ElektrineDNSProvider) Provision(_ caddy.Context) error {
	if p.ControlPlaneURL == "" {
		p.ControlPlaneURL = strings.TrimSpace(os.Getenv("EDGE_CONTROL_PLANE_URL"))
	}
	if p.SiteToken == "" {
		p.SiteToken = strings.TrimSpace(os.Getenv("EDGE_SITE_TOKEN"))
	}
	if p.PinnedMeshIP == "" {
		p.PinnedMeshIP = strings.TrimSpace(os.Getenv("EDGE_CONTROL_PLANE_MESH_IP"))
	}
	p.client = &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return nil
}

func (p *ElektrineDNSProvider) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		if d.NextArg() {
			return d.ArgErr()
		}
		for nesting := d.Nesting(); d.NextBlock(nesting); {
			switch d.Val() {
			case "control_plane_url":
				if !d.NextArg() {
					return d.ArgErr()
				}
				p.ControlPlaneURL = d.Val()
			case "site_token":
				if !d.NextArg() {
					return d.ArgErr()
				}
				p.SiteToken = d.Val()
			case "pinned_mesh_ip":
				if !d.NextArg() {
					return d.ArgErr()
				}
				p.PinnedMeshIP = d.Val()
			default:
				return d.Errf("unrecognized subdirective %q", d.Val())
			}
		}
	}
	return nil
}

func (p *ElektrineDNSProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	var created []libdns.Record
	for _, rec := range recs {
		rr := rec.RR()
		fqdn := strings.TrimSuffix(libdns.AbsoluteName(rr.Name, zone), ".")
		if err := p.callACME(ctx, http.MethodPost, fqdn, rr.Data); err != nil {
			return created, err
		}
		created = append(created, rec)
	}
	return created, nil
}

func (p *ElektrineDNSProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	var deleted []libdns.Record
	for _, rec := range recs {
		rr := rec.RR()
		fqdn := strings.TrimSuffix(libdns.AbsoluteName(rr.Name, zone), ".")
		if err := p.callACME(ctx, http.MethodDelete, fqdn, rr.Data); err != nil {
			return deleted, err
		}
		deleted = append(deleted, rec)
	}
	return deleted, nil
}

func isCGNATIPv4(ip net.IP) bool {
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	return ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
}

func validateControlPlaneURL(raw string, pinnedMeshIP string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid control_plane_url: %w", err)
	}
	if u.User != nil {
		return fmt.Errorf("control_plane_url must not contain userinfo")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return fmt.Errorf("control_plane_url missing host")
	}
	if u.Scheme == "https" {
		switch host {
		case "elektrine.com", "api.elektrine.com", "origin.elektrine.com":
			return nil
		}
		if isCGNATIPv4(net.ParseIP(host)) {
			return nil
		}
	}
	if u.Scheme == "http" {
		pin := strings.TrimSpace(pinnedMeshIP)
		if pin != "" {
			hostIP := net.ParseIP(host)
			pinIP := net.ParseIP(pin)
			if isCGNATIPv4(hostIP) && isCGNATIPv4(pinIP) && hostIP.Equal(pinIP) {
				return nil
			}
		}
		return fmt.Errorf("plaintext http control_plane_url requires an explicitly pinned CGNAT mesh IP")
	}
	return fmt.Errorf("disallowed control_plane_url scheme/host: %s://%s", u.Scheme, host)
}

func (p *ElektrineDNSProvider) callACME(ctx context.Context, method, fqdn, value string) error {
	base := strings.TrimRight(p.ControlPlaneURL, "/")
	if base == "" || p.SiteToken == "" {
		return fmt.Errorf("elektrine dns provider missing EDGE_CONTROL_PLANE_URL or EDGE_SITE_TOKEN")
	}
	if err := validateControlPlaneURL(base, p.PinnedMeshIP); err != nil {
		return err
	}
	body, err := json.Marshal(map[string]string{
		"domain": fqdn,
		"value":  value,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, base+"/_edge/site/v1/acme/txt", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.SiteToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("elektrine acme dns %s %s failed (%d): %s", method, fqdn, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

var (
	_ caddy.Provisioner     = (*ElektrineDNSProvider)(nil)
	_ caddyfile.Unmarshaler = (*ElektrineDNSProvider)(nil)
	_ libdns.RecordAppender = (*ElektrineDNSProvider)(nil)
	_ libdns.RecordDeleter  = (*ElektrineDNSProvider)(nil)
)

func main() {
	caddycmd.Main()
}
