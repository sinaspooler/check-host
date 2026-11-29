// Package geo resolves the geography of a node's exit IP via ip-api.com
// with an in-memory cache. Failures degrade gracefully to "unknown".
package geo

import (
	"encoding/json"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sinaspooler/check-host/internal/proto"
)

type entry struct {
	loc   proto.Location
	fetch time.Time
}

// Resolver looks up locations, caching results for a day per IP.
type Resolver struct {
	mu     sync.RWMutex
	cache  map[string]entry
	client *http.Client
}

// New creates a resolver.
func New() *Resolver {
	return &Resolver{
		cache:  map[string]entry{},
		client: &http.Client{Timeout: 5 * time.Second},
	}
}

// Resolve returns the location of ip (private/unknown IPs get placeholders).
func (r *Resolver) Resolve(ip string) proto.Location {
	if isPrivate(ip) {
		return proto.Location{CountryCode: "xx", Country: "Local Network", City: "Local"}
	}
	r.mu.RLock()
	e, ok := r.cache[ip]
	r.mu.RUnlock()
	if ok && time.Since(e.fetch) < 24*time.Hour {
		return e.loc
	}
	loc := r.lookup(ip)
	if loc.CountryCode == "" {
		// keep the failure short-lived so we retry sooner
		r.mu.Lock()
		r.cache[ip] = entry{loc: proto.Location{CountryCode: "xx", Country: "Unknown", City: "Unknown"}, fetch: time.Now().Add(-23 * time.Hour)}
		r.mu.Unlock()
		return proto.Location{CountryCode: "xx", Country: "Unknown", City: "Unknown"}
	}
	r.mu.Lock()
	r.cache[ip] = entry{loc: loc, fetch: time.Now()}
	r.mu.Unlock()
	return loc
}

func (r *Resolver) lookup(ip string) proto.Location {
	url := "http://ip-api.com/json/" + ip + "?fields=status,country,countryCode,city,as,isp"
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return proto.Location{}
	}
	resp, err := r.client.Do(req)
	if err != nil {
		log.Printf("geo: lookup %s failed: %v", ip, err)
		return proto.Location{}
	}
	defer resp.Body.Close()

	var out struct {
		Status      string `json:"status"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		City        string `json:"city"`
		AS          string `json:"as"`
		ISP         string `json:"isp"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Status != "success" {
		return proto.Location{}
	}
	return proto.Location{
		CountryCode: strings.ToLower(out.CountryCode),
		Country:     out.Country,
		City:        out.City,
		ASN:         asNumber(out.AS),
		ISP:         out.ISP,
	}
}

func asNumber(as string) string {
	// "AS24940 Hetzner Online GmbH" -> "AS24940"
	if i := strings.IndexByte(as, ' '); i > 0 {
		return as[:i]
	}
	return as
}

func isPrivate(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}
