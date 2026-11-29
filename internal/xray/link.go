// Package xray implements share-link parsing and Xray-core configuration
// building for the "xray" probe: a donated node boots a local Xray-core with
// the task's config and measures real latency through the tunnel.
//
// The parser deliberately does no host screening. Input validation
// (private/loopback SSRF hygiene) is the server's job — internal/server/validate
// — and the node runs whatever the dispatcher hands it, including loopback
// targets during local testing.
package xray

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Sentinel errors, so callers can react to specific failure modes with
// errors.Is (the server-side validator wraps them for user-facing replies).
var (
	ErrEmptyLink         = errors.New("empty share link")
	ErrUnsupportedScheme = errors.New("unsupported share-link scheme")
	ErrMissingHost       = errors.New("share link has no server host")
	ErrInvalidPort       = errors.New("invalid server port in share link")
	ErrBadBase64         = errors.New("share link payload is not valid base64")
	ErrUnsupportedPlugin = errors.New("shadowsocks plugin parameter is not supported: obfs/v2ray-plugin outbound is not supported by Xray-core")
)

// Config is the decoded form of one share link.
type Config struct {
	Protocol    string   // vless | vmess | trojan | shadowsocks
	Host        string   // server address
	Port        int      // server port
	UUID        string   // vless / vmess user id
	Password    string   // trojan / shadowsocks secret
	Method      string   // shadowsocks cipher
	AlterID     int      // vmess alterId
	Security    string   // stream security: "" | none | tls | reality
	SNI         string   // tls/reality serverName override
	Fingerprint string   // uTLS fingerprint (fp)
	ALPN        []string
	PublicKey   string // reality public key (pbk)
	ShortID     string // reality short id (sid)
	Flow        string // vless flow (e.g. xtls-rprx-vision)
	Network     string // tcp | ws | grpc | kcp
	HeaderType  string // tcp/kcp header type (vmess "type")
	Path        string // ws path; grpc falls back to it via serviceName
	WSHost      string // ws Host header
	ServiceName string // grpc serviceName
	Encryption  string // vless/vmess encryption parameter, passed through verbatim (incl. post-quantum values)
	Remark      string // display name (URL fragment / vmess ps)
	Raw         string // the original link
}

// ParseShareLink decodes a vless://, vmess://, trojan:// or ss:// share link
// into a Config. The encryption parameter (including post-quantum values such
// as mlkem768x25519plus...) is kept verbatim; the remark is URL-decoded by
// url.Parse.
func ParseShareLink(link string) (*Config, error) {
	link = strings.TrimSpace(link)
	if link == "" {
		return nil, ErrEmptyLink
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("bad share link: %w", err)
	}
	var (
		cfg *Config
		perr error
	)
	switch u.Scheme {
	case "vless", "trojan":
		cfg, perr = parseVLESSLike(u)
	case "vmess":
		cfg, perr = parseVmess(link)
	case "ss":
		cfg, perr = parseShadowsocks(link, u)
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedScheme, u.Scheme)
	}
	if perr != nil {
		return nil, perr
	}
	cfg.Raw = link
	return cfg, nil
}

// parseVLESSLike handles vless:// and trojan://, which share the same
// user@host:port?params#remark layout (uuid vs password in the userinfo).
func parseVLESSLike(u *url.URL) (*Config, error) {
	cfg := &Config{Protocol: u.Scheme}

	cfg.Host = u.Hostname()
	if cfg.Host == "" {
		return nil, ErrMissingHost
	}
	port, err := parsePort(u.Port())
	if err != nil {
		return nil, err
	}
	cfg.Port = port

	if u.Scheme == "vless" {
		cfg.UUID = u.User.Username()
	} else {
		cfg.Password = u.User.Username()
	}

	q := u.Query()
	cfg.Security = q.Get("security")
	cfg.SNI = q.Get("sni")
	cfg.Fingerprint = q.Get("fp")
	cfg.PublicKey = q.Get("pbk")
	cfg.ShortID = q.Get("sid")
	cfg.Flow = q.Get("flow")
	cfg.Network = q.Get("type")
	cfg.HeaderType = q.Get("headerType")
	cfg.Path = q.Get("path")
	cfg.WSHost = q.Get("host")
	cfg.ServiceName = q.Get("serviceName")
	cfg.Encryption = q.Get("encryption")
	if alpn := q.Get("alpn"); alpn != "" {
		cfg.ALPN = strings.Split(alpn, ",")
	}
	// allowInsecure is deliberately ignored: the node never skips
	// certificate verification.
	cfg.Remark = u.Fragment
	return cfg, nil
}

// vmessJSON is the base64 payload of a vmess:// link. port and aid arrive as
// JSON numbers in some clients and as strings in others; flexNum takes both.
type vmessJSON struct {
	V    string  `json:"v"`
	PS   string  `json:"ps"`
	Add  string  `json:"add"`
	Port flexNum `json:"port"`
	ID   string  `json:"id"`
	Aid  flexNum `json:"aid"`
	Scy  string  `json:"scy"`
	Net  string  `json:"net"`
	Type string  `json:"type"`
	Host string  `json:"host"`
	Path string  `json:"path"`
	TLS  string  `json:"tls"`
	SNI  string  `json:"sni"`
	FP   string  `json:"fp"`
	ALPN string  `json:"alpn"`
	PBK  string  `json:"pbk"`
	SID  string  `json:"sid"`
}

// flexNum accepts a JSON number or a JSON string verbatim ("port": 443 and
// "port": "443" both occur). Validation stays with the caller, so a bad port
// surfaces as ErrInvalidPort instead of an unmarshal error.
type flexNum string

func (f *flexNum) UnmarshalJSON(b []byte) error {
	s := string(b)
	if s == "null" {
		*f = ""
		return nil
	}
	*f = flexNum(strings.Trim(s, `"`))
	return nil
}

func (f flexNum) Int64() (int64, error) {
	return strconv.ParseInt(string(f), 10, 64)
}

// parseVmess handles vmess://base64(json): the whole body after the scheme is
// one base64 blob (url/std alphabet, padded or not).
func parseVmess(link string) (*Config, error) {
	body := strings.TrimPrefix(link, "vmess://")
	if i := strings.IndexAny(body, "#?"); i >= 0 {
		body = body[:i]
	}
	decoded, ok := decodeBase64(body)
	if !ok {
		return nil, ErrBadBase64
	}
	var v vmessJSON
	if err := json.Unmarshal([]byte(decoded), &v); err != nil {
		return nil, fmt.Errorf("vmess payload is not valid config json: %w", err)
	}

	cfg := &Config{Protocol: "vmess"}
	cfg.Host = v.Add
	if cfg.Host == "" {
		return nil, ErrMissingHost
	}
	port, err := parsePort(string(v.Port))
	if err != nil {
		return nil, err
	}
	cfg.Port = port
	aid := 0
	if v.Aid != "" {
		n, err := v.Aid.Int64()
		if err != nil {
			return nil, fmt.Errorf("invalid vmess alterId %q", string(v.Aid))
		}
		aid = int(n)
	}
	cfg.AlterID = aid
	cfg.UUID = v.ID
	cfg.Encryption = v.Scy
	if cfg.Encryption == "" {
		cfg.Encryption = "auto"
	}
	cfg.Network = v.Net
	cfg.HeaderType = v.Type
	cfg.WSHost = v.Host
	cfg.Path = v.Path
	cfg.SNI = v.SNI
	cfg.Fingerprint = v.FP
	if v.ALPN != "" {
		cfg.ALPN = strings.Split(v.ALPN, ",")
	}
	switch v.TLS {
	case "tls":
		cfg.Security = "tls"
	case "reality":
		cfg.Security = "reality"
		cfg.PublicKey = v.PBK
		cfg.ShortID = v.SID
	}
	cfg.Remark = v.PS
	return cfg, nil
}

// parseShadowsocks handles SIP002 (ss://base64(method:password)@host:port)
// and the legacy all-in-one form (ss://base64(method:password@host:port),
// no '@' in the link). A plugin= parameter is rejected: obfs/v2ray-plugin
// have no Xray-core outbound.
func parseShadowsocks(link string, u *url.URL) (*Config, error) {
	if u.Query().Has("plugin") {
		return nil, ErrUnsupportedPlugin
	}

	remark := u.Fragment
	if u.User == nil {
		// legacy blob: everything after ss:// is one base64 payload. Take it
		// from the raw link — a std-alphabet blob contains '/', so url.Parse
		// would have split it into host and path.
		body := strings.TrimPrefix(link, "ss://")
		if i := strings.IndexAny(body, "#?"); i >= 0 {
			body = body[:i]
		}
		decoded, ok := decodeBase64(body)
		if !ok {
			return nil, ErrBadBase64
		}
		inner, err := url.Parse("ss://" + decoded)
		if err != nil {
			return nil, fmt.Errorf("bad legacy ss payload: %w", err)
		}
		u = inner
	}

	cfg := &Config{Protocol: "shadowsocks"}
	if u.User != nil {
		method, password, ok := splitShadowsocksUser(u.User)
		if !ok {
			return nil, ErrBadBase64
		}
		cfg.Method, cfg.Password = method, password
	}

	cfg.Host = u.Hostname()
	if cfg.Host == "" {
		return nil, ErrMissingHost
	}
	port, err := parsePort(u.Port())
	if err != nil {
		return nil, err
	}
	cfg.Port = port
	cfg.Remark = remark
	return cfg, nil
}

// splitShadowsocksUser reads the SIP002 userinfo into method and password.
// Base64 alphabets never contain ':', so an explicit "method:password"
// userinfo is recognised first — this also avoids decoding plain cipher
// names like "aes-256-gcm" as accidental base64url. Otherwise the userinfo is
// base64(method:password); the decode tries url/std alphabets, padded or not.
func splitShadowsocksUser(user *url.Userinfo) (string, string, bool) {
	if password, has := user.Password(); has {
		return user.Username(), password, true
	}
	if decoded, ok := decodeBase64(user.Username()); ok {
		if i := strings.IndexByte(decoded, ':'); i > 0 {
			return decoded[:i], decoded[i+1:], true
		}
	}
	return "", "", false
}

// decodeBase64 tries the base64 variants seen in the wild (url/std alphabets,
// with or without padding) and reports the first successful decode.
func decodeBase64(s string) (string, bool) {
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), true
		}
	}
	return "", false
}

// parsePort requires a numeric port in 1..65535 ("" fails too: a share link
// without a port is useless for a server endpoint).
func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("%w: %q", ErrInvalidPort, s)
	}
	return n, nil
}
