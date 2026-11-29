package xray

import (
	"encoding/json"
	"fmt"
)

// BuildOutbound converts a share link into a single Xray-core outbound object
// (protocol + settings + streamSettings), ready to be embedded in a config
// file's outbounds array.
func BuildOutbound(link string) (json.RawMessage, error) {
	cfg, err := ParseShareLink(link)
	if err != nil {
		return nil, err
	}
	return BuildOutboundFromConfig(cfg)
}

// BuildOutboundFromConfig is BuildOutbound over an already-parsed config;
// exported so tests can build from hand-written Configs.
func BuildOutboundFromConfig(cfg *Config) (json.RawMessage, error) {
	if cfg == nil {
		return nil, ErrEmptyLink
	}
	out := &outbound{}
	switch cfg.Protocol {
	case "vless":
		out.Protocol = "vless"
		out.Settings = vlessSettings{Vnext: []vlessVnext{{
			Address: cfg.Host,
			Port:    cfg.Port,
			Users: []vlessUser{{
				ID:         cfg.UUID,
				Encryption: cfg.Encryption, // verbatim; omitted when empty
				Flow:       cfg.Flow,
				Level:      0,
			}},
		}}}
	case "vmess":
		security := cfg.Encryption
		if security == "" {
			security = "auto"
		}
		out.Protocol = "vmess"
		out.Settings = vmessSettings{Vnext: []vmessVnext{{
			Address: cfg.Host,
			Port:    cfg.Port,
			Users: []vmessUser{{
				ID:       cfg.UUID,
				AlterID:  cfg.AlterID,
				Security: security,
				Level:    0,
			}},
		}}}
	case "trojan":
		out.Protocol = "trojan"
		out.Settings = trojanSettings{Servers: []trojanServer{{
			Address:  cfg.Host,
			Port:     cfg.Port,
			Password: cfg.Password,
			Level:    0,
		}}}
	case "shadowsocks":
		// ss links carry no stream options (plugin was already rejected by
		// the parser), so no streamSettings is attached.
		out.Protocol = "shadowsocks"
		out.Settings = shadowsocksSettings{Servers: []shadowsocksServer{{
			Address:  cfg.Host,
			Port:     cfg.Port,
			Method:   cfg.Method,
			Password: cfg.Password,
		}}}
		return marshalJSON(out)
	default:
		return nil, fmt.Errorf("unsupported xray protocol %q", cfg.Protocol)
	}

	stream, err := buildStream(cfg)
	if err != nil {
		return nil, err
	}
	out.Stream = stream
	return marshalJSON(out)
}

// outbound is the envelope of one Xray-core outbound entry.
type outbound struct {
	Protocol string          `json:"protocol"`
	Settings any             `json:"settings"`
	Stream   *streamSettings `json:"streamSettings,omitempty"`
}

type vlessSettings struct {
	Vnext []vlessVnext `json:"vnext"`
}

type vlessVnext struct {
	Address string      `json:"address"`
	Port    int         `json:"port"`
	Users   []vlessUser `json:"users"`
}

type vlessUser struct {
	ID         string `json:"id"`
	Encryption string `json:"encryption,omitempty"`
	Flow       string `json:"flow,omitempty"`
	Level      int    `json:"level"`
}

type vmessSettings struct {
	Vnext []vmessVnext `json:"vnext"`
}

type vmessVnext struct {
	Address string      `json:"address"`
	Port    int         `json:"port"`
	Users   []vmessUser `json:"users"`
}

type vmessUser struct {
	ID       string `json:"id"`
	AlterID  int    `json:"alterId"`
	Security string `json:"security"`
	Level    int    `json:"level"`
}

type trojanSettings struct {
	Servers []trojanServer `json:"servers"`
}

type trojanServer struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Password string `json:"password"`
	Level    int    `json:"level"`
}

type shadowsocksSettings struct {
	Servers []shadowsocksServer `json:"servers"`
}

type shadowsocksServer struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Method   string `json:"method"`
	Password string `json:"password"`
}

// buildStream renders streamSettings: transport network plus stream security.
func buildStream(cfg *Config) (*streamSettings, error) {
	network := cfg.Network
	if network == "" {
		network = "tcp"
	}
	security := cfg.Security
	if security == "" {
		security = "none"
	}

	s := &streamSettings{Network: network, Security: security}
	switch security {
	case "tls":
		s.TLS = &tlsSettings{
			ServerName:  orDefault(cfg.SNI, cfg.Host),
			Fingerprint: cfg.Fingerprint,
			ALPN:        cfg.ALPN,
		}
	case "reality":
		if cfg.PublicKey == "" {
			return nil, fmt.Errorf("security=reality requires the pbk (public key) parameter")
		}
		s.Reality = &realitySettings{
			ServerName:  orDefault(cfg.SNI, cfg.Host),
			Fingerprint: orDefault(cfg.Fingerprint, "chrome"),
			PublicKey:   cfg.PublicKey,
			ShortID:     cfg.ShortID,
		}
	case "none":
		// plain transport, no security settings block
	default:
		return nil, fmt.Errorf("unsupported stream security %q", cfg.Security)
	}

	switch network {
	case "tcp":
		if cfg.HeaderType != "" {
			s.TCP = &tcpSettings{Header: &streamHeader{Type: cfg.HeaderType}}
		}
	case "ws":
		ws := &wsSettings{Path: orDefault(cfg.Path, "/")}
		if cfg.WSHost != "" {
			ws.Headers = map[string]string{"Host": cfg.WSHost}
		}
		s.WS = ws
	case "grpc":
		s.GRPC = &grpcSettings{ServiceName: orDefault(cfg.ServiceName, cfg.Path)}
	case "kcp":
		s.KCP = &kcpSettings{Header: streamHeader{Type: orDefault(cfg.HeaderType, "none")}}
	default:
		// point of extension: httpupgrade / xhttp land here later
		return nil, fmt.Errorf("unsupported xray network %q (supported: tcp, ws, grpc, kcp)", cfg.Network)
	}
	return s, nil
}

type streamSettings struct {
	Network string           `json:"network"`
	Security string          `json:"security"`
	TLS     *tlsSettings     `json:"tlsSettings,omitempty"`
	Reality *realitySettings `json:"realitySettings,omitempty"`
	TCP     *tcpSettings     `json:"tcpSettings,omitempty"`
	WS      *wsSettings      `json:"wsSettings,omitempty"`
	GRPC    *grpcSettings    `json:"grpcSettings,omitempty"`
	KCP     *kcpSettings     `json:"kcpSettings,omitempty"`
}

type tlsSettings struct {
	ServerName  string   `json:"serverName"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
}

type realitySettings struct {
	ServerName  string `json:"serverName"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKey"`
	ShortID     string `json:"shortId"`
}

type tcpSettings struct {
	Header *streamHeader `json:"header,omitempty"`
}

type wsSettings struct {
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers,omitempty"`
}

type grpcSettings struct {
	ServiceName string `json:"serviceName"`
}

type kcpSettings struct {
	Header streamHeader `json:"header"`
}

type streamHeader struct {
	Type string `json:"type"`
}

func orDefault(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

func marshalJSON(v any) (json.RawMessage, error) {
	buf, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(buf), nil
}
