// Package proto defines the wire protocol shared between the server and the
// donated node clients. All messages are JSON over WebSocket.
package proto

// Message types exchanged on the node WebSocket (/ws/node).
const (
	TypeHello   = "hello"   // client -> server: first message after connect
	TypeWelcome = "welcome" // server -> client: registration confirmed
	TypeTask    = "task"    // server -> client: run a probe
	TypeResult  = "result"  // client -> server: probe finished
	TypePong    = "pong"    // client -> server: keepalive reply (info refresh)
)

// Probe names. "xray" is reserved for the next release (config testing).
const (
	ProbePing = "ping"
	ProbeHTTP = "http"
	ProbeTCP  = "tcp"
	ProbeUDP  = "udp"
	ProbeDNS  = "dns"
	ProbeXray = "xray" // reserved, not implemented yet
)

// Hello is the first message a client sends after opening the WebSocket.
// New nodes leave NodeID and Token empty; the server issues both.
type Hello struct {
	Type         string   `json:"type"` // "hello"
	Version      string   `json:"version"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	NodeID       string   `json:"node_id,omitempty"`
	Token        string   `json:"token,omitempty"`
	PublicIP     string   `json:"public_ip,omitempty"` // client-detected public IP (best effort)
	Capabilities []string `json:"capabilities"`
}

// Welcome confirms registration and tells the node where it sits on the map.
type Welcome struct {
	Type     string   `json:"type"` // "welcome"
	NodeID   string   `json:"node_id"`
	Token    string   `json:"token"`
	Status   string   `json:"status"` // trial | active | banned
	Location Location `json:"location"`
	Config   Config   `json:"config"`
}

// Config carries server-tuned runtime knobs for the node.
type Config struct {
	MaxConcurrent int `json:"max_concurrent"`
	TaskTimeoutMs int `json:"task_timeout_ms"`
}

// Location is the server-resolved geography of a node's exit IP.
type Location struct {
	CountryCode string `json:"country_code"` // ISO 3166-1 alpha-2, lowercase
	Country     string `json:"country"`
	City        string `json:"city"`
	ASN         string `json:"asn"`
	ISP         string `json:"isp"`
}

// Task is one probe execution request for one node.
type Task struct {
	Type      string `json:"type"` // "task"
	TaskID    string `json:"task_id"`
	CheckID   string `json:"check_id"`
	Probe     string `json:"probe"` // ping | http | tcp | udp | dns
	Target    string `json:"target"`
	Count     int    `json:"count,omitempty"`      // ping packets
	Port      int    `json:"port,omitempty"`       // tcp / udp
	TimeoutMs int    `json:"timeout_ms,omitempty"` // per-probe hard timeout
}

// TaskResult carries the outcome of one task back to the server.
type TaskResult struct {
	Type    string    `json:"type"` // "result"
	TaskID  string    `json:"task_id"`
	CheckID string    `json:"check_id"`
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
	Data    ProbeData `json:"data"`
}

// ProbeData is the unified result payload for all probes. Which fields are
// filled depends on the probe (see internal/probes).
type ProbeData struct {
	Method     string   `json:"method,omitempty"`     // icmp | tcp-ping | ...
	Received   int      `json:"received,omitempty"`   // ping: packets received
	Total      int      `json:"total,omitempty"`      // ping: packets sent
	MinMS      float64  `json:"min_ms,omitempty"`     // ping / aggregated times
	AvgMS      float64  `json:"avg_ms,omitempty"`
	MaxMS      float64  `json:"max_ms,omitempty"`
	IP         string   `json:"ip,omitempty"`         // resolved target IP
	StatusCode int      `json:"status_code,omitempty"` // http
	TimeMS     float64  `json:"time_ms,omitempty"`     // http / tcp / udp / dns total
	Records    []string `json:"records,omitempty"`     // dns
}
