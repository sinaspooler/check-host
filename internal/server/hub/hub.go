// Package hub owns the live WebSocket connections of donated nodes.
package hub

import (
	"crypto/sha256"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sinaspooler/check-host/internal/proto"
	"github.com/sinaspooler/check-host/internal/server/geo"
	"github.com/sinaspooler/check-host/internal/server/store"
)

const (
	writeWait  = 10 * time.Second
	pongWait   = 60 * time.Second
	pingPeriod = 30 * time.Second
	sendBuffer = 64
)

// NodeConn is one connected donated node.
type NodeConn struct {
	ID           string
	Location     proto.Location
	Capabilities map[string]bool
	Version      string
	OS           string
	Arch         string
	Busy         int // tasks in flight

	send chan []byte

	hub *Hub
}

// Hub keeps the registry of live connections.
type Hub struct {
	mu    sync.RWMutex
	conns map[string]*NodeConn

	store   *store.Store
	geo     *geo.Resolver
	handler ResultHandler // set by the jobs dispatcher

	resultSink func(nodeID string, res proto.TaskResult)
}

// ResultHandler receives every result arriving from any node.
type ResultHandler func(nodeID string, res proto.TaskResult)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin:     func(r *http.Request) bool { return true }, // nodes connect cross-origin
}

// New creates the hub.
func New(st *store.Store, gr *geo.Resolver) *Hub {
	return &Hub{
		conns:  map[string]*NodeConn{},
		store:  st,
		geo:    gr,
	}
}

// SetResultHandler wires the dispatcher's callback.
func (h *Hub) SetResultHandler(fn ResultHandler) {
	h.mu.Lock()
	h.resultSink = fn
	h.mu.Unlock()
}

// ConnectedCount reports how many nodes are live right now.
func (h *Hub) ConnectedCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.conns)
}

// LiveNodes snapshots the currently connected node metadata.
func (h *Hub) LiveNodes() []NodeInfo {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]NodeInfo, 0, len(h.conns))
	for _, c := range h.conns {
		out = append(out, NodeInfo{
			ID:       c.ID,
			Location: c.Location,
			OS:       c.OS,
			Arch:     c.Arch,
			Version:  c.Version,
			Busy:     c.Busy,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// NodeInfo is the public view of a live node.
type NodeInfo struct {
	ID       string         `json:"node_id"`
	Location proto.Location `json:"location"`
	OS       string         `json:"os"`
	Arch     string         `json:"arch"`
	Version  string         `json:"version"`
	Busy     int            `json:"busy"`
}

// PickNodes returns up to n connected nodes supporting the probe,
// preferring idle ones, skipping banned and (optionally) trial nodes.
func (h *Hub) PickNodes(probe string, n int, includeTrial bool) []*NodeConn {
	h.mu.RLock()
	defer h.mu.RUnlock()

	var candidates []*NodeConn
	for _, c := range h.conns {
		if !c.Capabilities[probe] {
			continue
		}
		st, err := h.store.GetNode(c.ID)
		if err != nil || st.Status == "banned" {
			continue
		}
		if st.Status == "trial" && !includeTrial {
			continue
		}
		candidates = append(candidates, c)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Busy < candidates[j].Busy })
	if len(candidates) > n {
		candidates = candidates[:n]
	}
	return candidates
}

// SendTask queues one task to a node. It returns false when the node is gone.
func (h *Hub) SendTask(c *NodeConn, task proto.Task) bool {
	buf, err := json.Marshal(task)
	if err != nil {
		return false
	}
	select {
	case c.send <- buf:
		h.mu.Lock()
		c.Busy++
		h.mu.Unlock()
		return true
	default:
		return false
	}
}

// ReleaseTask marks a node slot free after its task finished.
func (h *Hub) ReleaseTask(nodeID string) {
	h.mu.Lock()
	if c, ok := h.conns[nodeID]; ok && c.Busy > 0 {
		c.Busy--
	}
	h.mu.Unlock()
}

// HandleWS upgrades and serves one node connection until it drops.
func (h *Hub) HandleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	remoteIP := extractIP(r)

	defer conn.Close()

	// --- handshake ---
	conn.SetReadDeadline(time.Now().Add(pongWait))
	var hello proto.Hello
	if err := conn.ReadJSON(&hello); err != nil || hello.Type != proto.TypeHello {
		wsWriteError(conn, "expected hello")
		return
	}

	nodeConn, welcome, err := h.register(hello, remoteIP)
	if err != nil {
		wsWriteError(conn, err.Error())
		return
	}
	nodeConn.send = make(chan []byte, sendBuffer)
	nodeConn.hub = h

	welcomeBuf, _ := json.Marshal(welcome)
	if err := wsWrite(conn, welcomeBuf); err != nil {
		return
	}

	// register + writers
	h.mu.Lock()
	h.conns[nodeConn.ID] = nodeConn
	h.mu.Unlock()
	log.Printf("hub: node %s connected (%s/%s, %s %s, status=%s)", nodeConn.ID[:8],
		nodeConn.OS, nodeConn.Arch, nodeConn.Location.Country, nodeConn.Location.City, welcome.Status)

	defer func() {
		h.mu.Lock()
		delete(h.conns, nodeConn.ID)
		h.mu.Unlock()
		log.Printf("hub: node %s disconnected", nodeConn.ID[:8])
	}()

	go h.writePump(nodeConn, conn)

	// --- read loop ---
	for {
		var res proto.TaskResult
		if err := conn.ReadJSON(&res); err != nil {
			break
		}
		conn.SetReadDeadline(time.Now().Add(pongWait))
		if res.Type != proto.TypeResult || res.TaskID == "" {
			continue
		}
		h.ReleaseTask(nodeConn.ID)
		h.mu.RLock()
		sink := h.resultSink
		h.mu.RUnlock()
		if sink != nil {
			sink(nodeConn.ID, res)
		}
	}
}

func (h *Hub) writePump(c *NodeConn, conn *websocket.Conn) {
	ticker := time.NewTicker(pingPeriod)
	defer ticker.Stop()
	for {
		select {
		case buf, ok := <-c.send:
			if !ok {
				return
			}
			if err := wsWrite(conn, buf); err != nil {
				return
			}
		case <-ticker.C:
			conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// register authenticates (or creates) the node and returns its connection
// record plus the welcome payload.
func (h *Hub) register(hello proto.Hello, ip string) (*NodeConn, *proto.Welcome, error) {
	now := time.Now().UTC()

	var node store.Node
	var tokenOut string
	if hello.NodeID != "" && hello.Token != "" {
		n, err := h.store.GetNode(hello.NodeID)
		if err != nil || n.TokenHash != hashToken(hello.Token) {
			return nil, nil, errors.New("invalid node id or token; register a new node instead")
		}
		if n.Status == "banned" {
			return nil, nil, errors.New("this node has been banned by the administrator")
		}
		node = n
		tokenOut = hello.Token
	} else {
		id, tok, err := newCredentials()
		if err != nil {
			return nil, nil, err
		}
		node = store.Node{
			ID:        id,
			TokenHash: hashToken(tok),
			Status:    "trial",
			FirstSeen: now,
		}
		tokenOut = tok
	}

	node.IP = ip
	node.Version = hello.Version
	node.OS = hello.OS
	node.Arch = hello.Arch
	node.LastSeen = now
	node.Location = h.geo.Resolve(ip)
	if err := h.store.PutNode(node); err != nil {
		return nil, nil, err
	}

	caps := map[string]bool{}
	for _, c := range hello.Capabilities {
		caps[strings.ToLower(c)] = true
	}
	if len(caps) == 0 {
		for _, p := range []string{proto.ProbePing, proto.ProbeHTTP, proto.ProbeTCP, proto.ProbeUDP, proto.ProbeDNS} {
			caps[p] = true
		}
	}

	nc := &NodeConn{
		ID:           node.ID,
		Location:     node.Location,
		Capabilities: caps,
		Version:      node.Version,
		OS:           node.OS,
		Arch:         node.Arch,
	}

	return nc, &proto.Welcome{
		Type:     proto.TypeWelcome,
		NodeID:   node.ID,
		Token:    tokenOut,
		Status:   node.Status,
		Location: node.Location,
		Config:   proto.Config{MaxConcurrent: 4, TaskTimeoutMs: 30000},
	}, nil
}

// newCredentials generates a fresh node id + secret token pair.
func newCredentials() (string, string, error) {
	idBuf := make([]byte, 8)
	tokBuf := make([]byte, 24)
	if _, err := rand.Read(idBuf); err != nil {
		return "", "", err
	}
	if _, err := rand.Read(tokBuf); err != nil {
		return "", "", err
	}
	return hex.EncodeToString(idBuf), hex.EncodeToString(tokBuf), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte("check-host-node:" + token))
	return hex.EncodeToString(sum[:])
}

func extractIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func wsWrite(conn *websocket.Conn, buf []byte) error {
	conn.SetWriteDeadline(time.Now().Add(writeWait))
	return conn.WriteMessage(websocket.TextMessage, buf)
}

func wsWriteError(conn *websocket.Conn, msg string) {
	conn.SetWriteDeadline(time.Now().Add(writeWait))
	_ = conn.WriteJSON(map[string]string{"type": "error", "error": msg})
}
