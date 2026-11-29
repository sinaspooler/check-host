// Package jobs creates checks, fans tasks out to connected nodes and
// aggregates their results into a stored report.
package jobs

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/sinaspooler/check-host/internal/proto"
	"github.com/sinaspooler/check-host/internal/server/hub"
	"github.com/sinaspooler/check-host/internal/server/store"
	"github.com/sinaspooler/check-host/internal/server/validate"
)

const (
	defaultMaxNodes = 30
	checkDeadline   = 45 * time.Second
	trialPromotion  = 3 // successful tasks before a trial node goes public
)

// ErrNoNodes is returned when no live node can serve a check.
var ErrNoNodes = errors.New("no connected nodes can run this check right now — ask people to donate nodes!")

// Dispatcher owns the check lifecycle.
type Dispatcher struct {
	store *store.Store
	hub   *hub.Hub

	mu      sync.Mutex
	watched map[string]bool // checks whose deadline timer is armed
}

// New wires a dispatcher to hub + store.
func New(st *store.Store, h *hub.Hub) *Dispatcher {
	d := &Dispatcher{store: st, hub: h, watched: map[string]bool{}}
	h.SetResultHandler(d.onResult)
	return d
}

// Create runs a new check across the fleet and returns its id plus the
// assigned nodes. includeTrial lets fresh nodes participate too.
func (d *Dispatcher) Create(probe, target string, port, maxNodes int, includeTrial bool) (store.Check, []string, error) {
	if err := validate.Check(probe, target, port); err != nil {
		return store.Check{}, nil, err
	}
	if maxNodes <= 0 || maxNodes > defaultMaxNodes {
		maxNodes = defaultMaxNodes
	}

	nodes := d.hub.PickNodes(probe, maxNodes, includeTrial)
	if len(nodes) == 0 {
		return store.Check{}, nil, ErrNoNodes
	}

	id := newID()
	check := store.Check{
		ID:        id,
		Probe:     probe,
		Target:    target,
		MaxNodes:  maxNodes,
		Status:    "in-progress",
		CreatedAt: time.Now().UTC(),
	}
	if err := d.store.PutCheck(check); err != nil {
		return check, nil, err
	}

	timeoutMs := 30000
	assigned := make([]string, 0, len(nodes))
	for _, c := range nodes {
		task := proto.Task{
			Type:      proto.TypeTask,
			TaskID:    newID(),
			CheckID:   id,
			Probe:     probe,
			Target:    target,
			Port:      port,
			Count:     4,
			TimeoutMs: timeoutMs,
		}
		if err := d.store.PutTask(id, c.ID, store.TaskRow{NodeID: c.ID, TaskID: task.TaskID, Status: "pending"}); err != nil {
			log.Printf("jobs: put task failed: %v", err)
			continue
		}
		if !d.hub.SendTask(c, task) {
			d.store.PutTask(id, c.ID, store.TaskRow{NodeID: c.ID, TaskID: task.TaskID, Status: "error"})
			continue
		}
		_ = d.store.PutTask(id, c.ID, store.TaskRow{NodeID: c.ID, TaskID: task.TaskID, Status: "sent"})
		assigned = append(assigned, c.ID)
	}

	d.armDeadline(id)
	return check, assigned, nil
}

// onResult consumes one node result.
func (d *Dispatcher) onResult(nodeID string, res proto.TaskResult) {
	tasks, err := d.store.GetTasks(res.CheckID)
	if err != nil {
		return
	}
	var existing *store.TaskRow
	for i := range tasks {
		if tasks[i].NodeID == nodeID {
			existing = &tasks[i]
			break
		}
	}
	if existing == nil {
		return // unknown/stale task (node reconnected mid-check, ...)
	}

	status := "done"
	if !res.OK {
		status = "error"
	}
	buf, _ := json.Marshal(res)
	existing.Status = status
	existing.ResultJSON = buf
	_ = d.store.PutTask(res.CheckID, nodeID, *existing)

	d.bumpNode(nodeID, res.OK)
	d.maybeFinish(res.CheckID)
}

// bumpNode counts successful tasks and promotes trial nodes to active.
func (d *Dispatcher) bumpNode(nodeID string, ok bool) {
	if !ok {
		return
	}
	n, err := d.store.GetNode(nodeID)
	if err != nil {
		return
	}
	n.TasksDone++
	if n.Status == "trial" && n.TasksDone >= trialPromotion {
		n.Status = "active"
		log.Printf("jobs: node %s promoted to active", nodeID[:8])
	}
	n.LastSeen = time.Now().UTC()
	_ = d.store.PutNode(n)
}

func (d *Dispatcher) maybeFinish(checkID string) {
	check, err := d.store.GetCheck(checkID)
	if err != nil || check.Status != "in-progress" {
		return
	}
	tasks, err := d.store.GetTasks(checkID)
	if err != nil {
		return
	}
	for _, t := range tasks {
		if t.Status == "pending" || t.Status == "sent" {
			return
		}
	}
	check.Status = "done"
	_ = d.store.PutCheck(check)
	log.Printf("jobs: check %s done (%d node results)", checkID[:8], len(tasks))
}

func (d *Dispatcher) armDeadline(checkID string) {
	d.mu.Lock()
	if d.watched[checkID] {
		d.mu.Unlock()
		return
	}
	d.watched[checkID] = true
	d.mu.Unlock()

	time.AfterFunc(checkDeadline, func() {
		check, err := d.store.GetCheck(checkID)
		if err != nil || check.Status != "in-progress" {
			d.mu.Lock()
			delete(d.watched, checkID)
			d.mu.Unlock()
			return
		}
		tasks, _ := d.store.GetTasks(checkID)
		for _, t := range tasks {
			if t.Status == "pending" || t.Status == "sent" {
				t.Status = "timeout"
				_ = d.store.PutTask(checkID, t.NodeID, t)
				d.hub.ReleaseTask(t.NodeID)
			}
		}
		check.Status = "done"
		_ = d.store.PutCheck(check)
		log.Printf("jobs: check %s deadline reached, marked done", checkID[:8])
		d.mu.Lock()
		delete(d.watched, checkID)
		d.mu.Unlock()
	})
}

// Get returns the full report for one check.
func (d *Dispatcher) Get(checkID string) (*Report, error) {
	check, err := d.store.GetCheck(checkID)
	if err != nil {
		return nil, err
	}
	tasks, err := d.store.GetTasks(checkID)
	if err != nil {
		return nil, err
	}

	rep := &Report{
		Check: check,
		Nodes: make([]NodeResult, 0, len(tasks)),
	}
	for _, t := range tasks {
		nr := NodeResult{NodeID: t.NodeID, Status: t.Status}
		if t.ResultJSON != nil {
			var res proto.TaskResult
			if json.Unmarshal(t.ResultJSON, &res) == nil {
				nr.OK = res.OK
				nr.Error = res.Error
				nr.Data = res.Data
			}
		}
		if n, err := d.store.GetNode(t.NodeID); err == nil {
			nr.Location = n.Location
			nr.NodeStatus = n.Status
		}
		rep.Nodes = append(rep.Nodes, nr)
	}
	sort.Slice(rep.Nodes, func(i, j int) bool {
		a := rep.Nodes[i].Location.Country + ", " + rep.Nodes[i].Location.City
		b := rep.Nodes[j].Location.Country + ", " + rep.Nodes[j].Location.City
		return a < b
	})
	return rep, nil
}

// Report is the API payload for one check.
type Report struct {
	Check store.Check   `json:"check"`
	Nodes []NodeResult  `json:"nodes"`
}

// NodeResult is one node's contribution to a report.
type NodeResult struct {
	NodeID     string          `json:"node_id"`
	Status     string          `json:"status"` // pending | sent | done | error | timeout
	NodeStatus string          `json:"node_status,omitempty"`
	OK         bool            `json:"ok"`
	Error      string          `json:"error,omitempty"`
	Location   proto.Location  `json:"location"`
	Data       proto.ProbeData `json:"data"`
}

func newID() string {
	buf := make([]byte, 5)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
