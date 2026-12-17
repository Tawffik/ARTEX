package server

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Autopilot starts the next round by itself.
//
// Every round before this one started because a human sent a message. A tool
// waits for that; an engine decides. The autopilot is the smallest thing that
// makes the difference real: when no task is live, it takes the first queued
// round from a queue file, creates the task through the same manager path the
// UI uses, launches it, and writes the task id back into the file before the
// next tick so a restart cannot double-spend the same round.
//
// Off unless ARTEX_AUTOPILOT_QUEUE names a file. It never invents a target: the
// queue is the only source of work, and a round without a goal that passes the
// goal gate is skipped, not repaired.

const (
	autopilotQueueEnv    = "ARTEX_AUTOPILOT_QUEUE"
	autopilotIntervalEnv = "ARTEX_AUTOPILOT_INTERVAL_SECONDS"
)

type autopilotRound struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Goal        string `json:"goal"`
	State       string `json:"state"` // queued | running | done | failed
	TaskID      string `json:"task_id,omitempty"`
	StartedAt   string `json:"started_at,omitempty"`
	Note        string `json:"note,omitempty"`
}

type autopilotQueue struct {
	Rounds []autopilotRound `json:"rounds"`
}

func (s *Server) startAutopilot() {
	path := strings.TrimSpace(os.Getenv(autopilotQueueEnv))
	if path == "" {
		return
	}
	secs := 30
	if v := strings.TrimSpace(os.Getenv(autopilotIntervalEnv)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 5 {
			secs = n
		}
	}
	log.Printf("[autopilot] watching %s every %ds", path, secs)
	go s.autopilotLoop(path, time.Duration(secs)*time.Second)
}

func (s *Server) autopilotLoop(path string, every time.Duration) {
	// Let the server settle and the stores open before the first decision.
	select {
	case <-s.ctx.Done():
		return
	case <-time.After(5 * time.Second):
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s.autopilotTick(path)
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) autopilotTick(path string) {
	q, err := loadAutopilotQueue(path)
	if err != nil {
		log.Printf("[autopilot] queue unreadable (%v); no round started", err)
		return
	}
	if id := s.liveTaskID(); id != "" {
		return // a round is already running; one at a time is the rule
	}
	idx := -1
	for i, r := range q.Rounds {
		if strings.EqualFold(strings.TrimSpace(r.State), "queued") {
			idx = i
			break
		}
	}
	if idx < 0 {
		return
	}
	r := q.Rounds[idx]
	if err := goalGateCheck(r.Goal); err != nil {
		q.Rounds[idx].State = "failed"
		q.Rounds[idx].Note = "goal gate: " + err.Error()
		_ = saveAutopilotQueue(path, q)
		log.Printf("[autopilot] round %q refused by the goal gate: %v", r.ID, err)
		return
	}
	// Claim before launching: a crash between here and the launch leaves the
	// round marked running with no task id, which is visible and recoverable by
	// hand, rather than silently replayed on the next tick.
	q.Rounds[idx].State = "running"
	q.Rounds[idx].StartedAt = time.Now().UTC().Format(time.RFC3339)
	if err := saveAutopilotQueue(path, q); err != nil {
		log.Printf("[autopilot] could not claim round %q (%v); not starting it", r.ID, err)
		return
	}
	desc := strings.TrimSpace(r.Description)
	if desc == "" {
		desc = r.ID
	}
	task, err := s.m.CreateTaskWithOptions(desc, r.Goal, db.TaskCreateOptions{})
	if err != nil {
		q.Rounds[idx].State = "failed"
		q.Rounds[idx].Note = "create: " + err.Error()
		_ = saveAutopilotQueue(path, q)
		log.Printf("[autopilot] round %q could not create a task: %v", r.ID, err)
		return
	}
	s.launchTask(task, desc+" "+r.Goal, false)
	q.Rounds[idx].TaskID = task.ID
	_ = saveAutopilotQueue(path, q)
	log.Printf("[autopilot] started round %q as task #%s with no inbound message (queue %s)", r.ID, task.ID, path)
}

// liveTaskID returns the id of a task that is not in a terminal state, or "".
func (s *Server) liveTaskID() string {
	for _, t := range s.m.List() {
		if t == nil {
			continue
		}
		st := t.lifecycleSnapshot()
		if !isTerminalStatus(st.Status) {
			return t.ID
		}
	}
	return ""
}

func loadAutopilotQueue(path string) (autopilotQueue, error) {
	var q autopilotQueue
	b, err := os.ReadFile(path)
	if err != nil {
		return q, err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return q, fmt.Errorf("empty queue file")
	}
	if err := json.Unmarshal(b, &q); err != nil {
		return q, err
	}
	return q, nil
}

func saveAutopilotQueue(path string, q autopilotQueue) error {
	b, err := json.MarshalIndent(q, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
