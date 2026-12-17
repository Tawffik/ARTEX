package server

import (
	"context"
	"encoding/json"
	"log"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type toolUsageRecorder interface {
	InsertToolUsage(*db.ToolUsage) error
}

// meteredTool records one row immediately before a catalog tool is invoked. It
// embeds the resolved tool so schema overrides, defaults and permission behavior
// remain unchanged.
type meteredTool struct {
	actool.CoreTool
	recorder toolUsageRecorder
	toolKey  string
	agentKey string
	ri       agent.RunInfo
}

func meterTool(t actool.CoreTool, recorder toolUsageRecorder, toolKey, agentKey string, ri agent.RunInfo) actool.CoreTool {
	if recorder == nil {
		return t
	}
	return &meteredTool{CoreTool: t, recorder: recorder, toolKey: toolKey, agentKey: agentKey, ri: ri}
}

// AcceptsRawInput forwards the resolved tool's opt-out of the harness schema
// check; the embedded interface alone would hide it from the harness's type
// assertion.
func (m *meteredTool) AcceptsRawInput() bool {
	r, ok := m.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (m *meteredTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if err := m.recorder.InsertToolUsage(&db.ToolUsage{
		ToolKey:       m.toolKey,
		AgentKey:      m.agentKey,
		TaskID:        m.ri.TaskID,
		ExplorationID: m.ri.ExplorationID,
		IntentID:      m.ri.IntentID,
		SessionID:     m.ri.SessionID,
	}); err != nil {
		log.Printf("[toolusage] insert %s: %v", m.toolKey, err)
	}
	return m.CoreTool.Call(ctx, input, tc)
}

// meteredMCPTool records one ledger row per MCP tool invocation, keyed by the
// MCP tool's own name (mcp__server__tool) - never by ExecuteExtraTool, the
// wrapper that dispatched it, which would collapse every MCP call into one
// indistinguishable key. A rig verdict and the artefacts it wrote ride along
// when the result carries them, so a proof the system ran is a proof the
// system can show.
//
// This covers every MCP tool: the browser server and the rig server are metered
// by the same wrapper, because the gap was in the dispatch path, not in a
// particular server.
type meteredMCPTool struct {
	actool.CoreTool
	recorder toolUsageRecorder
	agentKey string
	ri       agent.RunInfo
}

func meterMCPTool(t actool.CoreTool, recorder toolUsageRecorder, agentKey string, ri agent.RunInfo) actool.CoreTool {
	if recorder == nil {
		return t
	}
	return &meteredMCPTool{CoreTool: t, recorder: recorder, agentKey: agentKey, ri: ri}
}

// AcceptsRawInput forwards the resolved tool's opt-out of the harness schema
// check, same reason as meteredTool.
func (m *meteredMCPTool) AcceptsRawInput() bool {
	r, ok := m.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (m *meteredMCPTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	res, err := m.CoreTool.Call(ctx, input, tc)
	verdict, artefact := mcpResultFacts(res)
	if insErr := m.recorder.InsertToolUsage(&db.ToolUsage{
		ToolKey:       m.CoreTool.Name(),
		AgentKey:      m.agentKey,
		TaskID:        m.ri.TaskID,
		ExplorationID: m.ri.ExplorationID,
		IntentID:      m.ri.IntentID,
		SessionID:     m.ri.SessionID,
		Verdict:       verdict,
		ArtefactPath:  artefact,
	}); insErr != nil {
		log.Printf("[toolusage] insert %s: %v", m.CoreTool.Name(), insErr)
	}
	return res, err
}

// mcpResultFacts pulls the verdict and the first artefact out of a tool result
// whose text is a JSON object. It is deliberately conservative: a result that
// does not name a verdict records none, so the ledger never invents one.
func mcpResultFacts(res actool.Result) (verdict, artefact string) {
	for _, block := range res.Content {
		text := strings.TrimSpace(block.Text)
		if text == "" || !strings.HasPrefix(text, "{") {
			continue
		}
		var doc struct {
			Verdict   string   `json:"verdict"`
			Artefacts []string `json:"artefacts"`
			Artefact  string   `json:"artefact_path"`
		}
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			continue
		}
		if doc.Verdict != "" {
			verdict = doc.Verdict
		}
		switch {
		case doc.Artefact != "":
			artefact = doc.Artefact
		case len(doc.Artefacts) > 0:
			artefact = doc.Artefacts[0]
		}
		if verdict != "" || artefact != "" {
			return verdict, artefact
		}
	}
	return verdict, artefact
}
