package db

// A-04: the tool-seeding writers put `tools.schema` into a jsonb column without
// jsonbClean, so a schema that carries a NUL escape fails the write with SQLSTATE
// 22P05 ("unsupported Unicode escape sequence"). Captured bytes reach these
// schemas, so it is not a theoretical shape.
//
// This test drives the real writers through a fake driver, so what it asserts is
// the argument that would have reached PostgreSQL, not a helper's return value.

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"sync"
	"testing"
)

type captureConn struct {
	mu   *sync.Mutex
	args *[][]any
}

func (c captureConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c captureConn) Close() error                        { return nil }
func (c captureConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }

func (c captureConn) ExecContext(_ context.Context, _ string, a []driver.NamedValue) (driver.Result, error) {
	vals := make([]any, len(a))
	for i, nv := range a {
		vals[i] = nv.Value
	}
	c.mu.Lock()
	*c.args = append(*c.args, vals)
	c.mu.Unlock()
	return driver.RowsAffected(1), nil
}

type captureConnector struct {
	mu   *sync.Mutex
	args *[][]any
}

func (c captureConnector) Connect(context.Context) (driver.Conn, error) { return captureConn{c.mu, c.args}, nil }
func (c captureConnector) Driver() driver.Driver                        { return captureDriver{} }

type captureDriver struct{}

func (captureDriver) Open(string) (driver.Conn, error) { return nil, driver.ErrSkip }

// capturingDB returns a *DB whose every Exec is recorded.
func capturingDB(t *testing.T) (*DB, *[][]any) {
	t.Helper()
	mu := &sync.Mutex{}
	var args [][]any
	conn := sql.OpenDB(captureConnector{mu, &args})
	t.Cleanup(func() { _ = conn.Close() })
	return &DB{conn}, &args
}

// nulEscape is the six-byte escape json.Marshal writes for a NUL byte. It is valid
// in a `json` column and rejected by `jsonb` with 22P05, which is the whole defect.
const nulEscape = `\u0000`

func schemaWithNUL() json.RawMessage {
	return json.RawMessage(`{"properties":{"note":{"type":"string","default":"a` + nulEscape + `b"}}}`)
}

func TestToolWritersCleanJSONB(t *testing.T) {
	agents := json.RawMessage(`["planner"]`)

	cases := []struct {
		name string
		call func(*DB) error
	}{
		{"SeedTool", func(d *DB) error { return d.SeedTool("record_fact", "d", schemaWithNUL(), agents) }},
		{"UpsertToolForce", func(d *DB) error { return d.UpsertToolForce("record_fact", "d", schemaWithNUL(), agents) }},
		{"RefreshToolDefaults", func(d *DB) error { return d.RefreshToolDefaults("record_fact", "d", schemaWithNUL()) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, captured := capturingDB(t)
			if err := c.call(d); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if len(*captured) != 1 {
				t.Fatalf("%s: %d Exec call(s), want 1", c.name, len(*captured))
			}
			found := false
			for _, arg := range (*captured)[0] {
				b, ok := arg.([]byte)
				if !ok {
					continue
				}
				if bytes.Contains(b, []byte(nulEscape)) {
					found = true
					continue
				}
				if bytes.Contains(b, []byte(`"default":"a`)) {
					// the schema travelled, and it travelled without the escape
					return
				}
			}
			if found {
				t.Fatalf("%s passed a schema carrying %s to a jsonb column: PostgreSQL answers 22P05 and the "+
					"seed is lost", c.name, nulEscape)
			}
			t.Fatalf("%s: the schema did not reach the driver at all", c.name)
		})
	}
}
