package harness

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"
)

var errProtocol = errors.New("invalid or interrupted local agent transport")

func validID(id json.RawMessage) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	if id[0] == '"' {
		return true
	}
	_, err := strconv.ParseInt(string(id), 10, 64)
	return err == nil
}

func response(id json.RawMessage, result any) object {
	return object{"jsonrpc": "2.0", "id": id, "result": result}
}

func reject(id json.RawMessage, code int) object {
	return object{"jsonrpc": "2.0", "id": id, "error": object{"code": code, "message": "Invalid or unavailable Bunker request"}}
}

func toolResponse(id json.RawMessage, result any, failed bool) object {
	raw, _ := json.Marshal(result)
	return response(id, object{
		"content":           []object{{"type": "text", "text": string(raw)}},
		"structuredContent": result,
		"isError":           failed,
	})
}

// Tool extends discovery and dispatch without extending the daemon's signed
// deployment contract. Prepare validates arguments before starting any work.
type Tool struct {
	Name, Description string
	InputSchema       map[string]any
	Prepare           func(json.RawMessage) Call
}

// A nil Call means invalid parameters. Return only public structured results.
type Call func(context.Context) (result any, failed bool)

func prepareCall(name string, args json.RawMessage, dispatch func(context.Context, Request) Result, extra []Tool) Call {
	for _, tool := range extra {
		if name == tool.Name {
			return tool.Prepare(args)
		}
	}
	req, ok := Parse(args, name)
	if !ok || dispatch == nil {
		return nil
	}
	return func(ctx context.Context) (any, bool) {
		r := dispatch(ctx, req)
		return r, r.State != "succeeded" && r.State != "pending_approval" && r.State != "running"
	}
}

// Serve processes newline-delimited JSON-RPC on the caller's private stdio
// pipes. There is one operation in flight. Control messages (notably
// notifications/cancelled) still arrive while the user is deciding. With
// no daemon dispatch, only the explicitly supplied tools are available.
func Serve(ctx context.Context, in io.Reader, out io.Writer, dispatch func(context.Context, Request) Result, extra ...Tool) error {
	var available []object
	if dispatch != nil {
		available = tools()
	}
	for _, tool := range extra {
		available = append(available, object{"name": tool.Name, "description": tool.Description, "inputSchema": tool.InputSchema})
	}
	ctx, closeServer := context.WithCancel(ctx)
	defer closeServer()
	lines := make(chan []byte)
	go func() {
		defer close(lines)
		scan := bufio.NewScanner(in)
		scan.Buffer(make([]byte, 4096), MaxRequest+1)
		for scan.Scan() {
			select {
			case lines <- bytes.Clone(scan.Bytes()):
			case <-ctx.Done():
				return
			}
		}
	}()
	send := json.NewEncoder(out)
	initialized, ready := false, false
	var active json.RawMessage
	var stop context.CancelFunc
	completed := make(chan object, 1)
	defer func() {
		if stop != nil {
			stop()
			<-completed
		}
	}()
	for {
		var reply object
		select {
		case <-ctx.Done():
			return ctx.Err()
		case reply = <-completed:
			stop()
			stop = nil
			active = nil
		case line, ok := <-lines:
			if !ok {
				return nil
			}
			var rpc rpcRequest
			if !uniqueJSON(line) || json.Unmarshal(line, &rpc) != nil || rpc.JSONRPC != "2.0" {
				reply = reject(nil, -32600)
				break
			}
			if len(rpc.ID) == 0 {
				switch rpc.Method {
				case "notifications/initialized":
					ready = initialized
				case "notifications/cancelled":
					var params struct {
						ID json.RawMessage `json:"requestId"`
					}
					if stop != nil && json.Unmarshal(rpc.Params, &params) == nil && bytes.Equal(params.ID, active) {
						stop()
					}
				}
				continue
			}
			if !validID(rpc.ID) {
				reply = reject(nil, -32600)
				break
			}
			reply = reject(rpc.ID, -32601)
			switch rpc.Method {
			case "initialize":
				var p struct {
					Version string `json:"protocolVersion"`
				}
				if initialized || json.Unmarshal(rpc.Params, &p) != nil || p.Version == "" {
					reply = reject(rpc.ID, -32602)
					break
				}
				switch p.Version {
				case "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25":
				default:
					p.Version = "2025-06-18"
				}
				initialized = true
				reply = response(rpc.ID, object{"protocolVersion": p.Version, "capabilities": object{"tools": object{}},
					"serverInfo": object{"name": "bunker-local", "version": "1.0.0"}})
			case "ping":
				reply = response(rpc.ID, object{})
			case "tools/list":
				if ready {
					reply = response(rpc.ID, object{"tools": available})
				}
			case "tools/call":
				if !ready {
					break
				}
				if stop != nil {
					reply = reject(rpc.ID, -32001)
					break
				}
				var p struct {
					Name string          `json:"name"`
					Args json.RawMessage `json:"arguments"`
					Meta json.RawMessage `json:"_meta"`
				}
				d := json.NewDecoder(bytes.NewReader(rpc.Params))
				d.DisallowUnknownFields()
				if d.Decode(&p) != nil || p.Name == "" {
					reply = reject(rpc.ID, -32602)
					break
				}
				if p.Args == nil {
					p.Args = json.RawMessage("{}")
				}
				call := prepareCall(p.Name, p.Args, dispatch, extra)
				if call == nil {
					reply = reject(rpc.ID, -32602)
					break
				}
				active = rpc.ID
				stop = startCall(ctx, rpc.ID, call, completed)
				continue
			}
		}
		if send.Encode(reply) != nil {
			return errProtocol
		}
	}
}

// Serve owns the cancel function until it receives the result or closes.
func startCall(ctx context.Context, id json.RawMessage, call Call, done chan<- object) context.CancelFunc {
	child, cancel := context.WithCancel(ctx)
	go func() {
		defer cancel()
		result, failed := call(child)
		done <- toolResponse(id, result, failed)
	}()
	return cancel
}
