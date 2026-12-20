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

func toolResponse(id json.RawMessage, result Result) object {
	raw, _ := json.Marshal(result)
	return response(id, object{
		"content":           []object{{"type": "text", "text": string(raw)}},
		"structuredContent": result,
		"isError":           result.State != "succeeded" && result.State != "pending_approval" && result.State != "running",
	})
}

// Serve processes newline-delimited JSON-RPC on the caller's private stdio
// pipes. There is one operation in flight. Control messages (notably
// notifications/cancelled) still arrive while the user is deciding.
func Serve(ctx context.Context, in io.Reader, out io.Writer, dispatch func(context.Context, Request) Result) error {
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
	completed := make(chan Result, 1)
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
		case r := <-completed:
			reply = toolResponse(active, r)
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
					reply = response(rpc.ID, object{"tools": tools()})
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
				req, ok := Parse(p.Args, p.Name)
				if !ok {
					reply = reject(rpc.ID, -32602)
					break
				}
				active = rpc.ID
				stop = startCall(ctx, req, dispatch, completed)
				continue
			}
		}
		if send.Encode(reply) != nil {
			return errProtocol
		}
	}
}

// Serve owns the cancel function until it receives the result or closes.
func startCall(ctx context.Context, req Request, dispatch func(context.Context, Request) Result, done chan<- Result) context.CancelFunc {
	child, cancel := context.WithCancel(ctx)
	go func() {
		defer cancel()
		done <- dispatch(child, req)
	}()
	return cancel
}
