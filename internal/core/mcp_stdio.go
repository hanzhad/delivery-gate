package core

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

func registerAdapterTools(mode ToolMode, tools []AdapterMCPTool) (map[string]AdapterMCPTool, []string, error) {
	seen := map[string]bool{}
	byMode := map[string]AdapterMCPTool{}
	var order []string
	for _, tl := range tools {
		if tl.Name == "" || tl.Name != strings.TrimSpace(tl.Name) {
			return nil, nil, fmt.Errorf("bad tool name: %q", tl.Name)
		}
		low := strings.ToLower(tl.Name)
		if ReservedMCPTools[low] || seen[low] {
			return nil, nil, fmt.Errorf("mcp tool collision: %s", tl.Name)
		}
		if tl.Mode != ToolModeRO && tl.Mode != ToolModeRW {
			return nil, nil, fmt.Errorf("bad mode: %s", tl.Mode)
		}
		if tl.InputSchema == nil || tl.InputSchema["type"] != "object" {
			return nil, nil, fmt.Errorf("bad input_schema: %s", tl.Name)
		}
		seen[low] = true
		if tl.Mode == mode {
			byMode[tl.Name] = tl
			order = append(order, tl.Name)
		}
	}
	return byMode, order, nil
}

func checkJSONSchemaType(tp string, v any) bool {
	switch tp {
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "integer":
		switch n := v.(type) {
		case int, int64, int32:
			return true
		case float64:
			return !math.IsNaN(n) && !math.IsInf(n, 0) && math.Trunc(n) == n
		}
		return false
	case "number":
		switch n := v.(type) {
		case int, int64, int32:
			return true
		case float64:
			return !math.IsNaN(n) && !math.IsInf(n, 0)
		}
		return false
	case "array":
		switch v.(type) {
		case []any, []string, []map[string]any:
			return true
		}
		return false
	case "object":
		_, ok := v.(map[string]any)
		return ok
	}
	return true
}

func validateAdapterArgs(schema, args map[string]any) string {
	for _, rk := range toStrSlice(schema["required"]) {
		if _, exists := args[rk]; !exists {
			return "missing required argument: " + rk
		}
	}
	props, _ := schema["properties"].(map[string]any)
	if add, ok := schema["additionalProperties"].(bool); ok && !add {
		for k := range args {
			if _, exists := props[k]; !exists {
				return "unknown argument: " + k
			}
		}
	}
	for k, v := range args {
		if spec, ok := props[k].(map[string]any); ok {
			if tp, ok := spec["type"].(string); ok && !checkJSONSchemaType(tp, v) {
				return "bad argument type: " + k
			}
		}
	}
	return ""
}

func adapterToolInputSchema(raw map[string]any) map[string]any {
	schema := DeepMerge(nil, raw)
	if schema == nil {
		schema = map[string]any{"type": "object"}
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok || props == nil {
		props = map[string]any{}
		schema["properties"] = props
	}
	if _, exists := props["project_root"]; !exists {
		props["project_root"] = map[string]any{
			"type":        "string",
			"description": "Absolute path to the repository root containing .delivery-gate/config.json",
		}
	}
	return schema
}

func (s *MCPServer) callAdapterTool(ctx context.Context, tool AdapterMCPTool, args map[string]any, sessPtr *string) map[string]any {
	if msg := validateAdapterArgs(adapterToolInputSchema(tool.InputSchema), args); msg != "" {
		return mcpErr("INVALID_ARGS", msg)
	}
	if s.adapterRunner == nil {
		return mcpErr("BLOCKED_INFRA", "adapter tool runner unavailable")
	}
	rawRes, err := s.adapterRunner(ctx, tool, args, sessPtr)
	if err != nil {
		return mcpErr(errCodeOf(err), s.redactStr(err.Error()))
	}
	res, _ := s.redactVal(copyMap(rawRes)).(map[string]any)
	if _, hasOK := res["ok"]; !hasOK {
		res["ok"] = true
	}
	return res
}

func readJSONRPCMessage(br *bufio.Reader) (string, bool, error) {
	for {
		line, err := br.ReadString('\n')
		if err != nil && line == "" {
			return "", false, err
		}
		s := strings.TrimSpace(line)
		if s == "" {
			if err != nil {
				return "", false, err
			}
			continue
		}
		if strings.HasPrefix(s, "{") || !strings.Contains(s, ":") {
			return s, false, nil
		}
		hdr := map[string]string{}
		for s != "" {
			if k, v, ok := strings.Cut(s, ":"); ok {
				hdr[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
			nextLine, rErr := br.ReadString('\n')
			if rErr != nil && nextLine == "" {
				break
			}
			s = strings.TrimSpace(nextLine)
		}
		n, _ := strconv.Atoi(hdr["content-length"])
		if n <= 0 {
			return "", true, nil
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", true, err
		}
		return string(buf), true, nil
	}
}

func writeJSONRPCMessage(w io.Writer, rid any, framed bool, res, rpcErr any) error {
	msg := map[string]any{"jsonrpc": "2.0", "id": rid}
	if rpcErr != nil {
		msg["error"] = rpcErr
	} else {
		msg["result"] = res
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if framed {
		_, err = fmt.Fprintf(w, "Content-Length: %d\r\n\r\n%s", len(b), b)
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

// ServeStdio serves JSON-RPC 2.0 MCP requests over stdin/stdout streams.
func ServeStdio(ctx context.Context, server *MCPServer, stdin io.Reader, stdout io.Writer) error {
	if server == nil {
		return errors.New("ServeStdio requires an injected MCPServer instance")
	}
	br := bufio.NewReader(stdin)
	for {
		raw, framed, err := readJSONRPCMessage(br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		var req map[string]any
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			if wErr := writeJSONRPCMessage(stdout, nil, framed, nil, map[string]any{"code": -32700, "message": "Parse error"}); wErr != nil {
				return wErr
			}
			continue
		}
		rid, hasID := req["id"]
		if !hasID {
			continue
		}
		method, _ := req["method"].(string)
		params, _ := req["params"].(map[string]any)
		var res map[string]any
		switch method {
		case "initialize":
			res = map[string]any{
				"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{"name": "delivery-gate-" + string(server.Mode), "version": server.serverVersion},
			}
		case "ping":
			res = map[string]any{}
		case "tools/list":
			res = map[string]any{"tools": server.ListTools()}
		case "tools/call":
			tName, _ := params["name"].(string)
			args, _ := params["arguments"].(map[string]any)
			var r map[string]any
			if rawArgs, exists := params["arguments"]; exists && rawArgs != nil && args == nil {
				r = mcpErr("INVALID_ARGS", "arguments must be an object")
			} else {
				r = server.CallTool(ctx, tName, args)
			}
			textBytes, _ := json.Marshal(r)
			okVal, hasOK := r["ok"].(bool)
			isErr := hasOK && !okVal
			if isErr && tName == "pr_gate_status" {
				errVal, _ := r["error"].(string)
				statusVal, _ := r["status"].(string)
				if errVal == "" && statusVal != "" {
					isErr = false
				}
			}
			res = map[string]any{
				"content": []map[string]any{{"type": "text", "text": string(textBytes)}}, "structuredContent": r, "isError": isErr,
			}
		default:
			if wErr := writeJSONRPCMessage(stdout, rid, framed, nil, map[string]any{"code": -32601, "message": "Method not found: " + method}); wErr != nil {
				return wErr
			}
			continue
		}
		if wErr := writeJSONRPCMessage(stdout, rid, framed, res, nil); wErr != nil {
			return wErr
		}
	}
}
