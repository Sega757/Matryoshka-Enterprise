package guard

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
)

var toolNameRe = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)

// Action represents the canonical payload bound to Claims.ActionHash.
type Action struct {
	ToolName string         `json:"tool_name"`
	Args     map[string]any `json:"args"`
}

// ShellExec is the structured execution payload extracted from a verified Action.
type ShellExec struct {
	Command string
	Args    []string
	Cwd     string
}

// BindAction proves SHA256(actionJSON) == claims.ActionHash (constant-time)
// and parses those exact bytes without re-serialization.
func BindAction(actionJSON []byte, claims *Claims) (*Action, error) {
	sum := sha256.Sum256(actionJSON)
	gotHex := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(claims.ActionHash)) != 1 {
		return nil, reject("action_hash_mismatch", "SHA-256(action_json) != claims.action_hash")
	}

	dec := json.NewDecoder(bytes.NewReader(actionJSON))
	dec.DisallowUnknownFields()
	var act Action
	if err := dec.Decode(&act); err != nil {
		return nil, reject("bad_action_json", "action JSON decode failed")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, reject("bad_action_json", "trailing garbage in action JSON")
	}
	if !toolNameRe.MatchString(act.ToolName) || act.Args == nil {
		return nil, reject("bad_action_json", "invalid tool_name or nil args")
	}
	return &act, nil
}

// ParseShellExec extracts strictly typed {command, args, cwd} from a verified shell.exec action.
func ParseShellExec(act *Action) (*ShellExec, error) {
	if act.ToolName != "shell.exec" {
		return nil, reject("unknown_tool", act.ToolName)
	}
	for k := range act.Args {
		if k != "command" && k != "args" && k != "cwd" {
			return nil, reject("bad_args", "unexpected arg key: "+k)
		}
	}
	cmd, ok := act.Args["command"].(string)
	if !ok || cmd == "" {
		return nil, reject("bad_args", "command must be non-empty string")
	}
	cwd, ok := act.Args["cwd"].(string)
	if !ok || cwd == "" {
		return nil, reject("bad_args", "cwd must be non-empty string")
	}
	rawArgs, ok := act.Args["args"].([]any)
	if !ok {
		return nil, reject("bad_args", "args must be array of strings")
	}
	args := make([]string, 0, len(rawArgs))
	for _, item := range rawArgs {
		s, ok := item.(string)
		if !ok {
			return nil, reject("bad_args", "all args elements must be strings")
		}
		args = append(args, s)
	}
	return &ShellExec{Command: cmd, Args: args, Cwd: cwd}, nil
}
