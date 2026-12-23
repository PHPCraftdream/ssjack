package mcpjack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client"
	"github.com/PHPCraftdream/ssjack/internal/mcpflow"
)

func requestWithinLimit(params any) bool {
	encoded, err := json.Marshal(params)
	if err != nil {
		return false
	}
	// Reserve ample space for JSON-RPC keys, method escaping, and a maximum-size ID.
	const envelopeReserve = 256
	return len(encoded) <= mcpflow.MaxRequest-envelopeReserve
}

func (a *Adapter) Invoke(ctx context.Context, method string, params any, out any) error {
	if a == nil || a.client == nil || ctx == nil {
		return ErrInvalidConfig
	}
	switch method {
	case "tools/list", "tools/call":
	default:
		return ErrCall
	}
	if isNil(out) || reflect.ValueOf(out).Kind() != reflect.Pointer {
		return ErrCall
	}
	requestParams := asParams(params)
	if requestParams == nil || !requestWithinLimit(requestParams) {
		return ErrCall
	}
	if method == "tools/call" {
		value := reflect.ValueOf(params)
		if !value.IsValid() || value.Kind() != reflect.Map || value.IsNil() || value.Type().Key().Kind() != reflect.String || requestParams == nil {
			return ErrCall
		}
		name, ok := requestParams["name"].(string)
		if !ok || name == "" {
			return ErrCall
		}
		if forbidden(name) {
			return ErrForbiddenTool
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	raw, err := a.client.Call(callCtx, method, requestParams)
	if err != nil {
		return classifyError(err)
	}
	// Call returns a signed refusal of mcp-jack itself like an answer.
	var refusal struct {
		Error struct {
			Code any `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &refusal) == nil && refusal.Error.Code == jack.CodeEncryptionRequired {
		return ErrEncryption
	}
	var response map[string]json.RawMessage
	if json.Unmarshal(raw, &response) != nil || len(response) != 3 || string(response["jsonrpc"]) != `"2.0"` || len(response["id"]) == 0 {
		return ErrCall
	}
	result, hasResult := response["result"]
	responseError, hasError := response["error"]
	if hasResult == hasError || hasResult && len(result) == 0 || hasError && !validRPCError(responseError) {
		return ErrCall
	}
	if hasError {
		return ErrCall
	}
	if out == nil || json.Unmarshal(result, out) != nil {
		return ErrCall
	}
	return nil
}

func validRPCError(raw json.RawMessage) bool {
	var value map[string]json.RawMessage
	if json.Unmarshal(raw, &value) != nil || len(value) != 2 {
		return false
	}
	code, okCode := value["code"]
	message, okMessage := value["message"]
	var number int64
	var text string
	return okCode && json.Unmarshal(code, &number) == nil && okMessage && json.Unmarshal(message, &text) == nil
}

func asParams(value any) map[string]any {
	if value == nil {
		return map[string]any{}
	}
	data, err := json.Marshal(value)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var result map[string]any
	if err != nil || decoder.Decode(&result) != nil || result == nil {
		return nil
	}
	return result
}

func classifyError(err error) error {
	if errors.Is(err, errLoopbackUncertain) {
		return ErrUncertain
	}
	var httpErr *client.HTTPError
	if errors.As(err, &httpErr) {
		if httpErr.Code == jack.CodeEncryptionRequired {
			return ErrEncryption
		}
		return ErrSignedRejection
	}
	var unauth *client.UnauthenticatedResponseError
	if errors.As(err, &unauth) {
		return ErrUnsigned401
	}
	if errors.Is(err, errResponseLimit) {
		return ErrOversize
	}
	if errors.Is(err, errRouteFailure) || errors.Is(err, errEmptyRouteResponse) {
		return ErrRoute
	}
	if errors.Is(err, ErrSigning) {
		return ErrSigning
	}
	var redirect *client.RedirectRefusedError
	if errors.As(err, &redirect) {
		return ErrRoute
	}
	var jackErr *jack.Error
	if errors.As(err, &jackErr) {
		switch jackErr.Code {
		case jack.CodeUnknownServerKey:
			return ErrUntrustedSigner
		case jack.CodeEncryptionUnavailable:
			return ErrEncryption
		case jack.CodeSessionLimitExceeded:
			return ErrSignedRejection
		}
		return ErrUnverified
	}
	return ErrCall
}

// ListTools fetches one bounded legacy inventory page and omits protocol tools.
func (a *Adapter) ListTools(ctx context.Context) ([]json.RawMessage, error) {
	var result struct {
		Tools      []json.RawMessage `json:"tools"`
		NextCursor string            `json:"nextCursor"`
	}
	if err := a.Invoke(ctx, "tools/list", map[string]any{}, &result); err != nil {
		return nil, err
	}
	if result.NextCursor != "" || len(result.Tools) > 64 {
		return nil, ErrCall
	}
	tools := make([]json.RawMessage, 0, len(result.Tools))
	for _, raw := range result.Tools {
		var item struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(raw, &item) != nil || item.Name == "" {
			return nil, ErrCall
		}
		if !forbidden(item.Name) {
			tools = append(tools, append(json.RawMessage(nil), raw...))
			if len(tools) > 64 {
				return nil, ErrCall
			}
		}
	}
	if len(tools) > 192<<10 {
		return nil, ErrCall
	}
	return tools, nil
}
