package remotelink

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/PHPCraftdream/ssjack/internal/mcpbridge"
	"github.com/PHPCraftdream/ssjack/internal/mcpchannel"
	"github.com/PHPCraftdream/ssjack/internal/mcpjson"
	"github.com/PHPCraftdream/ssjack/internal/wire"
)

type remoteOrdinal struct {
	Ordinal int `json:"ordinal"`
}

// ChannelHandler serves the channel of one connection from the bridge.
type ChannelHandler struct {
	Bridge  *mcpbridge.Runtime
	Ordinal int
}

func (h ChannelHandler) Close(ctx context.Context) error {
	return h.Bridge.CloseBinding(ctx, h.Ordinal)
}

func (h ChannelHandler) Describe(ctx context.Context) ([]byte, error) {
	request, err := wire.Encode(remoteOrdinal{Ordinal: h.Ordinal})
	if err != nil {
		return nil, mcpchannel.ErrSetup
	}
	reply, handled := h.Bridge.Handle(ctx, wire.Request{Operation: mcpbridge.OpDescribe, Data: request})
	if !handled || !reply.OK {
		return nil, mcpchannel.ErrSetup
	}
	var envelope mcpbridge.InventoryEnvelope
	if wire.Decode(reply.Data, &envelope) != nil || envelope.Inventory == "" || len(envelope.Inventory) > mcpchannel.MaxInventoryBytes {
		return nil, mcpchannel.ErrSetup
	}
	if _, err := mcpjson.Decode([]byte(envelope.Inventory), mcpchannel.MaxInventoryBytes, 32, mcpbridge.MaxMaskNodes); err != nil {
		return nil, mcpchannel.ErrSetup
	}
	decoder := json.NewDecoder(bytes.NewReader([]byte(envelope.Inventory)))
	decoder.UseNumber()
	var inventory mcpbridge.InventoryOutput
	if decoder.Decode(&inventory) != nil || inventory.Ordinal != h.Ordinal {
		return nil, mcpchannel.ErrSetup
	}
	return []byte(envelope.Inventory), nil
}

func (h ChannelHandler) Call(ctx context.Context, tool string, raw []byte) ([]byte, error) {
	request, err := wire.Encode(mcpbridge.CallInput{Ordinal: h.Ordinal, Tool: tool, Arguments: string(raw)})
	if err != nil {
		return nil, mcpchannel.ErrSetup
	}
	reply, handled := h.Bridge.Handle(ctx, wire.Request{Operation: mcpbridge.OpCall, Data: request})
	if !handled || !reply.OK {
		return nil, mcpchannel.ErrSetup
	}
	var output mcpbridge.CallOutput
	if wire.Decode(reply.Data, &output) != nil || len(output.Result) > mcpchannel.MaxResultBytes || !json.Valid([]byte(output.Result)) {
		return nil, mcpchannel.ErrSetup
	}
	return []byte(output.Result), nil
}
