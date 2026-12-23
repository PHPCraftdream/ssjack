package apptransport

import (
	"context"

	"github.com/PHPCraftdream/ssjack/internal/remote"

	server "github.com/PHPCraftdream/ssjack/internal/apptransport/internal/server"
)

const (
	EnvEndpoint = server.EnvEndpoint
	EnvToken    = server.EnvToken
	EnvPin      = server.EnvPin
	Protocol    = server.Protocol
)

const (
	ChunkSize = server.ChunkSize
)

type (
	Bootstrap    = server.Bootstrap
	InfoOutput   = server.InfoOutput
	Server       = server.Server
	StartInput   = server.StartInput
	StartOutput  = server.StartOutput
	InputInput   = server.InputInput
	InputOutput  = server.InputOutput
	JobInput     = server.JobInput
	ReadOutput   = server.ReadOutput
	CancelOutput = server.CancelOutput
)

func Listen(parent context.Context, profile string, runner remote.StreamRunner) (*Server, error) {
	return server.Listen(parent, profile, runner)
}

func Environment(base []string, bootstrap Bootstrap) []string {
	return server.Environment(base, bootstrap)
}

func IsEnvironmentName(name string) bool {
	return server.IsEnvironmentName(name)
}
