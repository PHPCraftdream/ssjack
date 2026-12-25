// Package cleanenv lets the tests run inside an ssjack session. Imported for its
// effect, it removes what such a session passes to its programs: otherwise the
// tests write into the session's log and read its connection descriptors.
package cleanenv

import (
	"os"

	"github.com/PHPCraftdream/ssjack/internal/broker"
	"github.com/PHPCraftdream/ssjack/internal/lifelog"
	"github.com/PHPCraftdream/ssjack/internal/mcpchannel"
)

// done marks the children of a test, whose variables are set on purpose.
const done = "SSJACK_TEST_CLEAN_ENVIRONMENT"

func init() {
	if os.Getenv(done) != "" {
		return
	}
	for _, name := range []string{broker.EnvFile, broker.EnvToken, broker.EnvSession, broker.EnvEndpoint, broker.EnvPin, mcpchannel.Env, lifelog.Env} {
		_ = os.Unsetenv(name)
	}
	_ = os.Setenv(done, "1")
}
