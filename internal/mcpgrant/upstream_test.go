package mcpgrant

import (
	"context"
	"errors"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
)

type testMintedUpstream struct {
	kind     string
	ctx      context.Context
	snapshot *outputguard.Snapshot
	closeErr error
	closed   bool
	taken    int
}

func (upstream *testMintedUpstream) TakeTransport() (mcp.Transport, error) {
	upstream.taken++
	if upstream.ctx != nil && upstream.ctx.Err() != nil || upstream.taken > 1 || upstream.closed {
		return nil, ErrGrant
	}
	return &mcp.StreamableClientTransport{MaxRetries: -1}, nil
}

func (upstream *testMintedUpstream) OutputGuard() (*outputguard.Snapshot, error) {
	return upstream.snapshot, nil
}

func (upstream *testMintedUpstream) Close(context.Context) error {
	upstream.closed = true
	return upstream.closeErr
}

func testCapture(t *testing.T, count int, mint func(context.Context, Record) (MintedUpstream, error)) (*Capture, []mcpdirectory.Binding) {
	t.Helper()
	ctx := grantContext(t)
	records := make([]Record, 0, count)
	bindings := make([]mcpdirectory.Binding, 0, count)
	for i := 0; i < count; i++ {
		record, binding := grantRecord(t, "https://mcp.example.org/mcp", "none", "", nil)
		record.AccountID = string(rune('a' + i))
		binding.AccountID = record.AccountID
		if i > 0 {
			record.ServerID = records[0].ServerID
			record.Account.ServerID = record.ServerID
			record.Server = records[0].Server
			binding.ServerID = record.ServerID
			binding.ServerRevision = record.Server.Revision
		}
		records = append(records, record)
		bindings = append(bindings, binding)
	}
	capture, err := NewCapture(ctx, "synthetic", 3, [32]byte{7}, records)
	if err != nil {
		t.Fatal(err)
	}
	capture.mint = mint
	return capture, bindings
}

func TestMintedUpstreamInterfaceOrderTakeAndGuardUnion(t *testing.T) {
	first, _ := outputguard.New([][]byte{[]byte("first-kind-secret")})
	second, _ := outputguard.New([][]byte{[]byte("second-kind-secret")})
	var order []string
	mintIndex := 0
	upstreams := []MintedUpstream{&testMintedUpstream{kind: "first", snapshot: first}, &secondTestMintedUpstream{testMintedUpstream: &testMintedUpstream{kind: "second", snapshot: second}}}
	capture, bindings := testCapture(t, 2, func(ctx context.Context, record Record) (MintedUpstream, error) {
		order = append(order, record.AccountID)
		upstream := upstreams[mintIndex]
		mintIndex++
		var base *testMintedUpstream
		switch typed := upstream.(type) {
		case *testMintedUpstream:
			base = typed
		case *secondTestMintedUpstream:
			base = typed.testMintedUpstream
		}
		base.ctx = ctx
		return upstream, nil
	})
	ctx := grantContext(t)
	launch, err := capture.Issue(ctx, "synthetic", 3, bindings)
	if err != nil || launch == nil {
		t.Fatal("mint failed")
	}
	if len(order) != 2 || order[0] != bindings[0].AccountID || order[1] != bindings[1].AccountID {
		t.Fatal("mint order did not match binding order")
	}
	handles := launch.Upstreams()
	if len(handles) != 2 {
		t.Fatal("launch lost upstreams")
	}
	if _, err := handles[0].TakeTransport(); err != nil {
		t.Fatal("first Take refused")
	}
	if _, err := handles[0].TakeTransport(); err == nil {
		t.Fatal("second Take was accepted")
	}
	guard, err := launch.Guard()
	if err != nil || guard == nil {
		t.Fatal("guard missing")
	}
	for _, secret := range []string{"first-kind-secret", "second-kind-secret"} {
		var output bytesBuffer
		writer, err := outputguard.NewWriter(guard, &output)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = writer.Write([]byte(secret))
		if err := writer.Close(); err != nil || output.String() != outputguard.Marker {
			t.Fatalf("guard missed %s", secret)
		}
	}
	if err := launch.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if len(launch.Upstreams()) != 0 {
		t.Fatal("closed launch exposed upstreams")
	}
	if _, err := handles[1].TakeTransport(); err == nil {
		t.Fatal("Take after launch Close succeeded")
	}
}

type secondTestMintedUpstream struct{ *testMintedUpstream }

type bytesBuffer struct{ data []byte }

func (b *bytesBuffer) Write(p []byte) (int, error) {
	b.data = append(b.data, p...)
	return len(p), nil
}
func (b *bytesBuffer) String() string { return string(b.data) }

func TestMintAbandonTransfersIncompleteCleanupAndCloseRetries(t *testing.T) {
	upstream := &testMintedUpstream{closeErr: ErrGrant}
	calls := 0
	capture, bindings := testCapture(t, 2, func(ctx context.Context, record Record) (MintedUpstream, error) {
		calls++
		if calls == 1 {
			upstream.ctx = ctx
			return upstream, nil
		}
		return nil, errors.New("mint refused")
	})
	ctx := grantContext(t)
	if launch, err := capture.Issue(ctx, "synthetic", 3, bindings); launch != nil || err != ErrGrant {
		t.Fatal("failed mint returned a launch")
	}
	if len(capture.doomed) != 1 || upstream.closed != true {
		t.Fatal("incomplete abandon did not transfer the retained upstream")
	}
	if err := capture.Close(ctx); err != ErrGrant || len(capture.doomed) != 1 {
		t.Fatal("failed capture close lost doomed handle")
	}
	upstream.closeErr = nil
	if err := capture.Close(ctx); err != nil || len(capture.doomed) != 0 {
		t.Fatal("capture Close did not retry and join doomed handle")
	}
}

func TestLaunchCloseRetryAndCancellation(t *testing.T) {
	ctx := grantContext(t)
	first := &testMintedUpstream{closeErr: ErrGrant}
	second := &testMintedUpstream{}
	launch := &Launch{cancel: func() {}, upstreams: []MintedUpstream{first, second}}
	if err := launch.Close(ctx); err != ErrGrant {
		t.Fatal("failed Close claimed success")
	}
	if err := launch.Close(ctx); err != ErrGrant {
		t.Fatal("Close did not retry retained upstream")
	}
	if len(launch.Upstreams()) != 2 {
		t.Fatal("failed Close did not retain all upstream state for retry")
	}
	first.closeErr = nil
	if err := launch.Close(ctx); err != nil {
		t.Fatal("Close retry failed")
	}
	if _, err := launch.Guard(); err != ErrGrant {
		t.Fatal("closed launch retained guard")
	}

	issueCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	capture, bindings := testCapture(t, 2, func(upstreamCtx context.Context, _ Record) (MintedUpstream, error) {
		return &testMintedUpstream{ctx: upstreamCtx}, nil
	})
	ctx = grantContext(t)
	issued, err := capture.Issue(issueCtx, "synthetic", 3, bindings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := issued.Close(ctx); err != nil {
			t.Errorf("cancelled launch cleanup failed: %v", err)
		}
	})
	cancel()
	handles := issued.Upstreams()
	if len(handles) != 2 {
		t.Fatal("launch lost upstreams")
	}
	for _, handle := range handles {
		if _, err := handle.TakeTransport(); err == nil {
			t.Fatal("cancelled upstream accepted Take")
		}
	}
}
