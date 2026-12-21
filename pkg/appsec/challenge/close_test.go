package challenge

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

// TestClose_StopsPreWarmer is the regression guard for the pre-warmer goroutine
// leak: before the fix, Close() closed the wazero runtime but left
// dynamicModulePreWarmer ticking against it forever (logging
// "runtime closed with exit_code(0)" once per epoch, per leaked goroutine, and
// growing on every reload). goleak asserts the goroutine is gone after Close().
func TestClose_StopsPreWarmer(t *testing.T) {
	if testing.Short() {
		t.Skip("constructor pays the initial dynamic-module obfuscation cost (~seconds); skipped in -short")
	}

	rt, err := NewChallengeRuntime(t.Context(),
		WithMasterSecret([]byte("0123456789abcdef0123456789abcdef")),
	)
	require.NoError(t, err)
	require.NotNil(t, rt.preWarmCancel, "constructor must wire the pre-warmer cancel func")

	// Let the pre-warmer goroutine reach its select before we stop it.
	time.Sleep(100 * time.Millisecond)

	start := time.Now()
	require.NoError(t, rt.Close(t.Context()))
	require.Less(t, time.Since(start), time.Second,
		"Close() cancels the pre-warmer and returns promptly when idle")

	// No lingering pre-warmer (or wazero runtime) goroutines after Close().
	goleak.VerifyNone(t)
}

// TestClose_DuringInFlightObfuscation is the regression guard for #4930:
// Close() must wait for any in-flight WASM obfuscation (whether started by
// a request-path ObfuscateJS call or by the background pre-warmer) before
// closing the wazero runtime, rather than freeing WASM memory under running
// code (SIGSEGV on Linux / STOP_PENDING hang on Windows).
func TestClose_DuringInFlightObfuscation(t *testing.T) {
	if testing.Short() {
		t.Skip("runs real WASM obfuscation; skipped in -short")
	}

	var sb strings.Builder
	for i := range 60 {
		fmt.Fprintf(&sb, "function f%d(a,b){var c=a+%d;if(c>b){return c*%d}return 'x%d'+b}\n", i, i, i+1, i)
	}
	js := sb.String()

	t.Run("direct ObfuscateJS", func(t *testing.T) {
		rt, err := NewChallengeRuntime(t.Context(),
			WithMasterSecret([]byte("0123456789abcdef0123456789abcdef")),
			withoutPreWarm(),
		)
		require.NoError(t, err)

		done := make(chan error, 1)
		go func() {
			_, obfErr := rt.ObfuscateJS(t.Context(), js)
			done <- obfErr
		}()

		// Give ObfuscateJS time to enter compiled WASM code.
		time.Sleep(500 * time.Millisecond)

		require.NoError(t, rt.Close(t.Context()))

		select {
		case obfErr := <-done:
			require.NoError(t, obfErr, "in-flight ObfuscateJS should finish cleanly before runtime closes")
		case <-time.After(5 * time.Second):
			t.Fatal("in-flight ObfuscateJS did not return before Close() completed")
		}

		// Calling ObfuscateJS after Close must fail cleanly rather than crash.
		_, afterErr := rt.ObfuscateJS(t.Context(), "var x = 1;")
		require.Error(t, afterErr)

		// Close must be idempotent.
		require.NoError(t, rt.Close(t.Context()))

		goleak.VerifyNone(t)
	})

	t.Run("pre-warmer mid-obfuscation", func(t *testing.T) {
		rt, err := NewChallengeRuntime(t.Context(),
			WithMasterSecret([]byte("0123456789abcdef0123456789abcdef")),
			withoutPreWarm(),
		)
		require.NoError(t, err)

		// Pin the clock inside the lead-time window before the next boundary and
		// use a 1s lead time so the first tick enters dynamicModuleForEpoch.
		rt.keys.rotationInterval = 4 * time.Second
		pinned := time.Unix(1003, 500_000_000) // 0.5s before epoch boundary 1004
		rt.keys.now = func() time.Time { return pinned }

		rt.startPreWarmer(t.Context())

		// First tick fires at 1s and begins obfuscating epoch 251 (~3s of WASM).
		time.Sleep(1500 * time.Millisecond)

		require.NoError(t, rt.Close(t.Context()))

		// Close must be idempotent.
		require.NoError(t, rt.Close(t.Context()))

		goleak.VerifyNone(t)
	})
}
