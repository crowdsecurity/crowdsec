package journalctlacquisition

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/go-cs-lib/cstest"

	"github.com/crowdsecurity/crowdsec/pkg/metrics"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

// readTimeout is only ever reached when a line never arrives: it's generous on
// purpose, so that a slow machine doesn't turn into a test failure.
const readTimeout = 10 * time.Second

// quietPeriod is how long we wait to confirm that no extra line shows up. Kept
// short on purpose: a line slower than this is missed, which is better than
// failing at random on a loaded machine.
const quietPeriod = 100 * time.Millisecond

func TestConfigureDSN(t *testing.T) {
	cstest.SkipOnWindows(t)

	ctx := t.Context()

	tests := []struct {
		dsn     string
		wantErr string
	}{
		{
			dsn:     "asd://",
			wantErr: "invalid DSN asd:// for journalctl source, must start with journalctl://",
		},
		{
			dsn:     "journalctl://",
			wantErr: "empty journalctl:// DSN",
		},
		{
			dsn:     "journalctl://foobar=42",
			wantErr: "unsupported key foobar in journalctl DSN",
		},
		{
			dsn:     "journalctl://filters=%ZZ",
			wantErr: "could not parse journalctl DSN: invalid URL escape \"%ZZ\"",
		},
		{
			dsn: "journalctl://filters=_UID=42?log_level=warn",
		},
		{
			dsn:     "journalctl://filters=_UID=1000&log_level=foobar",
			wantErr: `not a valid logrus Level: "foobar"`,
		},
		{
			dsn: "journalctl://filters=_UID=1000&log_level=warn&since=yesterday",
		},
	}

	for _, tc := range tests {
		t.Run(tc.dsn, func(t *testing.T) {
			f := Source{}
			logger, _ := logtest.NewNullLogger()
			err := f.ConfigureByDSN(ctx, tc.dsn, map[string]string{"type": "testtype"}, logrus.NewEntry(logger), "")
			cstest.RequireErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestOneShot(t *testing.T) {
	cstest.SkipOnWindows(t)

	ctx := t.Context()

	tests := []struct {
		config    string
		wantErr   string
		wantLines int
		wantLog   []string
	}{
		{
			config: `
source: journalctl
mode: cat
journalctl_filter:
 - "-_UID=42"`,
			wantErr: "exit status 1",
			wantLog: []string{
				"Got stderr: journalctl: invalid option -- '_'",
			},
			wantLines: 0,
		},
		{
			config: `
source: journalctl
mode: cat
journalctl_filter:
 - _SYSTEMD_UNIT=ssh.service`,
			wantLines: 14,
		},
	}
	for _, ts := range tests {
		t.Run(ts.config, func(t *testing.T) {
			out := make(chan pipeline.Event, 100)
			j := Source{}

			logger, hook := logtest.NewNullLogger()

			err := j.Configure(ctx, []byte(ts.config), logrus.NewEntry(logger), metrics.AcquisitionMetricsLevelNone)
			require.NoError(t, err)

			err = j.OneShot(ctx, out)
			cstest.RequireErrorContains(t, err, ts.wantErr)

			for _, wantMessage := range ts.wantLog {
				cstest.RequireLogContains(t, hook, wantMessage)
			}

			if ts.wantErr != "" {
				return
			}

			assert.Len(t, out, ts.wantLines)
		})
	}
}

func TestStreaming(t *testing.T) {
	cstest.SkipOnWindows(t)

	ctx := t.Context()
	// The Python fixture must flush its output before it sleeps in follow mode.
	t.Setenv("PYTHONUNBUFFERED", "1")
	fixture := os.Getenv("USE_SYSTEM_JOURNALCTL") == ""

	type streamCase struct {
		config    string
		wantErr   string
		wantLines int
		follow    bool
	}

	tests := []streamCase{
		{
			config: `
source: journalctl
mode: cat
journalctl_filter:
 - _SYSTEMD_UNIT=ssh.service`,
			wantLines: 14,
		},
	}
	if fixture {
		tests = append(tests, streamCase{
			config: `
source: journalctl
mode: tail
journalctl_filter:
 - _SYSTEMD_UNIT=ssh.service`,
			wantLines: 14,
			follow:    true,
		})
	}
	for idx, ts := range tests {
		t.Run(strconv.Itoa(idx), func(t *testing.T) {
			pidFile := filepath.Join(t.TempDir(), "journalctl.pid")
			t.Setenv("CROWDSEC_TEST_JOURNALCTL_PID_FILE", pidFile)
			streamCtx, cancel := context.WithCancel(ctx)
			out := make(chan pipeline.Event)
			j := Source{}

			logger, _ := logtest.NewNullLogger()

			err := j.Configure(streamCtx, []byte(ts.config), logrus.NewEntry(logger), metrics.AcquisitionMetricsLevelNone)
			require.NoError(t, err)

			var (
				wg         sync.WaitGroup
				extraLines int
				process    *os.Process
			)

			if ts.wantLines != 0 {
				wg.Go(func() {
					// whatever happens below, the stream has to be stopped or
					// j.Stream() would never return
					defer cancel()

					// In cat mode the fixture exits after writing all lines.
					for i := range ts.wantLines {
						select {
						case <-out:
						case <-time.After(readTimeout):
							t.Errorf("timed out waiting for line %d/%d", i+1, ts.wantLines)
							return
						}
					}

					// keep draining for a moment: it catches extra lines, and it keeps a
					// source that sends too many from deadlocking on the unbuffered
					// channel instead of failing the test
					for {
						select {
						case <-out:
							extraLines++
						case <-time.After(quietPeriod):
							if ts.follow {
								// Keep the same handle across cancellation to avoid PID reuse where supported.
								var findErr error
								process, findErr = findJournalctl(pidFile)
								if assert.NoError(t, findErr) {
									assert.NoError(t, process.Signal(syscall.Signal(0)), "journalctl exited before cancellation")
								}
							}
							return
						}
					}
				})
			}

			err = j.Stream(streamCtx, out)
			cstest.RequireErrorContains(t, err, ts.wantErr)

			if ts.wantErr != "" {
				cancel()
				return
			}

			if ts.wantLines != 0 {
				wg.Wait()
				assert.Zero(t, extraLines, "source emitted more lines than expected")
			}

			cancel()

			if fixture {
				if !ts.follow {
					process, err = findJournalctl(pidFile)
					require.NoError(t, err)
				}
				require.NotNil(t, process)
				defer func() { _ = process.Release() }()
				require.ErrorIs(t, process.Signal(syscall.Signal(0)), os.ErrProcessDone)
				return
			}

			cmd := exec.CommandContext(ctx, "pgrep", "-P", strconv.Itoa(os.Getpid()), "-x", "journalctl")
			output, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			require.ErrorAs(t, err, &exitErr, "unexpected child process: %s", output)
			require.Equal(t, 1, exitErr.ExitCode(), "%s", output)
		})
	}
}

func findJournalctl(pidFile string) (*os.Process, error) {
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return nil, err
	}

	pid, err := strconv.Atoi(string(data))
	if err != nil {
		return nil, err
	}

	return os.FindProcess(pid)
}

func TestMain(m *testing.M) {
	if os.Getenv("USE_SYSTEM_JOURNALCTL") == "" {
		fullPath, _ := filepath.Abs("./testdata")
		os.Setenv("PATH", fullPath+":"+os.Getenv("PATH"))
	}

	m.Run()
}
