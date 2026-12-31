package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// runParallel launches one compiled sandbox binary per config concurrently,
// bounded by a per-command timeout, and returns outputs in config order.
func runParallel(t *testing.T, sandbox string, configs []string) []string {
	t.Helper()
	type result struct {
		index  int
		output string
		err    error
	}
	results := make(chan result, len(configs))
	var wait sync.WaitGroup
	for index, config := range configs {
		wait.Add(1)
		go func(i int, path string) {
			defer wait.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			output, err := exec.CommandContext(ctx, sandbox, "--config", path).CombinedOutput()
			results <- result{index: i, output: string(output), err: err}
		}(index, config)
	}
	wait.Wait()
	close(results)

	outputs := make([]string, len(configs))
	for res := range results {
		if res.err != nil {
			t.Fatalf("parallel sandbox %d failed: %v\n%s", res.index, res.err, res.output)
		}
		outputs[res.index] = res.output
	}
	return outputs
}

// TestSandboxParallelLaunchStress exercises the full compiled binary with
// multiple concurrent sandboxes, verifying that per-launch rootfs, mount
// namespaces, and environment snapshots do not interfere with each other.
func TestSandboxParallelLaunchStress(t *testing.T) {
	namespacesAvailable(t)
	sandbox := sandboxTestBinary(t)
	probe := probeTestBinary(t)
	const workers = 8

	envConfigs := make([]string, workers)
	inspectConfigs := make([]string, workers)
	for i := range envConfigs {
		rootfs := makeProbeRootfs(t, probe)
		sentinel := filepath.Join(t.TempDir(), "host-only-sentinel")
		if err := os.WriteFile(sentinel, []byte("host-secret"), 0600); err != nil {
			t.Fatal(err)
		}
		envCfg := newSandboxConfig(rootfs, "none", "/bin/probe", "environment", "PROBE_VALUE")
		envCfg.EnvVars = []string{"PATH=/bin:/usr/bin", fmt.Sprintf("PROBE_VALUE=worker-%d", i)}
		envConfigs[i] = writeSandboxConfig(t, envCfg)
		inspectCfg := newSandboxConfig(rootfs, "none", "/bin/probe", "inspect")
		inspectConfigs[i] = writeSandboxConfig(t, inspectCfg)
	}

	for index, output := range runParallel(t, sandbox, envConfigs) {
		want := fmt.Sprintf("environment=PROBE_VALUE=worker-%d", index)
		if got := findLine(output, "environment=PROBE_VALUE="); got != want {
			t.Fatalf("parallel sandbox %d environment = %q, want %q\n%s", index, got, want, output)
		}
		if strings.Contains(output, "host-secret") {
			t.Fatalf("parallel sandbox %d exposed host sentinel:\n%s", index, output)
		}
	}

	parentUserNS := namespaceLink(t, "/proc/self/ns/user")
	parentPIDNS := namespaceLink(t, "/proc/self/ns/pid")
	for index, output := range runParallel(t, sandbox, inspectConfigs) {
		requireSupervisedPayloadIdentity(t, output, "/work")
		if userNS := findLine(output, "userns="); userNS == "" || userNS == "userns="+parentUserNS {
			t.Fatalf("parallel sandbox %d user namespace was not isolated: %q\n%s", index, userNS, output)
		}
		if pidNS := findLine(output, "pidns="); pidNS == "" || pidNS == "pidns="+parentPIDNS {
			t.Fatalf("parallel sandbox %d PID namespace was not isolated: %q\n%s", index, pidNS, output)
		}
	}
}
