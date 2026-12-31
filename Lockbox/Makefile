GO ?= go
GOFMT ?= gofmt
CGO_ENABLED ?= 1

.PHONY: verify smoke e2e e2e-privileged e2e-managed e2e-remote e2e-cgroup e2e-alpine

# Mandatory verification gate from Agent docs/AGENTS.md.
verify:
	@files=$$($(GOFMT) -l .); if [ -n "$$files" ]; then echo "unformatted files: $$files" >&2; exit 1; fi
	$(GO) vet ./...
	CGO_ENABLED=$(CGO_ENABLED) $(GO) test -race ./...

# Fast boot/CLI check (<5s with a warm build cache).
smoke:
	$(GO) test -run '^(TestParseArgs|TestSandboxBinaryRejects)' .

# Full opt-in E2E suite; SANDBOX_E2E_REQUIRED=1 turns missing
# prerequisites into failures instead of skips.
e2e:
	SANDBOX_E2E_REQUIRED=1 \
	SANDBOX_PRIVILEGED_E2E=1 \
	SANDBOX_MANAGED_ROOTFS_E2E=1 \
	SANDBOX_REMOTE_ROOTFS_E2E=1 \
	SANDBOX_CGROUP_E2E_REQUIRED=1 \
	CGO_ENABLED=$(CGO_ENABLED) $(GO) test -race ./...

e2e-privileged:
	SANDBOX_E2E_REQUIRED=1 SANDBOX_PRIVILEGED_E2E=1 CGO_ENABLED=$(CGO_ENABLED) \
		$(GO) test -race -run '^TestSandboxPrivilegedBridgeLifecycle$$' .

e2e-managed:
	SANDBOX_E2E_REQUIRED=1 SANDBOX_MANAGED_ROOTFS_E2E=1 CGO_ENABLED=$(CGO_ENABLED) \
		$(GO) test -race -run '^TestSandboxManagedRootFSDefault$$' .

e2e-remote:
	SANDBOX_E2E_REQUIRED=1 SANDBOX_REMOTE_ROOTFS_E2E=1 CGO_ENABLED=$(CGO_ENABLED) \
		$(GO) test -race -run '^TestSandboxRemoteRootFS' .

e2e-cgroup:
	SANDBOX_CGROUP_E2E_REQUIRED=1 CGO_ENABLED=$(CGO_ENABLED) \
		$(GO) test -race -run '^TestDelegatedResourceControls$$' ./resources

# Contacts Alpine's pinned release infrastructure; not part of hermetic CI.
e2e-alpine:
	SANDBOX_ALPINE_MAINTENANCE=1 CGO_ENABLED=$(CGO_ENABLED) \
		$(GO) test -race -run '^TestPinnedAlpineArchives$$' ./rootfs
