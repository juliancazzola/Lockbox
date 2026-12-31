# Codebase Contract Map

Go module `sandbox/sandbox` (Go 1.26.3). `main` (`main.go`, `args.go`) parses CLI flags and optional YAML into an immutable `config.Config`; `parent.Parent` provisions rootfs/cgroups/bridge networking, spawns `/proc/self/exe --internal-child` in new user/PID/mount/UTS(/net) namespaces, and sends the config over FD 3 via `internal/ipc`; `child.Child` applies rlimits, loopback/bridge networking, `fs.IsolateRootFS`, capability drops, and seccomp before exec'ing the payload as PID 1. Domain packages `config/config.go`, `network/network.go`, `rootfs/progress.go` are `Functional Core`; OS/file/network-adjacent packages are `Imperative Shell`. Most isolation and networking files carry `//go:build linux` (with `!linux` stubs in `network/`); seccomp syscall tables are build-tagged `amd64`, `arm64`, or unsupported. `testprobe/main.go` is a test-only helper binary with no exported contracts.

## Module: `config/config.go` [`Functional Core`]
**Responsibility**: Defines the validated sandbox configuration domain, defaults, environment merge, and capability lookup.

### Data Structures
- `SeccompAction` = `ActionKill("kill")` | `ActionTrap("trap")` — underlying `string`; only these two values are valid.
- `BindMount`:
  - `HostPath`: `string` — absolute, NUL-free, no `..` component (checked by `Config.Validate`).
  - `ContainerPath`: `string` — absolute, NUL-free, no `..`, not `/`, not `/dev` or under `/dev/`, not `/proc` or under `/proc/`, unique and non-overlapping with other targets, not `/etc/resolv.conf` when `DNSServers` is set.
  - `Writable`: `bool` — `false` attaches the bind mount read-only.
- `RemoteRootFS`:
  - `URL`: `string` — NUL-free HTTPS URL with host, no userinfo/query/fragment, clean path without `..`.
  - `Architecture`: `string` — non-empty and equal to `runtime.GOARCH`.
  - `ArchiveSHA256`: `string` — exactly 64 lowercase hexadecimal characters.
  - `MaxExtractedSizeMB`: `int` — `>= 0`; `0` defaults to 512 MiB; must not overflow int64 byte conversion.
  - `MaxFileSizeMB`: `int` — `>= 0`; `0` defaults to 128 MiB; effective value must not exceed effective `MaxExtractedSizeMB`.
  - `MaxEntries`: `int` — `>= 0`; `0` uses the rootfs default cap.
- `Config`:
  - `Command`: `[]string` — `len > 0`; `Command[0]` non-empty and NUL-free; all elements NUL-free.
  - `Interactive`: `bool` — attach a PTY and raw terminal when `true`.
  - `EnvVars`: `[]string` — `KEY=VALUE` entries with NUL-free values, unique valid names matching `^[A-Za-z_][A-Za-z0-9_]*$`.
  - `ReadOnlyRoot`: `bool` — must be `true` when `RootFSSource` and `RemoteRootFS` are both empty or when `RemoteRootFS` is set.
  - `BlockedSyscallAction`: `SeccompAction` — `ActionKill` or `ActionTrap`.
  - `BlockedSyscalls`: `[]string` — trimmed entries non-empty; names checked against the architecture syscall table by `security.ValidateSyscallNames`.
  - `DropCapabilities`: `[]string` — known `CAP_*` names, or exactly `["ALL"]`.
  - `FileSizeLimitMB`: `int` — `>= 0`; `0` leaves `RLIMIT_FSIZE` unchanged.
  - `CPULimitPercent`: `int` — `0..100`; `0` disables the cgroup CPU limit.
  - `MemoryLimitGB`: `int` — `>= 0`; `0` disables the cgroup memory limit.
  - `MaxProcesses`: `int` — `>= 0`; `0` disables the cgroup pids limit.
  - `NetworkMode`: `network.NetworkMode` — `host`, `none`, or `bridge`.
  - `BridgeConfig`: `network.BridgeConfig` — validated when `NetworkMode == network.Bridge`.
  - `WorkingDir`: `string` — required absolute, NUL-free, no `..` component.
  - `RootFSSource`: `string` — optional absolute, NUL-free, no `..`; mutually exclusive with `RemoteRootFS`.
  - `RemoteRootFS`: `*RemoteRootFS` — optional remote rootfs descriptor; mutually exclusive with `RootFSSource`.
  - `BindMounts`: `[]BindMount` — each validated and checked for reserved/overlapping targets.
  - `DNSServers`: `[]string` — non-empty IP literals accepted by `net.ParseIP`.
  - `EnvWhitelist`: `[]string` — unique valid environment variable names.

### Functions & Methods
- **Call**: `config.DefaultConfig() -> Config`
  - **Does**: Returns the baseline sandbox configuration with a `PATH` env var, read-only root, seccomp kill action, five blocked syscalls, `ALL` capabilities dropped, 100 MiB file-size limit, `none` networking, and `/` working directory.
  - **Inputs**: None.
  - **Outputs**: `Config` with no `Command`; callers must supply a command and call `Validate`.
- **Call**: `(a SeccompAction) IsValid() -> bool`
  - **Does**: Reports whether the action is `ActionKill` or `ActionTrap`.
  - **Inputs**: `a` (`SeccompAction`) — any string value.
  - **Outputs**: `true` for the two defined actions, `false` otherwise.
- **Call**: `(c Config) Environment(hostEnvironment: []string) -> []string`
  - **Does**: Appends whitelisted host environment entries to `EnvVars` without overriding keys already present in `EnvVars`.
  - **Inputs**: `c` (`Config`) with `EnvWhitelist` keys; `hostEnvironment` (`[]string`) — `KEY=VALUE` host environment entries.
  - **Outputs**: New `[]string` copy; no error return.
- **Call**: `(c Config) Validate() -> error`
  - **Does**: Enforces all configuration invariants (command, syscalls, capabilities, limits, rootfs exclusivity, bind-mount policy, DNS, environment) without I/O.
  - **Inputs**: `c` (`Config`) — complete candidate configuration.
  - **Outputs**: `nil` on success; `value_error: ...` error on the first violated invariant.
- **Call**: `config.CapabilityNumber(name: string) -> (number: uintptr, ok: bool)`
  - **Does**: Maps a case-insensitive Linux capability name to its v3 capability bit index.
  - **Inputs**: `name` (`string`) — `CAP_*` name, trimmed and uppercased internally.
  - **Outputs**: `number` (`uintptr`) and `ok = true` for known capabilities; `(0, false)` otherwise.

## Module: `config/config_loader.go` [`Imperative Shell`]
**Responsibility**: Loads and validates YAML configuration from a file or reader.

### Functions & Methods
- **Call**: `config.LoadConfig(path: string) -> (*Config, error)`
  - **Does**: Reads a single strict YAML document (max 1 MiB), resolves relative `RootFSSource` and `BindMounts[].HostPath` against the config file's directory, and returns a validated config.
  - **Inputs**: `path` (`string`) — path to a readable YAML config file.
  - **Outputs**: `*Config` on success; `value_error: ...` on read, parse, unknown-field, multi-document, size, or validation failure.
- **Call**: `config.LoadConfigFromReader(r: io.Reader) -> (*Config, error)`
  - **Does**: Same strict YAML parsing, size limit, and validation as `LoadConfig`, without base-directory path resolution.
  - **Inputs**: `r` (`io.Reader`) — YAML stream.
  - **Outputs**: `*Config` on success; `value_error: ...` on read, parse, size, or validation failure.

## Module: `network/network.go` [`Functional Core`]
**Responsibility**: Defines network namespace modes and default bridge addressing.

### Data Structures
- `NetworkMode` = `Host("host")` | `None("none")` | `Bridge("bridge")` — underlying `string`.

### Functions & Methods
- **Call**: `(n NetworkMode) IsValid() -> bool`
  - **Does**: Reports whether the mode is `host`, `none`, or `bridge`.
  - **Inputs**: `n` (`NetworkMode`).
  - **Outputs**: `true` for the three defined modes, `false` otherwise.
- **Call**: `(n NetworkMode) RequiresNetNS() -> bool`
  - **Does**: Reports whether the mode requires a new network namespace (`none` or `bridge`).
  - **Inputs**: `n` (`NetworkMode`).
  - **Outputs**: `true` for `None` and `Bridge`, `false` for `Host`.
- **Call**: `network.DefaultBridgeConfig() -> BridgeConfig`
  - **Does**: Returns the default bridge settings (`10.0.100.0/24`, gateway `10.0.100.1`, container `10.0.100.2`, MTU `1500`).
  - **Inputs**: None.
  - **Outputs**: `BridgeConfig`.

## Module: `network/types.go` [`Imperative Shell`]
**Responsibility**: Defines bridge configuration invariants and the owned parent bridge handle.

### Data Structures
- `BridgeConfig`:
  - `Subnet`: `string` — canonical IPv4 CIDR (`netip.ParsePrefix`, masked) with prefix length `1..30`.
  - `GatewayIP`: `string` — IPv4 address inside `Subnet`, distinct from `ContainerIP`, not the network or broadcast address.
  - `ContainerIP`: `string` — IPv4 address inside `Subnet`, distinct from `GatewayIP`, not the network or broadcast address.
  - `MTU`: `int` — `576..65535`.
- `BridgeState` — opaque owned handle; all fields private (`config`, `manager`, `firewall`, `bridge`, `hostVeth`, `nsVeth`, `mu`, `ownedBridge`, `ownedVeth`); contains `sync.Mutex` so it must not be copied; created only by `SetupParentBridge`.

### Functions & Methods
- **Call**: `(c BridgeConfig) Validate() -> error`
  - **Does**: Validates canonical IPv4 subnet, prefix size, gateway/container membership and distinctness, non-reserved addresses, and MTU bounds.
  - **Inputs**: `c` (`BridgeConfig`).
  - **Outputs**: `nil` on success; descriptive `error` on the first violated invariant.

## Module: `network/bridge.go` [`Imperative Shell`]
**Responsibility**: Provisions and tears down the host bridge, veth pair, and child network interface using `ip` and sysctl.

### Functions & Methods
- **Call**: `network.SetupParentBridge(cfg: BridgeConfig) -> (state: *BridgeState, err: error)`
  - **Does**: Checks prerequisites, validates config, rejects subnets overlapping existing IPv4 routes, creates the bridge and veth pair, sets MTU and gateway IP/route, and verifies ownership.
  - **Inputs**: `cfg` (`BridgeConfig`) — must pass `Validate`.
  - **Outputs**: `*BridgeState` on success; `error` (with cleanup of partially created links) when prerequisites, validation, route conflict, or netlink operations fail.
- **Call**: `network.MoveVethToChild(state: *BridgeState, pid: int) -> error`
  - **Does**: Moves the owned child-side veth into the network namespace of `pid`.
  - **Inputs**: `state` (`*BridgeState`) — must be owned by this setup; `pid` (`int`) — `> 0` child PID.
  - **Outputs**: `nil` on success; `error` on invalid state or `ip link set ... netns` failure.
- **Call**: `network.ConfigureChildIface(cfg: BridgeConfig) -> error`
  - **Does**: Disables IPv6, renames the single non-loopback interface to `eth0` with a random locally administered MAC, assigns `ContainerIP`, sets MTU, brings up `lo`/`eth0`, and adds the default route via `GatewayIP`.
  - **Inputs**: `cfg` (`BridgeConfig`) — child addressing settings.
  - **Outputs**: `nil` on success; `error` on interface discovery or netlink/ip command failure.
- **Call**: `network.TeardownParentBridge(state: *BridgeState) -> error`
  - **Does**: Removes installed firewall rules, owned veth, and owned bridge; safe for `nil` state.
  - **Inputs**: `state` (`*BridgeState`) — may be `nil`.
  - **Outputs**: `nil` on success; joined `error` for each cleanup failure.
- **Call**: `network.CheckBridgePrerequisites() -> error`
  - **Does**: Verifies effective `CAP_NET_ADMIN`, trusted `ip`/`iptables` executables, and enabled IPv4 forwarding.
  - **Inputs**: None.
  - **Outputs**: `nil` on success; `error` naming the missing prerequisite.

## Module: `network/iptables.go` [`Imperative Shell`]
**Responsibility**: Installs the parent bridge firewall/NAT rule set via `iptables`.

### Functions & Methods
- **Call**: `network.SetupFirewallForBridge(state: *BridgeState) -> error`
  - **Does**: Installs six comment-labelled FORWARD/INPUT/POSTROUTING rules scoped to the owned bridge and subnet, rolling back on failure.
  - **Inputs**: `state` (`*BridgeState`) — owned bridge state with no firewall already installed.
  - **Outputs**: `nil` on success; `error` on invalid state, ownership loss, duplicate firewall, or rule installation failure.

## Module: `network/loopback_linux.go` [`Imperative Shell`]
**Responsibility**: Enables loopback inside an isolated network namespace without host executables.

### Functions & Methods
- **Call**: `network.ConfigureIsolatedLoopback() -> error`
  - **Does**: Uses an `AF_INET` ioctl socket to set `IFF_UP` on `lo` (no-op if already up).
  - **Inputs**: None (called inside the child's network namespace).
  - **Outputs**: `nil` on success; wrapped `error` on socket or ioctl failure.

## Module: `network/bridge_stub.go`, `network/iptables_stub.go` [`Imperative Shell`]
**Responsibility**: Non-Linux (`//go:build !linux`) stubs preserving the network package contract.

### Functions & Methods
- **Call**: `network.SetupParentBridge(cfg: BridgeConfig) -> (*BridgeState, error)`
  - **Does**: Always reports that bridge networking is Linux-only.
  - **Inputs**: `cfg` (`BridgeConfig`) — ignored.
  - **Outputs**: `(nil, error)`.
- **Call**: `network.MoveVethToChild(state: *BridgeState, pid: int) -> error`
  - **Does**: Always reports that bridge networking is Linux-only.
  - **Inputs**: `state` (`*BridgeState`), `pid` (`int`) — ignored.
  - **Outputs**: `error`.
- **Call**: `network.ConfigureChildIface(cfg: BridgeConfig) -> error`
  - **Does**: Always reports that bridge networking is Linux-only.
  - **Inputs**: `cfg` (`BridgeConfig`) — ignored.
  - **Outputs**: `error`.
- **Call**: `network.TeardownParentBridge(state: *BridgeState) -> error`
  - **Does**: No-op teardown for non-Linux builds.
  - **Inputs**: `state` (`*BridgeState`) — ignored.
  - **Outputs**: `nil`.
- **Call**: `network.SetupFirewallForBridge(state: *BridgeState) -> error`
  - **Does**: Always reports that firewall configuration is Linux-only.
  - **Inputs**: `state` (`*BridgeState`) — ignored.
  - **Outputs**: `error`.

## Module: `rootfs/progress.go` [`Functional Core`]
**Responsibility**: Defines the synchronous provisioning progress event contract.

### Data Structures
- `ProgressPhase` = `ProgressWaitingForCacheLock("waiting for cache lock")` | `ProgressValidatingCache("validating cache manifest")` | `ProgressDownloadingArchive("downloading and hashing archive")` | `ProgressExtractingFiles("extracting files")` | `ProgressPublishingCache("publishing cache")`.
- `ProgressEvent`:
  - `Phase`: `ProgressPhase` — current provisioning phase.
  - `Current`: `int64` — byte count for byte-oriented phases, `0` otherwise.
  - `Total`: `int64` — HTTP `Content-Length` when positive, `0` when unknown.
- `ProgressFunc` = `func(ProgressEvent)` — synchronous callback invoked on progress updates.

## Module: `rootfs/rootfs.go` [`Imperative Shell`]
**Responsibility**: Resolves explicit rootfs paths or provisions verified managed/remote rootfs trees in the user cache.

### Data Structures
- `RemoteSource`:
  - `URL`: `string` — NUL-free HTTPS URL without userinfo, query, fragment, or `..` path.
  - `Architecture`: `string` — must equal `runtime.GOARCH`.
  - `ArchiveSHA256`: `string` — 64 lowercase hex characters; cache identity.
  - `MaxExtractedSizeMB`: `int` — `>= 0`; `0` defaults to 512 MiB.
  - `MaxFileSizeMB`: `int` — `>= 0`; `0` defaults to 128 MiB; must not exceed effective `MaxExtractedSizeMB`.
  - `MaxEntries`: `int` — `>= 0`; `0` defaults to 100000.
- `Provisioner`:
  - `CacheDir`: `string` — optional absolute cache root; defaults to `os.UserCacheDir()`.
  - `Client`: `*http.Client` — optional HTTP client; `nil` uses a client with 10 s connect/TLS timeouts, 30 s response header timeout, and HTTPS-only same-origin redirect policy.
  - `Progress`: `ProgressFunc` — optional synchronous progress callback.

### Functions & Methods
- **Call**: `(p Provisioner) Resolve(ctx: context.Context, rootfsSource: string) -> (path: string, err: error)`
  - **Does**: Validates and returns an explicit rootfs directory, or downloads/verifies/publishes the pinned managed Alpine rootfs for `runtime.GOARCH` with descriptor-bound cache locking.
  - **Inputs**: `ctx` (`context.Context`) — download/extraction cancellation; `rootfsSource` (`string`) — absolute directory path, or `""` for managed provisioning.
  - **Outputs**: Absolute validated rootfs `path` on success; `error` on context cancellation, unsupported architecture, unsafe metadata, download/digest/extraction failure, or cache lock failure.
- **Call**: `(p Provisioner) ResolveRemote(ctx: context.Context, remote: RemoteSource) -> (path: string, err: error)`
  - **Does**: Provisions or reuses a cached rootfs keyed by `ArchiveSHA256`, enforcing the supplied extraction limits and verifying the archive digest and manifest.
  - **Inputs**: `ctx` (`context.Context`) — download/extraction cancellation; `remote` (`RemoteSource`) — HTTPS URL, matching architecture, SHA-256 digest, and non-negative limits.
  - **Outputs**: Absolute rootfs `path` on success; `error` on context cancellation, architecture mismatch, invalid metadata/limits, download/digest/extraction failure, or cache lock failure.

## Module: `resources/cgroup.go` [`Imperative Shell`]
**Responsibility**: Creates, configures, attaches to, and cleans up a delegated cgroup-v2 hierarchy for aggregate resource limits.

### Data Structures
- `ResourceLimits` — opaque owned cgroup handle; all fields private (`path`, `filesystem`, `mu`); nil-safe receiver; `Cleanup` is retryable and idempotent.

### Functions & Methods
- **Call**: `resources.PrepareResourceLimits(cpuPercent: int, memoryGB: int, maxProcesses: int) -> (limits: *ResourceLimits, err: error)`
  - **Does**: Resolves the delegated cgroup-v2 path from `/proc/self/cgroup`, checks controller delegation, creates a child cgroup, and writes `cpu.max`, `memory.max`/`memory.swap.max`/`memory.oom.group`, and `pids.max` for requested limits.
  - **Inputs**: `cpuPercent` (`int`, `0..100`), `memoryGB` (`int`, `>= 0`), `maxProcesses` (`int`, `>= 0`); all zero disables limits.
  - **Outputs**: `*ResourceLimits` (or `(nil, nil)` when all limits are zero) on success; `error` on invalid bounds, missing cgroup-v2 delegation/controllers, or write failure.
- **Call**: `(limit *ResourceLimits) Attach(pid: int) -> error`
  - **Does**: Writes `pid` into the prepared cgroup's `cgroup.procs`; no-op for a `nil` receiver.
  - **Inputs**: `pid` (`int`) — must be `> 0`.
  - **Outputs**: `nil` on success; `error` on invalid PID, already-removed cgroup, or cgroup write failure.
- **Call**: `(limit *ResourceLimits) Cleanup() -> error`
  - **Does**: Removes the prepared cgroup directory and marks the handle empty; safe to call repeatedly and on a `nil` receiver.
  - **Inputs**: None.
  - **Outputs**: `nil` on success or already cleaned; `error` on removal failure.

## Module: `resources/storage.go` [`Imperative Shell`]
**Responsibility**: Applies the child's per-file size ceiling via `RLIMIT_FSIZE`.

### Functions & Methods
- **Call**: `resources.ApplyFileSizeLimit(limitMB: int) -> error`
  - **Does**: Sets both soft and hard `RLIMIT_FSIZE` to `limitMB` MiB without weakening a stricter inherited soft or hard limit; leaves the limit unchanged when `limitMB == 0`.
  - **Inputs**: `limitMB` (`int`) — `>= 0`, must not overflow `uint64` byte conversion.
  - **Outputs**: `nil` on success; `error` on negative/overflowing input, `getrlimit`, or `setrlimit` failure.

## Module: `security/seccomp.go` [`Imperative Shell`]
**Responsibility**: Validates blocked syscall names and installs an architecture-guarded seccomp BPF filter.

### Functions & Methods
- **Call**: `security.ValidateSyscallNames(names: []string) -> error`
  - **Does**: Pure pre-flight check that each name is unique and present in the active architecture's syscall table (amd64/arm64).
  - **Inputs**: `names` (`[]string`) — syscall names.
  - **Outputs**: `nil` on success; `error` on duplicates, unknown names, or unsupported architecture.
- **Call**: `security.ApplySeccompFilter(blockedSyscallAction: config.SeccompAction, blockedSyscalls: []string) -> error`
  - **Does**: Builds an audit-architecture-guarded BPF program (with x32 ABI rejection on amd64), sets `PR_SET_NO_NEW_PRIVS`, and loads it with `SECCOMP_FILTER_FLAG_TSYNC`.
  - **Inputs**: `blockedSyscallAction` (`config.SeccompAction`) — `ActionKill` or `ActionTrap`; `blockedSyscalls` (`[]string`) — validated syscall names.
  - **Outputs**: `nil` on success; `error` on invalid action/names, prctl failure, kernel filter rejection, or thread synchronization failure.

## Module: `fs/isolation.go` [`Imperative Shell`]
**Responsibility**: Builds the isolated mount root and enters it with descriptor-bound `openat2`/new mount API operations.

### Functions & Methods
- **Call**: `fs.IsolateRootFS(rootfsPath: string, bindMounts: []config.BindMount, readOnlyRoot: bool, dnsServers: []string, interactive: bool) -> (retErr error)`
  - **Does**: Holds all rootfs, bind, and trusted device sources by descriptor, optionally stages a private tmpfs/overlay root, attaches private `/dev` and `/dev/pts`, `/proc`, DNS, and bind mounts with `NOSUID|NODEV` (and `RDONLY` as configured), then `pivot_root`s into the new root.
  - **Inputs**: `rootfsPath` (`string`) — safe absolute directory; `bindMounts` (`[]config.BindMount`) — validated targets; `readOnlyRoot` (`bool`); `dnsServers` (`[]string`) — IP literals for `/etc/resolv.conf`; `interactive` (`bool`) — adds `/dev/tty`.
  - **Outputs**: `nil` on success; `value_error: ...` or wrapped pre-flight/mount error on unsafe paths, missing sources, type mismatches, or unavailable mount API.

## Module: `internal/ipc/ipc.go` [`Imperative Shell`]
**Responsibility**: Transfers the validated config snapshot from parent to child over the FD 3 pipe.

### Functions & Methods
- **Call**: `ipc.WriteConfig(file: *os.File, cfg: config.Config) -> error`
  - **Does**: JSON-encodes `cfg`, prefixes it with a 4-byte big-endian length (max 1 MiB), and writes the full frame.
  - **Inputs**: `file` (`*os.File`) — writable parent-to-child pipe; `cfg` (`config.Config`).
  - **Outputs**: `nil` on success; `error` on encode, size-limit, or short-write failure.
- **Call**: `ipc.ReadConfig(file: *os.File) -> (config.Config, error)`
  - **Does**: Reads the 4-byte length prefix and payload, strictly decodes JSON (`DisallowUnknownFields`, no trailing data), and re-validates the config.
  - **Inputs**: `file` (`*os.File`) — readable child-side pipe.
  - **Outputs**: `config.Config` on success; zero `Config` and `error` on length, read, decode, trailing-data, or validation failure.

## Module: `parent/parent.go` [`Imperative Shell`]
**Responsibility**: Orchestrates pre-flight validation, rootfs/cgroup/bridge provisioning, child namespace launch, signal forwarding, and cleanup.

### Functions & Methods
- **Call**: `parent.Parent(cfg: config.Config) -> (result int)`
  - **Does**: Validates config and syscall policy, snapshots whitelisted environment, provisions rootfs and cgroups, sets up bridge networking, spawns `/proc/self/exe --internal-child` with user/PID/mount/UTS(/net) namespaces and UID/GID maps, sends the config snapshot, waits for the child, and runs deferred cleanup.
  - **Inputs**: `cfg` (`config.Config`) — parsed CLI/YAML configuration.
  - **Outputs**: Process exit code (`0` on success; `1` on pre-flight, provisioning, or cleanup failure; child exit code or `128 + signal` otherwise).

## Module: `child/child.go` [`Imperative Shell`]
**Responsibility**: Runs as namespace PID 1, reads the config snapshot, applies sandbox isolation, and supervises the payload.

### Functions & Methods
- **Call**: `child.Child(p2cRFd: int) -> int`
  - **Does**: Reads the IPC config snapshot, applies `RLIMIT_FSIZE`, configures loopback or child bridge interface, calls `IsolateRootFS`, chdirs to `WorkingDir`, drops bounding/capability/ambient sets, installs the seccomp filter, execs the payload, forwards signals, and reaps orphaned children until the payload exits.
  - **Inputs**: `p2cRFd` (`int`) — readable FD (3) of the parent-to-child config pipe.
  - **Outputs**: Payload exit status (`0..255`), `128 + signal` if signaled, `127` if exec fails to start, or `1` on any setup/wait failure.
