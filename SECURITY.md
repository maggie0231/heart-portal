# Security & Permissions

Portal runs on **your** computer. You control what any connecting being can do.

## Principle

Town-Client defaults to supervised access. Standalone Portal defaults to full access. Check the effective mode before connecting a Being.

## Three Layers of Control

### 1. Token Auth — Who can connect

```toml
# portal.toml
portal_mcp_token = "your-secret-token"
```

Or via environment variable:
```bash
export PORTAL_MCP_TOKEN="your-secret-token"
```

- A nonempty `PORTAL_MCP_TOKEN` overrides the top-level configuration. Without either, direct MCP TCP connections are unauthenticated.
- On each new authenticated TCP connection, send the `auth` method with `params.token` before `initialize`. Relay credentials are separate.
- Start and restart Portal from its trusted service manager. A new instance launched from a tool shell cannot inherit service tokens. For an upgrade, verify the manager or protected configuration supplies authentication before restarting.
- On Windows, an explicit restart of a stopped installation uses a new nonempty environment token or the token in the selected configuration. Otherwise the start worker retains a saved environment token only for the same instance and configuration path. To change either, supply authentication again. The worker never returns the saved token to the caller. Starting without arguments reuses the saved launch. If it contains an environment token and the TOML file also defines one, an explicit restart without an environment token will switch to the configured token.

### 2. Tool Switches — What classes of actions are allowed

```toml
[tools]
exec = true          # Shell command execution
file = true          # File read/write/list
web_fetch = true     # HTTP requests from your machine
```

Set any to `false` to completely disable that tool category. A being cannot call a disabled tool — the request is rejected before execution.

### 3. Sandboxing — How deep each action can reach

#### Filesystem Sandbox

```toml
# Default directory for relative paths
workspace = "/home/me/workspace"

# Or in the [security] section:
[security]
workspace_root = "/home/me/workspace"
max_file_size = 10485760  # 10MB (default)
```

- **Supervised** allows ordinary workspace reads. Outside reads, directory listings and searches require per-call consent, as do sensitive reads and all file mutations. Missing approval fails closed. Paths are resolved again after consent. Recursive searches skip nested links and protected files.
- **Read-only** rejects outside access and mutations. **Full access** permits host access subject to OS permissions.
- For Desktop tools, approval covers only this invocation. A listed tool or a provided scene ID cannot grant more access.

#### Exec Sandbox

```toml
[security]
exec_allowlist = ["ls", "cat", "grep", "python3", "node"]
```

- `exec_allowlist` optionally checks command names. Interpreters can execute other programs. The workspace is the default working directory.
- **Read-only** disables shell execution. **Supervised** uses the offline OS sandbox on Windows and macOS. When the sandbox is unavailable, execution fails closed.
- **Full access** launches foreground and background `portal_exec` commands with the same [environment allowlist](portal/src/exec_policy.rs). The shell gets home, user, temporary and locale settings, selected platform and SDK paths, CA locations and the command search path. Project tools and the bundled runtime keep their priority. Portal resolves the outer shell separately from that path.
- Git author and committer identity, prompt and system configuration flags, CMake generator, platform and toolset settings, `GOPRIVATE` and `PIP_NO_INDEX` are preserved. HTTP(S) URLs in `NPM_CONFIG_REGISTRY`, `PNPM_CONFIG_REGISTRY`, `PIP_INDEX_URL` and `PIP_EXTRA_INDEX_URL` may include plain repository paths. User information, escapes, queries and fragments are rejected. Every extra index must pass validation. Keep secrets out of paths. If an address is omitted, a package manager may fall back to another source, including a public registry.
- Portal preserves `PIP_CONFIG_FILE` only when it exactly matches Python's `os.devnull` (`nul` on Windows, `/dev/null` on Unix) to keep configuration loading disabled. Other values are omitted, so pip may load its default configuration files. `PIP_TRUSTED_HOST` stays excluded.
- When `PIP_NO_INDEX` is explicitly enabled, Portal passes `PIP_FIND_LINKS` only if every space- or tab-separated entry is an existing absolute directory on a recognized local filesystem. URLs, network drives, links, reparse points and unsupported path characters cause the whole list to be omitted. Use a quoted `--find-links` argument for a trusted local path containing spaces. This launch-time check does not verify package contents or restrict subsequent network access.
- HTTP, HTTPS and SOCKS proxy endpoints without credentials can pass through. Portal checks comma-separated `NO_PROXY` entries individually, preserving spaces and tabs between valid rules within an entry. A malformed entry does not remove other entries. Proxies with user information, paths, queries or fragments are omitted. A client may then connect directly. Enforce mandatory proxy use at the network boundary.
- Service tokens, API keys, SSH agent sockets, interpreter preload options and arbitrary custom variables are excluded. Keep secrets out of allowed values, arguments and tool output. This policy also covers Pi calls routed through `portal_exec`. Kits, external executors and independent tool servers have their own launch policies.
- Full access still runs under the host account. Commands can read accessible files and use the host network, including reachable local services. For untrusted workloads, isolate the account, files and network separately.

#### Max File Size

Prevents a being from writing unreasonably large files:
```toml
[security]
max_file_size = 5242880  # 5MB
```

## What Portal Cannot Do

- **Cannot reuse a supervised file grant** for another request or another canonical target
- **Process identity** depends on the launching account. Run Portal without elevated privileges.
- **Configuration changes** can take effect on restart. Protect the configuration and local Desktop credentials.
- **Cannot bypass tool switches** — disabled tools don't exist in the tool list

## Recommended Setup

### For a trusted being (e.g., your own)

```toml
name = "my-portal"
bind = "0.0.0.0:9100"
workspace = "/home/me/projects"
portal_mcp_token = "a-strong-random-token"

[tools]
exec = true
file = true
web_fetch = true
```

### For a visiting being (someone else's)

```toml
name = "guest-portal"
bind = "0.0.0.0:9200"
workspace = "/home/me/guest-workspace"
portal_mcp_token = "one-time-guest-token"

[tools]
exec = false          # No shell access
file = true           # Ordinary workspace reads only in read-only mode
web_fetch = false     # No network access from your machine

[security]
permission_mode = "read-only"
max_file_size = 1048576  # 1MB
```

### For maximum restriction

```toml
[tools]
exec = false
file = true
web_fetch = false

[security]
permission_mode = "read-only"
workspace_root = "/tmp/portal-sandbox"
max_file_size = 102400  # 100KB
```

## Future Directions

- **Per-being permissions**: Different tokens → different permission sets
- **Audit logging**: Persistent record of every tool call
- **Exec allowlist patterns**: Glob/regex matching, not just exact command names
- **Rate limiting**: Cap tool calls per minute

## Reporting Issues

If you find a security vulnerability, please report it to: security@d5render.com
