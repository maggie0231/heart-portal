//! Shared shell exec policy: allowlist validation and environment for shell execution.

use crate::config::PortalConfig;
use anyhow::Result;
use tokio::process::Command;

#[cfg(test)]
#[path = "exec_policy_windows_tests.rs"]
mod windows_tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExecShell {
    Default,
    #[cfg(windows)]
    PowerShell,
}

impl ExecShell {
    pub(crate) fn parse(value: Option<&serde_json::Value>) -> Result<Self> {
        match value {
            None => Ok(Self::Default),
            Some(serde_json::Value::String(value)) if value == "default" => Ok(Self::Default),
            #[cfg(windows)]
            Some(serde_json::Value::String(value)) if value == "powershell" => Ok(Self::PowerShell),
            _ => anyhow::bail!(
                "shell must be 'default' or 'powershell' (PowerShell requires Windows)"
            ),
        }
    }
}

#[cfg(any(windows, test))]
fn first_windows_command_token(command: &str) -> Option<&str> {
    let command = command.trim_start();
    if let Some(quoted) = command.strip_prefix('"') {
        let end = quoted.find('"')?;
        Some(&quoted[..end])
    } else {
        command.split_whitespace().next()
    }
}

#[cfg(any(windows, test))]
fn invokes_powershell(command: &str) -> bool {
    let Some(token) = first_windows_command_token(command) else {
        return false;
    };
    let executable = token.rsplit(['\\', '/']).next().unwrap_or(token);
    executable.eq_ignore_ascii_case("powershell")
        || executable.eq_ignore_ascii_case("powershell.exe")
        || executable.eq_ignore_ascii_case("pwsh")
        || executable.eq_ignore_ascii_case("pwsh.exe")
}

/// A nested PowerShell process inherits cmd.exe's legacy console code page on
/// many Windows hosts. Require the dedicated shell mode, which transports the
/// script losslessly and explicitly configures UTF-8 for redirected output.
pub(crate) fn validate_shell_command(shell: ExecShell, command: &str) -> Result<()> {
    #[cfg(windows)]
    if shell == ExecShell::Default && invokes_powershell(command) {
        anyhow::bail!(
            "PowerShell commands require shell='powershell'; pass the script directly instead of invoking powershell.exe or pwsh.exe"
        );
    }
    #[cfg(not(windows))]
    let _ = (shell, command);
    Ok(())
}

#[cfg(any(windows, test))]
pub(crate) fn powershell_encoded_command(command: &str) -> String {
    use base64::Engine;
    // -EncodedCommand transports source as UTF-16LE; the launched shell's
    // redirected output and common text cmdlets use UTF-8 explicitly.
    // Fresh Windows PowerShell sessions serialize module-loading progress to
    // CLIXML on stderr. Suppress progress only; retain warnings and errors.
    let script = format!(
        "$ProgressPreference = 'SilentlyContinue';\n\
         $OutputEncoding = [Console]::OutputEncoding = [Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false);\n\
         $PSDefaultParameterValues['Get-Content:Encoding'] = 'UTF8';\n\
         $PSDefaultParameterValues['Set-Content:Encoding'] = 'UTF8';\n\
         $PSDefaultParameterValues['Add-Content:Encoding'] = 'UTF8';\n\
         $PSDefaultParameterValues['Out-File:Encoding'] = 'UTF8';\n\
         {command}"
    );
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Shell metacharacters that can chain or subshell commands (beyond a single argv[0]).
fn has_subshell_or_backtick(command: &str) -> bool {
    command.contains('`') || command.contains("$(")
}

/// `;` `|` `&` split shell pipelines / command lists (allowlist must cover each segment's command).
fn has_chain_metachars(command: &str) -> bool {
    command.contains(';') || command.contains('|') || command.contains('&')
}

fn split_chain_segments(command: &str) -> impl Iterator<Item = &str> {
    command
        .split(';')
        .flat_map(|c| c.split('|'))
        .flat_map(|p| p.split('&'))
}

/// When an exec allowlist is configured, reject command injection via metacharacters.
pub(crate) fn validate_exec_allowlist(command: &str, allowlist: &[String]) -> Result<()> {
    if allowlist.is_empty() {
        return Ok(());
    }

    let cmd_first = command.split_whitespace().next().unwrap_or("");
    if !allowlist.iter().any(|a| a == cmd_first) {
        anyhow::bail!("Command '{}' not in exec allowlist", cmd_first);
    }

    if has_subshell_or_backtick(command) {
        anyhow::bail!("Command contains shell metacharacters with non-allowlisted commands");
    }

    if has_chain_metachars(command) {
        for segment in split_chain_segments(command) {
            let seg = segment.trim();
            if seg.is_empty() {
                continue;
            }
            let word = seg.split_whitespace().next().unwrap_or("");
            if word.is_empty() {
                continue;
            }
            if !allowlist.iter().any(|a| a == word) {
                anyhow::bail!(
                    "Command contains shell metacharacters with non-allowlisted commands"
                );
            }
        }
    }

    Ok(())
}

// Exact names only. Shells share Portal's OS account, but never need its
// service credentials, interpreter hooks or supervisor/desktop control channels.
const SHELL_ENV: &[&str] = &[
    "LOGNAME", "SHELL", "TMPDIR", "TEMP", "TMP", "TZ",
    "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "LC_COLLATE",
    "LC_MONETARY", "LC_NUMERIC", "LC_TIME", "TERM", "COLORTERM", "NO_COLOR",
    "PYTHONNOUSERSITE",
    // Trust stores and toolchain locations. Keep launch options and credentials out.
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO", "PIP_CERT",
    "JAVA_HOME", "JDK_HOME", "ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_NDK_HOME",
    "CARGO_HOME", "RUSTUP_HOME", "GOPATH", "GOROOT", "DOTNET_ROOT", "CUDA_PATH",
    "PNPM_HOME", "SDKROOT", "DEVELOPER_DIR", "CMAKE_PREFIX_PATH", "PKG_CONFIG_PATH",
    "CMAKE_GENERATOR", "CMAKE_GENERATOR_PLATFORM", "CMAKE_GENERATOR_TOOLSET",
    "GRADLE_USER_HOME", "MAVEN_HOME", "NVM_DIR", "PYENV_ROOT", "VCPKG_ROOT",
    // Git identity and non-interactive operation, not credential helpers or SSH commands.
    "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL",
    "GIT_TERMINAL_PROMPT", "GIT_CONFIG_NOSYSTEM", "PIP_NO_INDEX", "GOPRIVATE",
];

#[cfg(windows)]
const PLATFORM_ENV: &[&str] = &[
    "PATHEXT", "OS", "NUMBER_OF_PROCESSORS", "USERNAME", "USERPROFILE",
    "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "ProgramData", "PUBLIC",
    "ALLUSERSPROFILE", "INCLUDE", "LIB", "LIBPATH", "VSINSTALLDIR", "VCINSTALLDIR",
    "VCToolsInstallDir", "VCToolsVersion",
    "WindowsSdkDir", "WindowsSDKVersion", "UniversalCRTSdkDir", "UCRTVersion",
];

#[cfg(not(windows))]
const PLATFORM_ENV: &[&str] = &[
    "__CF_USER_TEXT_ENCODING", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME",
    "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS",
];

// Check the raw authority before URL normalization can hide userinfo or backslashes.
fn plain_authority(authority: &str) -> bool {
    !authority.is_empty()
        && !authority.ends_with(':')
        && authority.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b))
        && url::Url::parse(&format!("http://{authority}")).is_ok_and(|url| url.has_host())
}

fn proxy_endpoint(value: &str) -> bool {
    let (scheme, address) = value.split_once("://").unwrap_or(("http", value));
    matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https" | "socks" | "socks4" | "socks4a" | "socks5" | "socks5h")
        && plain_authority(address.strip_suffix('/').unwrap_or(address))
}

fn registry_endpoint(value: &str) -> bool {
    let Some((scheme, address)) = value.split_once("://") else { return false };
    let (authority, path) = address.split_once('/').unwrap_or((address, ""));
    // Package indexes commonly have a repository path. Exclude encoded delimiters,
    // parameters, fragments and relative segments instead of rewriting the URL.
    (scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
        && plain_authority(authority)
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_~/".contains(&b))
        && !path.split('/').any(|part| matches!(part, "." | ".."))
}

fn proxy_bypass_rule(entry: &str) -> bool {
    if let Some((ip, mask)) = entry.split_once('/') {
        let Ok(ip) = ip.parse::<std::net::IpAddr>() else { return false };
        return mask.parse::<u8>().is_ok_and(|bits| bits <= if ip.is_ipv4() { 32 } else { 128 });
    }
    entry.eq_ignore_ascii_case("<local>")
        || entry.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_:[]*".contains(&b))
}

fn proxy_bypass_list(value: &str) -> Option<String> {
    // Clients differ on whitespace separators. Keep their original spelling,
    // and never salvage pieces of a malformed or credential-bearing entry.
    let entries: Vec<_> = value.split(',')
        .filter(|raw| raw.split([' ', '\t']).all(proxy_bypass_rule))
        .collect();
    (!entries.is_empty()).then(|| entries.join(","))
}

// pip compares PIP_CONFIG_FILE literally with Python's os.devnull. No other
// filename is a switch: it would let pip load credentials and trust settings.
#[cfg(windows)]
const PIP_DISABLE_CONFIG: &str = "nul";
#[cfg(not(windows))]
const PIP_DISABLE_CONFIG: &str = "/dev/null";

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn local_filesystem(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: name is NUL-terminated and statfs fills info on success.
    let info = unsafe {
        if libc::statfs(name.as_ptr(), info.as_mut_ptr()) != 0 { return false; }
        info.assume_init()
    };
    #[cfg(target_os = "macos")]
    { info.f_flags & libc::MNT_LOCAL as u32 != 0 }
    // Linux has no MNT_LOCAL. Unknown filesystems (including FUSE) stay out.
    #[cfg(target_os = "linux")]
    {
        // musl exposes f_type as unsigned even when libc's filesystem magic
        // constants are signed. Compare using the target's constant type.
        let local = [
            #[cfg(target_env = "gnu")]
            libc::XFS_SUPER_MAGIC,
            libc::EXT4_SUPER_MAGIC, libc::BTRFS_SUPER_MAGIC, libc::TMPFS_MAGIC,
            libc::F2FS_SUPER_MAGIC, libc::OVERLAYFS_SUPER_MAGIC,
        ];
        local.contains(&(info.f_type as _))
    }
}

fn local_wheel_directory(value: &str) -> bool {
    use std::path::{Component, Path};
    let path = Path::new(value);
    if !path.is_absolute() || path.file_name().is_none() || value.starts_with("//") {
        return false;
    }
    for component in path.components() {
        match component {
            Component::RootDir => {}
            #[cfg(windows)]
            Component::Prefix(prefix) if matches!(prefix.kind(), std::path::Prefix::Disk(_)) => {}
            Component::Normal(name) if name.to_str().is_some_and(|part| {
                !part.ends_with('.') && part.chars().all(|c| c.is_alphanumeric() || ".-_+~".contains(c))
            }) => {}
            _ => return false,
        }
    }
    // Strip trailing separators before lstat so even a final "link/" is checked
    // as a link. Inspect the drive and each parent before touching its children.
    let normalized: std::path::PathBuf = path.components().collect();
    let ancestors: Vec<_> = normalized.ancestors().collect();
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::{Storage::FileSystem::GetDriveTypeW, System::WindowsProgramming::DRIVE_FIXED};
        let root: Vec<_> = ancestors.last().unwrap().as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: the absolute drive root is a NUL-terminated wide string.
        if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED { return false; }
    }
    ancestors.into_iter().rev().all(|dir| {
        let Ok(meta) = dir.symlink_metadata() else { return false };
        if !meta.is_dir() { return false; }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        { local_filesystem(dir) }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        { false }
    })
}

fn offline_wheel_directories(no_index: &str, links: &str) -> bool {
    // Match pip's strtobool and whitespace-separated append options. Preserve
    // the original list or drop it entirely, never change source precedence.
    matches!(no_index.to_ascii_lowercase().as_str(), "1" | "y" | "yes" | "t" | "true" | "on")
        && !links.trim().is_empty()
        && !links.contains(['\r', '\n'])
        && links.split([' ', '\t']).filter(|part| !part.is_empty()).all(local_wheel_directory)
}

fn shell_environment(cmd: &mut Command, config: &PortalConfig) {
    cmd.env_clear();
    let names = SHELL_ENV.iter().chain(PLATFORM_ENV);
    #[cfg(windows)]
    let names = names.chain(crate::windows_sandbox::SYSTEM_ENV);
    for &name in names {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    if std::env::var("PIP_CONFIG_FILE").as_deref() == Ok(PIP_DISABLE_CONFIG) {
        cmd.env("PIP_CONFIG_FILE", PIP_DISABLE_CONFIG);
    }
    if let (Ok(no_index), Ok(links)) = (std::env::var("PIP_NO_INDEX"), std::env::var("PIP_FIND_LINKS")) {
        if offline_wheel_directories(&no_index, &links) {
            cmd.env("PIP_FIND_LINKS", links);
        }
    }
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        if let Ok(value) = std::env::var(name) {
            if proxy_endpoint(&value) {
                cmd.env(name, value);
            }
        }
    }
    for name in ["NO_PROXY", "no_proxy"] {
        if let Ok(value) = std::env::var(name) {
            if let Some(value) = proxy_bypass_list(&value) {
                cmd.env(name, value);
            }
        }
    }
    for name in [
        "NPM_CONFIG_REGISTRY", "npm_config_registry", "PNPM_CONFIG_REGISTRY", "pnpm_config_registry",
        "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL",
    ] {
        if let Ok(value) = std::env::var(name) {
            let safe = if name == "PIP_EXTRA_INDEX_URL" {
                !value.trim().is_empty() && value.split_ascii_whitespace().all(registry_endpoint)
            } else {
                registry_endpoint(&value)
            };
            if safe {
                cmd.env(name, value);
            }
        }
    }

    let home = std::env::var_os("HOME")
        .or_else(|| crate::paths::home_dir().ok().map(|path| path.into_os_string()))
        .unwrap_or_else(|| config.security.workspace_root.clone().into_os_string());
    let user = std::env::var_os("USER").unwrap_or_else(|| {
        if config.name.is_empty() { "being".into() } else { config.name.as_str().into() }
    });
    cmd.env("HOME", home).env("USER", user);
}

#[cfg(windows)]
const POWERSHELL_DIR: &str = r"WindowsPowerShell\v1.0";

#[cfg(windows)]
fn windows_system_dir() -> Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::{Foundation::MAX_PATH, System::SystemInformation::GetSystemDirectoryW};

    let mut buffer = [0u16; MAX_PATH as usize + 1];
    // SAFETY: the supplied length is the capacity of this writable UTF-16 buffer.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    anyhow::ensure!(len > 0 && len < buffer.len(), "Windows system directory unavailable");
    Ok(std::ffi::OsString::from_wide(&buffer[..len]).into())
}

/// Resolve the outer interpreter independently of the project's tool search path.
pub(crate) fn host_shell_command(
    command: &str,
    config: &PortalConfig,
    workdir: &str,
    shell: ExecShell,
) -> Result<Command> {
    #[cfg(windows)]
    let system = windows_system_dir()?;
    #[cfg(windows)]
    let mut cmd = Command::new(match shell {
        ExecShell::Default => system.join("cmd.exe"),
        ExecShell::PowerShell => system.join(POWERSHELL_DIR).join("powershell.exe"),
    });
    #[cfg(not(windows))]
    let mut cmd = Command::new("/bin/sh");

    shell_environment(&mut cmd, config);
    cmd.current_dir(workdir);
    #[cfg(windows)]
    {
        let root = system.parent().ok_or_else(|| anyhow::anyhow!("Windows root unavailable"))?;
        cmd.env("SystemRoot", root)
            .env("WINDIR", root)
            .env("COMSPEC", system.join("cmd.exe"))
            .env("PATH", windows_exec_path(&system, root))
            .env("PYTHONIOENCODING", "utf-8")
            .env("PYTHONUTF8", "1")
            .env("DOTNET_CLI_FORCE_UTF8_ENCODING", "1");
        match shell {
            ExecShell::Default => {
                // cmd /S strips one outer pair. Keep raw_arg so quoted executable
                // paths, arguments and cmd operators survive intact.
                cmd.raw_arg("/D /S /C").raw_arg(format!("\"{}\"", command));
            }
            ExecShell::PowerShell => {
                cmd.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand"])
                    .arg(powershell_encoded_command(command));
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = shell;
        let mut path = std::ffi::OsString::from("/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
        if let Some(inherited) = std::env::var_os("PATH").filter(|value| !value.is_empty()) {
            path.push(":");
            path.push(inherited);
        }
        cmd.env("PATH", path).arg("-c").arg(command);
    }
    Ok(cmd)
}

/// Only accept actual Git layouts. Never search the workdir for Unix tools.
#[cfg(any(windows, test))]
fn git_usr_bin(roots: impl IntoIterator<Item = std::path::PathBuf>) -> Option<std::path::PathBuf> {
    roots.into_iter().find_map(|root| {
        if !root.is_absolute() {
            return None;
        }
        let git_exists = [
            "cmd/git.exe",
            "bin/git.exe",
            "mingw64/bin/git.exe",
            "mingw32/bin/git.exe",
        ]
        .iter()
        .any(|relative| root.join(relative).is_file());
        let tools = root.join("usr/bin");
        (git_exists && tools.join("ls.exe").is_file() && tools.join("bash.exe").is_file())
            .then_some(tools)
    })
}

#[cfg(windows)]
fn windows_exec_path(system: &std::path::Path, root: &std::path::Path) -> std::ffi::OsString {
    use std::path::PathBuf;
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    let entries: Vec<PathBuf> = std::env::split_paths(&inherited).collect();
    let mut roots = Vec::new();
    // Git/cmd, Git/bin and Git/mingw64/bin can all appear on PATH.
    for entry in &entries {
        if entry.is_absolute() && entry.join("git.exe").is_file() {
            roots.extend(entry.ancestors().take(3).map(PathBuf::from));
        }
    }
    for variable in ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(value) = std::env::var_os(variable) {
            roots.push(PathBuf::from(value).join("Git"));
        }
    }
    if let Some(value) = std::env::var_os("LOCALAPPDATA") {
        roots.push(PathBuf::from(value).join("Programs/Git"));
    }
    let mut paths = vec![system.to_owned(), root.to_owned(), system.join(POWERSHELL_DIR)];
    paths.extend(entries);
    if let Some(tools) = git_usr_bin(roots) {
        // Append as a fallback: do not shadow Windows tools or user-selected apps.
        if !paths.iter().any(|path| {
            path.as_os_str()
                .as_encoded_bytes()
                .eq_ignore_ascii_case(tools.as_os_str().as_encoded_bytes())
        }) {
            paths.push(tools);
        }
    }
    std::env::join_paths(paths).unwrap_or(inherited)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn powershell_script_transports_unicode_losslessly() {
        use base64::Engine;
        let command = "Write-Output '中文🙂'; Get-Content -LiteralPath '中文文件.txt'";
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(powershell_encoded_command(command))
            .unwrap();
        let wide: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let script = String::from_utf16(&wide).unwrap();
        assert!(script.ends_with(command));
        assert!(script.starts_with("$ProgressPreference = 'SilentlyContinue';\n"));
        assert!(script.contains("[Console]::OutputEncoding"));
        assert!(script.contains("['Get-Content:Encoding'] = 'UTF8'"));
    }

    #[test]
    fn invalid_shell_never_falls_back_to_another_interpreter() {
        assert_eq!(ExecShell::parse(None).unwrap(), ExecShell::Default);
        assert!(ExecShell::parse(Some(&serde_json::json!("typo"))).is_err());
        assert!(ExecShell::parse(Some(&serde_json::json!(42))).is_err());
        #[cfg(not(windows))]
        assert!(ExecShell::parse(Some(&serde_json::json!("powershell"))).is_err());
    }

    #[test]
    fn recognizes_direct_windows_powershell_invocations() {
        for command in [
            "powershell -NoProfile -Command echo",
            "PowerShell.EXE -Command echo",
            "pwsh -Command echo",
            r#""C:\Program Files\PowerShell\7\pwsh.exe" -Command echo"#,
            r#"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -Command echo"#,
        ] {
            assert!(invokes_powershell(command), "{command}");
        }
        for command in ["echo powershell", "powershell-script.cmd", ""] {
            assert!(!invokes_powershell(command), "{command}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn default_shell_rejects_nested_powershell() {
        let err = validate_shell_command(
            ExecShell::Default,
            "powershell.exe -NoProfile -Command Write-Output 中文",
        )
        .unwrap_err();
        assert!(err.to_string().contains("shell='powershell'"));

        validate_shell_command(ExecShell::PowerShell, "Write-Output 中文").unwrap();
    }

    #[test]
    fn allowlist_empty_skips_metachar_check() {
        let allow: Vec<String> = vec![];
        assert!(validate_exec_allowlist("ls; rm -rf /", &allow).is_ok());
    }

    #[test]
    fn allowlist_blocks_semicolon_injection() {
        let allow = vec!["ls".to_string()];
        let err = validate_exec_allowlist("ls; rm -rf /", &allow).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("not in exec allowlist") || msg.contains("metacharacters"),
            "unexpected error: {}",
            msg
        );
    }

    #[test]
    fn allowlist_allows_simple_ls() {
        let allow = vec!["ls".to_string()];
        assert!(validate_exec_allowlist("ls -la", &allow).is_ok());
    }

    #[test]
    fn allowlist_blocks_subshell() {
        let allow = vec!["echo".to_string()];
        let err = validate_exec_allowlist("echo $(rm -rf /)", &allow).unwrap_err();
        assert!(err
            .to_string()
            .contains("Command contains shell metacharacters with non-allowlisted commands"));
    }

    #[test]
    fn proxy_endpoints_do_not_carry_credentials_or_extra_url_components() {
        for value in ["proxy.example:3128", "http://proxy.example/", "HTTPS://[::1]:444", "socks5h://localhost:1080"] {
            assert!(proxy_endpoint(value), "{value}");
        }
        for value in [
            "http://user:secret@proxy.example", "user@host:8888", "https://@proxy.example",
            "http://user%40host:8888", "https://proxy.example/token/..", "host:8888?key=test",
            "http://host#fragment", "https://host\\token", "file:///test", "http://", "bad port:123",
            "http://proxy.example:99999", "http://proxy.example:", "http://host\n",
        ] {
            assert!(!proxy_endpoint(value), "{value}");
        }
    }

    #[test]
    fn registry_urls_accept_plain_repository_paths_without_loosening_proxy_checks() {
        for value in ["https://packages.example", "http://[::1]:8080/simple/", "HTTPS://host/repo/team-1.2_test/"] {
            assert!(registry_endpoint(value), "{value}");
        }
        for value in [
            "host/simple", "file:///repo", "https:///simple", "https://host:65536/",
            "https://user:password@host/", "https://token@host/", "https://@host/",
            "https://user%40host/", "https://host\\user@other/", "https://host/simple?key=value",
            "https://host/path#token", "https://host/../simple", "https://host/%2e%2e/simple",
            "https://host/path;token=value", "https://host/\n", "https://host/ https://other/",
        ] {
            assert!(!registry_endpoint(value), "{value}");
        }
        assert!(!proxy_endpoint("https://host/repo/"));
    }

    #[test]
    fn wheel_sources_require_explicit_offline_mode_and_a_complete_local_list() {
        let temp = crate::config::workspace_path_from_canonical(std::env::temp_dir().canonicalize().unwrap());
        let directory = temp.join(format!("pip-{}", uuid::Uuid::new_v4()));
        let sub = directory.join("离线包");
        std::fs::create_dir_all(&sub).unwrap();
        let file = directory.join("config.ini");
        std::fs::write(&file, "").unwrap();
        let local = directory.to_str().unwrap();
        for mode in ["", "0", "no", "false", "off", "invalid"] {
            assert!(!offline_wheel_directories(mode, local));
        }
        for value in ["", "  ", ".", "../packages", "https://mirror.invalid", "file:///packages",
                      "https://user:token@mirror.invalid", "//server/share", r"\\server\share",
                      r"\\?\UNC\server\share", "dir?token=value", "dir#fragment", "dir%40host"] {
            assert!(!offline_wheel_directories("1", value));
        }
        for tail in ["https://mirror.invalid", "https://user:token@mirror.invalid", file.to_str().unwrap()] {
            assert!(!offline_wheel_directories("yes", &format!("{local} {tail}")));
        }
        for entry in ["missing", "离线包/.."] {
            assert!(!offline_wheel_directories("on", directory.join(entry).to_str().unwrap()));
        }
        for entry in ["dir@host", "dir#fragment", "dir%40host", "dir with spaces"] {
            let path = directory.join(entry);
            std::fs::create_dir(&path).unwrap();
            assert!(!offline_wheel_directories("on", path.to_str().unwrap()));
        }
        #[cfg(unix)]
        {
            let link = directory.join("linked");
            std::os::unix::fs::symlink(&directory, &link).unwrap();
            for suffix in ["", "/", "/离线包"] {
                assert!(!offline_wheel_directories("true", &format!("{}{suffix}", link.display())));
            }
        }
        // pip cannot represent a path containing whitespace in this variable.
        if !local.contains(char::is_whitespace) {
            for mode in ["1", "YES", "On", "true", "T", "y"] {
                assert!(offline_wheel_directories(mode, &format!("{local}\t{}/", sub.display())));
            }
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn proxy_bypass_rules_are_filtered_individually() {
        let valid = "localhost 127.0.0.1,.example.org, *.local,127.0.0.0/8,[::1]:9000\t::1/128,*,<local>";
        assert_eq!(proxy_bypass_list(valid).as_deref(), Some(valid));
        let mixed = "example.org,user:secret@proxy.example,10.0.0.0/64,*.local,https://bad,::1/129,localhost";
        assert_eq!(proxy_bypass_list(mixed).as_deref(), Some("example.org,*.local,localhost"));
        for value in ["user:secret@proxy.example", "host user:key@proxy", "https://proxy.example/path", "host?secret", "host\nother"] {
            assert!(proxy_bypass_list(value).is_none());
        }
    }

    #[test]
    fn host_interpreters_are_absolute_even_with_project_tools_on_path() {
        let config = PortalConfig::default();
        for shell in [ExecShell::Default, #[cfg(windows)] ExecShell::PowerShell] {
            let command = host_shell_command("echo ok", &config, ".", shell).unwrap();
            let program = std::path::Path::new(command.as_std().get_program());
            assert!(program.is_absolute());
            assert!(program.is_file());
        }
    }

    #[test]
    fn git_discovery_requires_complete_installation_and_respects_order() {
        let temp = std::env::temp_dir().join(format!("portal-git-test-{}", uuid::Uuid::new_v4()));
        let first = temp.join("custom Git");
        let second = temp.join("Program Files/Git");
        std::fs::create_dir_all(first.join("usr/bin")).unwrap();
        assert!(git_usr_bin([first.clone()]).is_none());
        for root in [&first, &second] {
            std::fs::create_dir_all(root.join("cmd")).unwrap();
            std::fs::create_dir_all(root.join("usr/bin")).unwrap();
            for file in ["cmd/git.exe", "usr/bin/ls.exe", "usr/bin/bash.exe"] {
                std::fs::write(root.join(file), b"fixture").unwrap();
            }
        }
        assert_eq!(
            git_usr_bin([first.clone(), second.clone()]),
            Some(first.join("usr/bin"))
        );
        assert_eq!(
            git_usr_bin([second.clone(), first]),
            Some(second.join("usr/bin"))
        );
        assert!(git_usr_bin([std::path::PathBuf::from("relative/Git")]).is_none());
        std::fs::remove_dir_all(temp).unwrap();
    }
}
