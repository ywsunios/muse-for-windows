use std::path::{Path, PathBuf};

/// Reserved DOS device names that Win32 treats specially regardless of directory or extension.
const RESERVED_DOS_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "conin$", "conout$", "com1", "com2", "com3", "com4", "com5", "com6",
    "com7", "com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Executables explicitly forbidden from `launch_app` (shells, registry editors, system/disk/power tools, LOLBins).
const FORBIDDEN_APP_STEMS: &[&str] = &[
    "powershell",
    "pwsh",
    "powershell_ise",
    "cmd",
    "conhost",
    "wt",
    "openconsole",
    "bash",
    "sh",
    "zsh",
    "dash",
    "wsl",
    "wslg",
    "ubuntu",
    "debian",
    "kali",
    "regedit",
    "regedt32",
    "reg",
    "regini",
    "regsvr32",
    "rundll32",
    "mshta",
    "wscript",
    "cscript",
    "msiexec",
    "wmic",
    "certutil",
    "bitsadmin",
    "curl",
    "ssh",
    "scp",
    "sftp",
    "telnet",
    "net",
    "net1",
    "netsh",
    "sc",
    "schtasks",
    "at",
    "taskkill",
    "tskill",
    "shutdown",
    "logoff",
    "restart",
    "diskpart",
    "format",
    "bcdedit",
    "bootrec",
    "cipher",
    "takeown",
    "icacls",
    "cacls",
    "vssadmin",
    "wbadmin",
    "wevtutil",
    "mmc",
    "gpedit",
    "secpol",
    "lusrmgr",
    "compmgmt",
    "devmgmt",
    "eventvwr",
    "taskmgr",
    "psexec",
    "psexec64",
    "winrs",
    "winrm",
    "forfiles",
    "pcalua",
    "odbcconf",
    "installutil",
    "msbuild",
    "csc",
    "vbc",
    "python",
    "python3",
    "py",
    "node",
    "deno",
    "bun",
    "uv",
    "uvx",
];

/// Extensions forbidden in `launch_app` and `open_path` (script hosts, batch, shortcuts, registry patches).
const FORBIDDEN_SCRIPT_EXTS: &[&str] = &[
    "ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "reg",
    "msc", "inf", "scr", "pif", "lnk", "scf", "url", "com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    NotFound(String),
    Forbidden(String),
}

impl SandboxError {
    pub fn into_message(self) -> String {
        match self {
            SandboxError::NotFound(m) | SandboxError::Forbidden(m) => m,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PathSandboxPolicy {
    /// Lowercased `%USERPROFILE%` without trailing backslash, e.g. `c:\users\alice`.
    user_profile_lower: String,
    /// Lowercased Muse app_data_dir without trailing backslash.
    muse_data_lower: Option<String>,
    /// Lowercased Muse app_config_dir without trailing backslash.
    muse_config_lower: Option<String>,
}

impl PathSandboxPolicy {
    pub fn from_env(muse_data_dir: Option<&Path>, muse_config_dir: Option<&Path>) -> Self {
        let user_profile = std::env::var("USERPROFILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "C:\\Users\\Default".to_string());
        Self::new(&user_profile, muse_data_dir, muse_config_dir)
    }

    pub fn new(
        user_profile: &str,
        muse_data_dir: Option<&Path>,
        muse_config_dir: Option<&Path>,
    ) -> Self {
        Self {
            user_profile_lower: normalize_win_key(user_profile),
            muse_data_lower: muse_data_dir.map(|p| normalize_win_key(&p.to_string_lossy())),
            muse_config_lower: muse_config_dir.map(|p| normalize_win_key(&p.to_string_lossy())),
        }
    }

    /// Stage 1: Fast pre-canonicalization check on caller-provided Windows paths.
    /// Blocks relative paths, `..`, `.`, UNC paths, Win32 device namespaces, ADS (`:`),
    /// reserved DOS device names, trailing spaces/dots on segments, and NUL bytes.
    pub fn validate_raw_windows_path(&self, raw: &str) -> Result<String, String> {
        if raw.is_empty() || raw.contains('\0') {
            return Err("路径为空或包含空字节".into());
        }
        if raw != raw.trim() {
            return Err("路径首尾不能包含空白字符".into());
        }
        if raw.starts_with("\\\\") || raw.starts_with("//") || raw.starts_with('\\') || raw.starts_with('/') {
            return Err("禁止 UNC 网络路径、设备命名空间或无盘符相对路径".into());
        }

        let bytes = raw.as_bytes();
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || (bytes[2] != b'\\' && bytes[2] != b'/')
        {
            return Err("仅允许带盘符的完整 Windows 绝对路径（例如 D:\\... 或 C:\\Users\\...）".into());
        }

        // Reject Alternate Data Streams (`file.txt:stream`) or extra colons after drive `C:`.
        if raw[2..].contains(':') {
            return Err("禁止 NTFS 备用数据流或非法冒号".into());
        }

        let slash_norm = raw.replace('/', "\\");
        let tail = &slash_norm[3..];
        let mut clean_segments: Vec<&str> = Vec::new();
        for seg in tail.split('\\') {
            if seg.is_empty() {
                if !tail.is_empty() && !slash_norm.ends_with('\\') {
                    return Err("路径包含非法空目录段".into());
                }
                continue;
            }
            if seg == "." || seg == ".." {
                return Err("禁止相对路径跳转（. 或 ..）".into());
            }
            if seg.ends_with(' ') || seg.ends_with('.') {
                return Err("路径段禁止以空格或点结尾".into());
            }
            let stem = seg.split('.').next().unwrap_or("").to_ascii_lowercase();
            if RESERVED_DOS_NAMES.contains(&stem.as_str()) {
                return Err(format!("禁止访问保留设备名: {seg}"));
            }
            clean_segments.push(seg);
        }

        let drive = (bytes[0] as char).to_ascii_uppercase();
        let rebuilt = if clean_segments.is_empty() {
            format!("{drive}:\\")
        } else {
            format!("{drive}:\\{}", clean_segments.join("\\"))
        };

        self.validate_windows_normalized_path(&rebuilt)?;
        Ok(rebuilt)
    }

    /// Stage 2: Enforce allowlist (%USERPROFILE% + D:\) and denylist (system, credentials,
    /// browser profiles, Muse's own directories/tokens) on a canonical Windows path.
    pub fn validate_windows_normalized_path(&self, norm_path: &str) -> Result<(), String> {
        let stripped = strip_verbatim_win_prefix(norm_path)?;
        let lower = normalize_win_key(&stripped);

        // Allowlist: %USERPROFILE% subtree OR D:\ subtree.
        let in_user_profile = is_same_or_under(&lower, &self.user_profile_lower);
        let in_d_drive = lower == "d:" || lower.starts_with("d:\\");
        if !in_user_profile && !in_d_drive {
            return Err(format!(
                "路径超出允许范围（仅允许用户目录与 D 盘）: {stripped}"
            ));
        }

        // Deny Muse's own app directories.
        if let Some(ref data) = self.muse_data_lower {
            if is_same_or_under(&lower, data) {
                return Err("禁止访问 Muse 自身应用数据目录".into());
            }
        }
        if let Some(ref cfg) = self.muse_config_lower {
            if is_same_or_under(&lower, cfg) {
                return Err("禁止访问 Muse 自身配置目录".into());
            }
        }

        // Segment-level denials (apply anywhere, including D:\ and %USERPROFILE%).
        let segments: Vec<&str> = lower
            .get(3..)
            .unwrap_or("")
            .split('\\')
            .filter(|s| !s.is_empty())
            .collect();

        const FORBIDDEN_SEGMENTS: &[&str] = &[
            "ai.muse.forwindows",
            "$recycle.bin",
            "system volume information",
            ".ssh",
            ".aws",
            ".gnupg",
            ".gpg",
            ".kube",
            ".azure",
            ".docker",
            ".npmrc",
            ".pypirc",
            ".netrc",
            ".git-credentials",
        ];

        for seg in &segments {
            if FORBIDDEN_SEGMENTS.contains(seg) {
                return Err(format!("禁止访问系统或凭据目录/文件: {seg}"));
            }
        }

        if let Some(last) = segments.last() {
            const FORBIDDEN_FILENAMES: &[&str] = &[
                "agent-token.txt",
                "agent-token.dpapi",
                "relay-key.dpapi",
                "agent-audit.log",
                "agent-audit.log.1",
                "ntuser.dat",
                "ntuser.dat.log1",
                "ntuser.dat.log2",
                "ntuser.ini",
                "ntuser.pol",
                "usrclass.dat",
                "usrclass.dat.log1",
                "usrclass.dat.log2",
                "id_rsa",
                "id_ed25519",
                "id_ecdsa",
                "id_dsa",
            ];
            if FORBIDDEN_FILENAMES.contains(last) {
                return Err(format!("禁止访问受保护敏感文件: {last}"));
            }
        }

        // Block OS/system roots if located on D:\ (e.g., dual-boot or moved Windows dir).
        if in_d_drive {
            const FORBIDDEN_D_TOP: &[&str] = &[
                "d:\\windows",
                "d:\\program files",
                "d:\\program files (x86)",
                "d:\\programdata",
                "d:\\windowsapps",
                "d:\\recovery",
                "d:\\boot",
                "d:\\efi",
                "d:\\msocache",
                "d:\\perflogs",
                "d:\\pagefile.sys",
                "d:\\hiberfil.sys",
                "d:\\swapfile.sys",
                "d:\\bootmgr",
            ];
            for prefix in FORBIDDEN_D_TOP {
                if is_same_or_under(&lower, prefix) {
                    return Err(format!("禁止访问系统目录或系统文件: {stripped}"));
                }
            }
        }

        // Block Windows credential vaults, startup, browser profiles under %USERPROFILE%.
        if in_user_profile {
            let up = &self.user_profile_lower;
            let forbidden_user_subpaths = [
                format!("{up}\\appdata\\roaming\\microsoft\\credentials"),
                format!("{up}\\appdata\\local\\microsoft\\credentials"),
                format!("{up}\\appdata\\roaming\\microsoft\\protect"),
                format!("{up}\\appdata\\local\\microsoft\\protect"),
                format!("{up}\\appdata\\roaming\\microsoft\\vault"),
                format!("{up}\\appdata\\local\\microsoft\\vault"),
                format!("{up}\\appdata\\roaming\\microsoft\\crypto"),
                format!("{up}\\appdata\\local\\microsoft\\crypto"),
                format!("{up}\\appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup"),
                format!("{up}\\appdata\\local\\microsoft\\windowsapps"),
                format!("{up}\\appdata\\local\\microsoft\\edge"),
                format!("{up}\\appdata\\local\\google\\chrome"),
                format!("{up}\\appdata\\local\\bravesoftware"),
                format!("{up}\\appdata\\local\\chromium"),
                format!("{up}\\appdata\\roaming\\mozilla\\firefox"),
                format!("{up}\\appdata\\local\\mozilla\\firefox"),
                format!("{up}\\appdata\\roaming\\opera software"),
                format!("{up}\\appdata\\local\\vivaldi"),
                format!("{up}\\appdata\\local\\arc"),
                format!("{up}\\appdata\\roaming\\1password"),
                format!("{up}\\appdata\\local\\1password"),
                format!("{up}\\appdata\\roaming\\bitwarden"),
                format!("{up}\\appdata\\roaming\\keepass"),
                format!("{up}\\appdata\\roaming\\ai.muse.forwindows"),
                format!("{up}\\appdata\\local\\ai.muse.forwindows"),
                format!("{up}\\.config\\gh"),
                format!("{up}\\.config\\gcloud"),
            ];
            for blocked in &forbidden_user_subpaths {
                if is_same_or_under(&lower, blocked) {
                    return Err(format!("禁止访问凭据、启动项或浏览器数据目录: {stripped}"));
                }
            }
        }

        Ok(())
    }

    /// Resolve and canonicalize an existing Windows path for reading/listing/opening.
    /// Resolves NTFS symlinks & junctions before checking the sandbox policy.
    pub fn resolve_existing_windows_path(&self, raw: &str) -> Result<PathBuf, SandboxError> {
        let cleaned = self
            .validate_raw_windows_path(raw)
            .map_err(SandboxError::Forbidden)?;

        let p = Path::new(&cleaned);
        match std::fs::symlink_metadata(p) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SandboxError::NotFound(format!("路径不存在: {cleaned}")));
            }
            Err(e) => {
                return Err(SandboxError::Forbidden(format!("无法访问路径元信息: {e}")));
            }
        }

        let canon = std::fs::canonicalize(p).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SandboxError::NotFound(format!("路径不存在: {cleaned}"))
            } else {
                SandboxError::Forbidden(format!("规范化路径失败: {e}"))
            }
        })?;

        let canon_str = canon.to_string_lossy().into_owned();
        self.validate_windows_normalized_path(&canon_str)
            .map_err(SandboxError::Forbidden)?;

        let display = strip_verbatim_win_prefix(&canon_str).map_err(SandboxError::Forbidden)?;
        Ok(PathBuf::from(display))
    }

    /// Resolve and canonicalize a Windows write target.
    /// Rejects writing through an existing file symlink, resolves parent symlinks/junctions,
    /// and validates the full resolved target path before returning.
    pub fn resolve_write_windows_path(&self, raw: &str) -> Result<PathBuf, SandboxError> {
        let cleaned = self
            .validate_raw_windows_path(raw)
            .map_err(SandboxError::Forbidden)?;
        let p = Path::new(&cleaned);

        if let Ok(meta) = std::fs::symlink_metadata(p) {
            if meta.file_type().is_symlink() {
                return Err(SandboxError::Forbidden(
                    "禁止通过符号链接写入文件".into(),
                ));
            }
            if meta.is_dir() {
                return Err(SandboxError::Forbidden(
                    "写入目标不能是目录".into(),
                ));
            }
        }

        // Canonicalize nearest existing ancestor and join remaining clean relative segments.
        let mut remaining: Vec<String> = Vec::new();
        let mut cursor = p.to_path_buf();
        loop {
            match std::fs::symlink_metadata(&cursor) {
                Ok(_) => {
                    let canon = std::fs::canonicalize(&cursor).map_err(|e| {
                        SandboxError::Forbidden(format!("父目录规范化失败: {e}"))
                    })?;
                    let canon_str =
                        strip_verbatim_win_prefix(&canon.to_string_lossy()).map_err(SandboxError::Forbidden)?;
                    let mut final_path = PathBuf::from(&canon_str);
                    for seg in remaining.iter().rev() {
                        final_path.push(seg);
                    }
                    let final_str = final_path.to_string_lossy().into_owned();
                    self.validate_windows_normalized_path(&final_str)
                        .map_err(SandboxError::Forbidden)?;
                    return Ok(final_path);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let Some(name) = cursor.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                        return Err(SandboxError::Forbidden("找不到可用的上级目录".into()));
                    };
                    remaining.push(name);
                    if !cursor.pop() {
                        return Err(SandboxError::Forbidden("无效的写入路径层级".into()));
                    }
                }
                Err(e) => {
                    return Err(SandboxError::Forbidden(format!("无法读取目录信息: {e}")));
                }
            }
        }
    }
}

fn normalize_win_key(p: &str) -> String {
    let mut s = p.replace('/', "\\").to_ascii_lowercase();
    while s.ends_with('\\') {
        s.pop();
    }
    s
}

fn is_same_or_under(candidate_lower: &str, prefix_lower: &str) -> bool {
    let p = prefix_lower.trim_end_matches('\\');
    candidate_lower == p || candidate_lower.starts_with(&format!("{p}\\"))
}

/// Strips Win32 verbatim prefix `\\?\` ONLY for standard local drive paths (`\\?\C:\...`).
/// Any `\\?\UNC\...` or `\\?\Volume{...}` is rejected.
pub fn strip_verbatim_win_prefix(path: &str) -> Result<String, String> {
    if let Some(rest) = path.strip_prefix("\\\\?\\") {
        let rest_upper = rest.as_bytes();
        if rest_upper.len() >= 3 && rest_upper[0].is_ascii_alphabetic() && rest_upper[1] == b':' && rest_upper[2] == b'\\' {
            return Ok(rest.to_string());
        }
        return Err("禁止访问 UNC 或卷设备前缀路径".into());
    }
    if path.starts_with("\\\\") {
        return Err("禁止访问 UNC 或设备路径".into());
    }
    Ok(path.to_string())
}

/// Validates an application target for `launch_app` (never invoked via a shell).
pub fn validate_launch_app(target: &str, args: &[String]) -> Result<(), String> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.contains('\0') {
        return Err("程序路径或名称无效".into());
    }
    if trimmed.contains('"') || trimmed.contains('\'') || trimmed.contains('`') || trimmed.contains('&')
        || trimmed.contains('|') || trimmed.contains(';') || trimmed.contains('>') || trimmed.contains('<')
    {
        return Err("程序名禁止包含 Shell 元字符".into());
    }
    if args.len() > 16 {
        return Err("参数数量超出上限（最多 16 个）".into());
    }
    for a in args {
        if a.contains('\0') || a.len() > 1024 {
            return Err("启动参数包含非法内容或过长".into());
        }
    }

    let file_part = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if file_part.is_empty() {
        return Err("无法解析可执行文件名".into());
    }

    let stem = file_part
        .strip_suffix(".exe")
        .or_else(|| file_part.strip_suffix(".com"))
        .unwrap_or(&file_part);

    if FORBIDDEN_APP_STEMS.contains(&stem) {
        return Err(format!("安全策略禁止启动该系统/脚本工具: {file_part}"));
    }

    if let Some((_, ext)) = file_part.rsplit_once('.') {
        if FORBIDDEN_SCRIPT_EXTS.contains(&ext) {
            return Err(format!("安全策略禁止执行脚本或快捷方式文件: .{ext}"));
        }
    }

    // If caller passed explicit directory path, ensure it doesn't live in browser/credential/Muse dirs
    // and ensure path has no traversal.
    if trimmed.contains('\\') || trimmed.contains('/') || trimmed.contains(':') {
        if trimmed.contains("..") {
            return Err("启动路径禁止包含相对跳转 ..".into());
        }
        let lower = trimmed.replace('/', "\\").to_ascii_lowercase();
        for blocked in [
            "\\ai.muse.forwindows\\",
            "\\.ssh\\",
            "\\microsoft\\credentials\\",
            "\\windows\\system32\\windowspowershell",
            "\\powershell\\",
            "\\appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup",
        ] {
            if lower.contains(blocked) {
                return Err("禁止从受限目录启动程序".into());
            }
        }
    }

    Ok(())
}

/// Extra check for `open_path` so opening a `.bat`/`.ps1`/`.vbs` document does not spawn a script host.
pub fn validate_open_path_target(path: &Path) -> Result<(), String> {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if FORBIDDEN_SCRIPT_EXTS.contains(&lower.as_str()) || lower == "exe" {
            return Err(format!(
                "open_path 禁止直接打开可执行或脚本文件 (.{lower})，安全程序请改用 launch_app"
            ));
        }
    }
    Ok(())
}

/// Cross-platform canonicalization helper for Unix test environments (simulates drive roots inside temp dir).
#[cfg(unix)]
pub fn resolve_under_unix_test_root(root: &Path, rel: &str) -> Result<PathBuf, SandboxError> {
    if rel.is_empty() || rel.contains('\0') || rel.starts_with('/') || rel.contains("..") {
        return Err(SandboxError::Forbidden("相对路径或跳转被拒绝".into()));
    }
    let root_canon = std::fs::canonicalize(root)
        .map_err(|e| SandboxError::Forbidden(format!("测试根目录无效: {e}")))?;
    let joined = root_canon.join(rel);
    if !joined.exists() {
        return Err(SandboxError::NotFound("目标不存在".into()));
    }
    let canon = std::fs::canonicalize(&joined)
        .map_err(|e| SandboxError::Forbidden(format!("规范化失败: {e}")))?;
    if !canon.starts_with(&root_canon) {
        return Err(SandboxError::Forbidden("符号链接逃逸出沙箱根目录".into()));
    }
    Ok(canon)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_policy() -> PathSandboxPolicy {
        PathSandboxPolicy::new(
            "C:\\Users\\Alice",
            Some(Path::new("C:\\Users\\Alice\\AppData\\Roaming\\ai.muse.forwindows")),
            Some(Path::new("C:\\Users\\Alice\\AppData\\Roaming\\ai.muse.forwindows")),
        )
    }

    #[test]
    fn allows_user_profile_and_d_drive_work_paths() {
        let p = test_policy();
        assert!(p
            .validate_raw_windows_path("C:\\Users\\Alice\\Desktop\\report.txt")
            .is_ok());
        assert!(p
            .validate_raw_windows_path("C:/Users/Alice/Documents/sub/note.md")
            .is_ok());
        assert!(p.validate_raw_windows_path("D:\\").is_ok());
        assert!(p.validate_raw_windows_path("d:\\projects\\app\\main.rs").is_ok());
    }

    #[test]
    fn blocks_system_credentials_browsers_and_muse_dirs() {
        let p = test_policy();
        let denied = [
            "C:\\Windows\\System32\\drivers\\etc\\hosts",
            "C:\\Program Files\\test.txt",
            "C:\\ProgramData\\secret.txt",
            "C:\\Users\\Bob\\Desktop\\other.txt",
            "E:\\backup\\file.txt",
            "C:\\Users\\Alice\\.ssh\\id_ed25519",
            "C:\\Users\\Alice\\.aws\\credentials",
            "C:\\Users\\Alice\\AppData\\Roaming\\Microsoft\\Credentials\\abc",
            "C:\\Users\\Alice\\AppData\\Roaming\\Microsoft\\Protect\\S-1-5",
            "C:\\Users\\Alice\\AppData\\Roaming\\Microsoft\\Vault\\def",
            "C:\\Users\\Alice\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Cookies",
            "C:\\Users\\Alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data",
            "C:\\Users\\Alice\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\logins.json",
            "C:\\Users\\Alice\\AppData\\Roaming\\ai.muse.forwindows\\agent-token.txt",
            "D:\\backup\\agent-token.dpapi",
            "D:\\$Recycle.Bin\\deleted.txt",
            "D:\\System Volume Information\\a",
            "D:\\Windows\\System32\\cmd.exe",
            "C:\\Users\\Alice\\NTUSER.DAT",
        ];
        for path in denied {
            assert!(
                p.validate_raw_windows_path(path).is_err(),
                "expected forbidden for {path}"
            );
        }
    }

    #[test]
    fn blocks_traversal_unc_ads_and_dos_device_bypass() {
        let p = test_policy();
        let bypasses = [
            "notes.txt",
            "D:relative.txt",
            "D:\\work\\..\\..\\Windows\\win.ini",
            "C:\\Users\\Alice\\Desktop\\..\\AppData\\Local\\Microsoft\\Edge\\Cookies",
            "\\\\server\\share\\file.txt",
            "\\\\?\\C:\\Windows\\System32\\cmd.exe",
            "\\\\.\\PhysicalDrive0",
            "D:\\work\\file.txt:hidden_ads",
            "D:\\work\\con.txt",
            "D:\\work\\NUL",
            "D:\\work\\file.txt.",
            "D:\\work\\file.txt ",
            "D:\\work\\bad\0file.txt",
        ];
        for path in bypasses {
            assert!(
                p.validate_raw_windows_path(path).is_err(),
                "expected bypass rejected: {path}"
            );
        }

        // Also test canonicalized verbatim check directly
        assert!(p
            .validate_windows_normalized_path("\\\\?\\UNC\\server\\share\\x")
            .is_err());
        assert!(p
            .validate_windows_normalized_path("\\\\?\\C:\\Windows\\win.ini")
            .is_err());
        assert!(p
            .validate_windows_normalized_path("\\\\?\\D:\\notes\\ok.txt")
            .is_ok());
    }

    #[test]
    fn app_launcher_blocks_shells_registry_and_scripts() {
        assert!(validate_launch_app("notepad.exe", &[]).is_ok());
        assert!(validate_launch_app("C:\\Program Files\\Notepad++\\notepad++.exe", &[]).is_ok());

        for bad in [
            "powershell",
            "powershell.exe",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "pwsh.exe",
            "cmd.exe",
            "regedit.exe",
            "reg.exe",
            "mshta.exe",
            "wscript.exe",
            "rundll32.exe",
            "shutdown.exe",
            "D:\\tools\\run.bat",
            "D:\\tools\\script.ps1",
            "notepad.exe & calc.exe",
        ] {
            assert!(
                validate_launch_app(bad, &[]).is_err(),
                "expected forbidden app: {bad}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_symlink_escape_test() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("muse_sandbox_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("sandbox_d");
        let outside = base.join("outside_secret");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("ok.txt"), "hi").unwrap();
        std::fs::write(outside.join("passwd.txt"), "secret").unwrap();
        symlink(&outside, root.join("escape_link")).unwrap();

        assert!(resolve_under_unix_test_root(&root, "ok.txt").is_ok());
        assert!(resolve_under_unix_test_root(&root, "escape_link/passwd.txt").is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}
