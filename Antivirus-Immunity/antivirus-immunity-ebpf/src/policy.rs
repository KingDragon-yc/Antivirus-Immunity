//! Policy Engine — 安全策略引擎
//!
//! 生物学类比：适应性免疫记忆 + 危险理论
//! 根据预设策略和运行时上下文，对探针事件进行研判。
//!
//! 策略配置文件 (profiles):
//! - server: 标准服务器防护
//! - container: Docker/K8s 容器重点防护
//! - ai-agent: AI Agent 沙盒护栏（宽松执行 + 严格边界）

use crate::probe::{ProbeType, RawProbeEvent};
use antivirus_immunity_common::event::{ResponseAction, Severity};
use std::collections::HashSet;

/// 策略评估结果
#[derive(Debug, Clone)]
pub struct PolicyVerdict {
    pub action: ResponseAction,
    pub severity: Severity,
    pub reason: String,
}

/// 安全策略引擎
pub struct PolicyEngine {
    profile: String,
    mode: String,
    protected_paths: HashSet<String>,
    whitelist_comms: HashSet<String>,
    /// 已知恶意的目标地址/端口（挖矿池、C2 etc.）
    blacklist_networks: Vec<NetworkRule>,
}

#[derive(Debug, Clone)]
struct NetworkRule {
    description: String,
    port: Option<u16>,
    addr_pattern: Option<String>,
}

/// Root-owned install prefixes. `comm` is derived from the exec filename, so a
/// whitelisted name only means something when the binary lives here.
const SYSTEM_EXEC_PREFIXES: &[&str] = &[
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
    "/opt/",
    "/snap/",
    "/nix/store/",
];
const WRITABLE_EXEC_PREFIXES: &[&str] = &["/tmp/", "/var/tmp/", "/run/user/"];
const EPHEMERAL_EXEC_PREFIXES: &[&str] = &["/dev/shm/", "/run/shm/", "/dev/fd/"];
const WEB_SERVICES: &[&str] = &["nginx", "apache2", "httpd", "lighttpd", "caddy"];
const SHELL_OR_DOWNLOADER: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ash", "ksh", "busybox", "curl", "wget", "nc", "ncat", "socat",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecLocation {
    /// Root-owned install prefix.
    System,
    /// World-writable staging directory.
    Writable,
    /// memfd, deleted inode or `/proc/<pid>/fd/N`: nothing durable on disk.
    Ephemeral,
    /// The executable cannot be attributed to a trusted install location.
    Unresolved,
    /// A procfs link resolves at runtime and could point outside the observed path.
    DynamicAlias,
    /// Relative, traversal or any other path.
    Other,
}

fn exec_location(path: &str) -> ExecLocation {
    if path.ends_with(" (deleted)") || path.starts_with("/memfd:") || path.starts_with("memfd:") {
        return ExecLocation::Ephemeral;
    }
    if path.is_empty() {
        return ExecLocation::Unresolved;
    }
    if !path.starts_with('/') {
        return ExecLocation::Other;
    }

    let components: Vec<_> = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    if let Some(location) = proc_exec_location(&components) {
        return location;
    }

    let mut parts = Vec::new();
    let mut parent_component = false;
    for part in components {
        if part == ".." {
            parts.pop();
            parent_component = true;
        } else {
            parts.push(part);
        }
    }
    if parent_component && let Some(location) = proc_exec_location(&parts) {
        return location;
    }
    absolute_exec_location(&parts, !parent_component)
}

fn proc_exec_location(mut components: &[&str]) -> Option<ExecLocation> {
    let is_process = |pid: &str| {
        matches!(pid, "self" | "thread-self") || pid.bytes().all(|byte| byte.is_ascii_digit())
    };
    let mut crossed_root = false;
    loop {
        let entry = match components {
            ["proc", pid, "task", tid, entry @ ..] if is_process(pid) && is_process(tid) => entry,
            ["proc", pid, entry @ ..] if is_process(pid) => entry,
            _ => break,
        };
        match entry {
            ["fd", _, ..] => return Some(ExecLocation::Ephemeral),
            ["exe"] => return Some(ExecLocation::Unresolved),
            ["cwd", ..] | ["map_files", _, ..] => return Some(ExecLocation::DynamicAlias),
            ["root", suffix @ ..] => {
                if suffix.contains(&"..") {
                    return Some(ExecLocation::DynamicAlias);
                }
                // A root alias may expose another procfs mount. Each pass removes a prefix.
                components = suffix;
                crossed_root = true;
            }
            _ => break,
        }
    }
    crossed_root.then(|| match absolute_exec_location(components, true) {
        ExecLocation::System => ExecLocation::Unresolved,
        location => location,
    })
}

fn absolute_exec_location(parts: &[&str], may_be_trusted: bool) -> ExecLocation {
    let lexical_path = format!("/{}", parts.join("/"));
    let has_prefix = |prefixes: &[&str]| {
        prefixes
            .iter()
            .any(|prefix| lexical_path.starts_with(prefix))
    };
    if has_prefix(EPHEMERAL_EXEC_PREFIXES) {
        ExecLocation::Ephemeral
    } else if has_prefix(WRITABLE_EXEC_PREFIXES) {
        ExecLocation::Writable
    } else if may_be_trusted && has_prefix(SYSTEM_EXEC_PREFIXES) {
        // Lexical normalization alone does not establish trust across `..`.
        ExecLocation::System
    } else {
        ExecLocation::Other
    }
}

fn container_mount_relative_path(path: &str) -> Option<&str> {
    let component = if path.starts_with("/var/lib/docker/overlay2/") {
        "/merged/"
    } else if path.starts_with("/run/containerd/") {
        "/rootfs/"
    } else {
        return None;
    };
    let (mount, _) = path.split_once(component)?;
    path.get(mount.len() + component.len() - 1..)
}

fn observed_exec_location(path: &str, container_id: Option<&str>) -> ExecLocation {
    let container_path = container_id.and_then(|_| container_mount_relative_path(path));
    match container_path.map(exec_location) {
        Some(
            location @ (ExecLocation::Ephemeral
            | ExecLocation::Writable
            | ExecLocation::DynamicAlias),
        ) => location,
        Some(_) => ExecLocation::Unresolved,
        None => exec_location(path),
    }
}

/// Ancestry entries are rendered as `comm (pid)`.
fn parent_comm(parent_chain: &[String], ppid: u32) -> Option<&str> {
    let suffix = format!(" ({ppid})");
    parent_chain
        .iter()
        .find_map(|entry| entry.strip_suffix(suffix.as_str()))
}

fn is_web_service(comm: &str) -> bool {
    WEB_SERVICES.contains(&comm) || comm.starts_with("php-fpm")
}

impl PolicyEngine {
    pub fn new(
        profile: &str,
        mode: &str,
        protected_paths: Vec<String>,
        _whitelist_path: Option<&str>,
    ) -> Self {
        let mut whitelist_comms = HashSet::new();
        // Default whitelist — common legitimate cloud processes
        for comm in &[
            "sshd",
            "systemd",
            "dockerd",
            "containerd",
            "containerd-shim",
            "kubelet",
            "kube-proxy",
            "etcd",
            "nginx",
            "apache2",
            "httpd",
            "mysqld",
            "postgres",
            "redis-server",
            "mongod",
            "node",
            "python3",
            "python",
            "java",
            "go",
            "cron",
            "rsyslogd",
            "journald",
            "NetworkManager",
        ] {
            whitelist_comms.insert(comm.to_string());
        }

        // AI Agent profile adds more permissive entries
        if profile == "ai-agent" {
            for comm in &[
                "pip", "pip3", "npm", "npx", "cargo", "rustc", "gcc", "g++", "make", "cmake",
                "git", "curl", "wget",
            ] {
                whitelist_comms.insert(comm.to_string());
            }
        }

        let blacklist_networks = vec![
            NetworkRule {
                description: "Common mining pool port (stratum)".to_string(),
                port: Some(3333),
                addr_pattern: None,
            },
            NetworkRule {
                description: "Mining pool port (stratum+ssl)".to_string(),
                port: Some(4444),
                addr_pattern: None,
            },
            NetworkRule {
                description: "Mining pool port".to_string(),
                port: Some(14444),
                addr_pattern: None,
            },
            NetworkRule {
                description: "Common C2 / reverse shell port".to_string(),
                port: Some(4445),
                addr_pattern: None,
            },
        ];

        Self {
            profile: profile.to_string(),
            mode: mode.to_string(),
            protected_paths: protected_paths.into_iter().collect(),
            whitelist_comms,
            blacklist_networks,
        }
    }

    pub fn rule_count(&self) -> usize {
        self.whitelist_comms.len() + self.blacklist_networks.len()
    }

    pub fn protected_path_count(&self) -> usize {
        self.protected_paths.len()
    }

    /// 评估一个探针事件
    pub fn evaluate(
        &self,
        event: &RawProbeEvent,
        container_id: Option<&str>,
        parent_chain: &[String],
    ) -> PolicyVerdict {
        match &event.event_type {
            ProbeType::Execve => self.evaluate_exec(event, container_id, parent_chain),

            ProbeType::TcpConnect { dst_addr, dst_port } => {
                self.evaluate_network(event, dst_addr, *dst_port, container_id)
            }

            ProbeType::UdpSend { dst_addr, dst_port } => {
                self.evaluate_network(event, dst_addr, *dst_port, container_id)
            }

            ProbeType::FileOpen { file_path } | ProbeType::InodeCreate { file_path } => {
                self.evaluate_file_access(event, file_path, container_id)
            }

            ProbeType::CredChange { old_uid, new_uid } => {
                self.evaluate_cred_change(event, *old_uid, *new_uid, container_id)
            }

            ProbeType::NetworkBlocked { enforced, .. }
            | ProbeType::FileBlocked { enforced, .. } => PolicyVerdict {
                action: if *enforced {
                    ResponseAction::BlockAccess
                } else {
                    ResponseAction::Monitor
                },
                severity: if *enforced {
                    Severity::Critical
                } else {
                    Severity::High
                },
                reason: event.detail.clone(),
            },

            ProbeType::Exit => PolicyVerdict {
                action: ResponseAction::Log,
                severity: Severity::Info,
                reason: "Process exit".to_string(),
            },
        }
    }

    /// 评估进程执行事件
    fn evaluate_exec(
        &self,
        event: &RawProbeEvent,
        container_id: Option<&str>,
        parent_chain: &[String],
    ) -> PolicyVerdict {
        let whitelisted = self.whitelist_comms.contains(&event.comm);
        let mut location = observed_exec_location(&event.path, container_id);
        #[cfg(target_os = "linux")]
        let verified = event
            .exec_file_id
            .filter(|_| {
                event.exec_path_truncated
                    || matches!(location, ExecLocation::Other | ExecLocation::Unresolved)
                    || (whitelisted && location == ExecLocation::System)
            })
            .and_then(|id| crate::procfs::read_matching_exe(event.pid, id))
            .map(|path| observed_exec_location(&path, container_id));
        #[cfg(not(target_os = "linux"))]
        let verified: Option<ExecLocation> = None;

        if let Some(actual) = verified {
            if matches!(actual, ExecLocation::Ephemeral | ExecLocation::Writable)
                || location == ExecLocation::System
            {
                location = actual;
            }
        } else if event.exec_path_truncated {
            return self.suspicious_exec(format!(
                "Executable location could not be verified after path truncation: {} ({})",
                event.comm, event.path
            ));
        } else if whitelisted && location == ExecLocation::System && event.exec_file_id.is_some() {
            location = ExecLocation::Unresolved;
        }
        if event.exe_unlinked || location == ExecLocation::Ephemeral {
            return self.suspicious_exec(format!(
                "Fileless or deleted executable: {} ({})",
                event.comm, event.path
            ));
        }
        if location == ExecLocation::DynamicAlias {
            return self.suspicious_exec(format!(
                "Executable reached via unresolved process-relative path: {} ({})",
                event.comm, event.path
            ));
        }

        if SHELL_OR_DOWNLOADER.contains(&event.comm.as_str())
            && let Some(parent) = parent_comm(parent_chain, event.ppid)
            && is_web_service(parent)
        {
            return self.suspicious_exec(format!(
                "Web service {} spawned {} (webshell pattern)",
                parent, event.comm
            ));
        }

        if whitelisted {
            if location == ExecLocation::System {
                return PolicyVerdict {
                    action: ResponseAction::Log,
                    severity: Severity::Info,
                    reason: "Whitelisted process".to_string(),
                };
            }
            if location == ExecLocation::Unresolved {
                return PolicyVerdict {
                    action: ResponseAction::Monitor,
                    severity: Severity::Medium,
                    reason: "Executable install location could not be verified".to_string(),
                };
            }
            return self.suspicious_exec(format!(
                "Trusted process name from untrusted location: {} ({})",
                event.comm, event.path
            ));
        }

        // AI Agent profile: check if parent chain is legitimate
        if self.profile == "ai-agent" {
            let has_agent_parent = parent_chain
                .iter()
                .any(|p| p.contains("python") || p.contains("node") || p.contains("agent"));
            if has_agent_parent {
                // AI Agent spawning sub-processes — expected behavior
                return PolicyVerdict {
                    action: ResponseAction::Monitor,
                    severity: Severity::Low,
                    reason: "AI Agent child process — monitoring boundary".to_string(),
                };
            }
        }

        // Inside a container?
        if container_id.is_some() {
            // Suspicious: reverse shell-like patterns — a shell spawned by a
            // scripting runtime inside a container is a classic C2 indicator.
            let is_shell = matches!(event.comm.as_str(), "sh" | "bash" | "dash");
            let spawned_by_script_runtime = parent_chain
                .iter()
                .any(|p| p.contains("python") || p.contains("perl") || p.contains("ruby"));
            if is_shell && spawned_by_script_runtime {
                return PolicyVerdict {
                    action: if self.mode == "enforce" {
                        ResponseAction::Terminate
                    } else {
                        ResponseAction::Monitor
                    },
                    severity: Severity::High,
                    reason: "Shell spawned from scripting runtime inside container".to_string(),
                };
            }
        }

        if location == ExecLocation::Writable {
            return self.suspicious_exec(format!(
                "Execution from world-writable directory: {}",
                event.path
            ));
        }

        // Unknown process — default
        PolicyVerdict {
            action: ResponseAction::Monitor,
            severity: Severity::Medium,
            reason: format!("Unknown process: {}", event.comm),
        }
    }

    /// High severity with `Monitor`: in enforce mode this routes the exec
    /// through deferred blocking so AI Cortex acts as the tie-breaker.
    fn suspicious_exec(&self, reason: String) -> PolicyVerdict {
        PolicyVerdict {
            action: ResponseAction::Monitor,
            severity: Severity::High,
            reason,
        }
    }

    /// 评估网络事件
    fn evaluate_network(
        &self,
        event: &RawProbeEvent,
        dst_addr: &str,
        dst_port: u16,
        _container_id: Option<&str>,
    ) -> PolicyVerdict {
        // Check blacklisted ports
        for rule in &self.blacklist_networks {
            if let Some(port) = rule.port
                && port == dst_port
            {
                return PolicyVerdict {
                    action: if self.mode == "enforce" {
                        ResponseAction::BlockAccess
                    } else {
                        ResponseAction::Monitor
                    },
                    severity: Severity::Critical,
                    reason: format!(
                        "{}:{} — {}: {}",
                        dst_addr, dst_port, rule.description, event.comm,
                    ),
                };
            }
        }

        // Reverse shell detection: outbound to unusual ports with shell parent
        if dst_port > 1024 && (event.comm == "bash" || event.comm == "sh" || event.comm == "nc") {
            return PolicyVerdict {
                action: if self.mode == "enforce" {
                    ResponseAction::BlockAccess
                } else {
                    ResponseAction::Monitor
                },
                severity: Severity::High,
                reason: format!(
                    "Possible reverse shell: {} connecting to {}:{}",
                    event.comm, dst_addr, dst_port,
                ),
            };
        }

        PolicyVerdict {
            action: ResponseAction::Log,
            severity: Severity::Info,
            reason: format!("Network: {} → {}:{}", event.comm, dst_addr, dst_port),
        }
    }

    /// 评估文件访问事件
    fn evaluate_file_access(
        &self,
        event: &RawProbeEvent,
        file_path: &str,
        _container_id: Option<&str>,
    ) -> PolicyVerdict {
        // Check protected paths
        for protected in &self.protected_paths {
            if path_matches(file_path, protected) {
                // In AI Agent profile: BLOCK but don't KILL
                let action = if self.mode == "enforce" {
                    ResponseAction::BlockAccess
                } else {
                    ResponseAction::Monitor
                };

                return PolicyVerdict {
                    action,
                    severity: Severity::Critical,
                    reason: format!(
                        "SENSITIVE FILE ACCESS: {} tried to access {}",
                        event.comm, file_path,
                    ),
                };
            }
        }

        PolicyVerdict {
            action: ResponseAction::Log,
            severity: Severity::Info,
            reason: format!("File: {} accessed {}", event.comm, file_path),
        }
    }

    /// 评估提权事件
    fn evaluate_cred_change(
        &self,
        event: &RawProbeEvent,
        old_uid: u32,
        new_uid: u32,
        container_id: Option<&str>,
    ) -> PolicyVerdict {
        // uid changed to 0 (root) — potential privilege escalation
        if new_uid == 0 && old_uid != 0 {
            let severity = if container_id.is_some() {
                Severity::Critical // Inside container = possible escape
            } else {
                Severity::High
            };

            let reason = if container_id.is_some() {
                format!(
                    "CONTAINER PRIVILEGE ESCALATION: {} (uid {} → root)",
                    event.comm, old_uid,
                )
            } else {
                format!(
                    "PRIVILEGE ESCALATION: {} (uid {} → root)",
                    event.comm, old_uid,
                )
            };

            return PolicyVerdict {
                action: if self.mode == "enforce" {
                    ResponseAction::Terminate
                } else {
                    ResponseAction::Monitor
                },
                severity,
                reason,
            };
        }

        PolicyVerdict {
            action: ResponseAction::Log,
            severity: Severity::Info,
            reason: format!("Cred change: {} uid {} → {}", event.comm, old_uid, new_uid),
        }
    }
}

fn path_matches(path: &str, protected: &str) -> bool {
    !protected.is_empty()
        && (path == protected
            || path
                .strip_prefix(protected)
                .is_some_and(|suffix| suffix.starts_with('/')))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec(comm: &str, path: &str, ppid: u32) -> RawProbeEvent {
        RawProbeEvent {
            pid: 200,
            ppid,
            comm: comm.to_string(),
            path: path.to_string(),
            event_type: ProbeType::Execve,
            exe_unlinked: false,
            exec_path_truncated: false,
            exec_file_id: None,
            detail: String::new(),
            cgroup_id: 0,
            ns_pid: 200,
        }
    }

    fn judge(profile: &str, event: &RawProbeEvent, chain: &[&str]) -> PolicyVerdict {
        let chain: Vec<String> = chain.iter().map(|entry| entry.to_string()).collect();
        PolicyEngine::new(profile, "enforce", Vec::new(), None).evaluate(event, None, &chain)
    }

    #[test]
    fn protected_path_matching_observes_component_boundaries() {
        assert!(path_matches("/etc/shadow", "/etc/shadow"));
        assert!(path_matches("/root/.ssh/authorized_keys", "/root/.ssh"));
        assert!(!path_matches("/etc/shadow.bak", "/etc/shadow"));
        assert!(!path_matches("/root/.ssh-old/key", "/root/.ssh"));
    }

    #[test]
    fn whitelist_requires_system_location() {
        let verdict = judge("server", &exec("sshd", "/usr/sbin/sshd", 1), &[]);
        assert_eq!(verdict.severity, Severity::Info);

        for path in [
            "/tmp/sshd",
            "/home/bob/.cache/sshd",
            "./sshd",
            "/usr/../tmp/sshd",
            "/proc/self/root/home/bob/bin/sshd",
        ] {
            let verdict = judge("server", &exec("sshd", path, 1), &[]);
            assert_eq!(verdict.severity, Severity::High, "{path}");
            assert_eq!(verdict.action, ResponseAction::Monitor, "{path}");
        }
        let mut shortened = exec("sshd", "/usr/sbin/sshd", 1);
        shortened.exec_path_truncated = true;
        assert_eq!(judge("server", &shortened, &[]).severity, Severity::High);
    }

    #[test]
    fn fileless_and_deleted_executables_are_high() {
        for path in [
            "/memfd:payload (deleted)",
            "/usr/bin/python3 (deleted)",
            "/dev/shm/.x",
            "/proc/self/fd/3",
        ] {
            assert_eq!(
                judge("server", &exec("x", path, 1), &[]).severity,
                Severity::High,
                "{path}"
            );
        }

        let mut event = exec("tool", "", 1);
        event.exe_unlinked = true;
        assert_eq!(judge("server", &event, &[]).severity, Severity::High);
    }

    #[test]
    fn executable_aliases_and_container_storage_do_not_grant_trust() {
        let reexec = judge("server", &exec("containerd", "/proc/self/exe", 1), &[]);
        assert_eq!(reexec.severity, Severity::Medium);
        assert_eq!(
            exec_location("/proc/self/root/usr/bin/tool"),
            ExecLocation::Unresolved
        );
        assert_eq!(
            exec_location("/proc/self/root/tmp/build/tool"),
            ExecLocation::Writable
        );
        assert_eq!(
            exec_location("/proc/thread-self/root/dev/shm/helper"),
            ExecLocation::Ephemeral
        );
        assert_eq!(
            exec_location("/proc/42/cwd/build/helper"),
            ExecLocation::DynamicAlias
        );
        assert_eq!(
            exec_location("/proc/self/root/proc/thread-self/root/tmp/build/helper"),
            ExecLocation::Writable
        );
        assert_eq!(
            exec_location("/proc/self/root/proc/thread-self/fd/3"),
            ExecLocation::Ephemeral
        );
        assert_eq!(
            exec_location("/proc/self/map_files/1000-2000"),
            ExecLocation::DynamicAlias
        );
        let event = exec(
            "nginx",
            "/var/lib/docker/overlay2/layer/merged/usr/sbin/nginx",
            1,
        );
        let policy = PolicyEngine::new("server", "enforce", Vec::new(), None);
        let verdict = policy.evaluate(&event, Some("container"), &[]);
        assert_eq!(verdict.action, ResponseAction::Monitor);
        assert_eq!(verdict.severity, Severity::Medium);
        let event = exec("nginx", "/run/containerd/task/rootfs/tmp/nginx", 1);
        assert_eq!(
            policy.evaluate(&event, Some("container"), &[]).severity,
            Severity::High
        );
    }

    #[test]
    fn writable_directory_exec_is_high_but_home_is_not() {
        assert_eq!(
            judge("server", &exec("kworker", "/var/tmp/kworker", 1), &[]).severity,
            Severity::High
        );
        assert_eq!(exec_location("//tmp/build/./tool"), ExecLocation::Writable);
        assert_eq!(exec_location("/usr/bin/../bin/tool"), ExecLocation::Other);
        assert_eq!(
            judge("server", &exec("tool", "/home/bob/bin/tool", 1), &[]).severity,
            Severity::Medium
        );
    }

    #[test]
    fn web_service_spawning_shell_is_high() {
        let chain = ["systemd (1)", "nginx (100)", "sh (200)"];
        let verdict = judge("server", &exec("sh", "/usr/bin/sh", 100), &chain);
        assert_eq!(verdict.severity, Severity::High);
        assert!(verdict.reason.contains("webshell"));

        let chain = ["systemd (1)", "php-fpm8.2 (100)", "curl (200)"];
        assert_eq!(
            judge("server", &exec("curl", "/usr/bin/curl", 100), &chain).severity,
            Severity::High
        );

        let chain = ["systemd (1)", "sshd (100)", "bash (200)"];
        assert_eq!(
            judge("server", &exec("bash", "/usr/bin/bash", 100), &chain).severity,
            Severity::Medium
        );
    }

    #[test]
    fn ai_agent_children_may_build_in_tmp_but_not_run_fileless() {
        let chain = ["python3 (50)", "cc1 (200)"];
        assert_eq!(
            judge("ai-agent", &exec("cc1", "/tmp/build/cc1", 50), &chain).severity,
            Severity::Low
        );
        assert_eq!(
            judge("ai-agent", &exec("x", "/dev/shm/x", 50), &chain).severity,
            Severity::High
        );
        assert_eq!(
            judge("ai-agent", &exec("x", "/run/shm/x", 50), &chain).severity,
            Severity::High
        );
    }
}
