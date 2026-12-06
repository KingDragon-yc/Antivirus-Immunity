//! Process Tree — 进程族谱追踪
//!
//! 生物学类比：抗原呈递 (Antigen Presentation)
//! 免疫系统需要追踪抗原的来源链。本模块构建进程父子关系图谱，
//! 用于：
//! - 区分 AI Agent 合法子进程 vs 外部入侵
//! - 追溯攻击链（从 nginx → sh → wget → malware）
//! - 容器逃逸检测（容器内进程的父进程不在容器内）
//!
//! 族谱由 exec/exit 事件喂入。退出的进程保留一段时间（墓碑），因为同一批
//! 事件里的子进程往往在父进程退出之后才被评估，此时 `/proc` 已经查不到父进程。

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// How long an exited process stays resolvable as an ancestor.
const EXITED_TTL: Duration = Duration::from_secs(30);
/// Upper bound on tracked processes; beyond it `/proc` remains the fallback.
const DEFAULT_CAPACITY: usize = 32_768;

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct ProcessKey {
    pid: u32,
    generation: u64,
}

struct Node {
    ppid: u32,
    parent: Option<ProcessKey>,
    comm: String,
    exited_at: Option<Instant>,
}

/// 进程族谱
pub struct ProcessTree {
    tree: HashMap<ProcessKey, Node>,
    latest: HashMap<u32, ProcessKey>,
    next_generation: u64,
    /// Exit order, used to expire tombstones without scanning the map.
    exits: VecDeque<(Instant, ProcessKey)>,
    capacity: usize,
}

impl ProcessTree {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }

    fn with_capacity(capacity: usize) -> Self {
        Self {
            tree: HashMap::new(),
            latest: HashMap::new(),
            next_generation: 0,
            exits: VecDeque::new(),
            capacity,
        }
    }

    /// 记录一个进程的父子关系（exec 事件）
    pub fn record(&mut self, pid: u32, ppid: u32, comm: &str) {
        self.record_at(pid, ppid, comm, Instant::now());
    }

    /// 标记进程退出；节点在 `EXITED_TTL` 内仍可作为祖先被解析
    pub fn mark_exited(&mut self, pid: u32) {
        self.mark_exited_at(pid, Instant::now());
    }

    fn record_at(&mut self, pid: u32, ppid: u32, comm: &str, now: Instant) {
        self.expire(now);
        let parent = self.latest.get(&ppid).copied();
        let active = self.latest.get(&pid).copied().filter(|key| {
            self.tree
                .get(key)
                .is_some_and(|node| node.exited_at.is_none())
        });
        let key = if let Some(key) = active {
            key
        } else {
            if self.tree.len() >= self.capacity {
                self.evict_front();
            }
            if self.tree.len() >= self.capacity {
                return;
            }
            let key = ProcessKey {
                pid,
                generation: self.next_generation,
            };
            self.next_generation += 1;
            self.latest.insert(pid, key);
            key
        };
        self.tree.insert(
            key,
            Node {
                ppid,
                parent,
                comm: comm.to_string(),
                exited_at: None,
            },
        );
    }

    fn mark_exited_at(&mut self, pid: u32, now: Instant) {
        self.expire(now);
        if let Some(&key) = self.latest.get(&pid)
            && let Some(node) = self.tree.get_mut(&key)
            && node.exited_at.is_none()
        {
            node.exited_at = Some(now);
            self.exits.push_back((now, key));
        }
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(at, _)) = self.exits.front() {
            if now.duration_since(at) < EXITED_TTL {
                break;
            }
            self.evict_front();
        }
    }

    fn evict_front(&mut self) {
        if let Some((_, key)) = self.exits.pop_front() {
            self.tree.remove(&key);
            if self.latest.get(&key.pid) == Some(&key) {
                self.latest.remove(&key.pid);
            }
        }
    }

    /// 获取进程祖先链（最多 16 层，防止循环）
    pub fn get_ancestry(&self, pid: u32) -> Vec<String> {
        let mut chain = Vec::new();
        let mut current = pid;
        let mut key = self.latest.get(&pid).copied();
        let mut depth = 0;

        while depth < 16 {
            if let Some(identity) = key {
                // An expired parent may have a new process at the same PID.
                let Some(node) = self.tree.get(&identity) else {
                    break;
                };
                chain.push(format!("{} ({})", node.comm, current));
                if node.ppid == 0 || node.ppid == current {
                    break;
                }
                current = node.ppid;
                key = node.parent;
            } else {
                // Try to read from /proc as fallback (read-only, no cache mutation)
                #[cfg(target_os = "linux")]
                {
                    if let Some((ppid, comm)) = Self::read_proc_parent(current) {
                        chain.push(format!("{} ({})", comm, current));
                        if ppid == 0 || ppid == current {
                            break;
                        }
                        current = ppid;
                    } else {
                        break;
                    }
                }
                #[cfg(not(target_os = "linux"))]
                break;
            }
            depth += 1;
        }

        chain.reverse();
        chain
    }

    /// Resolve (ppid, comm) for a PID via /proc. Delegates to `crate::procfs`
    /// so the comm-aware `/proc/<pid>/stat` parser is shared with the other
    /// modules (the previous local copy mis-parsed ppid when `comm` contained
    /// spaces, see procfs::parse_ppid).
    #[cfg(target_os = "linux")]
    fn read_proc_parent(pid: u32) -> Option<(u32, String)> {
        crate::procfs::read_parent(pid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // PIDs above the kernel's pid_max ceiling (4194304) never hit /proc.
    const ROOT: u32 = 5_000_000;
    const WEB: u32 = 5_000_001;
    const SHELL: u32 = 5_000_002;
    const DROPPER: u32 = 5_000_003;

    fn webshell_tree(now: Instant) -> ProcessTree {
        let mut tree = ProcessTree::new();
        tree.record_at(ROOT, 0, "systemd", now);
        tree.record_at(WEB, ROOT, "nginx", now);
        tree.record_at(SHELL, WEB, "sh", now);
        tree.record_at(DROPPER, SHELL, "kworkerd", now);
        tree
    }

    #[test]
    fn ancestry_survives_parent_exit_within_ttl() {
        let start = Instant::now();
        let mut tree = webshell_tree(start);
        tree.mark_exited_at(SHELL, start + Duration::from_secs(1));
        assert_eq!(
            tree.get_ancestry(DROPPER),
            [
                "systemd (5000000)",
                "nginx (5000001)",
                "sh (5000002)",
                "kworkerd (5000003)"
            ]
        );
    }

    #[test]
    fn tombstones_expire_after_ttl() {
        let start = Instant::now();
        let mut tree = webshell_tree(start);
        tree.mark_exited_at(SHELL, start);
        tree.mark_exited_at(DROPPER, start + EXITED_TTL - Duration::from_secs(1));
        assert_eq!(tree.get_ancestry(DROPPER)[2], "sh (5000002)");
        tree.record_at(
            ROOT,
            0,
            "systemd",
            start + EXITED_TTL + Duration::from_secs(1),
        );
        assert_eq!(tree.get_ancestry(DROPPER), ["kworkerd (5000003)"]);
        assert!(!tree.latest.contains_key(&SHELL));
        assert!(tree.latest.contains_key(&DROPPER));
    }

    #[test]
    fn reused_pid_is_not_evicted_by_stale_exit() {
        let start = Instant::now();
        let mut tree = webshell_tree(start);
        tree.mark_exited_at(SHELL, start);
        tree.record_at(SHELL, ROOT, "cron", start + Duration::from_secs(1));
        tree.mark_exited_at(DROPPER, start + EXITED_TTL - Duration::from_secs(1));
        assert_eq!(tree.get_ancestry(DROPPER)[2], "sh (5000002)");
        tree.record_at(
            ROOT,
            0,
            "systemd",
            start + EXITED_TTL + Duration::from_secs(1),
        );
        assert_eq!(tree.get_ancestry(DROPPER), ["kworkerd (5000003)"]);
        assert_eq!(
            tree.get_ancestry(SHELL),
            ["systemd (5000000)", "cron (5000002)"]
        );
    }

    #[test]
    fn capacity_evicts_exited_before_refusing_new_entries() {
        let now = Instant::now();
        let mut tree = ProcessTree::with_capacity(2);
        tree.record_at(ROOT, 0, "a", now);
        tree.record_at(WEB, ROOT, "b", now);
        tree.mark_exited_at(ROOT, now);
        tree.record_at(SHELL, WEB, "c", now);
        assert!(!tree.latest.contains_key(&ROOT));
        assert!(tree.latest.contains_key(&SHELL));

        tree.record_at(DROPPER, SHELL, "d", now);
        assert!(!tree.latest.contains_key(&DROPPER));
        assert_eq!(tree.tree.len(), 2);
    }
}
