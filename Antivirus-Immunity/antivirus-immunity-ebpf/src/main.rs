//! Antivirus-Immunity eBPF — 云原生 Linux 安全引擎
//!
//! 基于 eBPF 的零侵入内核级安全监控，主攻：
//! - 云服务器 (ECS/VPS) 进程行为监控
//! - Docker/K8s 容器上下文关联
//! - AI Agent 运行沙盒护栏
//!
//! 架构：
//! ┌──────────────────────────────────────────────┐
//! │  Kernel Space (eBPF probes, C/restricted)     │
//! │       process_exec + process_exit tracepoints│
//! │                     │                        │
//! │              BPF Ring Buffer                  │
//! ├──────────────────────┼────────────────────────┤
//! │  User Space (Rust)   │                        │
//! │              ┌───────▼────────┐               │
//! │              │ Event Consumer │               │
//! │              └───────┬────────┘               │
//! │    ┌─────────────────┼─────────────────┐      │
//! │    │                 │                 │      │
//! │  ┌─▼──────┐  ┌──────▼─────┐  ┌───────▼───┐  │
//! │  │Immune  │  │ AI Cortex  │  │ Effector  │  │
//! │  │Pipeline│  │ (Ollama)   │  │ (block/   │  │
//! │  │(YARA+  │  │            │  │  kill/log)│  │
//! │  │ rules) │  │            │  │           │  │
//! │  └────────┘  └────────────┘  └───────────┘  │
//! │                    │                         │
//! │              ┌─────▼─────┐                   │
//! │              │  Logger   │                   │
//! │              │  (JSONL)  │                   │
//! │              └───────────┘                   │
//! └──────────────────────────────────────────────┘

mod container;
#[cfg(target_os = "linux")]
mod ebpf_runtime;
mod filesystem;
mod kernel_policy;
mod metrics;
#[cfg(target_os = "linux")]
mod netlink_connector;
mod network;
mod policy;
mod probe;
// `procfs` is entirely Linux-only (the file starts with `#![cfg(target_os =
// "linux")]`), so it compiles to nothing on other platforms automatically — no
// need to cfg-gate the `mod` declaration here too.
mod process_tree;
mod procfs;
mod resource_aware;
mod threat_intel;

use antivirus_immunity_common::{
    ai_cortex::{AiCortex, AiCortexConfig, AiRecommendation},
    event::{DangerLevel, SecurityEvent, SecurityEventType, Severity},
    logger::Logger,
};
use clap::Parser;
use jiff::Timestamp;
use std::path::PathBuf;
use std::sync::Arc;

/// Upper bound on processes held in SIGSTOP awaiting an AI verdict.
const MAX_DEFERRED_REVIEWS: usize = 16;
/// Bytes of `/proc/<pid>/cmdline` handed to AI Cortex.
const AI_CMDLINE_BYTES: u64 = 2048;

/// Read a process's start time (field 22 of `/proc/<pid>/stat`, clock ticks
/// since boot). Used as a PID-reuse fingerprint: if it changes, the PID now
/// refers to a different process. Thin wrapper over [`procfs::read_starttime`]
/// so the comm-aware stat parser exists in exactly one place.
#[cfg(target_os = "linux")]
fn proc_start_time(pid: u32) -> Option<u64> {
    crate::procfs::read_starttime(pid)
}

/// SIGKILL `pid` only if it is still the same process we observed earlier
/// (its start time is unchanged). Returns false without signalling if the PID
/// was reused or has already exited. Guards against killing an innocent
/// process that reused the PID during the AI deferral window.
#[cfg(target_os = "linux")]
fn guarded_sigkill(pid: u32, expected_start: Option<u64>) -> bool {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;
    // `expected_start == None` means we could not read `/proc/<pid>/stat`
    // when fingerprinting (process already exited, or permission denied).
    // That is precisely when PID reuse is most likely, so we MUST refuse to
    // fire rather than treat None as "safe to kill" — the previous logic
    // gated only on `is_some()` and would send SIGKILL unconditionally here.
    let Some(expected) = expected_start else {
        eprintln!(
            "    [!] Cannot verify PID {} identity (/proc unreadable); aborting SIGKILL to avoid hitting the wrong process.",
            pid
        );
        return false;
    };
    if proc_start_time(pid) != Some(expected) {
        eprintln!(
            "    [!] PID {} was reused or has exited; aborting SIGKILL to avoid hitting the wrong process.",
            pid
        );
        return false;
    }
    let _ = kill(Pid::from_raw(pid as i32), Signal::SIGKILL);
    true
}

#[derive(Parser, Debug)]
#[command(
    name = "immunity-ebpf",
    author = "KingDragon-yc",
    version,
    about = "eBPF-based cloud-native Linux security engine",
    long_about = "Antivirus-Immunity eBPF edition uses kernel-level probes for zero-overhead \
                  process monitoring, network interception, and file system guardrails. \
                  Designed for cloud servers, Docker containers, and AI Agent sandboxes."
)]
struct Args {
    /// Mode: 'monitor', 'enforce', 'learn', 'lite'
    #[arg(short, long, default_value = "monitor")]
    mode: String,

    /// Policy profile: 'server', 'container', 'ai-agent', 'custom'
    #[arg(short, long, default_value = "server")]
    profile: String,

    /// Enable AI Cortex for deep analysis
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    ai: bool,

    /// AI model name
    #[arg(long, default_value = "qwen2.5:3b")]
    ai_model: String,

    /// Ollama endpoint
    #[arg(long, default_value = "http://localhost:11434")]
    ai_endpoint: String,

    /// Deferred-blocking budget for one AI verdict in milliseconds; the
    /// suspended process is resumed when it expires
    #[arg(long, default_value_t = 500, value_parser = clap::value_parser!(u64).range(100..=10_000))]
    ai_timeout_ms: u64,

    /// Whitelist config path (YAML/JSON)
    #[arg(long)]
    whitelist: Option<String>,

    /// Protected paths (comma-separated)
    #[arg(long, default_value = "/etc/shadow,/root/.ssh,/var/run/docker.sock")]
    protected_paths: String,

    /// Max memory budget in MB (auto Lite mode if system < threshold)
    #[arg(long, default_value = "100")]
    max_memory_mb: u64,

    /// Event output format: 'text', 'json'
    #[arg(long, default_value = "text")]
    output: String,

    /// Versioned JSON policy compiled into eBPF maps
    #[arg(long)]
    kernel_policy: Option<PathBuf>,

    /// Interfaces for XDP/TC; repeat, comma-separate, or use 'auto'
    #[arg(long = "interface", value_delimiter = ',')]
    interfaces: Vec<String>,

    /// Prometheus listen address, or 'off'
    #[arg(long, default_value = "127.0.0.1:9090")]
    metrics_listen: String,

    /// Local version-1 SHA-256/CTPH threat-intelligence database
    #[arg(long)]
    threat_intel: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    if !matches!(args.mode.as_str(), "monitor" | "enforce" | "learn" | "lite") {
        anyhow::bail!(
            "unsupported mode {:?}; expected monitor, enforce, learn, or lite",
            args.mode
        );
    }

    // ==================== RESOURCE AWARENESS ====================
    let hw_profile = resource_aware::detect_hardware();
    let lite_mode = hw_profile.should_use_lite_mode(args.max_memory_mb);

    println!();
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║        Antivirus-Immunity eBPF Engine v0.7.0               ║");
    println!("║        Cloud-Native Linux Security · eBPF + AI Cortex      ║");
    println!("╚══════════════════════════════════════════════════════════════╝");
    println!();
    println!(
        "[*] Hardware: {} CPU(s), {} MB RAM",
        hw_profile.cpu_count, hw_profile.memory_mb
    );
    if lite_mode {
        println!("[!] LITE MODE: Low-resource instance detected (< 2C4G).");
        println!("[!] Heavy scans suspended. Core eBPF monitoring only.");
        println!(
            "[!] Memory budget capped at {} MB.",
            args.max_memory_mb.min(50)
        );
    }
    println!("[*] Mode: {}", args.mode);
    println!("[*] Profile: {}", args.profile);
    println!();

    // ==================== METRICS ====================
    let metrics = Arc::new(metrics::Metrics::default());
    if args.metrics_listen != "off" {
        let listen = args.metrics_listen.clone();
        let exporter = Arc::clone(&metrics);
        tokio::spawn(async move {
            if let Err(error) = exporter.serve(listen).await {
                eprintln!("[!] Prometheus exporter stopped: {error:#}");
            }
        });
        println!("[*] Prometheus: http://{}/metrics", args.metrics_listen);
    }

    // ==================== LOGGER ====================
    let logger = Logger::new().unwrap_or_else(|e| {
        eprintln!(
            "[!] Logger init failed: {}. Continuing without file logging.",
            e
        );
        Logger::disabled()
    });

    // ==================== POLICY ENGINE ====================
    let protected_paths: Vec<String> = args
        .protected_paths
        .split(',')
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
        .collect();

    let kernel_policy = kernel_policy::KernelPolicy::load(
        args.kernel_policy.as_deref(),
        args.mode == "enforce",
        &args.interfaces,
        &protected_paths,
    )?;
    println!(
        "[*] Kernel policy generation {}: {} networks, {} ports, {} paths, fail_closed={}",
        kernel_policy.generation,
        kernel_policy.networks.len(),
        kernel_policy.blocked_ports.len(),
        kernel_policy.protected_paths.len(),
        kernel_policy.fail_closed,
    );

    let policy = policy::PolicyEngine::new(
        &args.profile,
        &args.mode,
        protected_paths,
        args.whitelist.as_deref(),
    );

    let mut threat_intel = match args.threat_intel.as_deref() {
        Some(path) => {
            let database = threat_intel::ThreatIntel::load(path)?;
            println!(
                "[*] Threat intelligence: {} bounded SHA-256/CTPH entries",
                database.entry_count()
            );
            Some(database)
        }
        None => None,
    };

    println!(
        "[*] Policy Engine: {} rules loaded, {} protected paths",
        policy.rule_count(),
        policy.protected_path_count()
    );

    // ==================== AI CORTEX ====================
    let mut ai_cortex = AiCortex::new(AiCortexConfig {
        endpoint: args.ai_endpoint.clone(),
        model: args.ai_model.clone(),
        timeout_secs: 30,
        enabled: args.ai && !lite_mode, // Disable AI in lite mode
    });

    if args.ai && !lite_mode {
        println!("[*] AI Cortex: Checking Ollama...");
        ai_cortex.health_check().await;
    } else if lite_mode {
        println!("[*] AI Cortex: Disabled in Lite mode to conserve resources.");
    }

    // Wrap in Arc for shared access across deferred blocking tasks
    let ai_cortex = std::sync::Arc::new(ai_cortex);

    // ==================== CONTAINER CONTEXT ====================
    let container_ctx = container::ContainerContext::detect();
    println!("[*] Container runtime: {}", container_ctx.runtime_name());

    // ==================== LOG SYSTEM START ====================
    logger.log(&SecurityEvent {
        timestamp: Timestamp::now(),
        event_type: SecurityEventType::SystemStart,
        severity: Severity::Info,
        pid: None,
        process_name: None,
        process_path: None,
        container_id: None,
        detail: format!(
            "eBPF engine started: mode={}, profile={}, lite={}, ai={}",
            args.mode,
            args.profile,
            lite_mode,
            args.ai && !lite_mode,
        ),
        action_taken: None,
        ai_verdict: None,
        danger_level: Some(format!("{:?}", DangerLevel::Normal)),
    });

    // ==================== EVENT SOURCE INITIALIZATION ====================
    println!();
    println!("[*] Initializing CO-RE eBPF event source...");

    let mut probe_manager =
        probe::ProbeManager::new(lite_mode, kernel_policy, Arc::clone(&metrics))?;
    println!("[*] Active kernel capability set:");
    #[cfg(target_os = "linux")]
    if let Some(status) = probe_manager.ebpf_status() {
        println!("    - CO-RE exec/exit: {}", status.core_attached);
        println!("    - BPF LSM file guard: {}", status.lsm_attached);
        println!("    - XDP ingress: {:?}", status.xdp_interfaces);
        println!("    - TC egress: {:?}", status.tc_interfaces);
        for degradation in &status.degradations {
            println!("    - Degraded: {degradation}");
        }
        println!("    - Channels: two bounded 256 KiB Ring Buffers");
    } else {
        println!("    - eBPF unavailable; process source is in fallback mode");
    }
    println!();

    // ==================== PROCESS TREE ====================
    let mut proc_tree = process_tree::ProcessTree::new();
    println!("[+] Process ancestry tracker initialized.");

    println!("[!] Press Ctrl+C to stop.");
    println!();
    println!(
        "{:<8} {:<20} {:<12} {:<15} {:<}",
        "PID", "COMM", "CONTAINER", "VERDICT", "DETAIL"
    );
    println!("{:-<8} {:-<20} {:-<12} {:-<15} {:-<50}", "", "", "", "", "");

    // ==================== MAIN EVENT LOOP ====================
    // Event ingestion priority:
    //   1. eBPF Ring Buffer (production)
    //   2. Netlink Connector (zero-polling kernel push, millisecond latency)
    //   3. /proc polling (legacy fallback)
    //
    // Async Deferred Blocking flow:
    //   Suspicious process → SIGSTOP → AI Cortex (500ms timeout) → SIGCONT or SIGKILL
    // (The active source — Netlink vs /proc — was reported by ProbeManager above.)
    println!();

    // ── Graceful shutdown: track SIGSTOP'd PIDs and resume them on exit ──
    //
    // P0-4 fix: previously, Ctrl+C / SIGTERM killed the engine immediately
    // and left every process it had SIGSTOP'd (waiting for an AI verdict)
    // frozen forever. We now remember each stopped PID and install a signal
    // handler that SIGCONT's them all before the process exits.
    #[cfg(target_os = "linux")]
    let stopped_pids: std::sync::Arc<std::sync::Mutex<Vec<u32>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));

    #[cfg(target_os = "linux")]
    {
        let shutdown_for_signal = Arc::clone(&shutdown);
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigint = match signal(SignalKind::interrupt()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[!] Could not install SIGINT handler: {}", e);
                    return;
                }
            };
            let mut sigterm = match signal(SignalKind::terminate()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[!] Could not install SIGTERM handler: {}", e);
                    return;
                }
            };
            tokio::select! {
                _ = sigint.recv() => {}
                _ = sigterm.recv() => {}
            }
            eprintln!("\n[!] Signal received: resuming all SIGSTOP'd processes before exit.");
            // Let the main loop unwind so EbpfRuntime can detach legacy TC
            // filters. process::exit would skip Drop and could leave a live
            // network policy behind after the agent stopped.
            shutdown_for_signal.store(true, std::sync::atomic::Ordering::Release);
        });
    }

    #[cfg(not(target_os = "linux"))]
    {
        let shutdown_for_signal = Arc::clone(&shutdown);
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            shutdown_for_signal.store(true, std::sync::atomic::Ordering::Release);
        });
    }

    // Deferred AI reviews run concurrently with event processing; the loop
    // only reaps finished ones, so a slow model never stalls the ring buffer.
    let mut deferred_tasks = tokio::task::JoinSet::new();
    let ai_timeout = std::time::Duration::from_millis(args.ai_timeout_ms);

    while !shutdown.load(std::sync::atomic::Ordering::Acquire) {
        let events = probe_manager.poll_events()?;

        while let Some(result) = deferred_tasks.try_join_next() {
            if let Err(e) = result {
                eprintln!("    [!] Deferred AI task panicked: {}", e);
            }
        }

        for event in events {
            if shutdown.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            metrics.event_processed();
            // Enrich with container context
            let container_id = container_ctx.resolve_container(event.pid);

            // Build process ancestry for AI context
            match &event.event_type {
                probe::ProbeType::Execve => proc_tree.record(event.pid, event.ppid, &event.comm),
                probe::ProbeType::Exit => proc_tree.mark_exited(event.pid),
                _ => {}
            }
            let parent_chain = proc_tree.get_ancestry(event.pid);

            // ── Rule-based policy evaluation (fast path) ──
            let mut verdict = policy.evaluate(&event, container_id.as_deref(), &parent_chain);
            let mut threat_detected = false;

            #[cfg(target_os = "linux")]
            if matches!(&event.event_type, probe::ProbeType::Execve)
                && let Some(database) = threat_intel.as_mut()
            {
                let executable = PathBuf::from(format!("/proc/{}/exe", event.pid));
                match database.scan(&executable) {
                    Ok(Some(matched)) => {
                        threat_detected = true;
                        metrics.threat_match();
                        verdict.action = if args.mode == "enforce" {
                            antivirus_immunity_common::event::ResponseAction::Terminate
                        } else {
                            antivirus_immunity_common::event::ResponseAction::Monitor
                        };
                        verdict.severity = Severity::Critical;
                        verdict.reason = format!(
                            "Threat intelligence matched family {} via {:?}",
                            matched.family, matched.method
                        );
                        println!("    [!] {}", verdict.reason);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        // Short-lived processes commonly disappear before /proc can be opened.
                        if executable.exists() {
                            eprintln!("    [!] Threat-intel scan failed: {error:#}");
                        }
                    }
                }
            }

            let container_label = container_id
                .as_deref()
                .map(|id| match id.char_indices().nth(12) {
                    Some((idx, _)) => &id[..idx],
                    None => id,
                })
                .unwrap_or("HOST");

            let verdict_str = format!("{:?}", verdict.action);
            let detail = &event.detail;

            println!(
                "{:<8} {:<20} {:<12} {:<15} {:.50}",
                event.pid, event.comm, container_label, verdict_str, detail
            );

            // Log the detection
            let security_event_type = if threat_detected {
                SecurityEventType::ThreatDetected
            } else {
                match &event.event_type {
                    probe::ProbeType::NetworkBlocked { enforced: true, .. } => {
                        SecurityEventType::NetworkBlocked
                    }
                    probe::ProbeType::NetworkBlocked {
                        enforced: false, ..
                    } => SecurityEventType::NetworkPolicyMatch,
                    probe::ProbeType::FileBlocked { enforced: true, .. } => {
                        SecurityEventType::FileAccessBlocked
                    }
                    probe::ProbeType::FileBlocked {
                        enforced: false, ..
                    } => SecurityEventType::FilePolicyMatch,
                    probe::ProbeType::Exit => SecurityEventType::ProcessTerminated,
                    _ => SecurityEventType::ProcessExec,
                }
            };
            logger.log(&SecurityEvent {
                timestamp: Timestamp::now(),
                event_type: security_event_type,
                severity: verdict.severity.clone(),
                pid: Some(event.pid),
                process_name: Some(event.comm.clone()),
                process_path: Some(event.path.clone()),
                container_id: container_id.clone(),
                detail: detail.clone(),
                action_taken: Some(format!("{:?}", verdict.action)),
                ai_verdict: None,
                danger_level: None,
            });

            // Fingerprint the process now so later kills can detect PID reuse.
            #[cfg(target_os = "linux")]
            let proc_start = proc_start_time(event.pid);
            #[cfg(not(target_os = "linux"))]
            let proc_start: Option<u64> = None;

            // ── Execute action ──
            match verdict.action {
                antivirus_immunity_common::event::ResponseAction::Terminate => {
                    println!("    [!!!] KILLING PID {}...", event.pid);
                    #[cfg(target_os = "linux")]
                    {
                        guarded_sigkill(event.pid, proc_start);
                    }
                }
                antivirus_immunity_common::event::ResponseAction::BlockAccess => {
                    println!("    [!] OPERATION BLOCKED BY KERNEL GUARD");
                }
                antivirus_immunity_common::event::ResponseAction::Monitor => {
                    // ── Async Deferred Blocking ──
                    // Suspicious process: suspend it, ask AI, then resume or kill.
                    let wants_review = args.mode == "enforce"
                        && matches!(&verdict.severity, Severity::High | Severity::Critical)
                        && matches!(&event.event_type, probe::ProbeType::Execve)
                        && ai_cortex.is_available()
                        && event.pid > 1;
                    if wants_review && deferred_tasks.len() >= MAX_DEFERRED_REVIEWS {
                        metrics.ai_skipped();
                        println!(
                            "    [!] Deferred review limit ({}) reached; PID {} left running.",
                            MAX_DEFERRED_REVIEWS, event.pid
                        );
                    } else if wants_review {
                        println!(
                            "    [🧠] Deferred blocking PID {}: SIGSTOP → AI analysis...",
                            event.pid
                        );

                        // Step 1: Suspend the process immediately and remember it so
                        // the shutdown signal handler can SIGCONT it if we crash/exit
                        // mid-verdict (otherwise it would stay frozen forever).
                        #[cfg(target_os = "linux")]
                        {
                            use nix::sys::signal::{Signal, kill};
                            use nix::unistd::Pid;
                            match kill(Pid::from_raw(event.pid as i32), Signal::SIGSTOP) {
                                Ok(()) => {
                                    if let Ok(mut guard) = stopped_pids.lock() {
                                        guard.push(event.pid);
                                    }
                                }
                                Err(e) => {
                                    eprintln!(
                                        "    [!] SIGSTOP failed for PID {}: {}",
                                        event.pid, e
                                    );
                                }
                            }
                        }

                        // Step 2: Build AI context and spawn deferred evaluation.
                        // The process is stopped, so /proc is stable; read it only
                        // while the start-time fingerprint still matches. The
                        // resolved exe also feeds the destructive-action path gate,
                        // which a relative or traversal exec filename would mislead.
                        #[cfg(target_os = "linux")]
                        let (exe, cmdline) =
                            if proc_start.is_some() && proc_start_time(event.pid) == proc_start {
                                (
                                    procfs::read_exe(event.pid),
                                    procfs::read_cmdline(event.pid, AI_CMDLINE_BYTES),
                                )
                            } else {
                                (String::new(), String::new())
                            };
                        #[cfg(not(target_os = "linux"))]
                        let (exe, cmdline) = (String::new(), String::new());

                        // `path_verdict` / `yara_matches` stay empty: ebpf has no
                        // path validator or YARA scanner yet.
                        let ctx = antivirus_immunity_common::ai_cortex::ProcessContext {
                            pid: event.pid,
                            name: event.comm.clone(),
                            path: Some(if exe.is_empty() {
                                event.path.clone()
                            } else {
                                exe
                            }),
                            hash: None,
                            cmdline: (!cmdline.is_empty()).then_some(cmdline),
                            container_id: container_id.clone(),
                            parent_chain: parent_chain.clone(),
                            network_activity: Vec::new(),
                            file_access: Vec::new(),
                            danger_level: format!("{:?}", verdict.severity),
                            is_known_hash: false,
                            path_verdict: String::new(),
                            yara_matches: Vec::new(),
                            rule_findings: vec![verdict.reason.clone()],
                        };

                        let logger_clone = logger.clone();
                        let ai_cortex = ai_cortex.clone();
                        let pid = event.pid;
                        let comm = event.comm.clone();
                        let observed_exec_path = event.path.clone();
                        let detail_clone = detail.clone();
                        #[cfg(target_os = "linux")]
                        let proc_start_for_task = proc_start;
                        // Clone the tracker so the deferred task can remove the
                        // PID once it SIGCONTs/SIGKILLs it (frees it from the
                        // shutdown-resume set).
                        #[cfg(target_os = "linux")]
                        let stopped_pids_for_task = stopped_pids.clone();
                        let metrics_for_task = Arc::clone(&metrics);
                        let shutdown_for_task = Arc::clone(&shutdown);

                        deferred_tasks.spawn(async move {
                            // Helper: remove this PID from the stopped set (linux only).
                            #[cfg(target_os = "linux")]
                            let forget_stopped = || {
                                if let Ok(mut guard) = stopped_pids_for_task.lock() {
                                    guard.retain(|p| *p != pid);
                                }
                            };

                            // Step 3: AI evaluation with a hard timeout (--ai-timeout-ms)
                            let ai_result =
                                tokio::time::timeout(ai_timeout, ai_cortex.evaluate(&ctx)).await;
                            if shutdown_for_task.load(std::sync::atomic::Ordering::Acquire) {
                                return;
                            }

                            match ai_result {
                                Ok(Some(mut verdict)) => {
                                    metrics_for_task.ai_verdict();
                                    // Output-side guard: high-conf SAFE from a
                                    // non-trusted path WITH a YARA hit is a
                                    // classic injection tell — demote to
                                    // SUSPICIOUS/MONITOR (no kill).
                                    if antivirus_immunity_common::safety::override_suspicious_safe(
                                        &mut verdict,
                                        &ctx,
                                    ) {
                                        println!(
                                            "    [⚠] AI SAFE verdict auto-downgraded to MONITOR (high-conf SAFE + non-trusted path + YARA match)."
                                        );
                                    }
                                    println!(
                                        "    [🧠] AI verdict for PID {} ({}): {} (confidence {:.0}%) → {}",
                                        pid, comm,
                                        verdict.classification,
                                        verdict.confidence * 100.0,
                                        verdict.recommendation,
                                    );

                                    let action = match verdict.recommendation {
                                        AiRecommendation::Terminate
                                        | AiRecommendation::Quarantine => {
                                            // P0-2 safety gate: a small local model can
                                            // hallucinate, and killing a critical system
                                            // process is far worse than a miss. Mirror the
                                            // Windows core crate: require both high
                                            // confidence AND a non-trusted path. Otherwise
                                            // suppress the kill and resume for human review.
                                            // Preserve the exec event's path for the safety gate.
                                            // The resolved executable in the prompt may be an interpreter.
                                            let path_str = observed_exec_path.as_str();
                                            let destructive_ok = antivirus_immunity_common::safety::ai_destructive_allowed_by_path(
                                                verdict.confidence, path_str,
                                            );
                                            if destructive_ok {
                                                println!("    [!!!] AI: ELIMINATING PID {}...", pid);
                                                #[cfg(target_os = "linux")]
                                                {
                                                    // Re-verify identity: the process was SIGSTOP'd, but
                                                    // it could have exited before the stop landed and had
                                                    // its PID reused. Only kill if the fingerprint matches.
                                                    guarded_sigkill(pid, proc_start_for_task);
                                                    forget_stopped();
                                                }
                                                "TERMINATE"
                                            } else {
                                                // Low confidence or trusted location: do NOT kill.
                                                // Resume the process and log the suppression so a
                                                // human can review the AI's reasoning.
                                                use antivirus_immunity_common::safety::truncate_chars;
                                                println!(
                                                    "    [⚠] AI recommended kill but SUPPRESSED (confidence {:.0}%, path: {}). Resuming for review.",
                                                    verdict.confidence * 100.0,
                                                    truncate_chars(path_str, 40),
                                                );
                                                #[cfg(target_os = "linux")]
                                                {
                                                    use nix::sys::signal::{kill, Signal};
                                                    use nix::unistd::Pid;
                                                    let _ = kill(Pid::from_raw(pid as i32), Signal::SIGCONT);
                                                    forget_stopped();
                                                }
                                                "SUPPRESSED"
                                            }
                                        }
                                        AiRecommendation::Allow | AiRecommendation::Monitor => {
                                            // SAFE/ALLOW/MONITOR: resume the process
                                            println!("    [✓] AI: Resuming PID {}...", pid);
                                            #[cfg(target_os = "linux")]
                                            {
                                                use nix::sys::signal::{kill, Signal};
                                                use nix::unistd::Pid;
                                                let _ = kill(Pid::from_raw(pid as i32), Signal::SIGCONT);
                                                forget_stopped();
                                            }
                                            "RESUMED"
                                        }
                                    };

                                    logger_clone.log(&SecurityEvent {
                                        timestamp: Timestamp::now(),
                                        event_type: SecurityEventType::AiAnalysis,
                                        severity: Severity::High,
                                        pid: Some(pid),
                                        process_name: Some(comm),
                                        process_path: None,
                                        container_id: None,
                                        detail: format!(
                                            "Deferred AI verdict: {} | Reasoning: {}",
                                            verdict.classification, verdict.reasoning,
                                        ),
                                        action_taken: Some(action.to_string()),
                                        ai_verdict: Some(
                                            serde_json::to_string(&verdict).unwrap_or_default(),
                                        ),
                                        danger_level: None,
                                    });
                                }
                                Ok(None) | Err(_) => {
                                    // AI unavailable or timed out — default allow
                                    metrics_for_task.ai_timeout();
                                    println!("    [⏰] AI timeout/unavailable for PID {}. Resuming...", pid);
                                    #[cfg(target_os = "linux")]
                                    {
                                        use nix::sys::signal::{kill, Signal};
                                        use nix::unistd::Pid;
                                        let _ = kill(Pid::from_raw(pid as i32), Signal::SIGCONT);
                                        forget_stopped();
                                    }

                                    logger_clone.log(&SecurityEvent {
                                        timestamp: Timestamp::now(),
                                        event_type: SecurityEventType::AiAnalysis,
                                        severity: Severity::Medium,
                                        pid: Some(pid),
                                        process_name: Some(comm),
                                        process_path: None,
                                        container_id: None,
                                        detail: format!(
                                            "Deferred AI timed out or unavailable for: {}",
                                            detail_clone,
                                        ),
                                        action_taken: Some("RESUMED (AI timeout)".to_string()),
                                        ai_verdict: None,
                                        danger_level: None,
                                    });
                                }
                            }
                        });
                    }
                }
                _ => {} // Log — no action needed
            }
        }

        // No explicit sleep: Netlink Connector blocks on recvfrom() with 100ms timeout.
        // On /proc fallback, add a minimal yield to prevent CPU spinning.
        #[cfg(not(target_os = "linux"))]
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        // The probe API is synchronous; yield so the Prometheus listener and
        // deferred-analysis tasks still receive runtime time on quiet hosts.
        tokio::task::yield_now().await;
    }

    // Cancellation cannot interrupt a task already applying a verdict. Wait for
    // every task to finish before resuming the processes still in the stop set.
    deferred_tasks.shutdown().await;
    #[cfg(target_os = "linux")]
    if let Ok(pids) = stopped_pids.lock() {
        use nix::sys::signal::{Signal, kill};
        use nix::unistd::Pid;
        for pid in pids.iter() {
            let _ = kill(Pid::from_raw(*pid as i32), Signal::SIGCONT);
        }
    }

    logger.log(&SecurityEvent {
        timestamp: Timestamp::now(),
        event_type: SecurityEventType::SystemStop,
        severity: Severity::Info,
        pid: None,
        process_name: None,
        process_path: None,
        container_id: None,
        detail: "eBPF engine stopped gracefully".to_owned(),
        action_taken: None,
        ai_verdict: None,
        danger_level: Some(format!("{:?}", DangerLevel::Normal)),
    });
    drop(probe_manager);
    Ok(())
}
