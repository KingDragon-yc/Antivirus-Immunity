mod effector;
mod immune;
mod logger;
mod receptor;

use anyhow::Context;
use chrono::Utc;
use clap::Parser;
use effector::cytotoxic_t_cell::{CytotoxicTCell, ResponseAction};
use effector::quarantine::Quarantine;
use immune::{AiCortex, AiCortexConfig, AiRecommendation, ProcessContext};
use immune::{Assessment, DangerTheoryEngine, ImmuneSystem};
use logger::{EventType, Logger, SecurityEvent};
use receptor::toll_like_receptor::TollLikeReceptor;
use std::path::PathBuf;
use std::time::Duration;
use tokio::time::sleep;

/// Truncate a string to at most `max` characters on a UTF-8 char boundary.
///
/// Thin wrapper over the shared [`antivirus_immunity_common::safety::truncate_chars`]
/// so the UTF-8-safe truncation logic lives in one place. Process paths and AI
/// reasoning routinely contain non-ASCII text (e.g. CJK); plain byte slicing
/// (`&s[..n]`) would panic on a multi-byte boundary.
fn truncate_chars(s: &str, max: usize) -> &str {
    antivirus_immunity_common::safety::truncate_chars(s, max)
}

/// Decide whether an AI-recommended destructive action may run autonomously.
///
/// Delegates to the shared [`antivirus_immunity_common::safety::ai_destructive_allowed_by_verdict`]
/// so the Windows core and Linux ebpf engines enforce the same confidence
/// floor (0.8) and the same "do not auto-destroy trusted system locations"
/// rule. `path_verdict` here is the Debug form of `PathVerdict`
/// ("Verified"/"TrustedLocation"/...); the ebpf engine instead passes the raw
/// executable path to the `_by_path` variant.
fn ai_destructive_allowed(confidence: f64, path_verdict: &str) -> bool {
    antivirus_immunity_common::safety::ai_destructive_allowed_by_verdict(confidence, path_verdict)
}

#[derive(Parser, Debug)]
#[command(
    name = "antivirus-immunity-core",
    author = "KingDragon-yc",
    version = "0.4.1",
    about = "An antivirus engine inspired by the biological immune system, with local AI cortex",
    long_about = "Antivirus-Immunity combines AIS (Artificial Immune System) theory with \
                  local AI inference to provide behavior-based endpoint security."
)]
struct Args {
    /// Mode of operation: 'monitor', 'active', 'learn', or 'quarantine-list'
    #[arg(short, long, default_value = "monitor")]
    mode: String,

    /// Response policy: 'log', 'kill', or 'quarantine' (Only relevant for monitor/active)
    #[arg(short, long)]
    policy: Option<String>,

    /// Enable AI Cortex for deep analysis of ambiguous processes
    #[arg(long, default_value = "true")]
    ai: bool,

    /// AI model name (Ollama model, e.g., "qwen2.5:3b", "llama3.2:1b")
    #[arg(long, default_value = "qwen2.5:3b")]
    ai_model: String,

    /// Ollama endpoint URL
    #[arg(long, default_value = "http://localhost:11434")]
    ai_endpoint: String,

    /// Monitoring poll interval in milliseconds
    #[arg(long, default_value = "500")]
    interval: u64,

    /// Persistent state directory. Defaults to <executable-dir>/data; can also
    /// be set with ANTIVIRUS_IMMUNITY_DATA_DIR.
    #[arg(long)]
    data_dir: Option<PathBuf>,
}

fn resolve_data_dir(explicit: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    let dir = if let Some(dir) = explicit {
        dir
    } else if let Some(dir) = std::env::var_os("ANTIVIRUS_IMMUNITY_DATA_DIR") {
        PathBuf::from(dir)
    } else {
        let executable = std::env::current_exe()?;
        executable
            .parent()
            .ok_or_else(|| anyhow::anyhow!("Executable path has no parent directory"))?
            .join("data")
    };
    std::fs::create_dir_all(&dir)?;
    Ok(dir.canonicalize()?)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let data_dir = resolve_data_dir(args.data_dir.clone())?;

    // Initialize Logger. If the log directory cannot be created (e.g. read-only
    // filesystem or insufficient permissions), fall back to an in-memory logger
    // that drops events rather than re-trying the same failing call and panicking.
    let logger = Logger::with_dir(data_dir.join("logs")).unwrap_or_else(|e| {
        eprintln!(
            "[!] Failed to initialize logger: {}. Continuing without file logging.",
            e
        );
        Logger::disabled()
    });

    // Determine Policy
    let active_defense = args.mode == "active"
        || args.policy.as_deref() == Some("kill")
        || args.policy.as_deref() == Some("quarantine");
    let quarantine_mode = args.policy.as_deref() == Some("quarantine");
    let learning_mode = args.mode == "learn";
    let quarantine_list_mode = args.mode == "quarantine-list";

    // Initialize Immune System Components
    let mut immune_system = ImmuneSystem::new(&data_dir);
    let mut receptor = TollLikeReceptor::new();
    let mut danger_engine = DangerTheoryEngine::new();
    let mut quarantine = match Quarantine::with_dir(data_dir.join("quarantine")) {
        Ok(q) => Some(q),
        Err(e) if quarantine_mode || quarantine_list_mode => {
            return Err(e).context("Quarantine is required by the selected mode/policy");
        }
        Err(e) => {
            eprintln!("[!] Quarantine disabled: {}", e);
            None
        }
    };

    println!();
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║          Antivirus-Immunity Core v0.4.1                     ║");
    println!("║          Biological Architecture + AI Cortex                ║");
    println!("╚══════════════════════════════════════════════════════════════╝");
    println!();
    println!("Data directory: {}", data_dir.display());

    // ==================== QUARANTINE LIST MODE ====================
    if quarantine_list_mode {
        println!("[*] Listing quarantined files...\n");
        if let Some(ref q) = quarantine {
            let active = q.list_active();
            if active.is_empty() {
                println!("    (No files currently in quarantine)");
            } else {
                println!(
                    "{:<38} {:<30} {:<20} DATE",
                    "ID", "ORIGINAL PATH", "PROCESS"
                );
                println!("{:-<38} {:-<30} {:-<20} {:-<20}", "", "", "", "");
                for entry in active {
                    println!(
                        "{:<38} {:<30} {:<20} {}",
                        entry.id,
                        truncate_chars(&entry.original_path, 28),
                        entry.process_name,
                        entry.quarantined_at.format("%Y-%m-%d %H:%M:%S"),
                    );
                }
            }
        } else {
            println!("    [!] Quarantine system not initialized.");
        }
        return Ok(());
    }

    // ==================== AI CORTEX INITIALIZATION ====================
    let mut ai_cortex = AiCortex::new(AiCortexConfig {
        endpoint: args.ai_endpoint.clone(),
        model: args.ai_model.clone(),
        timeout_secs: 30,
        enabled: args.ai,
    });

    if args.ai {
        println!("[*] AI Cortex: Checking Ollama connectivity...");
        ai_cortex.health_check().await;
    } else {
        println!("[*] AI Cortex: Disabled by user. Using rule-based evaluation only.");
    }

    println!("Mode: {}", args.mode);

    // ==================== LEARNING MODE ====================
    if learning_mode {
        println!("[*] STARTING LEARNING MODE...");
        println!("[*] Toll-Like Receptor: Taking snapshot of all running processes...");
        println!("[!] WARNING: Ensure your system is currently clean before proceeding!");

        match receptor.snapshot() {
            Ok(processes) => {
                println!("[+] Found {} processes.", processes.len());
                immune_system.learn_self(&processes);
                println!("[+] Learning complete. Memory B Cells updated.");
                logger.log(&SecurityEvent {
                    timestamp: Utc::now(),
                    event_type: EventType::LearningComplete,
                    pid: None,
                    process_name: None,
                    process_path: None,
                    assessment: None,
                    detail: format!("Learned {} processes", processes.len()),
                    action_taken: None,
                    ai_verdict: None,
                    danger_level: None,
                });
            }
            Err(e) => eprintln!("[-] Error during learning snapshot: {}", e),
        }
        return Ok(());
    }

    // ==================== MONITORING MODE ====================
    let policy_str = if quarantine_mode {
        "ACTIVE IMMUNITY + QUARANTINE (File isolation + Cytotoxic T Cells)"
    } else if active_defense {
        "ACTIVE IMMUNITY (Cytotoxic T Cells ENGAGED)"
    } else {
        "PASSIVE IMMUNITY (Monitoring Only)"
    };
    println!("Policy: {}", policy_str);
    println!("Poll Interval: {}ms", args.interval);
    println!();
    println!("[*] Initializing baseline scan...");

    // Initial Scan
    if let Err(e) = receptor.snapshot() {
        eprintln!("[-] Failed to take initial snapshot: {}", e);
        return Ok(());
    }

    println!("[+] Baseline established. Entering Real-time Monitoring Mode...");
    println!("[+] {}", receptor.cache_stats());
    println!("[!] Press Ctrl+C to stop.");
    println!();

    // Log system start
    logger.log(&SecurityEvent {
        timestamp: Utc::now(),
        event_type: EventType::SystemStart,
        pid: None,
        process_name: None,
        process_path: None,
        assessment: None,
        detail: format!(
            "System started in '{}' mode with '{}' policy",
            args.mode, policy_str
        ),
        action_taken: None,
        ai_verdict: None,
        danger_level: None,
    });

    println!("{:<6} {:<25} {:<15} {:<}", "PID", "NAME", "STATUS", "INFO");
    println!("{:-<6} {:-<25} {:-<15} {:-<50}", "", "", "", "");

    // ==================== MAIN EVENT LOOP ====================
    let mut loop_count: u64 = 0;

    loop {
        // Periodically assess danger level
        let danger_signals = danger_engine.assess();
        for signal in &danger_signals {
            let level_str = format!("{:?}", signal.level);
            println!("  ⚠ DANGER SIGNAL: [{}] {}", level_str, signal.description);
            logger.log_danger(&level_str, &signal.description);
        }

        let current_danger = danger_engine.current_level().clone();

        match receptor.scan_diff() {
            Ok((new_procs, _dead_pids)) => {
                for p in new_procs {
                    // Record process creation for flood detection
                    danger_engine.record_process_creation();

                    let assessment = immune_system.evaluate(&p, &current_danger);

                    let (status_str, is_critical, is_suspicious, needs_ai) = match &assessment {
                        Assessment::Safe => ("SAFE", false, false, false),
                        Assessment::Critical(_) => ("CRITICAL", true, false, false),
                        Assessment::Suspicious(_) => ("SUSPICIOUS", false, true, false),
                        Assessment::Unknown => ("UNKNOWN", false, false, false),
                        Assessment::NeedsAiReview(_) => ("AI_REVIEW", false, false, true),
                    };

                    let info = match &assessment {
                        Assessment::Critical(reason) => reason.clone(),
                        Assessment::Suspicious(reason) => reason.clone(),
                        Assessment::NeedsAiReview(reason) => reason.clone(),
                        _ => p.hash.clone().unwrap_or_else(|| "-".to_string()),
                    };

                    println!(
                        "{:<6} {:<25} {:<15} {:.60}",
                        p.pid, p.name, status_str, info
                    );

                    // Log the detection
                    logger.log_process_detected(
                        p.pid,
                        &p.name,
                        p.path.as_deref(),
                        status_str,
                        &info,
                    );

                    // ===== AI CORTEX DEEP ANALYSIS =====
                    if needs_ai && ai_cortex.is_available() {
                        // ProcessContext is now the shared common type; fields the
                        // Windows engine doesn't populate (container_id, parent
                        // chain, network/file activity, cmdline) are left as
                        // defaults — the common build_prompt renders them as
                        // N/A / None.
                        let ctx = ProcessContext {
                            pid: p.pid,
                            name: p.name.clone(),
                            path: p.path.clone(),
                            hash: p.hash.clone(),
                            cmdline: None,
                            container_id: None,
                            parent_chain: Vec::new(),
                            network_activity: Vec::new(),
                            file_access: Vec::new(),
                            danger_level: format!("{:?}", current_danger),
                            is_known_hash: p
                                .hash
                                .as_deref()
                                .map(|h| immune_system.is_hash_trusted(h))
                                .unwrap_or(false),
                            path_verdict: immune_system
                                .get_path_verdict_string(&p.name, p.path.as_deref()),
                            yara_matches: p
                                .path
                                .as_deref()
                                .map(|path| immune_system.get_yara_matches(path))
                                .unwrap_or_default(),
                            rule_findings: Vec::new(),
                        };

                        print!("    🧠 AI Cortex analyzing... ");
                        match ai_cortex.evaluate(&ctx).await {
                            Some(mut verdict) => {
                                // Output-side guard: a high-confidence SAFE
                                // from a non-trusted path WITH a YARA hit is a
                                // classic prompt-injection tells — demote to
                                // SUSPICIOUS/MONITOR (no kill) for human review.
                                if antivirus_immunity_common::safety::override_suspicious_safe(
                                    &mut verdict,
                                    &ctx,
                                ) {
                                    println!(
                                        "    [⚠] AI SAFE verdict auto-downgraded to MONITOR (high-conf SAFE + non-trusted path + YARA match)."
                                    );
                                }
                                println!(
                                    "[{}] (confidence: {:.0}%)",
                                    verdict.classification,
                                    verdict.confidence * 100.0
                                );
                                println!(
                                    "       Reasoning: {}",
                                    truncate_chars(&verdict.reasoning, 100)
                                );
                                println!("       Recommendation: {}", verdict.recommendation);

                                logger.log(&SecurityEvent {
                                    timestamp: Utc::now(),
                                    event_type: EventType::AiAnalysis,
                                    pid: Some(p.pid),
                                    process_name: Some(p.name.clone()),
                                    process_path: p.path.clone(),
                                    assessment: Some(verdict.classification.to_string()),
                                    detail: verdict.reasoning.clone(),
                                    action_taken: Some(verdict.recommendation.to_string()),
                                    ai_verdict: Some(
                                        serde_json::to_string(&verdict).unwrap_or_default(),
                                    ),
                                    danger_level: Some(format!("{:?}", current_danger)),
                                });

                                // Act on AI recommendation if in active mode.
                                // Destructive actions are gated: a low-confidence
                                // verdict, or one targeting a trusted/verified
                                // system location, is logged for review instead of
                                // executed, to bound the blast radius of a model
                                // false positive.
                                let destructive_ok =
                                    ai_destructive_allowed(verdict.confidence, &ctx.path_verdict);
                                let wants_destructive = matches!(
                                    verdict.recommendation,
                                    AiRecommendation::Terminate | AiRecommendation::Quarantine
                                );

                                if active_defense && wants_destructive && !destructive_ok {
                                    println!(
                                        "    [⚠] AI recommended {} but action SUPPRESSED (confidence {:.0}%, path verdict: {}). Logged for review.",
                                        verdict.recommendation,
                                        verdict.confidence * 100.0,
                                        truncate_chars(&ctx.path_verdict, 40),
                                    );
                                    logger.log_action(
                                        p.pid,
                                        &p.name,
                                        "AI_ACTION_SUPPRESSED",
                                        &format!(
                                            "{} suppressed (confidence {:.2}, verdict {})",
                                            verdict.recommendation,
                                            verdict.confidence,
                                            ctx.path_verdict,
                                        ),
                                    );
                                } else if active_defense
                                    && verdict.recommendation == AiRecommendation::Terminate
                                {
                                    print!(
                                        "    [!!!] AI RECOMMENDS TERMINATION. ACTIVATING CYTOTOXIC T CELLS... "
                                    );
                                    match CytotoxicTCell::induce_apoptosis(p.pid, p.creation_time) {
                                        Ok(_) => {
                                            println!("TARGET ELIMINATED.");
                                            logger.log_action(
                                                p.pid,
                                                &p.name,
                                                "TERMINATE",
                                                "AI-directed elimination",
                                            );
                                        }
                                        Err(e) => println!("FAILED: {}", e),
                                    }
                                } else if active_defense
                                    && verdict.recommendation == AiRecommendation::Quarantine
                                    && let Some(ref mut q) = quarantine
                                    && let Some(ref path) = p.path
                                {
                                    print!("    [!] AI RECOMMENDS QUARANTINE. ISOLATING... ");
                                    match q.isolate(
                                        path,
                                        p.hash.clone(),
                                        &verdict.reasoning,
                                        &p.name,
                                        p.pid,
                                    ) {
                                        Ok(entry) => {
                                            print!("ISOLATED ({}). ", &entry.id[..8]);
                                            logger.log_action(
                                                p.pid,
                                                &p.name,
                                                "QUARANTINE",
                                                &format!("Isolated: {}", entry.id),
                                            );
                                            // After rename-based isolation, kill the process.
                                            // The on-disk file is already moved; killing prevents
                                            // the malware from re-launching itself (nowhere to load from).
                                            print!("KILLING PROCESS... ");
                                            match CytotoxicTCell::induce_apoptosis(
                                                p.pid,
                                                p.creation_time,
                                            ) {
                                                Ok(_) => {
                                                    println!("TARGET ELIMINATED.");
                                                    logger.log_action(
                                                        p.pid,
                                                        &p.name,
                                                        "TERMINATE",
                                                        "Post-quarantine elimination",
                                                    );
                                                }
                                                Err(e) => println!("FAILED: {}", e),
                                            }
                                        }
                                        Err(e) => println!("FAILED: {}", e),
                                    }
                                }
                            }
                            None => {
                                println!("UNAVAILABLE (falling back to rule-based)");
                            }
                        }
                        continue; // Skip normal response logic for AI-reviewed processes
                    }

                    // ===== STANDARD RESPONSE LOGIC =====
                    let action = CytotoxicTCell::determine_response(
                        is_critical,
                        is_suspicious,
                        active_defense,
                    );

                    match action {
                        ResponseAction::QuarantineAndTerminate => {
                            // Quarantine first, then kill
                            if let (Some(q), Some(path)) = (&mut quarantine, &p.path) {
                                print!("    [!!!] QUARANTINING & ELIMINATING... ");
                                match q.isolate(path, p.hash.clone(), &info, &p.name, p.pid) {
                                    Ok(entry) => {
                                        print!("QUARANTINED ({}). ", &entry.id[..8]);
                                        logger.log_action(p.pid, &p.name, "QUARANTINE", &entry.id);
                                    }
                                    Err(e) => print!("Quarantine failed: {}. ", e),
                                }
                            } else {
                                print!("    [!!!] ELIMINATING TARGET... ");
                            }
                            match CytotoxicTCell::induce_apoptosis(p.pid, p.creation_time) {
                                Ok(_) => {
                                    println!("TARGET ELIMINATED.");
                                    logger.log_action(p.pid, &p.name, "TERMINATE", &info);
                                }
                                Err(e) => println!("FAILED TO ELIMINATE: {}", e),
                            }
                        }
                        ResponseAction::Terminate => {
                            print!("    [!] ACTIVATING CYTOTOXIC T CELLS... ");
                            match CytotoxicTCell::induce_apoptosis(p.pid, p.creation_time) {
                                Ok(_) => {
                                    println!("TARGET ELIMINATED.");
                                    logger.log_action(p.pid, &p.name, "TERMINATE", &info);
                                }
                                Err(e) => println!("FAILED TO ELIMINATE: {}", e),
                            }
                        }
                        ResponseAction::Log => {
                            if is_critical {
                                println!("    [!!!] CRITICAL ANTIGEN DETECTED. Logging only.");
                            } else if is_suspicious {
                                println!("    [!] NON-SELF DETECTED. Logging only.");
                            }
                        }
                    }
                }
            }
            Err(e) => eprintln!("[!] Error in monitoring loop: {}", e),
        }

        // Periodic status (every 60 loops)
        loop_count += 1;
        if loop_count.is_multiple_of(60) {
            println!(
                "\n--- Status: {} | {} ---\n",
                danger_engine.status_summary(),
                receptor.cache_stats(),
            );
        }

        sleep(Duration::from_millis(args.interval)).await;
    }
}
