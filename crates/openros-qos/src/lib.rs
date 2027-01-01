//! RouterOS QoS (`/queue simple`, `/queue tree`, `/queue type`) to Linux `tc` translator
//! and live dataplane applier.
//!
//! - Built-in RouterOS 7 default queue types (`default`, `default-small`, `ethernet-default`,
//!   `wireless-default`, `synchronous-default`, `hotspot-default`, `pcq-upload-default`,
//!   `pcq-download-default`, `only-hardware-queue`, `multi-queue-ethernet-default`,
//!   `fq-codel-default`, `cake-default`).
//! - Parses RouterOS bitrates (`500k`, `10M`, `1G`, `10M/50M` upload/download).
//! - Generates and applies Linux `tc` HTB + leaf qdiscs + `u32`/`fw` traffic filters so
//!   bandwidth shaping actually enforces upload/download limits on routed interfaces.
//! - Reads live `tc -s class show` byte/packet/drop/rate counters for WinBox 4 & CLI.

use std::collections::BTreeMap;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QueueKind {
    Bfifo,
    Pfifo,
    Red,
    Sfq,
    Pcq,
    MqPfifo,
    None,
    Codel,
    FqCodel,
    Cake,
}

impl QueueKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bfifo" => Some(Self::Bfifo),
            "pfifo" => Some(Self::Pfifo),
            "red" => Some(Self::Red),
            "sfq" => Some(Self::Sfq),
            "pcq" => Some(Self::Pcq),
            "mq-pfifo" | "mq pfifo" => Some(Self::MqPfifo),
            "none" => Some(Self::None),
            "codel" => Some(Self::Codel),
            "fq-codel" | "fq codel" | "fq_codel" => Some(Self::FqCodel),
            "cake" => Some(Self::Cake),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Bfifo => "bfifo",
            Self::Pfifo => "pfifo",
            Self::Red => "red",
            Self::Sfq => "sfq",
            Self::Pcq => "pcq",
            Self::MqPfifo => "mq-pfifo",
            Self::None => "none",
            Self::Codel => "codel",
            Self::FqCodel => "fq-codel",
            Self::Cake => "cake",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueType {
    pub name: String,
    pub kind: QueueKind,
    #[serde(default)]
    pub cake_diffserv: String,
    #[serde(default)]
    pub cake_flowmode: String,
    #[serde(default)]
    pub cake_rtt: String,
    #[serde(default)]
    pub fq_codel_quantum: Option<u32>,
    #[serde(default)]
    pub pfifo_limit: Option<u32>,
    #[serde(default)]
    pub bfifo_limit: Option<u32>,
    #[serde(default)]
    pub sfq_perturb: Option<u32>,
    #[serde(default)]
    pub sfq_allot: Option<u32>,
    #[serde(default)]
    pub is_builtin: bool,
}

impl QueueType {
    fn builtin(name: &str, kind: QueueKind, pfifo_limit: Option<u32>) -> Self {
        Self {
            name: name.into(),
            kind,
            cake_diffserv: String::new(),
            cake_flowmode: String::new(),
            cake_rtt: String::new(),
            fq_codel_quantum: None,
            pfifo_limit,
            bfifo_limit: None,
            sfq_perturb: None,
            sfq_allot: None,
            is_builtin: true,
        }
    }
}

/// Built-in default RouterOS 7 queue types (always present on a fresh router).
pub fn default_queue_types() -> Vec<QueueType> {
    vec![
        QueueType::builtin("default", QueueKind::Pfifo, Some(50)),
        QueueType::builtin("ethernet-default", QueueKind::Pfifo, Some(50)),
        QueueType::builtin("wireless-default", QueueKind::Sfq, None),
        QueueType::builtin("synchronous-default", QueueKind::Red, None),
        QueueType::builtin("hotspot-default", QueueKind::Sfq, None),
        QueueType::builtin("pcq-upload-default", QueueKind::Pcq, None),
        QueueType::builtin("pcq-download-default", QueueKind::Pcq, None),
        QueueType::builtin("only-hardware-queue", QueueKind::None, None),
        QueueType::builtin("multi-queue-ethernet-default", QueueKind::MqPfifo, Some(50)),
        // OR-78: Use fq_codel for `default-small` instead of tiny `pfifo 10` which starves TCP throughput.
        QueueType::builtin("default-small", QueueKind::FqCodel, None),
        QueueType::builtin("fq-codel-default", QueueKind::FqCodel, None),
        QueueType::builtin("cake-default", QueueKind::Cake, None),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimpleQueue {
    pub name: String,
    pub target: String,
    #[serde(default)]
    pub dst: String,
    pub max_limit: String, // "upload/download" e.g. "10M/50M"
    #[serde(default)]
    pub limit_at: String,
    #[serde(default = "default_prio")]
    pub priority: u8,
    #[serde(default)]
    pub queue_type: String,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeQueue {
    pub name: String,
    pub parent: String,
    pub packet_mark: String,
    pub max_limit: String,
    #[serde(default)]
    pub limit_at: String,
    #[serde(default = "default_prio")]
    pub priority: u8,
    #[serde(default)]
    pub queue_type: String,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcClassStats {
    pub bytes: u64,
    pub packets: u64,
    pub dropped: u64,
    pub rate_bps: u64,
    pub packet_rate: u64,
    pub queued_bytes: u64,
    pub queued_packets: u64,
}

fn default_prio() -> u8 {
    8
}

/// Parse a RouterOS bitrate (`0`, `500k`, `10M`, `1G`, or bare bps) into bits per second.
pub fn parse_rate_bps(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() || s == "0" || s.eq_ignore_ascii_case("unlimited") {
        return Ok(0);
    }
    let (num_s, mult) = match s.chars().last() {
        Some('k' | 'K') => (&s[..s.len() - 1], 1_000u64),
        Some('m' | 'M') => (&s[..s.len() - 1], 1_000_000u64),
        Some('g' | 'G') => (&s[..s.len() - 1], 1_000_000_000u64),
        _ => (s, 1u64),
    };
    let n: u64 = num_s
        .parse()
        .map_err(|_| format!("invalid QoS rate '{raw}'"))?;
    Ok(n.saturating_mul(mult))
}

/// Format bits-per-second into compact RouterOS notation (`0`, `500k`, `10M`, `1G`).
pub fn format_rate_bps(bps: u64) -> String {
    if bps == 0 {
        "0".into()
    } else if bps.is_multiple_of(1_000_000_000) {
        format!("{}G", bps / 1_000_000_000)
    } else if bps.is_multiple_of(1_000_000) {
        format!("{}M", bps / 1_000_000)
    } else if bps.is_multiple_of(1_000) {
        format!("{}k", bps / 1_000)
    } else {
        bps.to_string()
    }
}

/// Parse `"upload/download"` or single `"upload"` rate string into `(upload_bps, download_bps)`.
pub fn parse_up_down_bps(raw: &str) -> Result<(u64, u64), String> {
    if let Some((up, down)) = raw.split_once('/') {
        Ok((parse_rate_bps(up)?, parse_rate_bps(down)?))
    } else {
        let up = parse_rate_bps(raw)?;
        Ok((up, 0))
    }
}

/// Deterministic HTB class minor IDs for Simple Queues (`0x10 + idx*2` download, `+1` upload).
pub fn simple_queue_class_ids(idx: usize) -> (u16, u16) {
    let base = 0x0010u16.saturating_add((idx as u16).saturating_mul(2));
    (base, base.saturating_add(1))
}

/// Deterministic HTB class minor ID for Queue Tree (`0x400 + idx`).
pub fn tree_queue_class_id(idx: usize) -> u16 {
    0x0400u16.saturating_add(idx as u16)
}

/// Render a leaf `tc qdisc` specification for a [`QueueType`].
pub fn render_leaf_qdisc(qt: &QueueType) -> String {
    match qt.kind {
        QueueKind::Cake => {
            let mut parts = vec!["cake".to_string()];
            if !qt.cake_diffserv.is_empty() {
                parts.push(qt.cake_diffserv.clone());
            } else {
                parts.push("diffserv3".into());
            }
            if !qt.cake_flowmode.is_empty() {
                parts.push(qt.cake_flowmode.clone());
            } else {
                parts.push("triple-isolate".into());
            }
            if !qt.cake_rtt.is_empty() {
                parts.push(format!("rtt {}", qt.cake_rtt));
            }
            parts.join(" ")
        }
        QueueKind::FqCodel => {
            let q = qt.fq_codel_quantum.unwrap_or(1514);
            format!("fq_codel quantum {q} ecn")
        }
        QueueKind::Codel => "fq_codel".to_string(),
        QueueKind::Sfq => format!("sfq perturb {}", qt.sfq_perturb.unwrap_or(5)),
        QueueKind::Pfifo | QueueKind::MqPfifo => {
            format!("pfifo limit {}", qt.pfifo_limit.unwrap_or(50))
        }
        QueueKind::Bfifo => format!("bfifo limit {}", qt.bfifo_limit.unwrap_or(15000)),
        QueueKind::Red => "fq_codel ecn".to_string(),
        QueueKind::Pcq => "fq_codel flows 1024".to_string(),
        QueueKind::None => "pfifo limit 1000".to_string(),
    }
}

fn normalize_cidr(raw: &str) -> Option<(String, bool)> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if let Some((ip_s, pfx_s)) = t.split_once('/') {
        if ip_s.parse::<std::net::Ipv4Addr>().is_ok() && pfx_s.parse::<u8>().is_ok_and(|p| p <= 32)
        {
            return Some((t.to_string(), false));
        }
        if ip_s.parse::<std::net::Ipv6Addr>().is_ok() && pfx_s.parse::<u8>().is_ok_and(|p| p <= 128)
        {
            return Some((t.to_string(), true));
        }
        return None;
    }
    if t.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some((format!("{t}/32"), false));
    }
    if t.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some((format!("{t}/128"), true));
    }
    None
}

/// [D-07] Deterministic non-zero 32-bit FNV-1a fwmark matching `openros_firewall::mark_hash_u32`.
pub fn packet_mark_to_fwmark(mark: &str) -> u32 {
    if let Ok(n) = mark.trim().parse::<u32>()
        && n > 0
    {
        return n;
    }
    if let Some(hex) = mark.trim().strip_prefix("0x")
        && let Ok(n) = u32::from_str_radix(hex, 16)
        && n > 0
    {
        return n;
    }
    let mut h: u32 = 0x811c_9dc5;
    for b in mark.trim().as_bytes() {
        h ^= u32::from(*b);
        h = h.wrapping_mul(0x0100_0193);
    }
    if h == 0 { 1 } else { h }
}

/// [D-05] Deterministic pre-NAT fwmark for Simple Queue upload shaping across masquerade.
pub fn simple_queue_upload_fwmark(idx: usize) -> u32 {
    0x7100_0000 | (simple_queue_class_ids(idx).1 as u32)
}

/// Render a `tc -batch -` script configuring HTB classes, leaf qdiscs, and `u32`/`fw` filters
/// on `iface` (note: callers should run `tc qdisc del dev <iface> root` beforehand).
pub fn render_tc_batch(
    iface: &str,
    simple: &[SimpleQueue],
    tree: &[TreeQueue],
    types: &[QueueType],
) -> Result<String, String> {
    let mut all_types = default_queue_types();
    for t in types {
        if let Some(slot) = all_types.iter_mut().find(|x| x.name == t.name) {
            *slot = t.clone();
        } else {
            all_types.push(t.clone());
        }
    }

    let mut lines = vec![
        format!("qdisc replace dev {iface} root handle 7100: htb default 1"),
        format!(
            "class replace dev {iface} parent 7100: classid 7100:1 htb rate 100gbit ceil 100gbit"
        ),
    ];

    let mut any_rule = false;
    let mut filter_prio = 10u16;

    for (idx, q) in simple.iter().enumerate() {
        if q.disabled {
            continue;
        }
        if !(1..=8).contains(&q.priority) {
            return Err(format!(
                "queue '{}' priority {} out of range (1..=8)",
                q.name, q.priority
            ));
        }
        let (up_bps, down_bps) = parse_up_down_bps(&q.max_limit)?;
        if up_bps == 0 && down_bps == 0 {
            continue;
        }
        let (lat_up, lat_down) = if q.limit_at.trim().is_empty() {
            (0, 0)
        } else {
            parse_up_down_bps(&q.limit_at).unwrap_or((0, 0))
        };

        let (cid_down, cid_up) = simple_queue_class_ids(idx);
        let qtype_name = q
            .queue_type
            .split('/')
            .next()
            .unwrap_or(&q.queue_type)
            .trim();
        let leaf = all_types
            .iter()
            .find(|t| t.name == qtype_name)
            .map(render_leaf_qdisc)
            .unwrap_or_else(|| "fq_codel ecn".to_string());

        let targets: Vec<&str> = q
            .target
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let dst_cidr = normalize_cidr(&q.dst);

        for tgt in targets {
            if tgt == iface {
                // Interface target: egress shapes download (router -> client)
                let ceil = if down_bps > 0 { down_bps } else { up_bps }.max(1_000);
                let rate = if lat_down > 0 {
                    lat_down.min(ceil)
                } else {
                    ceil
                }
                .max(1_000);
                lines.push(format!(
                    "class replace dev {iface} parent 7100:1 classid 7100:{cid_down:x} htb rate {rate}bit ceil {ceil}bit prio {}",
                    q.priority
                ));
                lines.push(format!(
                    "qdisc replace dev {iface} parent 7100:{cid_down:x} handle {cid_down:x}: {leaf}"
                ));
                lines.push(format!(
                    "filter replace dev {iface} protocol ip parent 7100: prio {filter_prio} u32 match u32 0 0 flowid 7100:{cid_down:x}"
                ));
                filter_prio = filter_prio.saturating_add(1);
                any_rule = true;
            } else if let Some((cidr, is_v6)) = normalize_cidr(tgt) {
                let proto = if is_v6 { "ipv6" } else { "ip" };
                let ip_kw = if is_v6 { "ip6" } else { "ip" };

                if cidr == "0.0.0.0/0" || cidr == "::/0" {
                    // Catch-all target: single egress class per interface
                    let ceil = if down_bps > 0 { down_bps } else { up_bps }.max(1_000);
                    let rate = if lat_down > 0 {
                        lat_down.min(ceil)
                    } else {
                        ceil
                    }
                    .max(1_000);
                    lines.push(format!(
                        "class replace dev {iface} parent 7100:1 classid 7100:{cid_down:x} htb rate {rate}bit ceil {ceil}bit prio {}",
                        q.priority
                    ));
                    lines.push(format!(
                        "qdisc replace dev {iface} parent 7100:{cid_down:x} handle {cid_down:x}: {leaf}"
                    ));
                    lines.push(format!(
                        "filter replace dev {iface} protocol {proto} parent 7100: prio {filter_prio} u32 match {ip_kw} dst {cidr} flowid 7100:{cid_down:x}"
                    ));
                    filter_prio = filter_prio.saturating_add(1);
                    any_rule = true;
                } else {
                    // Specific IP/subnet target: Download = dst match, Upload = src match
                    if down_bps > 0 {
                        let ceil = down_bps.max(1_000);
                        let rate = if lat_down > 0 {
                            lat_down.min(ceil)
                        } else {
                            ceil
                        }
                        .max(1_000);
                        lines.push(format!(
                            "class replace dev {iface} parent 7100:1 classid 7100:{cid_down:x} htb rate {rate}bit ceil {ceil}bit prio {}",
                            q.priority
                        ));
                        lines.push(format!(
                            "qdisc replace dev {iface} parent 7100:{cid_down:x} handle {cid_down:x}: {leaf}"
                        ));
                        let extra_dst = match &dst_cidr {
                            Some((d, dv6)) if *dv6 == is_v6 => format!(" match {ip_kw} src {d}"),
                            _ => String::new(),
                        };
                        lines.push(format!(
                            "filter replace dev {iface} protocol {proto} parent 7100: prio {filter_prio} u32 match {ip_kw} dst {cidr}{extra_dst} flowid 7100:{cid_down:x}"
                        ));
                        filter_prio = filter_prio.saturating_add(1);
                        any_rule = true;
                    }
                    if up_bps > 0 {
                        let ceil = up_bps.max(1_000);
                        let rate = if lat_up > 0 { lat_up.min(ceil) } else { ceil }.max(1_000);
                        lines.push(format!(
                            "class replace dev {iface} parent 7100:1 classid 7100:{cid_up:x} htb rate {rate}bit ceil {ceil}bit prio {}",
                            q.priority
                        ));
                        lines.push(format!(
                            "qdisc replace dev {iface} parent 7100:{cid_up:x} handle {cid_up:x}: {leaf}"
                        ));
                        let extra_dst = match &dst_cidr {
                            Some((d, dv6)) if *dv6 == is_v6 => format!(" match {ip_kw} dst {d}"),
                            _ => String::new(),
                        };
                        lines.push(format!(
                            "filter replace dev {iface} protocol {proto} parent 7100: prio {filter_prio} u32 match {ip_kw} src {cidr}{extra_dst} flowid 7100:{cid_up:x}"
                        ));
                        filter_prio = filter_prio.saturating_add(1);
                        // [D-05] Also match pre-NAT fwmark set in nftables mangle_prerouting so upload
                        // shaping still works on WAN egress after srcnat/masquerade rewrites src IP.
                        let up_fw = simple_queue_upload_fwmark(idx);
                        lines.push(format!(
                            "filter replace dev {iface} protocol {proto} parent 7100: prio {filter_prio} handle {up_fw} fw flowid 7100:{cid_up:x}"
                        ));
                        filter_prio = filter_prio.saturating_add(1);
                        any_rule = true;
                    }
                }
            }
        }
    }

    // [D-08] Build full HTB parent/child hierarchy for Queue Tree entries
    let name_to_idx: std::collections::BTreeMap<&str, usize> = tree
        .iter()
        .enumerate()
        .filter(|(_, q)| !q.disabled && !q.name.is_empty())
        .map(|(i, q)| (q.name.as_str(), i))
        .collect();
    let resolve_root = |start_idx: usize| -> Option<(String, usize)> {
        let mut cur = start_idx;
        let mut depth = 0usize;
        while depth <= tree.len() {
            let p = tree[cur].parent.as_str();
            if p == iface || p == "global" {
                return Some((p.to_string(), depth));
            }
            if let Some(&pidx) = name_to_idx.get(p) {
                if pidx == cur {
                    return None;
                }
                cur = pidx;
                depth += 1;
            } else {
                return None;
            }
        }
        None
    };
    let mut active_tree: Vec<(usize, usize)> = Vec::new();
    let mut has_children: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    for (t_idx, q) in tree.iter().enumerate() {
        if q.disabled {
            continue;
        }
        if let Some((_, depth)) = resolve_root(t_idx) {
            active_tree.push((t_idx, depth));
            if let Some(&pidx) = name_to_idx.get(q.parent.as_str()) {
                has_children.insert(pidx);
            }
        }
    }
    // Emit parents before children (ascending depth)
    active_tree.sort_by_key(|&(idx, depth)| (depth, idx));

    for (t_idx, _depth) in active_tree {
        let q = &tree[t_idx];
        if !(1..=8).contains(&q.priority) {
            return Err(format!(
                "tree queue '{}' priority {} out of range",
                q.name, q.priority
            ));
        }
        let ceil = parse_rate_bps(&q.max_limit)?;
        if ceil == 0 {
            continue;
        }
        let lat = if q.limit_at.trim().is_empty() {
            0
        } else {
            parse_rate_bps(&q.limit_at).unwrap_or(0)
        };
        let ceil = ceil.max(1_000);
        let rate = if lat > 0 { lat.min(ceil) } else { ceil }.max(1_000);
        let cid = tree_queue_class_id(t_idx);
        let parent_class = if let Some(&pidx) = name_to_idx.get(q.parent.as_str()) {
            format!("7100:{:x}", tree_queue_class_id(pidx))
        } else {
            "7100:1".to_string()
        };
        let leaf = all_types
            .iter()
            .find(|t| t.name == q.queue_type)
            .map(render_leaf_qdisc)
            .unwrap_or_else(|| "sfq perturb 5".to_string());
        lines.push(format!(
            "class replace dev {iface} parent {parent_class} classid 7100:{cid:x} htb rate {rate}bit ceil {ceil}bit prio {}",
            q.priority
        ));
        if !has_children.contains(&t_idx) {
            lines.push(format!(
                "qdisc replace dev {iface} parent 7100:{cid:x} handle {cid:x}: {leaf}"
            ));
        }
        if !q.packet_mark.trim().is_empty() {
            for mark in q
                .packet_mark
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let fw = packet_mark_to_fwmark(mark);
                lines.push(format!(
                    "filter replace dev {iface} protocol ip parent 7100: prio {filter_prio} handle {fw} fw flowid 7100:{cid:x}"
                ));
                filter_prio = filter_prio.saturating_add(1);
            }
        } else if q.parent == iface && !has_children.contains(&t_idx) {
            lines.push(format!(
                "filter replace dev {iface} protocol ip parent 7100: prio {filter_prio} u32 match u32 0 0 flowid 7100:{cid:x}"
            ));
            filter_prio = filter_prio.saturating_add(1);
        }
        any_rule = true;
    }

    if !any_rule {
        return Ok(String::new());
    }
    lines.push(String::new());
    Ok(lines.join("\n"))
}

fn find_tc() -> Option<&'static str> {
    ["/sbin/tc", "/usr/sbin/tc", "/bin/tc", "tc"]
        .into_iter()
        .find(|&p| p == "tc" || std::path::Path::new(p).exists())
        .map(|v| v as _)
}

/// OR-45: Validate all Simple Queues, Queue Trees, and Queue Types before persisting or mutating tc.
pub fn validate_qos_config(
    simple: &[SimpleQueue],
    tree: &[TreeQueue],
    types: &[QueueType],
) -> Result<(), String> {
    render_tc_batch("eth0", simple, tree, types).map(|_| ())
}

/// Apply all Simple Queues, Queue Trees, and Queue Types to live Linux interfaces via `tc`.
pub fn apply_tc_qos(
    ifaces: &[String],
    simple: &[SimpleQueue],
    tree: &[TreeQueue],
    types: &[QueueType],
) -> Result<(), String> {
    let Some(tc) = find_tc() else {
        return Ok(());
    };
    // OR-45: Pre-render all interface tc batches BEFORE deleting any existing qdisc so a single
    // invalid queue parameter never wipes shaping on any interface.
    let mut rendered: Vec<(&str, String)> = Vec::new();
    for iface in ifaces {
        if iface == "lo" || iface.is_empty() {
            continue;
        }
        let batch = render_tc_batch(iface, simple, tree, types)?;
        rendered.push((iface.as_str(), batch));
    }
    for (iface, batch) in rendered {
        // Always clear previous root/ingress qdisc cleanly (ignore errors if none existed)
        let _ = Command::new(tc)
            .args(["qdisc", "del", "dev", iface, "root"])
            .output();
        let _ = Command::new(tc)
            .args(["qdisc", "del", "dev", iface, "ingress"])
            .output();

        if !batch.is_empty() {
            let mut child = Command::new(tc)
                .args(["-batch", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("failed to spawn tc: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                let _ = stdin.write_all(batch.as_bytes());
            }
            let out = child
                .wait_with_output()
                .map_err(|e| format!("tc wait failed: {e}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("tc apply failed on {iface}: {stderr}"));
            }
        }

        // Apply ingress policing for interface-targeted Simple Queues that specify upload limit
        for q in simple.iter().filter(|q| !q.disabled) {
            let targets_iface = q.target.split(',').map(str::trim).any(|t| t == iface);
            if !targets_iface {
                continue;
            }
            if let Ok((up_bps, _)) = parse_up_down_bps(&q.max_limit)
                && up_bps > 0
            {
                let burst = (up_bps / 8 / 10).clamp(16_384, 1_048_576);
                let _ = Command::new(tc)
                    .args([
                        "qdisc", "replace", "dev", iface, "handle", "ffff:", "ingress",
                    ])
                    .output();
                let _ = Command::new(tc)
                    .args([
                        "filter",
                        "replace",
                        "dev",
                        iface,
                        "parent",
                        "ffff:",
                        "protocol",
                        "ip",
                        "prio",
                        "1",
                        "u32",
                        "match",
                        "u32",
                        "0",
                        "0",
                        "police",
                        "rate",
                        &format!("{up_bps}bit"),
                        "burst",
                        &burst.to_string(),
                        "drop",
                        "flowid",
                        ":1",
                    ])
                    .output();
            }
        }
    }
    Ok(())
}

/// Parse one `tc -s class show dev <iface>` output into `totals`, summing per HTB minor ID.
/// Handles the `Sent ... (dropped ...)` line and the `backlog <bytes>b <pkts>p` line that
/// reports packets currently queued in the class (RouterOS `queued-bytes`/`queued-packets`).
pub fn parse_tc_class_stats_text(text: &str, totals: &mut BTreeMap<u16, TcClassStats>) {
    let mut cur_minor: Option<u16> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("class htb 7100:") {
            let cid_tok = trimmed.split_whitespace().nth(2).unwrap_or("");
            cur_minor = cid_tok
                .strip_prefix("7100:")
                .and_then(|h| u16::from_str_radix(h, 16).ok());
        } else if let Some(minor) = cur_minor {
            if let Some(rest) = trimmed.strip_prefix("Sent ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                let bytes = toks
                    .first()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let pkts = toks.get(2).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                let dropped = rest
                    .split("dropped ")
                    .nth(1)
                    .and_then(|s| s.split([',', ')']).next())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                let e = totals.entry(minor).or_default();
                e.bytes = e.bytes.saturating_add(bytes);
                e.packets = e.packets.saturating_add(pkts);
                e.dropped = e.dropped.saturating_add(dropped);
            } else if let Some(rest) = trimmed.strip_prefix("backlog ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                let qb = toks
                    .first()
                    .and_then(|t| t.strip_suffix('b'))
                    .and_then(|n| n.parse::<u64>().ok())
                    .unwrap_or(0);
                let qp = toks
                    .get(1)
                    .and_then(|t| t.strip_suffix('p'))
                    .and_then(|n| n.parse::<u64>().ok())
                    .unwrap_or(0);
                let e = totals.entry(minor).or_default();
                e.queued_bytes = e.queued_bytes.saturating_add(qb);
                e.queued_packets = e.queued_packets.saturating_add(qp);
            } else if let Some(rest) = trimmed.strip_prefix("rate ")
                && let Some(rate_tok) = rest.split_whitespace().next()
            {
                let bps = parse_tc_rate_token(rate_tok);
                let e = totals.entry(minor).or_default();
                e.rate_bps = e.rate_bps.saturating_add(bps);
            }
        }
    }
}

/// Read live Linux `tc -s class show` statistics summed across interfaces per HTB minor ID.
///
/// Simple-queue upload classes are overridden with the per-queue nft counter from the
/// `mangle_prerouting` mark rules: tc classifies a packet into only one HTB class per
/// interface, so traffic between two queue targets (e.g. peer-to-peer tunnel traffic whose
/// destination matches an earlier queue's download filter) is counted as that queue's
/// download and never reaches the upload class. The nft counter sees every marked upload
/// packet, independent of tc classification.
///
/// Rates are derived by sampling the byte counters between calls (delta bytes / delta time);
/// `tc -s class show` on iproute2 6.x does not print a measured rate line.
pub fn read_tc_class_stats(ifaces: &[String]) -> BTreeMap<u16, TcClassStats> {
    let mut totals: BTreeMap<u16, TcClassStats> = BTreeMap::new();
    let Some(tc) = find_tc() else {
        return totals;
    };
    for iface in ifaces {
        if iface == "lo" || iface.is_empty() {
            continue;
        }
        let Ok(out) = Command::new(tc)
            .args(["-s", "class", "show", "dev", iface])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        parse_tc_class_stats_text(&String::from_utf8_lossy(&out.stdout), &mut totals);
    }
    let (up, down) = read_nft_queue_counters();
    for (cid, (bytes, pkts)) in up {
        let e = totals.entry(cid).or_default();
        e.bytes = bytes;
        e.packets = pkts;
    }
    for (cid, (bytes, pkts)) in down {
        let e = totals.entry(cid).or_default();
        e.bytes = bytes;
        e.packets = pkts;
    }
    apply_rate_samples(&mut totals);
    totals
}

type QueueCounters = (BTreeMap<u16, (u64, u64)>, BTreeMap<u16, (u64, u64)>);

fn find_nft() -> Option<&'static str> {
    ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "nft"]
        .into_iter()
        .find(|&p| p == "nft" || std::path::Path::new(p).exists())
}

/// Returns `(upload_counters, download_counters)`, each mapping HTB class minor ->
/// `(bytes, packets)`.
fn read_nft_queue_counters() -> QueueCounters {
    let mut up: BTreeMap<u16, (u64, u64)> = BTreeMap::new();
    let mut down: BTreeMap<u16, (u64, u64)> = BTreeMap::new();
    let Some(nft) = find_nft() else {
        return (up, down);
    };
    // Upload marks live in `mangle_prerouting`; download counters in the dedicated `sq_stats`
    // forward chain (post-DNAT destination).
    for chain in ["mangle_prerouting", "sq_stats"] {
        let Ok(out) = Command::new(nft)
            .args(["list", "chain", "inet", "openros", chain])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let (u, d) = parse_nft_queue_counters_text(&String::from_utf8_lossy(&out.stdout));
        for (cid, (b, p)) in u {
            let e = up.entry(cid).or_insert((0, 0));
            e.0 = e.0.saturating_add(b);
            e.1 = e.1.saturating_add(p);
        }
        for (cid, (b, p)) in d {
            let e = down.entry(cid).or_insert((0, 0));
            e.0 = e.0.saturating_add(b);
            e.1 = e.1.saturating_add(p);
        }
    }
    (up, down)
}

/// Parse `nft list chain inet openros mangle_prerouting` text for the simple-queue stats
/// rules. Upload rules carry `meta mark set 0x7100xxxx ... comment "sq-up-<hex cid>"`,
/// download rules carry `counter comment "sq-down-<hex cid>"`. Returns
/// `(up, down)`, each `class minor -> (bytes, packets)`, summed across multiple targets of
/// the same queue. Keying on the comment tag keeps user mangle rules out.
fn parse_nft_queue_counters_text(text: &str) -> QueueCounters {
    let mut up: BTreeMap<u16, (u64, u64)> = BTreeMap::new();
    let mut down: BTreeMap<u16, (u64, u64)> = BTreeMap::new();
    for line in text.lines() {
        if !line.contains("counter") || !line.contains("comment") {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        let mut packets: Option<u64> = None;
        let mut bytes: Option<u64> = None;
        let mut tag: Option<String> = None;
        for (i, t) in toks.iter().enumerate() {
            match *t {
                "packets" => packets = toks.get(i + 1).and_then(|s| s.parse::<u64>().ok()),
                "bytes" => bytes = toks.get(i + 1).and_then(|s| s.parse::<u64>().ok()),
                "comment" => {
                    tag = toks.get(i + 1).map(|s| s.trim_matches('"').to_string());
                }
                _ => {}
            }
        }
        let (Some(p), Some(b), Some(tag)) = (packets, bytes, tag) else {
            continue;
        };
        let (target, hex) = if let Some(h) = tag.strip_prefix("sq-up-") {
            (&mut up, h)
        } else if let Some(h) = tag.strip_prefix("sq-down-") {
            (&mut down, h)
        } else {
            continue;
        };
        let Some(cid) = u16::from_str_radix(hex, 16).ok() else {
            continue;
        };
        let e = target.entry(cid).or_insert((0, 0));
        e.0 = e.0.saturating_add(b);
        e.1 = e.1.saturating_add(p);
    }
    (up, down)
}

/// Per-class sampling state: cumulative offsets across counter resets (queue/firewall edits
/// re-render nft and rebuild tc, zeroing raw counters), last raw counters, last cumulative
/// total, last computed rate and time.
#[derive(Clone, Copy)]
struct ClassSample {
    offset_bytes: u64,
    offset_packets: u64,
    last_raw_bytes: u64,
    last_raw_packets: u64,
    last_total_bytes: u64,
    last_total_packets: u64,
    last_rate: u64,
    last_packet_rate: u64,
    at: Instant,
}

static RATE_SAMPLES: OnceLock<Mutex<BTreeMap<u16, ClassSample>>> = OnceLock::new();

/// Minimum interval between rate samples. Calls closer than this reuse the last computed rate
/// (WinBox sends list/get back to back).
const RATE_MIN_INTERVAL_SECS: f64 = 0.5;

fn apply_rate_samples(totals: &mut BTreeMap<u16, TcClassStats>) {
    let Some(lock) = RATE_SAMPLES
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .ok()
    else {
        return;
    };
    let mut samples = lock;
    let now = Instant::now();
    for (cid, st) in totals.iter_mut() {
        let raw_b = st.bytes;
        let raw_p = st.packets;
        match samples.get(cid).copied() {
            None => {
                st.rate_bps = 0;
                st.packet_rate = 0;
                samples.insert(
                    *cid,
                    ClassSample {
                        offset_bytes: 0,
                        offset_packets: 0,
                        last_raw_bytes: raw_b,
                        last_raw_packets: raw_p,
                        last_total_bytes: raw_b,
                        last_total_packets: raw_p,
                        last_rate: 0,
                        last_packet_rate: 0,
                        at: now,
                    },
                );
            }
            Some(mut e) => {
                if raw_b < e.last_raw_bytes {
                    e.offset_bytes = e.offset_bytes.saturating_add(e.last_raw_bytes);
                }
                if raw_p < e.last_raw_packets {
                    e.offset_packets = e.offset_packets.saturating_add(e.last_raw_packets);
                }
                let total_b = e.offset_bytes.saturating_add(raw_b);
                let total_p = e.offset_packets.saturating_add(raw_p);
                st.bytes = total_b;
                st.packets = total_p;
                let elapsed = now.duration_since(e.at).as_secs_f64();
                if elapsed >= RATE_MIN_INTERVAL_SECS {
                    let delta = total_b.saturating_sub(e.last_total_bytes);
                    let rate = ((delta as f64) * 8.0 / elapsed) as u64;
                    st.rate_bps = rate;
                    e.last_rate = rate;
                    let delta_p = total_p.saturating_sub(e.last_total_packets);
                    let packet_rate = ((delta_p as f64) / elapsed) as u64;
                    st.packet_rate = packet_rate;
                    e.last_packet_rate = packet_rate;
                    e.at = now;
                } else {
                    st.rate_bps = e.last_rate;
                    st.packet_rate = e.last_packet_rate;
                }
                e.last_raw_bytes = raw_b;
                e.last_raw_packets = raw_p;
                e.last_total_bytes = total_b;
                e.last_total_packets = total_p;
                samples.insert(*cid, e);
            }
        }
    }
}

fn parse_tc_rate_token(tok: &str) -> u64 {
    let s = tok.trim();
    if let Some(n) = s.strip_suffix("Gbit") {
        n.parse::<u64>().unwrap_or(0).saturating_mul(1_000_000_000)
    } else if let Some(n) = s.strip_suffix("Mbit") {
        n.parse::<u64>().unwrap_or(0).saturating_mul(1_000_000)
    } else if let Some(n) = s.strip_suffix("Kbit") {
        n.parse::<u64>().unwrap_or(0).saturating_mul(1_000)
    } else if let Some(n) = s.strip_suffix("bit") {
        n.parse::<u64>().unwrap_or(0)
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rates_and_renders_htb_cake_tc_batch_with_filters() {
        assert_eq!(
            parse_up_down_bps("10M/50M").unwrap(),
            (10_000_000, 50_000_000)
        );
        assert_eq!(parse_rate_bps("512k").unwrap(), 512_000);
        assert_eq!(format_rate_bps(10_000_000), "10M");
        assert!(
            default_queue_types()
                .iter()
                .any(|t| t.name == "default-small")
        );

        let qt = QueueType {
            name: "wan-cake".into(),
            kind: QueueKind::Cake,
            cake_diffserv: "diffserv4".into(),
            cake_flowmode: "triple-isolate".into(),
            cake_rtt: "50ms".into(),
            fq_codel_quantum: None,
            pfifo_limit: None,
            bfifo_limit: None,
            sfq_perturb: None,
            sfq_allot: None,
            is_builtin: false,
        };
        let sq = SimpleQueue {
            name: "lan-client".into(),
            target: "192.168.88.0/24".into(),
            dst: String::new(),
            max_limit: "20M/100M".into(),
            limit_at: String::new(),
            priority: 4,
            queue_type: "wan-cake".into(),
            disabled: false,
        };

        let batch = render_tc_batch("ether1", &[sq], &[], &[qt]).unwrap();
        assert!(batch.contains("qdisc replace dev ether1 root handle 7100: htb default 1"));
        assert!(batch.contains("class replace dev ether1 parent 7100:1 classid 7100:10 htb rate 100000000bit ceil 100000000bit prio 4"));
        assert!(batch.contains("u32 match ip dst 192.168.88.0/24 flowid 7100:10"));
        assert!(batch.contains("class replace dev ether1 parent 7100:1 classid 7100:11 htb rate 20000000bit ceil 20000000bit prio 4"));
        assert!(batch.contains("u32 match ip src 192.168.88.0/24 flowid 7100:11"));
        assert!(batch.contains("cake diffserv4 triple-isolate rtt 50ms"));
    }

    #[test]
    fn parses_nft_queue_counters_by_comment() {
        let text = r#"
table inet openros {
	chain mangle_prerouting {
		type filter hook prerouting priority mangle; policy accept;
		ip saddr 192.168.44.2/32 counter packets 10 bytes 1000 meta mark set 0x71000011 comment "sq-up-11"
		ip daddr 192.168.44.2/32 counter packets 7 bytes 700 comment "sq-down-10"
		ip saddr 192.168.44.4 counter packets 5 bytes 500 meta mark set 0x71000015 comment "sq-up-15"
		ip saddr 192.168.44.5 counter packets 0 bytes 7 meta mark set 0x71000015 comment "sq-up-15"
		ip daddr 192.168.44.5/32 counter packets 3 bytes 333 comment "sq-down-18"
		ip saddr 10.0.0.0/8 counter packets 99 bytes 9999 meta mark set 0x71000011
	}
}
"#;
        let (up, down) = parse_nft_queue_counters_text(text);
        assert_eq!(up.get(&0x11), Some(&(1000, 10)));
        assert_eq!(up.get(&0x15), Some(&(507, 5)));
        assert_eq!(down.get(&0x10), Some(&(700, 7)));
        assert_eq!(down.get(&0x18), Some(&(333, 3)));
    }

    #[test]
    fn rate_and_cumulative_bytes_survive_counter_reset() {
        let cid = 0x7777u16;
        {
            let lock = RATE_SAMPLES.get_or_init(|| Mutex::new(BTreeMap::new()));
            lock.lock().unwrap().remove(&cid);
        }
        let mut first = BTreeMap::new();
        first.insert(
            cid,
            TcClassStats {
                bytes: 1000,
                packets: 1,
                dropped: 0,
                rate_bps: 0,
                ..Default::default()
            },
        );
        apply_rate_samples(&mut first);
        assert_eq!(first[&cid].rate_bps, 0, "first sample has no baseline");
        {
            let lock = RATE_SAMPLES.get().unwrap();
            let mut m = lock.lock().unwrap();
            m.get_mut(&cid).unwrap().at = Instant::now() - std::time::Duration::from_secs(2);
        }
        let mut second = BTreeMap::new();
        second.insert(
            cid,
            TcClassStats {
                bytes: 3_000,
                packets: 5,
                dropped: 0,
                rate_bps: 0,
                ..Default::default()
            },
        );
        apply_rate_samples(&mut second);
        let r = second[&cid].rate_bps;
        assert!((6_000..=12_000).contains(&r), "unexpected rate {r}");
        assert_eq!(second[&cid].bytes, 3_000);
        assert!(
            (1..=2).contains(&second[&cid].packet_rate),
            "4 packets over ~2s, got {}",
            second[&cid].packet_rate
        );
        // Counters reset to a small value after a rule/qdisc rebuild: cumulative total must not
        // drop, and the new raw bytes are added to the offset.
        {
            let lock = RATE_SAMPLES.get().unwrap();
            let mut m = lock.lock().unwrap();
            m.get_mut(&cid).unwrap().at = Instant::now() - std::time::Duration::from_secs(2);
        }
        let mut third = BTreeMap::new();
        third.insert(
            cid,
            TcClassStats {
                bytes: 100,
                packets: 1,
                dropped: 0,
                rate_bps: 0,
                ..Default::default()
            },
        );
        apply_rate_samples(&mut third);
        assert_eq!(third[&cid].bytes, 3_100);
        assert_eq!(third[&cid].packets, 6);
    }

    #[test]
    fn parses_tc_class_sent_and_backlog_counters() {
        let text = "class htb 7100:10 parent 7100:1 leaf 10: prio 8 rate 2Mbit ceil 2Mbit burst 1600b cburst 1600b\n Sent 123456 bytes 90 pkt (dropped 3, overlimits 40 requeues 0)\n backlog 4500b 3p requeues 0\nclass htb 7100:11 parent 7100:1 leaf 11: prio 8 rate 2Mbit ceil 2Mbit\n Sent 789 bytes 5 pkt (dropped 0, overlimits 0 requeues 0)\n backlog 0b 0p requeues 0\n";
        let mut totals = BTreeMap::new();
        parse_tc_class_stats_text(text, &mut totals);
        // Summed again (second interface) must accumulate, not replace.
        parse_tc_class_stats_text(text, &mut totals);
        assert_eq!(totals[&0x10].bytes, 246_912);
        assert_eq!(totals[&0x10].packets, 180);
        assert_eq!(totals[&0x10].dropped, 6);
        assert_eq!(totals[&0x10].queued_bytes, 9_000);
        assert_eq!(totals[&0x10].queued_packets, 6);
        assert_eq!(totals[&0x11].bytes, 1_578);
        assert_eq!(totals[&0x11].queued_bytes, 0);
    }

    #[test]
    fn or78_default_small_uses_fq_codel_not_tiny_pfifo() {
        let types = default_queue_types();
        let ds = types
            .iter()
            .find(|t| t.name == "default-small")
            .expect("default-small queue type must exist");
        assert_eq!(ds.kind, QueueKind::FqCodel);
        assert!(
            render_leaf_qdisc(ds).contains("fq_codel"),
            "default-small must render fq_codel leaf qdisc"
        );
    }
}
