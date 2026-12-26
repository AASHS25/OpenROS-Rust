//! RouterOS QoS (`/queue simple`, `/queue tree`, `/queue type`) to Linux `tc` translator.
//!
//! Mirrors OpenROS `openros_qos.py`:
//! - Parses RouterOS bitrates (`500k`, `10M`, `1G`, `10M/50M` upload/download).
//! - Generates deterministic Linux `tc` batch commands for HTB classes and leaf qdiscs
//!   (`cake`, `fq_codel`, `sfq`, `pfifo`, `bfifo`, `pcq`).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QueueKind {
    Pfifo,
    Bfifo,
    Sfq,
    FqCodel,
    Cake,
    Pcq,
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimpleQueue {
    pub name: String,
    pub target: String,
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
    #[serde(default = "default_prio")]
    pub priority: u8,
    #[serde(default)]
    pub queue_type: String,
    #[serde(default)]
    pub disabled: bool,
}

fn default_prio() -> u8 {
    8
}

/// Parse a RouterOS bitrate (`0`, `500k`, `10M`, `1G`) into bits per second.
pub fn parse_rate_bps(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() || s == "0" {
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

/// Parse `"upload/download"` or single `"upload"` rate string into `(upload_bps, download_bps)`.
pub fn parse_up_down_bps(raw: &str) -> Result<(u64, u64), String> {
    if let Some((up, down)) = raw.split_once('/') {
        Ok((parse_rate_bps(up)?, parse_rate_bps(down)?))
    } else {
        let up = parse_rate_bps(raw)?;
        Ok((up, 0))
    }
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
        QueueKind::Sfq => "sfq perturb 5".to_string(),
        QueueKind::Pfifo => format!("pfifo limit {}", qt.pfifo_limit.unwrap_or(50)),
        QueueKind::Bfifo => "bfifo limit 15000".to_string(),
        QueueKind::Pcq => "fq_codel flows 1024".to_string(),
    }
}

/// Render an atomic `tc -batch -` script configuring HTB + leaf qdiscs on `iface`.
pub fn render_tc_batch(
    iface: &str,
    simple: &[SimpleQueue],
    tree: &[TreeQueue],
    types: &[QueueType],
) -> Result<String, String> {
    let mut lines = vec![
        format!("qdisc del dev {iface} root"),
        format!("qdisc replace dev {iface} root handle 7100: htb default 1"),
        format!(
            "class replace dev {iface} parent 7100: classid 7100:1 htb rate 100gbit ceil 100gbit"
        ),
    ];

    let mut class_id = 10u16;
    for q in simple.iter().filter(|q| !q.disabled) {
        if !(1..=8).contains(&q.priority) {
            return Err(format!(
                "queue '{}' priority {} out of range (1..=8)",
                q.name, q.priority
            ));
        }
        let (up_bps, down_bps) = parse_up_down_bps(&q.max_limit)?;
        let rate = down_bps.max(up_bps).max(1_000);
        lines.push(format!(
            "class replace dev {iface} parent 7100:1 classid 7100:{class_id:x} htb rate {rate}bit ceil {rate}bit prio {}",
            q.priority
        ));
        let leaf = types
            .iter()
            .find(|t| t.name == q.queue_type)
            .map(render_leaf_qdisc)
            .unwrap_or_else(|| "fq_codel ecn".to_string());
        lines.push(format!(
            "qdisc replace dev {iface} parent 7100:{class_id:x} handle {class_id:x}: {leaf}"
        ));
        class_id += 1;
    }

    for q in tree
        .iter()
        .filter(|q| !q.disabled && (q.parent == iface || q.parent == "global"))
    {
        if !(1..=8).contains(&q.priority) {
            return Err(format!(
                "tree queue '{}' priority {} out of range",
                q.name, q.priority
            ));
        }
        let rate = parse_rate_bps(&q.max_limit)?.max(1_000);
        lines.push(format!(
            "class replace dev {iface} parent 7100:1 classid 7100:{class_id:x} htb rate {rate}bit ceil {rate}bit prio {}",
            q.priority
        ));
        let leaf = types
            .iter()
            .find(|t| t.name == q.queue_type)
            .map(render_leaf_qdisc)
            .unwrap_or_else(|| "sfq perturb 5".to_string());
        lines.push(format!(
            "qdisc replace dev {iface} parent 7100:{class_id:x} handle {class_id:x}: {leaf}"
        ));
        class_id += 1;
    }

    lines.push(String::new());
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rates_and_renders_htb_cake_tc_batch() {
        assert_eq!(
            parse_up_down_bps("10M/50M").unwrap(),
            (10_000_000, 50_000_000)
        );
        assert_eq!(parse_rate_bps("512k").unwrap(), 512_000);

        let qt = QueueType {
            name: "wan-cake".into(),
            kind: QueueKind::Cake,
            cake_diffserv: "diffserv4".into(),
            cake_flowmode: "triple-isolate".into(),
            cake_rtt: "50ms".into(),
            fq_codel_quantum: None,
            pfifo_limit: None,
        };
        let sq = SimpleQueue {
            name: "lan-client".into(),
            target: "192.168.88.0/24".into(),
            max_limit: "20M/100M".into(),
            limit_at: String::new(),
            priority: 4,
            queue_type: "wan-cake".into(),
            disabled: false,
        };

        let batch = render_tc_batch("ether1", &[sq], &[], &[qt]).unwrap();
        assert!(batch.contains("qdisc replace dev ether1 root handle 7100: htb default 1"));
        assert!(batch.contains("class replace dev ether1 parent 7100:1 classid 7100:a htb rate 100000000bit ceil 100000000bit prio 4"));
        assert!(batch.contains("cake diffserv4 triple-isolate rtt 50ms"));
    }
}
