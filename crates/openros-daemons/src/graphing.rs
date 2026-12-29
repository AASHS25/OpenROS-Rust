//! Live MRTG-style Graphing time-series collector for OpenROS-Rust (`/tool graphing`).
//!
//! - Samples `/proc/net/dev` (interface Rx/Tx bps), `/proc/stat` (CPU %),
//!   `/proc/meminfo` (Memory KiB), and `df -k /rw` (HDD KiB) every 5 seconds.
//! - Maintains ring buffers (up to 384 points) for Daily, Weekly, Monthly, and Yearly curves.
//! - Atomically publishes `/run/openros-graphing.json` for WinBox 4 (`[25, 4]`, `[25, 6]`)
//!   and the built-in MRTG Web UI (`/graphs/`, `/graph`, `/mrtg`).
//! - Persists to `/rw/etc/openros/graphing-db.json` every 60 seconds when `/rw` is mounted.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const GRAPHING_STATE_PATH: &str = "/run/openros-graphing.json";
pub const GRAPHING_PERSIST_PATH: &str = "/rw/etc/openros/graphing-db.json";
pub const MAX_POINTS: usize = 384;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DualSeries {
    pub rx: Vec<u32>,
    pub tx: Vec<u32>,
}

impl DualSeries {
    pub fn push(&mut self, rx: u32, tx: u32) {
        self.rx.push(rx);
        self.tx.push(tx);
        if self.rx.len() > MAX_POINTS {
            let excess = self.rx.len() - MAX_POINTS;
            self.rx.drain(0..excess);
        }
        if self.tx.len() > MAX_POINTS {
            let excess = self.tx.len() - MAX_POINTS;
            self.tx.drain(0..excess);
        }
    }

    /// Encode as WinBox 4 fixed-length planar 2-curve array:
    /// exactly `MAX_POINTS` (384) Rx samples left-padded with 0, followed by
    /// exactly `MAX_POINTS` (384) Tx samples left-padded with 0 (total = 768 u32s).
    /// Prevents WinBox 4 out-of-bounds reads when fewer than 384 samples exist.
    pub fn to_winbox_planar(&self) -> Vec<u32> {
        let n = self.rx.len().min(self.tx.len()).min(MAX_POINTS);
        let pad = MAX_POINTS - n;
        let mut out = Vec::with_capacity(MAX_POINTS * 2);
        out.extend(std::iter::repeat_n(0u32, pad));
        out.extend_from_slice(&self.rx[self.rx.len() - n..]);
        out.extend(std::iter::repeat_n(0u32, pad));
        out.extend_from_slice(&self.tx[self.tx.len() - n..]);
        out
    }

    /// Average of the last `window` samples (for accurate Weekly/Monthly/Yearly rollups).
    pub fn tail_avg(&self, window: usize) -> (u32, u32) {
        let n = self.rx.len().min(self.tx.len());
        if n == 0 {
            return (0, 0);
        }
        let take = n.min(window.max(1));
        let rx_sum: u64 = self.rx[n - take..n].iter().map(|&v| v as u64).sum();
        let tx_sum: u64 = self.tx[n - take..n].iter().map(|&v| v as u64).sum();
        ((rx_sum / take as u64) as u32, (tx_sum / take as u64) as u32)
    }
}

/// Pad a single-curve series to exactly `MAX_POINTS` (384) u32s (left-padded with 0).
pub fn pad_single_winbox(vals: &[u32]) -> Vec<u32> {
    let n = vals.len().min(MAX_POINTS);
    let mut out = Vec::with_capacity(MAX_POINTS);
    out.extend(std::iter::repeat_n(0u32, MAX_POINTS - n));
    out.extend_from_slice(&vals[vals.len() - n..]);
    out
}

fn tail_avg_single(vals: &[u32], window: usize) -> u32 {
    if vals.is_empty() {
        return 0;
    }
    let take = vals.len().min(window.max(1));
    let sum: u64 = vals[vals.len() - take..].iter().map(|&v| v as u64).sum();
    (sum / take as u64) as u32
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DualTimeframes {
    pub daily: DualSeries,
    pub weekly: DualSeries,
    pub monthly: DualSeries,
    pub yearly: DualSeries,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SingleTimeframes {
    pub total: u32,
    pub daily: Vec<u32>,
    pub weekly: Vec<u32>,
    pub monthly: Vec<u32>,
    pub yearly: Vec<u32>,
}

impl SingleTimeframes {
    pub fn push_daily(&mut self, val: u32) {
        push_capped(&mut self.daily, val);
    }
}

fn push_capped(v: &mut Vec<u32>, val: u32) {
    v.push(val);
    if v.len() > MAX_POINTS {
        let excess = v.len() - MAX_POINTS;
        v.drain(0..excess);
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GraphingStore {
    pub updated_at: u64,
    pub interfaces: BTreeMap<String, DualTimeframes>,
    pub cpu: SingleTimeframes,
    pub memory: SingleTimeframes,
    pub hdd: SingleTimeframes,
}

impl GraphingStore {
    pub fn load_live() -> Self {
        for p in [GRAPHING_STATE_PATH, GRAPHING_PERSIST_PATH] {
            if let Ok(raw) = fs::read_to_string(p)
                && let Ok(store) = serde_json::from_str::<Self>(&raw)
            {
                return store;
            }
        }
        Self::default()
    }

    pub fn save_atomic(&self, path: &str) {
        if let Some(parent) = Path::new(path).parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string(self) {
            let tmp = format!("{path}.tmp");
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::rename(&tmp, path);
            }
        }
    }
}

fn read_proc_net_dev() -> BTreeMap<String, (u64, u64)> {
    let mut out = BTreeMap::new();
    let Ok(raw) = fs::read_to_string("/proc/net/dev") else {
        return out;
    };
    for line in raw.lines().skip(2) {
        let Some((name_part, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name_part.trim();
        if name.is_empty() || name == "lo" {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() >= 9
            && let (Ok(rx), Ok(tx)) = (cols[0].parse::<u64>(), cols[8].parse::<u64>())
        {
            out.insert(name.to_string(), (rx, tx));
        }
    }
    out
}

fn read_cpu_totals() -> Option<(u64, u64)> {
    let raw = fs::read_to_string("/proc/stat").ok()?;
    let line = raw.lines().next()?;
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if nums.len() < 4 {
        return None;
    }
    let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
    let total: u64 = nums.iter().sum();
    Some((idle, total))
}

fn read_mem_kib() -> (u32, u32) {
    let Ok(raw) = fs::read_to_string("/proc/meminfo") else {
        return (0, 0);
    };
    let mut total = 0u64;
    let mut avail = 0u64;
    let mut free = 0u64;
    for line in raw.lines() {
        let mut it = line.split_whitespace();
        let Some(k) = it.next() else { continue };
        let Some(v) = it.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        match k {
            "MemTotal:" => total = v,
            "MemAvailable:" => avail = v,
            "MemFree:" => free = v,
            _ => {}
        }
    }
    let eff_free = if avail > 0 { avail } else { free };
    let used = total.saturating_sub(eff_free);
    (
        total.min(u32::MAX as u64) as u32,
        used.min(u32::MAX as u64) as u32,
    )
}

fn read_hdd_kib() -> (u32, u32) {
    let out = std::process::Command::new("df")
        .args(["-k", "/rw"])
        .output()
        .or_else(|_| std::process::Command::new("df").args(["-k", "/"]).output());
    if let Ok(out) = out {
        let s = String::from_utf8_lossy(&out.stdout);
        if let Some(line) = s.lines().nth(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if let (Some(Ok(tot)), Some(Ok(used))) = (
                cols.get(1).map(|x| x.parse::<u32>()),
                cols.get(2).map(|x| x.parse::<u32>()),
            ) {
                return (tot, used);
            }
        }
    }
    (0, 0)
}

/// Run the background MRTG/Graphing collector loop inside `openrosd`.
pub async fn run_graphing_loop() {
    let mut store = GraphingStore::load_live();
    let mut prev_net = read_proc_net_dev();
    let mut prev_cpu = read_cpu_totals();
    let mut tick_count = 0u64;
    let interval_secs = 5u64;
    let mut tick = tokio::time::interval(Duration::from_secs(interval_secs));

    loop {
        tick.tick().await;
        tick_count = tick_count.wrapping_add(1);

        let now_net = read_proc_net_dev();
        for (name, &(rx_b, tx_b)) in &now_net {
            let (rx_bps, tx_bps) = if let Some(&(prx, ptx)) = prev_net.get(name) {
                let drx = rx_b.saturating_sub(prx);
                let dtx = tx_b.saturating_sub(ptx);
                (
                    ((drx * 8) / interval_secs).min(u32::MAX as u64) as u32,
                    ((dtx * 8) / interval_secs).min(u32::MAX as u64) as u32,
                )
            } else {
                (0, 0)
            };
            let entry = store.interfaces.entry(name.clone()).or_default();
            entry.daily.push(rx_bps, tx_bps);
            if entry.weekly.rx.is_empty() || tick_count.is_multiple_of(6) {
                let (arx, atx) = entry.daily.tail_avg(6);
                entry.weekly.push(arx, atx);
            }
            if entry.monthly.rx.is_empty() || tick_count.is_multiple_of(24) {
                let (arx, atx) = entry.daily.tail_avg(24);
                entry.monthly.push(arx, atx);
            }
            if entry.yearly.rx.is_empty() || tick_count.is_multiple_of(120) {
                let (arx, atx) = entry.daily.tail_avg(120);
                entry.yearly.push(arx, atx);
            }
        }
        prev_net = now_net;

        // CPU %
        let now_cpu = read_cpu_totals();
        let cpu_pct = match (prev_cpu, now_cpu) {
            (Some((pi, pt)), Some((ni, nt))) if nt > pt => {
                let dt = nt - pt;
                let di = ni.saturating_sub(pi);
                (((dt.saturating_sub(di)) * 100) / dt).min(100) as u32
            }
            _ => 0,
        };
        prev_cpu = now_cpu;
        store.cpu.total = 100;
        store.cpu.push_daily(cpu_pct);
        if store.cpu.weekly.is_empty() || tick_count.is_multiple_of(6) {
            let avg = tail_avg_single(&store.cpu.daily, 6);
            push_capped(&mut store.cpu.weekly, avg);
        }
        if store.cpu.monthly.is_empty() || tick_count.is_multiple_of(24) {
            let avg = tail_avg_single(&store.cpu.daily, 24);
            push_capped(&mut store.cpu.monthly, avg);
        }
        if store.cpu.yearly.is_empty() || tick_count.is_multiple_of(120) {
            let avg = tail_avg_single(&store.cpu.daily, 120);
            push_capped(&mut store.cpu.yearly, avg);
        }

        // Memory KiB
        let (mem_tot, mem_used) = read_mem_kib();
        store.memory.total = mem_tot;
        store.memory.push_daily(mem_used);
        if store.memory.weekly.is_empty() || tick_count.is_multiple_of(6) {
            let avg = tail_avg_single(&store.memory.daily, 6);
            push_capped(&mut store.memory.weekly, avg);
        }
        if store.memory.monthly.is_empty() || tick_count.is_multiple_of(24) {
            let avg = tail_avg_single(&store.memory.daily, 24);
            push_capped(&mut store.memory.monthly, avg);
        }
        if store.memory.yearly.is_empty() || tick_count.is_multiple_of(120) {
            let avg = tail_avg_single(&store.memory.daily, 120);
            push_capped(&mut store.memory.yearly, avg);
        }

        // HDD KiB
        let (hdd_tot, hdd_used) = read_hdd_kib();
        store.hdd.total = hdd_tot;
        store.hdd.push_daily(hdd_used);
        if store.hdd.weekly.is_empty() || tick_count.is_multiple_of(6) {
            let avg = tail_avg_single(&store.hdd.daily, 6);
            push_capped(&mut store.hdd.weekly, avg);
        }
        if store.hdd.monthly.is_empty() || tick_count.is_multiple_of(24) {
            let avg = tail_avg_single(&store.hdd.daily, 24);
            push_capped(&mut store.hdd.monthly, avg);
        }
        if store.hdd.yearly.is_empty() || tick_count.is_multiple_of(120) {
            let avg = tail_avg_single(&store.hdd.daily, 120);
            push_capped(&mut store.hdd.yearly, avg);
        }

        store.updated_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        store.save_atomic(GRAPHING_STATE_PATH);
        if tick_count.is_multiple_of(12) && Path::new("/rw/etc/openros").is_dir() {
            store.save_atomic(GRAPHING_PERSIST_PATH);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_series_encodes_planar_not_interleaved() {
        let mut s = DualSeries::default();
        s.push(100, 500);
        s.push(200, 600);
        s.push(300, 700);
        let p = s.to_winbox_planar();
        assert_eq!(p.len(), MAX_POINTS * 2);
        assert_eq!(&p[MAX_POINTS - 3..MAX_POINTS], &[100, 200, 300]);
        assert_eq!(&p[MAX_POINTS * 2 - 3..], &[500, 600, 700]);
        assert_eq!(s.tail_avg(3), (200, 600));
    }
}
