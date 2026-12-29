//! Host/VPS metrics collection from node_exporter (Prometheus text format).
//!
//! The collector runs only when `HOST_METRICS_URL` is configured (production
//! compose points to the internal `node-exporter` service). Samples keep both
//! raw cumulative counters and derived percentages/rates so deltas survive API
//! restarts without exposing any host identifiers or secrets.

use std::collections::HashSet;
use std::time::Duration;

use anyhow::{anyhow, Context};
use chrono::{DateTime, Utc};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};

use crate::state::AppState;

const SAMPLE_COLUMNS: &str = "collected_at, cpu_percent, cores, load1, load5, load15,
    memory_total_bytes, memory_available_bytes, swap_total_bytes, swap_free_bytes,
    disk_total_bytes, disk_available_bytes, disk_read_bytes_per_sec,
    disk_write_bytes_per_sec, net_rx_bytes_per_sec, net_tx_bytes_per_sec,
    cpu_idle_seconds_total, cpu_seconds_total, disk_read_bytes_total,
    disk_written_bytes_total, net_rx_bytes_total, net_tx_bytes_total, boot_time_seconds";

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedMetrics {
    pub cores: i64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub memory_total_bytes: i64,
    pub memory_available_bytes: i64,
    pub swap_total_bytes: i64,
    pub swap_free_bytes: i64,
    pub disk_total_bytes: i64,
    pub disk_available_bytes: i64,
    pub cpu_idle_seconds_total: f64,
    pub cpu_seconds_total: f64,
    pub disk_read_bytes_total: f64,
    pub disk_written_bytes_total: f64,
    pub net_rx_bytes_total: f64,
    pub net_tx_bytes_total: f64,
    pub boot_time_seconds: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StoredSample {
    pub collected_at: DateTime<Utc>,
    pub cpu_percent: Option<f64>,
    pub cores: i64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub memory_total_bytes: i64,
    pub memory_available_bytes: i64,
    pub swap_total_bytes: i64,
    pub swap_free_bytes: i64,
    pub disk_total_bytes: i64,
    pub disk_available_bytes: i64,
    pub disk_read_bytes_per_sec: Option<f64>,
    pub disk_write_bytes_per_sec: Option<f64>,
    pub net_rx_bytes_per_sec: Option<f64>,
    pub net_tx_bytes_per_sec: Option<f64>,
    pub cpu_idle_seconds_total: Option<f64>,
    pub cpu_seconds_total: Option<f64>,
    pub disk_read_bytes_total: Option<f64>,
    pub disk_written_bytes_total: Option<f64>,
    pub net_rx_bytes_total: Option<f64>,
    pub net_tx_bytes_total: Option<f64>,
    pub boot_time_seconds: Option<f64>,
}

struct MetricLine<'a> {
    name: &'a str,
    labels: Vec<(&'a str, &'a str)>,
    value: f64,
}

fn parse_line(line: &str) -> Option<MetricLine<'_>> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (metric_part, value_part) = if let Some(open) = line.find('{') {
        let close = open + 1 + line[open + 1..].find('}')?;
        let rest = line[close + 1..].trim();
        (&line[..=close], rest)
    } else {
        let mut parts = line.splitn(2, char::is_whitespace);
        (parts.next()?, parts.next()?.trim())
    };
    let value = value_part.split_whitespace().next()?.parse::<f64>().ok()?;
    if !value.is_finite() {
        return None;
    }
    if let Some(open) = metric_part.find('{') {
        let name = &metric_part[..open];
        let raw_labels = &metric_part[open + 1..metric_part.len().saturating_sub(1)];
        let mut labels = Vec::new();
        for pair in raw_labels.split(',') {
            let pair = pair.trim();
            if pair.is_empty() {
                continue;
            }
            let (key, value) = pair.split_once('=')?;
            labels.push((key.trim(), value.trim().trim_matches('"')));
        }
        Some(MetricLine {
            name,
            labels,
            value,
        })
    } else {
        Some(MetricLine {
            name: metric_part,
            labels: Vec::new(),
            value,
        })
    }
}

fn label<'a>(labels: &[(&'a str, &'a str)], key: &str) -> Option<&'a str> {
    labels
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, value)| *value)
}

fn choose_root_filesystem(
    sizes: &[(String, String, f64)],
    avail: &[(String, String, f64)],
) -> Option<(i64, i64)> {
    let rank = |mountpoint: &str| {
        if mountpoint == "/" {
            0
        } else if mountpoint == "/host/root" {
            1
        } else {
            2
        }
    };
    let (device, mountpoint, total) = sizes.iter().min_by(|left, right| {
        rank(&left.1).cmp(&rank(&right.1)).then_with(|| {
            right
                .2
                .partial_cmp(&left.2)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    })?;
    let available = avail
        .iter()
        .find(|(candidate_device, candidate_mount, _)| {
            candidate_device == device && candidate_mount == mountpoint
        })
        .or_else(|| {
            avail
                .iter()
                .find(|(candidate_device, _, _)| candidate_device == device)
        })
        .map(|(_, _, value)| *value)
        .unwrap_or(0.0);
    Some((
        total.round().max(0.0) as i64,
        available.round().max(0.0) as i64,
    ))
}

/// Parses the subset of node_exporter metrics used by the admin performance
/// dashboard. Only aggregate host numbers are read; no labels like hostname or
/// IP are retained.
pub fn parse_node_exporter(text: &str) -> anyhow::Result<ParsedMetrics> {
    let mut cpu_total = 0.0_f64;
    let mut cpu_idle = 0.0_f64;
    let mut cpu_ids = HashSet::new();
    let mut load1 = None;
    let mut load5 = None;
    let mut load15 = None;
    let mut memory_total = None;
    let mut memory_available = None;
    let mut swap_total = 0.0_f64;
    let mut swap_free = 0.0_f64;
    let mut filesystem_sizes: Vec<(String, String, f64)> = Vec::new();
    let mut filesystem_avail: Vec<(String, String, f64)> = Vec::new();
    let mut disk_read = 0.0_f64;
    let mut disk_written = 0.0_f64;
    let mut net_rx = 0.0_f64;
    let mut net_tx = 0.0_f64;
    let mut boot_time = None;

    for line in text.lines() {
        let Some(metric) = parse_line(line) else {
            continue;
        };
        match metric.name {
            "node_cpu_seconds_total" => {
                cpu_total += metric.value;
                if let Some(cpu) = label(&metric.labels, "cpu") {
                    cpu_ids.insert(cpu.to_string());
                }
                if label(&metric.labels, "mode") == Some("idle") {
                    cpu_idle += metric.value;
                }
            }
            "node_load1" => load1 = Some(metric.value),
            "node_load5" => load5 = Some(metric.value),
            "node_load15" => load15 = Some(metric.value),
            "node_memory_MemTotal_bytes" => memory_total = Some(metric.value),
            "node_memory_MemAvailable_bytes" => memory_available = Some(metric.value),
            "node_memory_SwapTotal_bytes" => swap_total = metric.value,
            "node_memory_SwapFree_bytes" => swap_free = metric.value,
            "node_filesystem_size_bytes" => {
                if let (Some(device), Some(mountpoint)) = (
                    label(&metric.labels, "device"),
                    label(&metric.labels, "mountpoint"),
                ) {
                    filesystem_sizes.push((
                        device.to_string(),
                        mountpoint.to_string(),
                        metric.value,
                    ));
                }
            }
            "node_filesystem_avail_bytes" => {
                if let (Some(device), Some(mountpoint)) = (
                    label(&metric.labels, "device"),
                    label(&metric.labels, "mountpoint"),
                ) {
                    filesystem_avail.push((
                        device.to_string(),
                        mountpoint.to_string(),
                        metric.value,
                    ));
                }
            }
            "node_disk_read_bytes_total" => disk_read += metric.value,
            "node_disk_written_bytes_total" => disk_written += metric.value,
            "node_network_receive_bytes_total" | "node_network_transmit_bytes_total" => {
                let interface = label(&metric.labels, "device")
                    .or_else(|| label(&metric.labels, "interface"))
                    .unwrap_or("unknown");
                if interface != "lo" {
                    if metric.name == "node_network_receive_bytes_total" {
                        net_rx += metric.value;
                    } else {
                        net_tx += metric.value;
                    }
                }
            }
            "node_boot_time_seconds" => boot_time = Some(metric.value),
            _ => {}
        }
    }

    let memory_total = memory_total.ok_or_else(|| anyhow!("MemTotal ausente no node_exporter"))?;
    let memory_available =
        memory_available.ok_or_else(|| anyhow!("MemAvailable ausente no node_exporter"))?;
    if cpu_total <= 0.0 {
        return Err(anyhow!("métricas de CPU ausentes no node_exporter"));
    }
    let (disk_total, disk_available) = choose_root_filesystem(&filesystem_sizes, &filesystem_avail)
        .ok_or_else(|| anyhow!("métricas de filesystem ausentes no node_exporter"))?;
    let cores = if cpu_ids.is_empty() {
        1
    } else {
        cpu_ids.len() as i64
    };

    Ok(ParsedMetrics {
        cores,
        load1: load1.unwrap_or(0.0),
        load5: load5.unwrap_or(0.0),
        load15: load15.unwrap_or(0.0),
        memory_total_bytes: memory_total.round().max(0.0) as i64,
        memory_available_bytes: memory_available
            .round()
            .clamp(0.0, memory_total.round().max(0.0)) as i64,
        swap_total_bytes: swap_total.round().max(0.0) as i64,
        swap_free_bytes: swap_free.round().max(0.0) as i64,
        disk_total_bytes: disk_total,
        disk_available_bytes: disk_available,
        cpu_idle_seconds_total: cpu_idle,
        cpu_seconds_total: cpu_total,
        disk_read_bytes_total: disk_read,
        disk_written_bytes_total: disk_written,
        net_rx_bytes_total: net_rx,
        net_tx_bytes_total: net_tx,
        boot_time_seconds: boot_time,
    })
}

fn counter_rate(current: f64, previous: f64, elapsed_secs: f64) -> Option<f64> {
    if elapsed_secs > 0.0 && current >= previous {
        Some((current - previous) / elapsed_secs)
    } else {
        None
    }
}

/// Combines a parsed snapshot with the previous stored sample to derive CPU %
/// and per-second rates. Missing/invalid deltas yield `None` instead of fake
/// zeros (e.g. after a counter reset or API restart with no previous sample).
pub fn derive_sample(
    previous: Option<&StoredSample>,
    current: &ParsedMetrics,
    now: DateTime<Utc>,
) -> StoredSample {
    let elapsed_secs = previous
        .map(|sample| {
            now.signed_duration_since(sample.collected_at)
                .num_milliseconds() as f64
                / 1000.0
        })
        .unwrap_or(0.0);
    let mut cpu_percent = None;
    let mut disk_read_rate = None;
    let mut disk_write_rate = None;
    let mut net_rx_rate = None;
    let mut net_tx_rate = None;
    if let Some(previous) = previous {
        if elapsed_secs > 0.0 {
            if let (Some(prev_total), Some(prev_idle)) =
                (previous.cpu_seconds_total, previous.cpu_idle_seconds_total)
            {
                let total_delta = current.cpu_seconds_total - prev_total;
                let idle_delta = current.cpu_idle_seconds_total - prev_idle;
                if total_delta > 0.0 && idle_delta >= 0.0 {
                    cpu_percent = Some(
                        (((total_delta - idle_delta) / total_delta) * 100.0).clamp(0.0, 100.0),
                    );
                }
            }
            if let Some(prev) = previous.disk_read_bytes_total {
                disk_read_rate = counter_rate(current.disk_read_bytes_total, prev, elapsed_secs);
            }
            if let Some(prev) = previous.disk_written_bytes_total {
                disk_write_rate =
                    counter_rate(current.disk_written_bytes_total, prev, elapsed_secs);
            }
            if let Some(prev) = previous.net_rx_bytes_total {
                net_rx_rate = counter_rate(current.net_rx_bytes_total, prev, elapsed_secs);
            }
            if let Some(prev) = previous.net_tx_bytes_total {
                net_tx_rate = counter_rate(current.net_tx_bytes_total, prev, elapsed_secs);
            }
        }
    }

    StoredSample {
        collected_at: now,
        cpu_percent,
        cores: current.cores,
        load1: current.load1,
        load5: current.load5,
        load15: current.load15,
        memory_total_bytes: current.memory_total_bytes,
        memory_available_bytes: current.memory_available_bytes,
        swap_total_bytes: current.swap_total_bytes,
        swap_free_bytes: current.swap_free_bytes,
        disk_total_bytes: current.disk_total_bytes,
        disk_available_bytes: current.disk_available_bytes,
        disk_read_bytes_per_sec: disk_read_rate,
        disk_write_bytes_per_sec: disk_write_rate,
        net_rx_bytes_per_sec: net_rx_rate,
        net_tx_bytes_per_sec: net_tx_rate,
        cpu_idle_seconds_total: Some(current.cpu_idle_seconds_total),
        cpu_seconds_total: Some(current.cpu_seconds_total),
        disk_read_bytes_total: Some(current.disk_read_bytes_total),
        disk_written_bytes_total: Some(current.disk_written_bytes_total),
        net_rx_bytes_total: Some(current.net_rx_bytes_total),
        net_tx_bytes_total: Some(current.net_tx_bytes_total),
        boot_time_seconds: current.boot_time_seconds,
    }
}

fn sample_from_row(row: &PgRow) -> Result<StoredSample, sqlx::Error> {
    Ok(StoredSample {
        collected_at: row.try_get("collected_at")?,
        cpu_percent: row.try_get("cpu_percent")?,
        cores: row.try_get::<Option<i32>, _>("cores")?.unwrap_or(0) as i64,
        load1: row.try_get::<Option<f64>, _>("load1")?.unwrap_or(0.0),
        load5: row.try_get::<Option<f64>, _>("load5")?.unwrap_or(0.0),
        load15: row.try_get::<Option<f64>, _>("load15")?.unwrap_or(0.0),
        memory_total_bytes: row.try_get("memory_total_bytes")?,
        memory_available_bytes: row.try_get("memory_available_bytes")?,
        swap_total_bytes: row.try_get("swap_total_bytes")?,
        swap_free_bytes: row.try_get("swap_free_bytes")?,
        disk_total_bytes: row.try_get("disk_total_bytes")?,
        disk_available_bytes: row.try_get("disk_available_bytes")?,
        disk_read_bytes_per_sec: row.try_get("disk_read_bytes_per_sec")?,
        disk_write_bytes_per_sec: row.try_get("disk_write_bytes_per_sec")?,
        net_rx_bytes_per_sec: row.try_get("net_rx_bytes_per_sec")?,
        net_tx_bytes_per_sec: row.try_get("net_tx_bytes_per_sec")?,
        cpu_idle_seconds_total: row.try_get("cpu_idle_seconds_total")?,
        cpu_seconds_total: row.try_get("cpu_seconds_total")?,
        disk_read_bytes_total: row.try_get("disk_read_bytes_total")?,
        disk_written_bytes_total: row.try_get("disk_written_bytes_total")?,
        net_rx_bytes_total: row.try_get("net_rx_bytes_total")?,
        net_tx_bytes_total: row.try_get("net_tx_bytes_total")?,
        boot_time_seconds: row.try_get("boot_time_seconds")?,
    })
}

pub async fn load_latest_sample(pool: &PgPool) -> anyhow::Result<Option<StoredSample>> {
    let sql = format!(
        "SELECT {SAMPLE_COLUMNS} FROM monitoring_host_samples
          ORDER BY collected_at DESC LIMIT 1"
    );
    let row = sqlx::query(&sql)
        .fetch_optional(pool)
        .await
        .context("consultando última amostra do host")?;
    row.as_ref()
        .map(sample_from_row)
        .transpose()
        .context("lendo amostra do host")
}

async fn insert_sample(pool: &PgPool, sample: &StoredSample) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO monitoring_host_samples
            (collected_at, cpu_percent, cores, load1, load5, load15,
             memory_total_bytes, memory_available_bytes, swap_total_bytes, swap_free_bytes,
             disk_total_bytes, disk_available_bytes, disk_read_bytes_per_sec,
             disk_write_bytes_per_sec, net_rx_bytes_per_sec, net_tx_bytes_per_sec,
             cpu_idle_seconds_total, cpu_seconds_total, disk_read_bytes_total,
             disk_written_bytes_total, net_rx_bytes_total, net_tx_bytes_total,
             boot_time_seconds)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                 $17, $18, $19, $20, $21, $22, $23)",
    )
    .bind(sample.collected_at)
    .bind(sample.cpu_percent)
    .bind(i32::try_from(sample.cores).unwrap_or(i32::MAX))
    .bind(sample.load1)
    .bind(sample.load5)
    .bind(sample.load15)
    .bind(sample.memory_total_bytes)
    .bind(sample.memory_available_bytes)
    .bind(sample.swap_total_bytes)
    .bind(sample.swap_free_bytes)
    .bind(sample.disk_total_bytes)
    .bind(sample.disk_available_bytes)
    .bind(sample.disk_read_bytes_per_sec)
    .bind(sample.disk_write_bytes_per_sec)
    .bind(sample.net_rx_bytes_per_sec)
    .bind(sample.net_tx_bytes_per_sec)
    .bind(sample.cpu_idle_seconds_total)
    .bind(sample.cpu_seconds_total)
    .bind(sample.disk_read_bytes_total)
    .bind(sample.disk_written_bytes_total)
    .bind(sample.net_rx_bytes_total)
    .bind(sample.net_tx_bytes_total)
    .bind(sample.boot_time_seconds)
    .execute(pool)
    .await
    .context("gravando amostra do host")?;
    Ok(())
}

/// Scrapes node_exporter once and stores a derived sample. Returns `Ok(false)`
/// when `HOST_METRICS_URL` is not configured.
pub async fn collect_once(state: &AppState) -> anyhow::Result<bool> {
    let Some(url) = state.config.host_metrics_url.as_deref() else {
        return Ok(false);
    };
    let response = state
        .http
        .get(url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .context("scraping node_exporter")?;
    if !response.status().is_success() {
        return Err(anyhow!(
            "node_exporter respondeu {}",
            response.status().as_u16()
        ));
    }
    let text = response
        .text()
        .await
        .context("lendo resposta do node_exporter")?;
    let parsed = parse_node_exporter(&text)?;
    let previous = load_latest_sample(&state.pool).await?;
    let sample = derive_sample(previous.as_ref(), &parsed, Utc::now());
    insert_sample(&state.pool, &sample).await?;
    Ok(true)
}

/// Background loop started by the server when `HOST_METRICS_URL` is set.
pub fn spawn_host_metrics_loop(state: AppState) -> tokio::task::JoinHandle<()> {
    if state.config.host_metrics_url.is_none() {
        tracing::info!("coleta de métricas do host/VPS desativada (HOST_METRICS_URL vazio)");
        return tokio::spawn(async {});
    }
    tokio::spawn(async move {
        let secs = state.config.host_metrics_interval_secs.clamp(10, 3600) as u64;
        let mut interval = tokio::time::interval(Duration::from_secs(secs));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            if collect_once(&state).await.is_err() {
                tracing::warn!("falha ao coletar métricas do host/VPS");
            }
        }
    })
}

pub async fn cleanup(pool: &PgPool, retention_days: i64) -> anyhow::Result<u64> {
    let days = retention_days.clamp(1, 365);
    let result = sqlx::query(
        "DELETE FROM monitoring_host_samples
          WHERE collected_at < now() - ($1::bigint * interval '1 day')",
    )
    .bind(days)
    .execute(pool)
    .await
    .context("limpando amostras antigas do host")?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(
        cpu_total: f64,
        cpu_idle: f64,
        disk_read: f64,
        disk_written: f64,
        net_rx: f64,
        net_tx: f64,
    ) -> String {
        let idle_per_cpu = cpu_idle / 2.0;
        let busy_per_cpu = (cpu_total - cpu_idle) / 2.0;
        format!(
            "# HELP node_cpu_seconds_total CPU seconds\n\
             node_cpu_seconds_total{{cpu=\"0\",mode=\"idle\"}} {idle_per_cpu}\n\
             node_cpu_seconds_total{{cpu=\"0\",mode=\"user\"}} {busy_per_cpu}\n\
             node_cpu_seconds_total{{cpu=\"1\",mode=\"idle\"}} {idle_per_cpu}\n\
             node_cpu_seconds_total{{cpu=\"1\",mode=\"user\"}} {busy_per_cpu}\n\
             node_load1 0.5\n\
             node_load5 0.4\n\
             node_load15 0.3\n\
             node_memory_MemTotal_bytes 8589934592\n\
             node_memory_MemAvailable_bytes 6442450944\n\
             node_memory_SwapTotal_bytes 1073741824\n\
             node_memory_SwapFree_bytes 1073741824\n\
             node_filesystem_size_bytes{{device=\"/dev/vda1\",fstype=\"ext4\",mountpoint=\"/\"}} 107374182400\n\
             node_filesystem_avail_bytes{{device=\"/dev/vda1\",fstype=\"ext4\",mountpoint=\"/\"}} 64424509440\n\
             node_filesystem_size_bytes{{device=\"tmpfs\",fstype=\"tmpfs\",mountpoint=\"/run\"}} 1048576\n\
             node_filesystem_avail_bytes{{device=\"tmpfs\",fstype=\"tmpfs\",mountpoint=\"/run\"}} 1048576\n\
             node_disk_read_bytes_total{{device=\"vda\"}} {disk_read}\n\
             node_disk_written_bytes_total{{device=\"vda\"}} {disk_written}\n\
             node_network_receive_bytes_total{{device=\"lo\"}} 999999\n\
             node_network_receive_bytes_total{{device=\"eth0\"}} {net_rx}\n\
             node_network_transmit_bytes_total{{device=\"lo\"}} 999999\n\
             node_network_transmit_bytes_total{{device=\"eth0\"}} {net_tx}\n\
             node_boot_time_seconds 1700000000\n"
        )
    }

    #[test]
    fn parses_aggregate_host_metrics_and_ignores_loopback() {
        let parsed = parse_node_exporter(&fixture(300.0, 200.0, 1000.0, 2000.0, 5000.0, 6000.0))
            .expect("parse");
        assert_eq!(parsed.cores, 2);
        assert!((parsed.load1 - 0.5).abs() < 1e-9);
        assert_eq!(parsed.memory_total_bytes, 8_589_934_592);
        assert_eq!(parsed.memory_available_bytes, 6_442_450_944);
        assert_eq!(parsed.disk_total_bytes, 107_374_182_400);
        assert_eq!(parsed.disk_available_bytes, 64_424_509_440);
        assert!((parsed.cpu_seconds_total - 300.0).abs() < 1e-9);
        assert!((parsed.cpu_idle_seconds_total - 200.0).abs() < 1e-9);
        assert!((parsed.net_rx_bytes_total - 5000.0).abs() < 1e-9);
        assert!((parsed.net_tx_bytes_total - 6000.0).abs() < 1e-9);
        assert_eq!(parsed.boot_time_seconds, Some(1_700_000_000.0));
    }

    #[test]
    fn derives_cpu_and_rates_from_consecutive_samples() {
        let t0 = Utc::now() - chrono::Duration::seconds(100);
        let first_parsed =
            parse_node_exporter(&fixture(200.0, 150.0, 1000.0, 2000.0, 5000.0, 6000.0)).unwrap();
        let first = derive_sample(None, &first_parsed, t0);
        assert!(first.cpu_percent.is_none());
        assert!(first.disk_read_bytes_per_sec.is_none());
        assert!(first.net_rx_bytes_per_sec.is_none());

        let second_parsed =
            parse_node_exporter(&fixture(400.0, 200.0, 3000.0, 5000.0, 11000.0, 16000.0)).unwrap();
        let second = derive_sample(
            Some(&first),
            &second_parsed,
            t0 + chrono::Duration::seconds(100),
        );
        let cpu = second.cpu_percent.expect("cpu percent");
        assert!((cpu - 75.0).abs() < 1e-6, "cpu={cpu}");
        assert!((second.disk_read_bytes_per_sec.unwrap() - 20.0).abs() < 1e-6);
        assert!((second.disk_write_bytes_per_sec.unwrap() - 30.0).abs() < 1e-6);
        assert!((second.net_rx_bytes_per_sec.unwrap() - 60.0).abs() < 1e-6);
        assert!((second.net_tx_bytes_per_sec.unwrap() - 100.0).abs() < 1e-6);
    }

    #[test]
    fn rejects_missing_filesystem_metrics() {
        let text = "node_cpu_seconds_total{cpu=\"0\",mode=\"idle\"} 10\n\
                    node_memory_MemTotal_bytes 100\n\
                    node_memory_MemAvailable_bytes 50\n";
        assert!(parse_node_exporter(text).is_err());
    }
}
