-- Host/VPS metrics collected from node_exporter by the background worker.
-- Raw cumulative counters are kept so rates survive API restarts; derived
-- percentages/rates are stored alongside them for fast range aggregation.

CREATE TABLE IF NOT EXISTS monitoring_host_samples (
    id BIGSERIAL PRIMARY KEY,
    collected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    cpu_percent DOUBLE PRECISION,
    cores INTEGER,
    load1 DOUBLE PRECISION,
    load5 DOUBLE PRECISION,
    load15 DOUBLE PRECISION,
    memory_total_bytes BIGINT NOT NULL,
    memory_available_bytes BIGINT NOT NULL,
    swap_total_bytes BIGINT NOT NULL DEFAULT 0,
    swap_free_bytes BIGINT NOT NULL DEFAULT 0,
    disk_total_bytes BIGINT NOT NULL DEFAULT 0,
    disk_available_bytes BIGINT NOT NULL DEFAULT 0,
    disk_read_bytes_per_sec DOUBLE PRECISION,
    disk_write_bytes_per_sec DOUBLE PRECISION,
    net_rx_bytes_per_sec DOUBLE PRECISION,
    net_tx_bytes_per_sec DOUBLE PRECISION,
    cpu_idle_seconds_total DOUBLE PRECISION,
    cpu_seconds_total DOUBLE PRECISION,
    disk_read_bytes_total DOUBLE PRECISION,
    disk_written_bytes_total DOUBLE PRECISION,
    net_rx_bytes_total DOUBLE PRECISION,
    net_tx_bytes_total DOUBLE PRECISION,
    boot_time_seconds DOUBLE PRECISION
);

CREATE INDEX IF NOT EXISTS monitoring_host_samples_collected_idx
    ON monitoring_host_samples (collected_at DESC);
