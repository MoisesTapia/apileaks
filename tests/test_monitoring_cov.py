"""Coverage-focused unit tests for core.monitoring.

These exercise the in-memory monitoring logic: metric recording, performance
snapshot aggregation (averages/percentiles), anomaly detection branches,
alert lifecycle, and the MonitoringSystem coordinator (including its
background loop, driven deterministically by patching time/sleep).
"""

import threading
from datetime import datetime, timedelta
from unittest.mock import MagicMock

import pytest

import core.monitoring as monitoring
from core.monitoring import (
    Alert,
    AlertLevel,
    AnomalyDetector,
    AnomalyThresholds,
    LogRotationHandler,
    Metric,
    MetricType,
    MonitoringSystem,
    PerformanceMonitor,
    PerformanceSnapshot,
)


# --------------------------------------------------------------------------- #
# Enums and dataclasses
# --------------------------------------------------------------------------- #
def test_alert_level_and_metric_type_values():
    assert AlertLevel.INFO == "INFO"
    assert AlertLevel.CRITICAL.value == "CRITICAL"
    assert MetricType.COUNTER == "counter"
    assert MetricType.TIMER.value == "timer"


def test_alert_dataclass_defaults():
    now = datetime.now()
    alert = Alert(
        id="a1",
        timestamp=now,
        level=AlertLevel.WARNING,
        category="perf",
        message="msg",
    )
    assert alert.details == {}
    assert alert.resolved is False
    assert alert.resolved_at is None


def test_metric_dataclass_defaults():
    m = Metric(name="m", type=MetricType.GAUGE, value=1.5, timestamp=datetime.now())
    assert m.labels == {}
    assert m.unit is None


def test_anomaly_thresholds_defaults():
    t = AnomalyThresholds()
    assert t.max_response_time == 30.0
    assert t.min_success_rate == 0.8
    assert t.max_error_rate == 0.2
    assert t.max_memory_usage_mb == 512.0
    assert t.max_consecutive_timeouts == 5
    assert t.max_consecutive_rate_limits == 3


# --------------------------------------------------------------------------- #
# LogRotationHandler
# --------------------------------------------------------------------------- #
def test_log_rotation_handler_setup(tmp_path):
    handler = LogRotationHandler(log_dir=str(tmp_path / "logs"), max_size_mb=1, max_files=3)
    assert handler.log_dir.exists()
    assert handler.max_size_bytes == 1 * 1024 * 1024
    assert handler.max_files == 3


def test_cleanup_old_logs_removes_excess(tmp_path):
    log_dir = tmp_path / "logs"
    handler = LogRotationHandler(log_dir=str(log_dir), max_size_mb=1, max_files=2)

    # Create more log files than max_files, with distinct mtimes.
    import os
    import time as _time

    created = []
    for i in range(5):
        f = log_dir / f"extra_{i}.log"
        f.write_text("x")
        # Stagger modification times so sort order is deterministic.
        os.utime(f, (_time.time() + i, _time.time() + i))
        created.append(f)

    handler.cleanup_old_logs()

    remaining = list(log_dir.glob("*.log*"))
    # Only max_files most-recent files should remain among the extras.
    assert len([f for f in remaining if f.name.startswith("extra_")]) == 2


def test_cleanup_old_logs_handles_exception(tmp_path):
    handler = LogRotationHandler(log_dir=str(tmp_path / "logs"), max_size_mb=1, max_files=2)
    bad = MagicMock()
    bad.glob.side_effect = OSError("boom")
    handler.log_dir = bad
    # Should swallow the exception without raising.
    handler.cleanup_old_logs()


# --------------------------------------------------------------------------- #
# PerformanceMonitor
# --------------------------------------------------------------------------- #
def test_performance_monitor_empty_snapshot():
    pm = PerformanceMonitor(window_size=10)
    snap = pm.get_performance_snapshot()
    assert isinstance(snap, PerformanceSnapshot)
    assert snap.response_time_avg == 0.0
    assert snap.response_time_p95 == 0.0
    assert snap.success_rate == 1.0
    assert snap.error_rate == 0.0
    assert snap.requests_per_second == 0.0
    assert snap.memory_usage_mb == 0.0


def test_record_request_counters():
    pm = PerformanceMonitor(window_size=100)
    pm.record_request(0.5, True, memory_mb=10.0)
    pm.record_request(0.2, False)  # memory_mb defaults to 0 -> not recorded
    assert pm.total_requests == 2
    assert pm.total_errors == 1
    assert list(pm.memory_usage) == [10.0]


def test_snapshot_aggregation_and_percentiles():
    pm = PerformanceMonitor(window_size=1000)
    # 100 requests with response times 0..99, 90 success / 10 error.
    for i in range(100):
        pm.record_request(float(i), success=(i >= 10), memory_mb=float(i + 1))
    snap = pm.get_performance_snapshot()
    assert snap.response_time_avg == pytest.approx(sum(range(100)) / 100)
    # p95 index = int(100*0.95)=95 -> value 95; p99 index = 99 -> value 99
    assert snap.response_time_p95 == 95
    assert snap.response_time_p99 == 99
    assert snap.success_rate == pytest.approx(0.9)
    assert snap.error_rate == pytest.approx(0.1)
    # All timestamps are recent -> all 100 count toward last minute.
    assert snap.requests_per_second == pytest.approx(100 / 60.0)
    # Latest memory value.
    assert snap.memory_usage_mb == 100.0


def test_snapshot_excludes_old_requests_from_rps(monkeypatch):
    pm = PerformanceMonitor(window_size=10)
    pm.record_request(1.0, True)
    # Force the recorded timestamp to be old (>60s ago).
    old = datetime.now() - timedelta(seconds=120)
    pm.request_timestamps[-1] = old
    snap = pm.get_performance_snapshot()
    assert snap.requests_per_second == 0.0


def test_connection_and_rate_limit_counters():
    pm = PerformanceMonitor()
    pm.increment_active_connections()
    pm.increment_active_connections()
    assert pm.active_connections == 2
    pm.decrement_active_connections()
    assert pm.active_connections == 1
    # Never goes below zero.
    pm.decrement_active_connections()
    pm.decrement_active_connections()
    assert pm.active_connections == 0
    pm.increment_rate_limited()
    assert pm.rate_limited_requests == 1


# --------------------------------------------------------------------------- #
# AnomalyDetector
# --------------------------------------------------------------------------- #
def _snapshot(**kwargs):
    base = {
        "timestamp": datetime.now(),
        "response_time_avg": 0.0,
        "response_time_p95": 0.0,
        "response_time_p99": 0.0,
        "success_rate": 1.0,
        "requests_per_second": 0.0,
        "error_rate": 0.0,
        "memory_usage_mb": 0.0,
        "active_connections": 0,
        "rate_limited_requests": 0,
    }
    base.update(kwargs)
    return PerformanceSnapshot(**base)


def test_no_anomalies_for_healthy_snapshot():
    det = AnomalyDetector()
    alerts = det.check_anomalies(_snapshot())
    assert alerts == []
    assert det.get_active_alerts() == []


def test_high_response_time_alert():
    det = AnomalyDetector()
    alerts = det.check_anomalies(_snapshot(response_time_avg=60.0))
    assert len(alerts) == 1
    assert alerts[0].category == "performance"
    assert alerts[0].level == AlertLevel.WARNING


def test_low_success_rate_and_high_error_rate_alerts():
    det = AnomalyDetector()
    alerts = det.check_anomalies(_snapshot(success_rate=0.5, error_rate=0.5))
    categories = {a.category for a in alerts}
    assert categories == {"reliability"}
    assert len(alerts) == 2  # low success rate + high error rate


def test_high_memory_alert():
    det = AnomalyDetector()
    alerts = det.check_anomalies(_snapshot(memory_usage_mb=1024.0))
    assert len(alerts) == 1
    assert alerts[0].category == "resource"


def test_consecutive_rate_limit_alert_and_reset():
    det = AnomalyDetector()
    # rate_limited_requests is CUMULATIVE; a positive per-interval DELTA means
    # new rate limiting this interval. threshold = 3: three increasing snapshots
    # trip it on the third.
    assert det.check_anomalies(_snapshot(rate_limited_requests=1)) == []
    assert det.check_anomalies(_snapshot(rate_limited_requests=2)) == []
    alerts = det.check_anomalies(_snapshot(rate_limited_requests=3))
    assert len(alerts) == 1
    assert alerts[0].category == "rate_limiting"
    # An interval with NO new rate limiting (cumulative total unchanged) resets
    # the consecutive counter — the running total staying > 0 must not keep
    # firing the alert forever.
    det.check_anomalies(_snapshot(rate_limited_requests=3))
    assert det.consecutive_rate_limits == 0


def test_alert_callbacks_invoked_and_errors_swallowed():
    det = AnomalyDetector()
    received = []
    det.add_alert_callback(lambda a: received.append(a))
    det.add_alert_callback(lambda a: (_ for _ in ()).throw(RuntimeError("cb boom")))
    alerts = det.check_anomalies(_snapshot(memory_usage_mb=9999.0))
    assert len(alerts) == 1
    assert received and received[0].category == "resource"


def test_record_timeout_triggers_after_threshold():
    det = AnomalyDetector(AnomalyThresholds(max_consecutive_timeouts=3))
    received = []
    det.add_alert_callback(lambda a: received.append(a))
    det.add_alert_callback(lambda a: (_ for _ in ()).throw(RuntimeError("boom")))
    det.record_timeout()
    det.record_timeout()
    assert len(det.alerts) == 0
    det.record_timeout()  # hits threshold
    assert len(det.alerts) == 1
    assert det.alerts[0].category == "connectivity"
    assert received  # callback fired despite other callback raising


def test_record_success_resets_timeouts():
    det = AnomalyDetector()
    det.consecutive_timeouts = 4
    det.record_success()
    assert det.consecutive_timeouts == 0


def test_get_active_alerts_and_resolve():
    det = AnomalyDetector()
    det.check_anomalies(_snapshot(memory_usage_mb=9999.0))
    active = det.get_active_alerts()
    assert len(active) == 1
    alert_id = active[0].id
    det.resolve_alert(alert_id)
    assert det.get_active_alerts() == []
    resolved = det.alerts[0]
    assert resolved.resolved is True
    assert resolved.resolved_at is not None
    # Resolving an unknown id is a no-op.
    det.resolve_alert("does-not-exist")


# --------------------------------------------------------------------------- #
# MonitoringSystem
# --------------------------------------------------------------------------- #
@pytest.fixture
def mon_system(tmp_path):
    return MonitoringSystem(
        log_dir=str(tmp_path / "logs"),
        max_log_size_mb=1,
        max_log_files=2,
        metrics_window_size=50,
    )


def test_monitoring_system_record_request_success_resets_timeouts(mon_system):
    mon_system.anomaly_detector.consecutive_timeouts = 3
    mon_system.record_request(0.1, success=True, memory_mb=5.0)
    assert mon_system.anomaly_detector.consecutive_timeouts == 0
    assert mon_system.performance_monitor.total_requests == 1


def test_monitoring_system_record_request_failure_keeps_timeouts(mon_system):
    mon_system.anomaly_detector.consecutive_timeouts = 2
    mon_system.record_request(0.1, success=False)
    assert mon_system.anomaly_detector.consecutive_timeouts == 2
    assert mon_system.performance_monitor.total_errors == 1


def test_monitoring_system_delegating_methods(mon_system):
    mon_system.record_rate_limit()
    assert mon_system.performance_monitor.rate_limited_requests == 1
    mon_system.increment_connections()
    mon_system.increment_connections()
    mon_system.decrement_connections()
    assert mon_system.performance_monitor.active_connections == 1
    mon_system.record_timeout()
    assert mon_system.anomaly_detector.consecutive_timeouts == 1
    assert isinstance(mon_system.get_performance_snapshot(), PerformanceSnapshot)


def test_monitoring_system_custom_callback_and_alerts(mon_system):
    received = []
    mon_system.add_alert_callback(lambda a: received.append(a))
    # Drive an anomaly through the detector so the default + custom handlers run.
    mon_system.anomaly_detector.check_anomalies(_snapshot(memory_usage_mb=9999.0))
    assert received
    active = mon_system.get_active_alerts()
    assert len(active) == 1
    mon_system.resolve_alert(active[0].id)
    assert mon_system.get_active_alerts() == []


def test_default_alert_handler(mon_system):
    alert = Alert(
        id="x",
        timestamp=datetime.now(),
        level=AlertLevel.ERROR,
        category="reliability",
        message="boom",
    )
    # Should log without raising.
    mon_system._default_alert_handler(alert)


def test_metrics_summary_structure(mon_system):
    mon_system.record_request(0.3, True, memory_mb=20.0)
    mon_system.record_request(0.4, False)
    mon_system.anomaly_detector.check_anomalies(_snapshot(memory_usage_mb=9999.0))
    summary = mon_system.get_metrics_summary()
    assert set(summary) == {"timestamp", "performance", "alerts", "system"}
    assert summary["system"]["total_requests"] == 2
    assert summary["system"]["total_errors"] == 1
    assert summary["system"]["monitoring_active"] is False
    assert summary["alerts"]["active_count"] == 1
    assert summary["alerts"]["alerts"][0]["category"] == "resource"
    assert "response_time_avg" in summary["performance"]


def test_start_and_stop_monitoring(mon_system, monkeypatch):
    # Prevent the real background loop from doing heavy work / sleeping.
    monkeypatch.setattr(mon_system, "_monitoring_loop", lambda: None)
    mon_system.start_monitoring()
    assert mon_system.monitoring_active is True
    assert isinstance(mon_system.monitoring_thread, threading.Thread)
    # Starting again while active is a no-op.
    mon_system.start_monitoring()
    mon_system.stop_monitoring()
    assert mon_system.monitoring_active is False


def test_monitoring_loop_single_iteration_with_cleanup(mon_system, monkeypatch):
    cleanup_called = []
    monkeypatch.setattr(
        mon_system.log_rotation,
        "cleanup_old_logs",
        lambda: cleanup_called.append(True),
    )
    # Force the elapsed-time cleanup branch: pretend the last cleanup was long
    # ago (0) and the current clock is >= 3600 seconds later.
    mon_system._last_log_cleanup = 0.0
    monkeypatch.setattr(monitoring.time, "time", lambda: 3600.0)

    # sleep stops the loop after the first iteration.
    def stop_sleep(_seconds):
        mon_system.monitoring_active = False

    monkeypatch.setattr(monitoring.time, "sleep", stop_sleep)

    mon_system.monitoring_active = True
    mon_system._monitoring_loop()
    assert cleanup_called == [True]


def test_monitoring_loop_handles_exception(mon_system, monkeypatch):
    def boom():
        raise RuntimeError("snapshot failed")

    monkeypatch.setattr(mon_system.performance_monitor, "get_performance_snapshot", boom)

    def stop_sleep(_seconds):
        mon_system.monitoring_active = False

    monkeypatch.setattr(monitoring.time, "sleep", stop_sleep)

    mon_system.monitoring_active = True
    # Exception inside the loop is caught; loop then exits via sleep.
    mon_system._monitoring_loop()
    assert mon_system.monitoring_active is False
