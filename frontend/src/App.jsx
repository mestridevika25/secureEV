import React, { useEffect, useMemo, useRef, useState } from 'react';
import { api, cameraMjpegUrl, reportUrl, websocketUrl } from './api';
import { AlertRow, AttackCard, EcuGrid, HistoryTable, MaintenanceHistory, MetricCard, Sparkline, StatusDot } from './components';

const HISTORY_LIMIT = 50;
const ATTACK_CONFIG = {
  cloud_update: {
    shortDescription: 'Tamper with the simulated cloud campaign and distributed update manifest.',
    fields: [{ name: 'version', label: 'Campaign version', type: 'text' }],
    defaults: { version: '9.9.9-tampered' },
    toParameters: (v) => ({ version: v.version }),
  },
  ecu_update_threat: {
    shortDescription: 'Manipulate package metadata at a receiving ECU, separate from cloud distribution.',
    fields: [
      { name: 'target_ecu', label: 'Receiving ECU', type: 'select', options: ['VCU', 'BMS', 'BCM', 'MCU', 'TCU', 'ACU'].map((value) => ({ value, label: value })) },
      { name: 'version', label: 'Package version', type: 'text' },
    ],
    defaults: { target_ecu: 'VCU', version: '9.9.9-ecu-threat' },
    toParameters: (v) => ({ target_ecu: v.target_ecu, version: v.version }),
  },
  unlock_lock: {
    shortDescription: 'Inject an unauthorized BCM command to lock or unlock the simulated doors.',
    fields: [{ name: 'action', label: 'Injected command', type: 'select', options: [{ value: 'unlock', label: 'Unlock' }, { value: 'lock', label: 'Lock' }] }],
    defaults: { action: 'unlock' },
    toParameters: (v) => ({ action: v.action }),
  },
  dashcam_rear_camera: {
    shortDescription: 'Manipulate the simulated rear-camera feed with blackout or frozen frames.',
    prerequisite: 'Prerequisite: enable the rear camera and wait until it is producing frames before launching this attack.',
    fields: [{ name: 'mode', label: 'Camera manipulation', type: 'select', options: [{ value: 'blackout', label: 'Feed blackout' }, { value: 'frozen', label: 'Frozen frame' }] }],
    defaults: { mode: 'blackout' },
    toParameters: (v) => ({ mode: v.mode }),
  },
  geolocation_spoofing: {
    shortDescription: 'Compare a bounded offset from live CARLA position with the trusted ground truth and IDS threshold.',
    fields: [
      {
        name: 'coordinate_mode', label: 'Coordinate input', type: 'select',
        options: [
          { value: 'offset', label: 'Offset from live CARLA position' },
          { value: 'absolute', label: 'Absolute world coordinates' },
        ],
      },
      { name: 'x', label: 'X offset (m)', type: 'number', step: '0.1', visibleWhen: { key: 'coordinate_mode', value: 'offset' } },
      { name: 'y', label: 'Y offset (m)', type: 'number', step: '0.1', visibleWhen: { key: 'coordinate_mode', value: 'offset' } },
      { name: 'z', label: 'Z offset (m)', type: 'number', step: '0.1', visibleWhen: { key: 'coordinate_mode', value: 'offset' } },
      { name: 'x', label: 'Reported world X', type: 'number', step: '0.1', visibleWhen: { key: 'coordinate_mode', value: 'absolute' } },
      { name: 'y', label: 'Reported world Y', type: 'number', step: '0.1', visibleWhen: { key: 'coordinate_mode', value: 'absolute' } },
      { name: 'z', label: 'Reported world Z', type: 'number', step: '0.1', visibleWhen: { key: 'coordinate_mode', value: 'absolute' } },
    ],
    defaults: { coordinate_mode: 'offset', x: 20, y: -20, z: 0 },
    toParameters: (v) => ({ coordinate_mode: v.coordinate_mode, x: v.x, y: v.y, z: v.z }),
  },
  vehicle_flag_charging: {
    shortDescription: 'Alter vehicle identity and flag in a local simulated charging session.',
    fields: [
      { name: 'session_id', label: 'Session ID', type: 'text' },
      { name: 'vehicle_id', label: 'Altered vehicle ID', type: 'text' },
      { name: 'vehicle_flag', label: 'Vehicle flag', type: 'text' },
    ],
    defaults: { session_id: 'CHG-SESSION-SIM-001', vehicle_id: 'SEV-ALTERED-999', vehicle_flag: 'FLAGGED' },
    toParameters: (v) => ({ session_id: v.session_id, vehicle_id: v.vehicle_id, vehicle_flag: v.vehicle_flag }),
  },
  self_driving_control: {
    shortDescription: 'Apply a short, bounded VCU control ramp; the IDS records each accepted demo execution.',
    supportsStop: true,
    fields: [
      { name: 'throttle', label: 'Throttle', type: 'number', min: 0, max: 0.25, step: 0.01 },
      { name: 'brake', label: 'Brake', type: 'number', min: 0, max: 0.35, step: 0.01 },
      { name: 'steer', label: 'Steering', type: 'number', min: -0.35, max: 0.35, step: 0.01 },
      { name: 'duration_s', label: 'Duration (seconds)', type: 'number', min: 0.1, max: 2, step: 0.05 },
    ],
    defaults: { throttle: 0.12, brake: 0, steer: 0.2, duration_s: 0.75 },
    toParameters: (v) => ({ throttle: v.throttle, brake: v.brake, steer: v.steer, duration_s: v.duration_s }),
  },
  maintenance_log_manipulation: {
    shortDescription: 'Modify, insert, or delete a local simulated maintenance record.',
    fields: [
      { name: 'operation', label: 'Operation', type: 'select', options: ['modify', 'insert', 'delete'].map((value) => ({ value, label: value[0].toUpperCase() + value.slice(1) })) },
      { name: 'record_id', label: 'Record ID', type: 'text', placeholder: 'Generated for insert' },
      { name: 'notes', label: 'Replacement notes', type: 'text', visibleWhen: { key: 'operation', value: 'modify' } },
      { name: 'vehicle_id', label: 'Vehicle ID', type: 'text', visibleWhen: { key: 'operation', value: 'insert' } },
      { name: 'service_date', label: 'Service date', type: 'text', visibleWhen: { key: 'operation', value: 'insert' } },
      { name: 'description', label: 'Service description', type: 'text', visibleWhen: { key: 'operation', value: 'insert' } },
      { name: 'odometer_km', label: 'Odometer (km)', type: 'number', min: 0, step: 1, visibleWhen: { key: 'operation', value: 'insert' } },
      { name: 'status', label: 'Record status', type: 'text', visibleWhen: { key: 'operation', value: 'insert' } },
    ],
    defaults: { operation: 'modify', record_id: 'MNT-001', notes: 'Maintenance notes altered by simulated attack.', vehicle_id: 'SEV-001', service_date: '2026-01-15', description: 'Simulated manipulated service record', odometer_km: 25000, status: 'completed' },
    toParameters: (v) => {
      const params = { operation: v.operation };
      if (v.record_id?.trim()) params.record_id = v.record_id.trim();
      if (v.operation === 'modify') params.changes = { notes: v.notes };
      if (v.operation === 'insert') params.record_data = { vehicle_id: v.vehicle_id, service_date: v.service_date, description: v.description, odometer_km: v.odometer_km, status: v.status };
      return params;
    },
  },
};

const ATTACK_ORDER = Object.keys(ATTACK_CONFIG);

const emptySnapshot = {
  runtime: { running: false, protection_mode: 'monitor', ecu_status: {}, control_bridge: {}, response: {}, camera: {}, autonomy: { enabled: false, mode: 'MANUAL', target_speed_kmh: 28, next_maneuver: null } },
  vehicle: {
    id: 'SEV-001', status: 'OFFLINE', speed_kmh: 0, acceleration_mps2: 0,
    battery_soc: 0, battery_temp: 0, motor_rpm: 0, motor_temp: 0,
    doors_locked: true, doors_open: false, reported_gps: {}, autonomous_mode: false,
    charging_state: 'idle', charge_port_locked: true, camera_feed_source: 'live', firmware_version: '1.0.0', ground_truth: {},
  },
  ecus: {}, telemetry: {}, security: { risk: { score: 0, level: 'LOW', critical: 0, high: 0 }, alerts: [], recent_events: [] },
  attacks: [], responses: [], recovery: [],
  attack_executions: [],
};

export default function App() {
  const [snapshot, setSnapshot] = useState(emptySnapshot);
  const [connected, setConnected] = useState(false);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const [control, setControl] = useState({ throttle: 0, brake: 0, steer: 0 });
  const [patrolSpeed, setPatrolSpeed] = useState(28);
  const [speedHistory, setSpeedHistory] = useState([]);
  const [batteryHistory, setBatteryHistory] = useState([]);
  const [history, setHistory] = useState({ attacks: [], responses: [], recoveries: [] });
  const [maintenanceRecords, setMaintenanceRecords] = useState([]);
  const [maintenanceAudit, setMaintenanceAudit] = useState([]);
  const [maintenanceLoading, setMaintenanceLoading] = useState(false);
  const [attackExecutions, setAttackExecutions] = useState([]);
  const [attackCatalogue, setAttackCatalogue] = useState([]);
  const [protectionMode, setProtectionMode] = useState('monitor');
  const [blockchainStatus, setBlockchainStatus] = useState(null);
  const [blockchainAnchors, setBlockchainAnchors] = useState([]);
  const [blockchainError, setBlockchainError] = useState('');
  const [anchorVerifications, setAnchorVerifications] = useState({});
  const [evaluation, setEvaluation] = useState(null);
  const [activeView, setActiveView] = useState('overview');
  const [cameraNonce, setCameraNonce] = useState(Date.now());
  const reconnectTimer = useRef(null);
  const refreshedMaintenanceExecutions = useRef(new Set());

  const refreshMaintenanceHistory = async () => {
    setMaintenanceLoading(true);
    try {
      const [records, audit] = await Promise.all([api.getMaintenanceRecords(), api.getMaintenanceAudit()]);
      setMaintenanceRecords(Array.isArray(records) ? records : []);
      setMaintenanceAudit(Array.isArray(audit) ? audit : []);
    } finally {
      setMaintenanceLoading(false);
    }
  };

  useEffect(() => {
    let ws;
    let closed = false;

    const connect = () => {
      try {
        ws = new WebSocket(websocketUrl());
        ws.onopen = () => setConnected(true);
        ws.onmessage = (event) => {
          try {
            const next = JSON.parse(event.data);
            setSnapshot(next);
            if (next.runtime?.protection_mode) setProtectionMode(next.runtime.protection_mode);
            if (Array.isArray(next.attack_executions)) setAttackExecutions(next.attack_executions);
            setSpeedHistory((prev) => [...prev, Number(next.vehicle?.speed_kmh || 0)].slice(-HISTORY_LIMIT));
            setBatteryHistory((prev) => [...prev, Number(next.vehicle?.battery_soc || 0)].slice(-HISTORY_LIMIT));
          } catch {
            // Ignore malformed websocket payloads.
          }
        };
        ws.onerror = () => setConnected(false);
        ws.onclose = () => {
          setConnected(false);
          if (!closed) reconnectTimer.current = setTimeout(connect, 1200);
        };
      } catch {
        setConnected(false);
        if (!closed) reconnectTimer.current = setTimeout(connect, 1200);
      }
    };

    connect();
    return () => {
      closed = true;
      clearTimeout(reconnectTimer.current);
      ws?.close();
    };
  }, []);

  useEffect(() => {
    const loadHistory = async () => {
      try {
        const [attacks, responses, recoveries, report, executions, records, audit] = await Promise.all([
          api.getAttacks(), api.getResponses(), api.getRecoveryHistory(), api.getEvaluation(), api.getAttackExecutions(),
          api.getMaintenanceRecords(), api.getMaintenanceAudit(),
        ]);
        setHistory({
          attacks: Array.isArray(attacks) ? attacks : [],
          responses: Array.isArray(responses) ? responses : [],
          recoveries: Array.isArray(recoveries) ? recoveries : [],
        });
        setEvaluation(report);
        if (Array.isArray(executions)) setAttackExecutions(executions);
        setMaintenanceRecords(Array.isArray(records) ? records : []);
        setMaintenanceAudit(Array.isArray(audit) ? audit : []);
      } catch {
        // The live websocket remains the primary source of truth while online.
      }
    };
    loadHistory();
    const timer = setInterval(loadHistory, 5000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    let refresh = false;
    attackExecutions.forEach((execution) => {
      if (execution.attack_id !== 'maintenance_log_manipulation' || !['completed', 'failed'].includes(execution.status)) return;
      if (refreshedMaintenanceExecutions.current.has(execution.execution_id)) return;
      refreshedMaintenanceExecutions.current.add(execution.execution_id);
      refresh = true;
    });
    if (refresh) refreshMaintenanceHistory().catch(() => {});
  }, [attackExecutions]);

  useEffect(() => {
    let active = true;
    api.getProtectionMode().then((result) => {
      if (active && (result.mode === 'monitor' || result.mode === 'enforce')) {
        setProtectionMode(result.mode);
      }
    }).catch((error) => {
      if (active) setMessage(`Could not load IPS mode: ${error.message}`);
    });
    api.getAttackCatalogue().then((rows) => {
      if (!active || !Array.isArray(rows)) return;
      const seen = new Set();
      const unique = rows.filter((item) => ATTACK_CONFIG[item.attack_id] && !seen.has(item.attack_id) && seen.add(item.attack_id));
      unique.sort((a, b) => ATTACK_ORDER.indexOf(a.attack_id) - ATTACK_ORDER.indexOf(b.attack_id));
      setAttackCatalogue(unique);
    }).catch((error) => {
      if (active) setMessage(`Could not load attack catalogue: ${error.message}`);
    });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    let active = true;
    const loadBlockchainStatus = async () => {
      try {
        const [status, anchors] = await Promise.all([
          api.getBlockchainStatus(),
          api.getBlockchainAnchors(),
        ]);
        if (!active) return;
        setBlockchainStatus(status);
        setBlockchainAnchors(Array.isArray(anchors) ? anchors : []);
        setBlockchainError('');
      } catch (error) {
        if (active) setBlockchainError(error.message || 'Blockchain status unavailable.');
      }
    };
    loadBlockchainStatus();
    const timer = setInterval(loadBlockchainStatus, 5000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    if (!message) return undefined;
    const timer = setTimeout(() => setMessage(''), 3500);
    return () => clearTimeout(timer);
  }, [message]);

  const vehicle = snapshot.vehicle || emptySnapshot.vehicle;
  const charging = snapshot.runtime?.charging || {};
  const risk = snapshot.security?.risk || emptySnapshot.security.risk;
  const alerts = snapshot.security?.alerts || [];
  const ecuStatus = snapshot.ecus || {};
  const runtimeReportedRunning = Boolean(snapshot.runtime?.running);
  const onlineCount = useMemo(() => Object.values(ecuStatus).filter((status) => status === 'ONLINE').length, [ecuStatus]);
  const latestAttack = snapshot.attacks?.[snapshot.attacks.length - 1];
  const latestResponse = snapshot.responses?.[snapshot.responses.length - 1];
  const latestRecovery = snapshot.recovery?.[snapshot.recovery.length - 1];
  const cameraAttached = Boolean(snapshot.runtime?.camera?.attached);
  const cameraAvailable = Boolean(cameraAttached && snapshot.runtime?.camera?.frame_available);
  const cameraView = snapshot.runtime?.camera?.view || snapshot.runtime?.camera?.camera_id || 'rear';
  const autonomy = snapshot.runtime?.autonomy || { enabled: false, mode: 'MANUAL', target_speed_kmh: patrolSpeed, next_maneuver: null };
  const autonomous = Boolean(autonomy.enabled || vehicle.autonomous_mode);
  const loopAgeSeconds = (Date.now() / 1000) - Number(snapshot.runtime?.last_loop_time || 0);
  const groundTruthAgeSeconds = (Date.now() / 1000) - Number(vehicle.ground_truth?.timestamp || 0);
  const telemetryLive = connected && runtimeReportedRunning
    && loopAgeSeconds >= 0 && loopAgeSeconds < 3
    && groundTruthAgeSeconds >= 0 && groundTruthAgeSeconds < 3;
  const isRunning = telemetryLive;
  const telemetryStatus = !connected
    ? 'RECONNECTING'
    : !runtimeReportedRunning
      ? 'RUNTIME OFFLINE'
      : loopAgeSeconds >= 3
        ? 'RUNTIME STALLED'
        : groundTruthAgeSeconds >= 3
          ? 'CARLA DATA STALE'
          : 'TELEMETRY LIVE';

  const action = async (fn, successMessage, refreshCamera = false) => {
    if (busy) return;
    setBusy(true);
    try {
      await fn();
      setMessage(successMessage);
      const fresh = await api.getSnapshot();
      setSnapshot(fresh);
      if (refreshCamera) setCameraNonce(Date.now());
      const [attacks, responses, recoveries, report] = await Promise.all([
        api.getAttacks(), api.getResponses(), api.getRecoveryHistory(), api.getEvaluation(),
      ]);
      setHistory({ attacks, responses, recoveries });
      setEvaluation(report);
    } catch (error) {
      setMessage(error.message || 'Request failed');
    } finally {
      setBusy(false);
    }
  };

  const changeProtectionMode = (mode) => action(async () => {
    const result = await api.setProtectionMode(mode);
    setProtectionMode(result.mode);
  }, `IPS ${mode} mode enabled.`);

  const verifyLedgerEvent = async (eventId) => {
    setAnchorVerifications((current) => ({
      ...current,
      [eventId]: { status: 'checking' },
    }));
    try {
      const result = await api.verifyBlockchainAnchor(eventId);
      setAnchorVerifications((current) => ({ ...current, [eventId]: result }));
    } catch (error) {
      setAnchorVerifications((current) => ({
        ...current,
        [eventId]: { status: 'error', error: error.message },
      }));
    }
  };

  const toggleCamera = () => {
    if (cameraAttached) return action(() => api.stopCamera(), 'CARLA camera disabled.');
    return action(() => api.startCamera(), 'CARLA camera enabled.', true);
  };

  const activeAttack = attackExecutions.some((item) => item.status === 'running');
  const executionsByAttack = useMemo(() => Object.fromEntries(
    [...attackExecutions]
      .sort((a, b) => Number(a.started_at || 0) - Number(b.started_at || 0))
      .map((item) => [item.attack_id, item]),
  ), [attackExecutions]);

  const mergeAttackExecution = (execution) => {
    setAttackExecutions((current) => {
      const next = current.filter((item) => item.execution_id !== execution.execution_id);
      return [execution, ...next].slice(0, HISTORY_LIMIT);
    });
  };

  const launchAttack = async (attack, values) => {
    if (activeAttack || !isRunning) return;
    const local = {
      execution_id: `pending-${attack.attack_id}-${Date.now()}`,
      attack_id: attack.attack_id,
      name: attack.name,
      target: attack.target,
      description: attack.description,
      status: 'running',
      started_at: Date.now() / 1000,
      parameters: attack.config.toParameters(values),
      result: null,
      error: null,
    };
    mergeAttackExecution(local);
    try {
      const execution = await api.launchAttackExecution(attack.attack_id, local.parameters);
      setAttackExecutions((current) => [execution, ...current.filter((item) => item.execution_id !== local.execution_id && item.execution_id !== execution.execution_id)].slice(0, HISTORY_LIMIT));
      setMessage(execution.status === 'blocked'
        ? `IPS blocked ${attack.name}; no attack code was executed.`
        : `${attack.name} execution started.`);
    } catch (error) {
      setAttackExecutions((current) => current.map((item) => item.execution_id === local.execution_id ? { ...item, status: 'not_started', error: error.message, finished_at: Date.now() / 1000 } : item));
      setMessage(`Attack not launched: ${error.message || 'API request failed.'}`);
    }
  };

  const stopAttack = async (execution) => {
    try {
      await api.stopAttackExecution(execution.execution_id);
      setMessage('Cancellation requested; waiting for execution status update.');
    } catch (error) {
      setMessage(error.message || 'Could not stop attack');
    }
  };
  const sendControl = () => action(() => api.vehicleControl(control), 'VCU command sent through protected MQTT path.');
  const neutral = () => action(() => api.vehicleControl({ throttle: 0, brake: 0, steer: 0 }), 'Vehicle control set to neutral.');
  const startPatrol = () => action(() => api.startAutonomous(patrolSpeed), `Autonomous patrol started at ${patrolSpeed} km/h.`);
  const stopPatrol = () => action(() => api.stopAutonomous(), 'Switched to manual mode.');
  const replanPatrol = () => action(() => api.replanAutonomous(), 'Autonomous route replanned.');

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand-block">
          <div className="brand-mark">SEV</div>
          <div><div className="brand-title">SecureEV</div><div className="brand-subtitle">Connected EV security testbed</div></div>
        </div>
        <div className="top-actions">
          <div className="connection-badge" title="Requires a connected WebSocket, a healthy runtime loop, and fresh CARLA ground-truth data.">
            <StatusDot online={telemetryLive} /> {telemetryStatus}
          </div>
          <div className="vehicle-badge">Vehicle <strong>{vehicle.id}</strong></div>
          <div className={`risk-badge risk-${String(risk.level).toLowerCase()}`}>Risk {risk.score}/100 · {risk.level}</div>
        </div>
      </header>

      <nav className="nav-tabs">
        {['overview', 'security', 'history', 'reports'].map((view) => (
          <button key={view} className={activeView === view ? 'active' : ''} onClick={() => setActiveView(view)}>{view[0].toUpperCase() + view.slice(1)}</button>
        ))}
      </nav>

      {message ? <div className="toast">{message}</div> : null}

      <main className="content">
        {snapshot.runtime?.last_loop_error ? (
          <div className="runtime-warning" role="status">
            <strong>Runtime loop error</strong>
            <span>{snapshot.runtime.last_loop_stage || 'simulation'}: {snapshot.runtime.last_loop_error}</span>
          </div>
        ) : null}
        <section className="status-strip">
          <div><span className={`system-state ${isRunning ? 'good' : 'offline'}`}>{isRunning ? 'SYSTEM ONLINE' : 'SYSTEM OFFLINE'}</span></div>
          <div>ECUs online <strong>{onlineCount}/9</strong></div>
          <div>Active alerts <strong>{alerts.length}</strong></div>
          <div>Last response <strong>{latestResponse?.action || 'None'}</strong></div>
          <div>Mode <strong>{autonomous ? 'AUTONOMOUS' : 'MANUAL'}</strong>{autonomy.next_maneuver ? ` · ${autonomy.next_maneuver}` : ''}</div>
        </section>

        {activeView === 'overview' ? (
          <>
            <section className="metric-grid">
              <MetricCard label="Speed" value={Number(vehicle.speed_kmh || 0).toFixed(1)} unit="km/h" meta={`Acceleration ${Number(vehicle.acceleration_mps2 || 0).toFixed(2)} m/s²`} />
              <MetricCard label="Battery" value={Number(vehicle.battery_soc || 0).toFixed(1)} unit="%" meta={`Temp ${Number(vehicle.battery_temp || 0).toFixed(1)} °C`} />
              <MetricCard label="Motor" value={Math.round(vehicle.motor_rpm || 0).toLocaleString()} unit="RPM" meta={`Temp ${Number(vehicle.motor_temp || 0).toFixed(1)} °C`} />
              <MetricCard label="GPS" value={vehicle.reported_gps?.source || '—'} meta={`${Number(vehicle.reported_gps?.x || 0).toFixed(2)}, ${Number(vehicle.reported_gps?.y || 0).toFixed(2)}`} />
            </section>

            <section className="two-column">
              <div className="panel panel-camera">
                <div className="panel-header">
                  <div><h2>Live CARLA {cameraView} camera</h2><p>Optional low-resolution RGB sensor feed</p></div>
                  <div className="panel-actions">
                    <span className={`live-chip ${cameraAvailable ? '' : 'muted-chip'}`}>{cameraAvailable ? 'LIVE' : cameraAttached ? 'WAITING FOR FRAME' : 'DISABLED'}</span>
                    {isRunning ? <button className="btn secondary small" disabled={busy} onClick={toggleCamera}>{cameraAttached ? 'Disable' : 'Enable'}</button> : null}
                  </div>
                </div>
                <div className="camera-frame">
                  {isRunning && cameraAvailable ? <img src={cameraMjpegUrl(cameraNonce)} alt={`Live SecureEV CARLA ${cameraView} camera`} /> : <div className="camera-placeholder"><div className="camera-icon">◉</div><strong>{!isRunning ? 'Camera unavailable' : cameraAttached ? 'Waiting for CARLA frame' : 'Camera disabled'}</strong><span>{!isRunning ? `Start SecureEV to enable the optional ${cameraView} RGB sensor.` : cameraAttached ? `The ${cameraView} sensor is attached; the feed becomes available after its first frame callback.` : `Enable the optional ${cameraView}-facing CARLA RGB sensor for this demonstration.`}</span></div>}
                </div>
                <div className="camera-evidence">Mode: <strong>{snapshot.runtime?.camera?.attack_mode || 'normal'}</strong> · Original frame: <strong>{snapshot.runtime?.camera?.original_frame_id ?? '—'}</strong> · Processed frame: <strong>{snapshot.runtime?.camera?.processed_frame_id ?? '—'}</strong> · Timestamp: <strong>{snapshot.runtime?.camera?.original_timestamp ?? '—'}</strong></div>
              </div>

              <div className="panel">
                <div className="panel-header"><div><h2>ECU health</h2><p>Current subsystem status</p></div><span>{onlineCount}/9 online</span></div>
                <EcuGrid ecus={ecuStatus} />
              </div>
            </section>

            <section className="two-column">
              <div className="panel panel-large">
                <div className="panel-header"><div><h2>Vehicle telemetry</h2><p>Live values from the SecureEV digital twin</p></div><span className="live-chip">LIVE</span></div>
                <div className="telemetry-layout">
                  <div className="vehicle-visual">
                    <div className="car-outline">🚗</div>
                    <div className="vehicle-meta">
                      <div><span>Doors</span><strong>{vehicle.doors_locked ? 'LOCKED' : 'UNLOCKED'}</strong></div>
                      <div><span>Mode</span><strong>{vehicle.autonomous_mode ? 'AUTONOMOUS' : 'MANUAL'}</strong></div>
                      <div><span>Charging</span><strong>{String(vehicle.charging_state || 'idle').toUpperCase()}</strong></div>
                      <div><span>Session flag</span><strong>{charging.vehicle_flag || 'NORMAL'}</strong></div>
                      <div><span>Session status</span><strong>{charging.session_status || 'idle'}</strong></div>
                      <div><span>Session vehicle</span><strong>{charging.session_vehicle_id || vehicle.id}</strong></div>
                      <div><span>Firmware</span><strong>{vehicle.firmware_version || '—'}</strong></div>
                    </div>
                  </div>
                  <div className="charts-column">
                    <div className="chart-card"><div className="chart-title">Speed history</div><Sparkline values={speedHistory} label="Speed" /></div>
                    <div className="chart-card"><div className="chart-title">Battery SOC history</div><Sparkline values={batteryHistory} label="Battery" /></div>
                  </div>
                </div>
              </div>

              <div className="panel">
                <div className="panel-header"><div><h2>Ground-truth position</h2><p>Trusted CARLA state vs TCU-reported position</p></div></div>
                <div className="detail-card position-card">
                  <div><span>Reported X</span><strong>{Number(vehicle.reported_gps?.x || 0).toFixed(2)}</strong></div>
                  <div><span>Reported Y</span><strong>{Number(vehicle.reported_gps?.y || 0).toFixed(2)}</strong></div>
                  <div><span>Reported Z</span><strong>{Number(vehicle.reported_gps?.z || 0).toFixed(2)}</strong></div>
                  <div><span>Ground-truth X</span><strong>{Number(vehicle.ground_truth?.location?.x || 0).toFixed(2)}</strong></div>
                  <div><span>Ground-truth Y</span><strong>{Number(vehicle.ground_truth?.location?.y || 0).toFixed(2)}</strong></div>
                  <div><span>Ground-truth Z</span><strong>{Number(vehicle.ground_truth?.location?.z || 0).toFixed(2)}</strong></div>
                  <div><span>Position source</span><strong>{vehicle.reported_gps?.source || '—'}</strong></div>
                  <div><span>Camera feed</span><strong>{String(vehicle.camera_feed_source || 'live').toUpperCase()}</strong></div>
                </div>
              </div>
            </section>

            <section className="two-column">
              <div className="panel">
                <div className="panel-header"><div><h2>Security status</h2><p>Current-session detections</p></div><div className={`big-risk risk-${String(risk.level).toLowerCase()}`}>{risk.score}</div></div>
                <div className="security-summary">
                  <div className="security-kpi"><span>Critical</span><strong>{risk.critical}</strong></div>
                  <div className="security-kpi"><span>High</span><strong>{risk.high}</strong></div>
                  <div className="security-kpi"><span>Alerts</span><strong>{alerts.length}</strong></div>
                  <div className="security-kpi"><span>Attacks</span><strong>{snapshot.attacks?.length || 0}</strong></div>
                </div>
                <div className="alert-list">{alerts.length ? alerts.slice(-5).reverse().map((a, i) => <AlertRow key={`${a.timestamp}-${i}`} alert={a} />) : <div className="empty-state">No active security alerts.</div>}</div>
              </div>

              <div className="panel">
                <div className="panel-header"><div><h2>Runtime & control</h2><p>Application and protected VCU controls</p></div></div>
                <div className="control-buttons">
                  {!isRunning ? <button className="btn primary" disabled={busy} onClick={() => action(api.startRuntime, 'SecureEV runtime started.', true)}>Start SecureEV</button> : <button className="btn secondary" disabled={busy} onClick={() => action(api.stopRuntime, 'SecureEV runtime stopped.', true)}>Stop SecureEV</button>}
                  <button className="btn danger" disabled={busy || !isRunning} onClick={() => action(api.emergencyBrake, 'Emergency brake command sent.')}>Emergency Brake</button>
                  <button className="btn secondary" disabled={busy || !isRunning} onClick={() => action(api.recoverRuntime, 'Vehicle recovered to the safe baseline.', true)}>Recover</button>
                  <button className="btn secondary" disabled={busy || !isRunning} onClick={neutral}>Neutral</button>
                </div>
                <div className="autonomy-box">
                  <div className="subsection-title">Autonomous city patrol</div>
                  <div className="autonomy-status">
                    <strong>{autonomous ? 'AUTONOMOUS PATROL' : 'MANUAL MODE'}</strong>
                    <span>{autonomy.next_maneuver ? `Next: ${autonomy.next_maneuver}` : 'Traffic Manager road navigation'}</span>
                  </div>
                  <label className="slider-row">
                    <span>PATROL</span>
                    <input type="range" min="15" max="45" step="1" value={patrolSpeed} onChange={(e) => setPatrolSpeed(Number(e.target.value))} />
                    <strong>{patrolSpeed} km/h</strong>
                  </label>
                  <div className="control-buttons">
                    <button className="btn primary" disabled={busy || !isRunning} onClick={startPatrol}>Start / Resume Patrol</button>
                    <button className="btn secondary" disabled={busy || !isRunning} onClick={replanPatrol}>Replan Route</button>
                    <button className="btn secondary" disabled={busy || !isRunning || !autonomous} onClick={stopPatrol}>Manual Mode</button>
                  </div>
                </div>
                <div className="subsection-title">Manual VCU control</div>
                {['throttle', 'brake', 'steer'].map((key) => (
                  <label className="slider-row" key={key}>
                    <span>{key.toUpperCase()}</span>
                    <input type="range" min={key === 'steer' ? -1 : 0} max="1" step="0.01" value={control[key]} onChange={(e) => setControl((prev) => ({ ...prev, [key]: Number(e.target.value) }))} />
                    <strong>{control[key].toFixed(2)}</strong>
                  </label>
                ))}
                <button className="btn primary full" disabled={busy || !isRunning} onClick={sendControl}>Apply VCU command</button>
              </div>
            </section>
          </>
        ) : null}

        {activeView === 'security' ? (
          <section className="security-view">
            <div className="panel">
              <div className="panel-header">
                <div><h2>Red Team attack console</h2><p>Controlled scenarios run in Monitor mode; Enforce mode blocks registered scenarios before execution. “Scenario ran” is not a success verdict.</p></div>
                <div className="ips-mode-toggle" role="group" aria-label="IPS protection mode">
                  {['monitor', 'enforce'].map((mode) => (
                    <button
                      type="button"
                      key={mode}
                      className={protectionMode === mode ? 'ips-mode-button active' : 'ips-mode-button'}
                      aria-pressed={protectionMode === mode}
                      disabled={busy || activeAttack}
                      onClick={() => changeProtectionMode(mode)}
                    >
                      {mode === 'monitor' ? 'Monitor' : 'Enforce'}
                    </button>
                  ))}
                </div>
              </div>
              <p className="ips-mode-note">
                Monitor allows the bounded Red Team demos to run for observation. Enforce blocks those dashboard attempts at the execution boundary, rejects unauthenticated BCM MQTT commands, and validates VCU/BMS/TCU telemetry before accepting it. Existing VCU gateway, charging identity, and OTA integrity checks remain active in both modes.
              </p>
              <div className="attack-grid">
                {attackCatalogue.map((entry) => {
                  const config = ATTACK_CONFIG[entry.attack_id];
                  const attack = { ...entry, config, fields: config.fields, defaults: config.defaults, shortDescription: config.shortDescription, supportsStop: config.supportsStop };
                  const execution = executionsByAttack[entry.attack_id];
                  const geoEvidence = entry.attack_id === 'geolocation_spoofing' && execution
                    ? [
                      ...(snapshot.security?.recent_events || []),
                      ...(snapshot.responses || []),
                    ].filter((event) => {
                      return event.attack_type === 'gps_spoofing'
                        && event.execution_id === execution.execution_id;
                    })
                    : [];
                  const idsEvidence = execution
                    ? (snapshot.security?.recent_events || []).filter((event) =>
                      event.event_type === 'ids_detection'
                      && event.execution_id === execution.execution_id)
                    : [];
                  const idsResponses = execution
                    ? (snapshot.responses || []).filter((event) =>
                      event.execution_id === execution.execution_id)
                    : [];
                  return <AttackCard key={entry.attack_id} attack={attack}
                    execution={execution}
                    cameraStatus={entry.attack_id === 'dashcam_rear_camera' ? snapshot.runtime?.camera : undefined}
                    relatedEvents={geoEvidence}
                    idsEvidence={idsEvidence}
                    idsResponses={idsResponses}
                    maintenanceAudit={entry.attack_id === 'maintenance_log_manipulation' ? maintenanceAudit : undefined}
                    disabled={busy || !isRunning || activeAttack}
                    onLaunch={launchAttack} onStop={stopAttack} />;
                })}
              </div>
              {!attackCatalogue.length ? <div className="empty-state">Loading the registered attack catalogue…</div> : null}
            </div>
            <div className="panel">
              <div className="panel-header"><div><h2>Attack activity</h2><p>Live status and recent execution history</p></div><span className="live-chip">{connected ? 'WEBSOCKET LIVE' : 'API HISTORY'}</span></div>
              {attackExecutions.length ? <div className="attack-history-list">{attackExecutions.slice(0, 12).map((execution) => (
                <div className="attack-history-row" key={execution.execution_id}>
                  <span className={`attack-status status-${execution.status}`}>{execution.status}</span>
                  <strong>{execution.name || execution.attack_id}</strong>
                  <span>{execution.target}</span>
                  <span>{formatAttackTimestamp(execution.finished_at || execution.started_at)}</span>
                  <span className="attack-history-result">{execution.result?.message || execution.error || 'Execution in progress'}</span>
                </div>
              ))}</div> : <div className="empty-state">No dashboard attack executions yet.</div>}
            </div>
            <div className="panel blockchain-panel">
              <div className="panel-header">
                <div>
                  <h2>Blockchain audit anchors</h2>
                  <p>Security-event hashes are anchored asynchronously; full incident evidence remains in SQLite.</p>
                </div>
                <span className={`ledger-chip ${blockchainStatus?.connected ? 'ledger-connected' : ''}`}>
                  {blockchainStatus?.connected ? 'LOCAL CHAIN CONNECTED' : blockchainStatus?.configured ? 'CHAIN OFFLINE' : 'NOT CONFIGURED'}
                </span>
              </div>
              {blockchainError ? <div className="ledger-error" role="status">{blockchainError}</div> : null}
              <div className="security-summary">
                <div className="security-kpi"><span>Chain ID</span><strong>{blockchainStatus?.chain_id ?? '—'}</strong></div>
                <div className="security-kpi"><span>Pending</span><strong>{blockchainStatus?.counts?.pending ?? 0}</strong></div>
                <div className="security-kpi"><span>Anchored</span><strong>{blockchainStatus?.counts?.anchored ?? 0}</strong></div>
                <div className="security-kpi"><span>Needs attention</span><strong>{(blockchainStatus?.counts?.failed ?? 0) + (blockchainStatus?.counts?.integrity_error ?? 0) + (blockchainStatus?.counts?.ledger_mismatch ?? 0)}</strong></div>
              </div>
              {blockchainStatus?.last_error ? <p className="ledger-error">{blockchainStatus.last_error}</p> : null}
              {blockchainAnchors.length ? (
                <div className="blockchain-anchor-list">
                  {blockchainAnchors.slice(0, 10).map((anchor) => {
                    const verification = anchorVerifications[anchor.event_id];
                    return (
                      <div className="blockchain-anchor-row" key={anchor.event_id}>
                        <div className="blockchain-anchor-heading">
                          <strong>{String(anchor.attack_type || anchor.event_type).replaceAll('_', ' ')}</strong>
                          <span className={`anchor-status anchor-${anchor.status}`}>{anchor.status.replaceAll('_', ' ')}</span>
                        </div>
                        <div className="blockchain-anchor-meta">
                          <span>{anchor.ecu || 'ECU unavailable'} · {anchor.severity}</span>
                          <code title={anchor.event_id}>{anchor.event_id.slice(0, 8)}</code>
                          <span>{anchor.transaction_hash ? `${anchor.transaction_hash.slice(0, 12)}…` : 'No transaction reference yet'}</span>
                        </div>
                        {verification ? (
                          <div className={`anchor-verification ${verification.verified ? 'verified' : ''}`}>
                            {verification.status === 'checking' ? 'Checking ledger and stored evidence…'
                              : verification.verified ? 'Verified: database record matches its ledger digest.'
                                : verification.error || `Verification: ${String(verification.status).replaceAll('_', ' ')}`}
                          </div>
                        ) : null}
                        {anchor.last_error ? <div className="ledger-error">{anchor.last_error}</div> : null}
                        <button
                          type="button"
                          className="btn secondary anchor-verify-button"
                          disabled={anchor.status !== 'anchored' || verification?.status === 'checking'}
                          onClick={() => verifyLedgerEvent(anchor.event_id)}
                        >
                          Verify record
                        </button>
                      </div>
                    );
                  })}
                </div>
              ) : <div className="empty-state">Security events will appear here after the backend records them.</div>}
            </div>
            <div className="two-column">
              <div className="panel"><div className="panel-header"><div><h2>Latest attack</h2><p>Most recently requested scenario</p></div></div>{latestAttack ? <div className="detail-card"><div><span>Name</span><strong>{String(latestAttack.name).replaceAll('_', ' ')}</strong></div><div><span>ECU</span><strong>{latestAttack.ecu || latestAttack.target_ecu}</strong></div><div><span>Status</span><strong>{String(latestAttack.status || (latestAttack.published ? 'published' : 'failed')).toUpperCase()}</strong></div></div> : <div className="empty-state">No attacks recorded.</div>}</div>
              <div className="panel"><div className="panel-header"><div><h2>Latest response</h2><p>Defensive action from the response engine</p></div></div>{latestResponse ? <div className="detail-card"><div><span>Action</span><strong>{latestResponse.action}</strong></div><div><span>ECU</span><strong>{latestResponse.ecu}</strong></div><div><span>Severity</span><strong>{latestResponse.severity}</strong></div></div> : <div className="empty-state">No response recorded.</div>}</div>
            </div>
            <div className="panel"><div className="panel-header"><div><h2>Security event stream</h2><p>Current and persisted security events</p></div></div><div className="alert-list">{snapshot.security?.recent_events?.length ? snapshot.security.recent_events.slice().reverse().map((a, i) => <AlertRow key={`${a.id || a.timestamp}-${i}`} alert={a} />) : <div className="empty-state">No security events.</div>}</div></div>
          </section>
        ) : null}

        {activeView === 'history' ? (
          <section className="history-view">
            <div className="panel"><div className="panel-header"><div><h2>Attack, response and recovery history</h2><p>Persisted records from SQLite</p></div></div><HistoryTable attacks={history.attacks} responses={history.responses} recoveries={history.recoveries} /></div>
            <div className="panel"><MaintenanceHistory records={maintenanceRecords} auditEvents={maintenanceAudit} loading={maintenanceLoading} onRefresh={() => refreshMaintenanceHistory().catch((error) => setMessage(error.message || 'Maintenance history refresh failed'))} /></div>
          </section>
        ) : null}

        {activeView === 'reports' ? (
          <section className="reports-view">
            <div className="panel">
              <div className="panel-header"><div><h2>Security report</h2><p>Operational project metrics from the local SecureEV database</p></div></div>
              {evaluation ? (
                <div className="report-grid">
                  <MetricCard label="Attacks launched" value={evaluation.attacks_launched} />
                  <MetricCard label="Telemetry records" value={evaluation.telemetry_records} />
                  <MetricCard label="Security events" value={evaluation.security_events} />
                  <MetricCard label="Response actions" value={evaluation.responses_recorded} />
                  <MetricCard label="Executed responses" value={evaluation.responses_executed} />
                  <MetricCard label="Recovery events" value={evaluation.recovery_events} />
                </div>
              ) : <div className="empty-state">Loading evaluation…</div>}
              <div className="export-row">
                <a className="btn primary" href={reportUrl('json')} download="secureev_report.json">Export JSON</a>
                <a className="btn secondary" href={reportUrl('csv')} download="secureev_report.csv">Export CSV</a>
              </div>
              <div className="report-note">{evaluation?.note || 'Metrics are calculated from recorded project events.'}</div>
            </div>
            <div className="panel"><div className="panel-header"><div><h2>Latest recovery</h2><p>Safe-state restoration status</p></div></div>{latestRecovery ? <div className="detail-card"><div><span>Status</span><strong>{latestRecovery.status}</strong></div><div><span>Vehicle</span><strong>{latestRecovery.vehicle_id}</strong></div><div><span>Restored</span><strong>{latestRecovery.restored_ecus?.length || 0} ECUs</strong></div></div> : <div className="empty-state">No recovery event recorded yet.</div>}</div>
          </section>
        ) : null}
      </main>
      <footer className="footer">SecureEV · academic cybersecurity testbed · FastAPI + WebSocket + MQTT + CARLA</footer>
    </div>
  );
}

function formatAttackTimestamp(value) {
  if (!value) return '—';
  const milliseconds = Number(value) < 100000000000 ? Number(value) * 1000 : Number(value);
  return new Date(milliseconds).toLocaleString();
}
