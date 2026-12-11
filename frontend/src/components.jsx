import React from 'react';

export const ECU_ORDER = ['VCU', 'BMS', 'BCM', 'MCU', 'TCU', 'ACU', 'CHG', 'CAM', 'OTA'];

export function MetricCard({ label, value, unit = '', meta = '' }) {
  return (
    <div className="metric-card">
      <div className="metric-label">{label}</div>
      <div className="metric-value">{value ?? '—'} <span>{unit}</span></div>
      {meta ? <div className="metric-meta">{meta}</div> : null}
    </div>
  );
}

export function StatusDot({ online = false }) {
  return <span className={`status-dot ${online ? 'online' : 'offline'}`} />;
}

export function EcuGrid({ ecus = {} }) {
  return (
    <div className="ecu-grid">
      {ECU_ORDER.map((ecu) => {
        const status = ecus[ecu] || 'OFFLINE';
        const online = String(status).toUpperCase() === 'ONLINE';
        return (
          <div className="ecu-card" key={ecu}>
            <div className="ecu-name">{ecu}</div>
            <div className="ecu-status"><StatusDot online={online} />{status}</div>
          </div>
        );
      })}
    </div>
  );
}

export function Sparkline({ values = [], label }) {
  const width = 320;
  const height = 90;
  const padding = 8;
  if (!values.length) return <div className="sparkline-empty">Waiting for {label.toLowerCase()} telemetry…</div>;

  const min = Math.min(...values);
  const max = Math.max(...values);
  const range = max - min || 1;
  const points = values.map((v, i) => {
    const x = padding + (i / Math.max(values.length - 1, 1)) * (width - padding * 2);
    const y = height - padding - ((v - min) / range) * (height - padding * 2);
    return `${x},${y}`;
  }).join(' ');

  return (
    <div className="sparkline-wrap">
      <svg viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" aria-label={`${label} history`}>
        <polyline points={points} fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
      </svg>
      <div className="sparkline-range"><span>{min.toFixed(1)}</span><span>{max.toFixed(1)}</span></div>
    </div>
  );
}

export function AlertRow({ alert }) {
  const severity = String(alert.severity || 'INFO').toUpperCase();
  const title = String(alert.attack_type || alert.event_type || 'Security event').replaceAll('_', ' ');
  return (
    <div className={`alert-row severity-${severity.toLowerCase()}`}>
      <div className="alert-icon">{severity === 'CRITICAL' ? '!' : severity === 'HIGH' ? '⚠' : 'i'}</div>
      <div>
        <div className="alert-title">{title}</div>
        <div className="alert-meta">{alert.ecu || 'SYSTEM'} · {severity} · {alert.reason || alert.action || 'Event recorded'}</div>
      </div>
      <div className="alert-time">{formatTime(alert.timestamp)}</div>
    </div>
  );
}

export function HistoryTable({ attacks = [], responses = [], recoveries = [] }) {
  const items = [
    ...attacks.map((a) => ({ time: a.recorded_at, kind: 'ATTACK', name: a.name, ecu: a.target_ecu, status: a.status })),
    ...responses.map((r) => ({ time: r.recorded_at, kind: 'RESPONSE', name: r.action, ecu: r.ecu, status: r.executed ? 'EXECUTED' : 'FAILED' })),
    ...recoveries.map((r) => ({ time: r.recorded_at, kind: 'RECOVERY', name: 'safe baseline restore', ecu: r.vehicle_id, status: r.status })),
  ].sort((a, b) => new Date(b.time) - new Date(a.time)).slice(0, 20);

  if (!items.length) return <div className="empty-state">No security history recorded yet.</div>;

  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Time</th><th>Type</th><th>Event</th><th>Target</th><th>Status</th></tr></thead>
        <tbody>
          {items.map((item, index) => (
            <tr key={`${item.kind}-${item.time}-${index}`}>
              <td>{formatDateTime(item.time)}</td>
              <td><span className={`pill ${item.kind === 'ATTACK' ? 'pill-warn' : item.kind === 'RECOVERY' ? 'pill-info' : 'pill-ok'}`}>{item.kind}</span></td>
              <td>{String(item.name).replaceAll('_', ' ')}</td>
              <td>{item.ecu || '—'}</td>
              <td>{item.status}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function MaintenanceHistory({ records = [], auditEvents = [], onRefresh, loading = false }) {
  return (
    <div className="maintenance-history">
      <div className="panel-header">
        <div><h2>Maintenance history</h2><p>Current SQLite records and separately persisted audit events</p></div>
        <button className="btn secondary small" disabled={loading} onClick={onRefresh}>{loading ? 'Refreshing…' : 'Refresh'}</button>
      </div>
      <div className="subsection-title">Current records</div>
      {records.length ? (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Record</th><th>Vehicle</th><th>Service</th><th>Odometer</th><th>Status / Notes</th><th>Recorded</th></tr></thead>
            <tbody>{records.map((record) => (
              <tr key={record.record_id}>
                <td>{record.record_id}</td><td>{record.vehicle_id}</td>
                <td>{record.service_date}<br />{record.description}</td>
                <td>{Number(record.odometer_km).toLocaleString()} km</td>
                <td>{record.status}<br />{record.notes || '—'}</td>
                <td>{formatDateTime(record.recorded_at)}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      ) : <div className="empty-state">No maintenance records returned by the API.</div>}
      <div className="subsection-title maintenance-audit-title">Audit events</div>
      {auditEvents.length ? (
        <div className="maintenance-audit-list">{auditEvents.map((event) => (
          <article className="maintenance-audit-row" key={event.id}>
            <div className="maintenance-audit-heading">
              <strong>{event.operation.toUpperCase()} · {event.record_id}</strong>
              <span>{formatDateTime(event.timestamp)}</span>
            </div>
            <div className="maintenance-audit-values">
              <div><span>Before</span><pre>{JSON.stringify(event.before_record, null, 2) || 'null'}</pre></div>
              <div><span>After</span><pre>{JSON.stringify(event.after_record, null, 2) || 'null'}</pre></div>
            </div>
          </article>
        ))}</div>
      ) : <div className="empty-state">No audit events returned by the API.</div>}
    </div>
  );
}

export function AttackCard({ attack, execution, disabled, onLaunch, onStop, cameraStatus, relatedEvents = [], maintenanceAudit = [] }) {
  const [values, setValues] = React.useState(() => ({ ...attack.defaults }));
  const fields = attack.fields || [];
  const running = execution?.status === 'running';
  const result = execution?.result;

  const update = (name, value, type) => {
    setValues((current) => ({ ...current, [name]: type === 'number' ? (value === '' ? '' : Number(value)) : value }));
  };

  return (
    <article className="attack-card" data-attack-id={attack.attack_id}>
      <div className="attack-card-heading">
        <div>
          <h3 className="attack-name">{attack.name}</h3>
          <div className="attack-target">Target: {attack.target}</div>
        </div>
        <span className={`attack-status status-${execution?.status || 'idle'}`}>{execution?.status || 'ready'}</span>
      </div>
      <p className="attack-description">{attack.shortDescription || attack.description}</p>
      {attack.prerequisite ? <p className="attack-description">{attack.prerequisite} Current camera: {cameraStatus?.attached ? (cameraStatus?.frame_available ? 'enabled and producing frames.' : 'enabled, waiting for frames.') : 'disabled.'}</p> : null}
      <div className="attack-fields">
        {fields.filter((field) => !field.visibleWhen || values[field.visibleWhen.key] === field.visibleWhen.value).map((field) => (
          <label className="attack-field" key={field.name}>
            <span>{field.label}</span>
            {field.type === 'select' ? (
              <select value={values[field.name] ?? ''} onChange={(event) => update(field.name, event.target.value, 'text')} disabled={running}>
                {field.options.map((option) => <option value={option.value} key={option.value}>{option.label}</option>)}
              </select>
            ) : (
              <input
                type={field.type === 'number' ? 'number' : 'text'}
                value={values[field.name] ?? ''}
                min={field.min}
                max={field.max}
                step={field.step}
                placeholder={field.placeholder}
                onChange={(event) => update(field.name, event.target.value, field.type)}
                disabled={running}
              />
            )}
          </label>
        ))}
      </div>
      <div className="attack-card-actions">
        <button className="btn danger" disabled={disabled || running} onClick={() => onLaunch(attack, values)}>
          {running ? 'Attack running…' : 'Launch Attack'}
        </button>
        {running && attack.supportsStop && !String(execution.execution_id).startsWith('pending-') ? <button className="btn secondary" onClick={() => onStop(execution)}>Stop</button> : null}
      </div>
      {execution ? (
        <div className="attack-result">
          <div className="attack-result-meta">
            <span>Target <strong>{execution.target || attack.target}</strong></span>
            <span>Started <strong>{formatExecutionTime(execution.started_at)}</strong></span>
            {execution.finished_at ? <span>Finished <strong>{formatExecutionTime(execution.finished_at)}</strong></span> : null}
          </div>
          {result?.message || execution.error ? <p className={`attack-message ${execution.status === 'failed' ? 'error' : ''}`}>{result?.message || execution.error}</p> : null}
          {execution.error && result?.message ? <p className="attack-message error">{execution.error}</p> : null}
          {result?.details ? <AttackResultDetails attackId={attack.attack_id} details={result.details} relatedEvents={relatedEvents} maintenanceAudit={maintenanceAudit} /> : null}
        </div>
      ) : null}
    </article>
  );
}

function AttackResultDetails({ attackId, details, relatedEvents, maintenanceAudit }) {
  const row = (label, value) => (
    <div key={label}><span>{label}</span><strong>{formatDetail(value)}</strong></div>
  );
  let rows = [];
  switch (attackId) {
    case 'cloud_update':
      rows = [['Execution ID', details.execution_id], ['Package ID', details.package_id], ['Package version', details.package_version], ['Target vehicle', details.target_vehicle], ['Receiver', details.target_ecu], ['Package SHA-256', details.package_hash], ['Generated', details.package_generated], ['Delivered', details.package_delivered], ['Delivery confirmed', details.delivery_confirmed], ['OTA received', details.ota_received], ['Staged', details.staged], ['Signature validation performed', details.signature_validation_performed], ['Signature valid', details.signature_valid], ['Rejection reason', details.rejection_reason], ['BMS received', details.bms_received], ['BMS rejection recorded', details.bms_rejection_recorded], ['Firmware before', details.firmware_before], ['Firmware after', details.firmware_after], ['Final outcome', details.outcome], ['Applied', details.applied], ['Started at', details.started_at], ['Completed at', details.completed_at]];
      break;
    case 'ecu_update_threat':
      rows = [['Stage', details.update_stage], ['Receiving ECU', details.target_ecu], ['Package status', details.package_status], ['Integrity', details.package_integrity], ['Package received', details.package_received], ['Receiver processing status', details.update_processing_status], ['Resulting update state', details.update_state], ['Last receiver error', details.last_update_error], ['Firmware before', details.firmware_before], ['Firmware after', details.firmware_after]];
      break;
    case 'unlock_lock':
      rows = [['Injected command', details.command], ['BCM doors_locked before', details.doors_locked_before], ['BCM doors_locked after', details.doors_locked_after], ['BCM commanded doors_open after', details.doors_open_after], ['CARLA vehicle', details.carla_door_action?.type_id], ['Front-left door support', details.carla_door_supported], ['Native CARLA API action', details.carla_door_action?.action], ['Commanded open state', details.carla_door_action?.commanded_open_state], ['Native call attempted', details.carla_door_action?.native_call_attempted], ['Already in requested state', details.carla_door_action?.already_in_requested_state], ['Bridge-reported CARLA action succeeded', details.carla_door_action_succeeded], ['Physical door readback', 'Unavailable; API result is not physical confirmation'], ['CARLA door reason', details.carla_door_action?.reason]];
      break;
    case 'dashcam_rear_camera':
      rows = [['Camera', details.camera_id], ['Attack mode', details.attack_mode], ['Feed state', details.feed_status], ['Frame available', details.frame_available], ['Manipulation applied', details.manipulation_applied], ['Original frame / time', `${details.original_frame_id ?? '—'} / ${details.original_timestamp ?? '—'}`], ['Processed frame / time', `${details.processed_frame_id ?? '—'} / ${details.processed_timestamp ?? '—'}`]];
      break;
    case 'geolocation_spoofing':
      rows = [['Reported GPS coordinates', details.reported_state_after || details.reported_coordinates], ['CARLA ground-truth coordinates before', details.actual_ground_truth_before?.location || details.actual_ground_truth?.location], ['CARLA ground-truth coordinates after', details.actual_ground_truth_after?.location], ['TCU receiver consumed', details.consumed], ['CARLA position unchanged during injection', details.carla_position_unchanged_during_injection], ['CARLA position modified by attack', details.carla_position_modified], ['Correlated Blue Team evidence', relatedEvents.length ? relatedEvents.map((event) => ({ type: event.event_type || event.type, action: event.action, severity: event.severity, executed: event.executed, reason: event.reason, timestamp: event.timestamp })) : 'No gps_spoofing event timestamped within this execution window']];
      break;
    case 'vehicle_flag_charging':
      rows = [['Charging session', details.session_id], ['Manipulated field', details.manipulated_field], ['Original vehicle ID', details.vehicle_id_before], ['Manipulated vehicle ID', details.vehicle_id_after], ['Controller consumed message', details.consumed], ['Vehicle flag', details.vehicle_flag], ['Session status', details.session_status]];
      break;
    case 'self_driving_control':
      rows = [['Target vehicle', details.target_vehicle], ['Requested controls', details.injected_command], ['Control accepted', details.control_result?.accepted], ['Control result', details.control_result?.reason], ['Duration', `${details.duration_actual_s ?? details.duration_s ?? '—'} s`], ['CARLA ground-truth state changed', groundTruthChanged(details.ground_truth_before, details.ground_truth_after)], ['Ground truth before', details.ground_truth_before], ['Ground truth after', details.ground_truth_after], ['Cleanup succeeded', details.cleanup_succeeded], ['Autonomy restored', details.autonomy_restored], ['Mode restored', details.restored_mode]];
      break;
    case 'maintenance_log_manipulation':
      rows = [['Operation', details.operation], ['Record ID', details.record_id], ['Timestamp', details.timestamp], ['Audit event persisted', maintenancePersistenceStatus(details, maintenanceAudit)], ['Before record', details.before], ['After record', details.after]];
      break;
    default:
      rows = Object.entries(details);
  }
  return (
    <>
      <div className="detail-card attack-result-grid">{rows.map(([label, value]) => row(label, value))}</div>
      <details className="structured-result"><summary>Full structured result</summary><pre>{JSON.stringify(details, null, 2)}</pre></details>
    </>
  );
}

function groundTruthChanged(before, after) {
  if (!before || !after || !before.location || !after.location) return 'Unavailable';
  const comparable = (state) => ({ location: state.location, rotation: state.rotation, speed_kmh: state.speed_kmh });
  return JSON.stringify(comparable(before)) !== JSON.stringify(comparable(after));
}

function maintenancePersistenceStatus(details, auditEvents) {
  if (details.audit_persisted === false) return 'No; attack result reports persistence failure';
  const expected = details.audit_event;
  if (!expected || !Array.isArray(auditEvents)) return 'Not confirmed by persisted readback';
  const found = auditEvents.some((event) => event.record_id === expected.record_id
    && event.operation === expected.operation
    && event.timestamp === expected.timestamp);
  return found ? 'Yes; matching event returned by audit read API' : 'Not confirmed by persisted readback';
}

function formatDetail(value) {
  if (value === undefined || value === null || value === '') return '—';
  return typeof value === 'object' ? JSON.stringify(value, null, 2) : String(value);
}

function formatExecutionTime(value) {
  if (!value) return '—';
  const milliseconds = Number(value) < 100000000000 ? Number(value) * 1000 : Number(value);
  return new Date(milliseconds).toLocaleString();
}

function formatTime(value) {
  if (!value) return '—';
  return new Date(Number(value) * 1000).toLocaleTimeString();
}

function formatDateTime(value) {
  if (!value) return '—';
  return new Date(value).toLocaleString();
}
