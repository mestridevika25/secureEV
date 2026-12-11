# Maintenance audit adapter extension point

The maintenance attack emits a `MaintenanceAuditEvent` with `record_id`,
`operation` (`modify`, `insert`, or `delete`), UTC `timestamp`, and nullable
`before_record` and `after_record` dictionaries. It passes the event to the
`MaintenanceAuditAdapter.record_event(event)` protocol after changing local
simulated maintenance data.

`DatabaseMaintenanceAuditAdapter` in `red_team/maintenance_audit.py` currently
stores these events as ordinary rows in the local SQLite
`maintenance_audit_events` table. This adapter is only local database storage;
it does not provide blockchain, distributed-ledger, hash-chain, or
cryptographic verification functionality.

A future blockchain developer can implement `MaintenanceAuditAdapter` in a
separate module and provide a `record_event` method that accepts the same
event structure. Connect that implementation by changing the dependency
injection for `maintenance_log_manipulation` in `SecureEVService.__init__` in
`backend/main.py`. The attack module itself should continue to depend only on
the protocol in `red_team/maintenance_audit.py`. The future integration would
therefore be limited to the adapter implementation and its backend wiring (and
adapter-specific tests/configuration); no blockchain code belongs in the
attack module.
