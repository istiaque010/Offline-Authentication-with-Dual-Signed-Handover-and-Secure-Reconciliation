-- Server authoritative database (only the SERVER actor opens this file)
CREATE TABLE IF NOT EXISTS customers(customer_id TEXT PRIMARY KEY, public_key BLOB NOT NULL, uv_public_key BLOB,
    device_class TEXT NOT NULL, account_status TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS couriers(courier_id TEXT PRIMARY KEY, public_key BLOB NOT NULL UNIQUE, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS orders(order_id TEXT PRIMARY KEY, customer_id TEXT NOT NULL REFERENCES customers,
    prepaid INTEGER NOT NULL, value_krw INTEGER NOT NULL, status TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS packages(package_id TEXT PRIMARY KEY, order_id TEXT NOT NULL REFERENCES orders,
    value_krw INTEGER NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS assignments(assignment_id TEXT PRIMARY KEY, order_id TEXT NOT NULL REFERENCES orders,
    package_id TEXT NOT NULL REFERENCES packages, courier_id TEXT NOT NULL REFERENCES couriers,
    issued_at INTEGER NOT NULL, valid_until INTEGER NOT NULL, signed_bytes BLOB NOT NULL, signature BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS policies(policy_id TEXT NOT NULL, version INTEGER NOT NULL, policy_cbor BLOB NOT NULL,
    issuer_signature BLOB NOT NULL, PRIMARY KEY(policy_id, version));
CREATE TABLE IF NOT EXISTS status_snapshots(snapshot_id TEXT PRIMARY KEY, package_id TEXT NOT NULL REFERENCES packages,
    status TEXT NOT NULL, seq INTEGER NOT NULL, t_status INTEGER NOT NULL, signed_bytes BLOB NOT NULL, signature BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS oacs(oac_id TEXT PRIMARY KEY, order_id TEXT NOT NULL REFERENCES orders,
    package_id TEXT NOT NULL REFERENCES packages, oac_cbor BLOB NOT NULL, signature BLOB NOT NULL,
    issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS revocations(revocation_id TEXT PRIMARY KEY, subject_type TEXT NOT NULL,
    subject_id TEXT NOT NULL, effective_at INTEGER NOT NULL, reason TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_rev_subject ON revocations(subject_type, subject_id);
CREATE TABLE IF NOT EXISTS handover_events(event_id TEXT PRIMARY KEY, order_id TEXT NOT NULL, package_id TEXT NOT NULL,
    sid BLOB, system TEXT NOT NULL, dshr_bytes BLOB, status TEXT NOT NULL, reason_code TEXT NOT NULL, received_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS fulfillments(package_id TEXT PRIMARY KEY, order_id TEXT NOT NULL UNIQUE,
    accepted_event_id TEXT NOT NULL UNIQUE REFERENCES handover_events(event_id), accepted_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS reconciliation_audit(audit_id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT,
    package_id TEXT, decision TEXT NOT NULL, reason_code TEXT NOT NULL, evaluated_at INTEGER NOT NULL, detail TEXT);
-- lookup indexes (v0.2, DECISIONS D-31): without these, assignment and snapshot lookups by
-- package were full table scans, so SAR and issuance cost grew linearly with queue size
CREATE INDEX IF NOT EXISTS idx_assign_package ON assignments(package_id);
CREATE INDEX IF NOT EXISTS idx_snap_package_seq ON status_snapshots(package_id, seq);
CREATE INDEX IF NOT EXISTS idx_oac_package ON oacs(package_id);
CREATE INDEX IF NOT EXISTS idx_event_package ON handover_events(package_id);
CREATE INDEX IF NOT EXISTS idx_pkg_order ON packages(order_id);
CREATE INDEX IF NOT EXISTS idx_assign_order ON assignments(order_id);
