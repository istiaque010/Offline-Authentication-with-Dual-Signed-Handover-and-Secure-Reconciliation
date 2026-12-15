-- Bob (courier device) local database.
CREATE TABLE IF NOT EXISTS identity(courier_id TEXT PRIMARY KEY, key_ref TEXT NOT NULL, public_key BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS trust(name TEXT PRIMARY KEY, public_key BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS policy(policy_id TEXT NOT NULL, version INTEGER NOT NULL, blob_b BLOB NOT NULL,
    blob_s BLOB NOT NULL, PRIMARY KEY(policy_id, version));
CREATE TABLE IF NOT EXISTS assignments(package_id TEXT PRIMARY KEY, order_id TEXT NOT NULL, blob_b BLOB NOT NULL,
    blob_s BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS status_cache(package_id TEXT PRIMARY KEY, seq INTEGER NOT NULL, blob_b BLOB NOT NULL,
    blob_s BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(sid BLOB PRIMARY KEY, package_id TEXT NOT NULL, challenge_cbor BLOB NOT NULL,
    state TEXT NOT NULL, is_probe INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS used_sids(sid BLOB PRIMARY KEY, consumed_at INTEGER);
CREATE TABLE IF NOT EXISTS failed_attempts(package_id TEXT PRIMARY KEY, count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS pending_records(event_id TEXT PRIMARY KEY, package_id TEXT NOT NULL, system TEXT NOT NULL,
    complete INTEGER NOT NULL, bundle_cbor BLOB NOT NULL, upload_state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
