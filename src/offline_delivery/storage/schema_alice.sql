-- Alice (customer device) local database. The private key is stored in a separate key
-- file inside Alice's home; this DB only holds a reference to it.
CREATE TABLE IF NOT EXISTS identity(customer_id TEXT PRIMARY KEY, key_ref TEXT NOT NULL, uv_key_ref TEXT,
    public_key BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS oacs(oac_id TEXT PRIMARY KEY, order_id TEXT NOT NULL, package_id TEXT NOT NULL,
    blob_b BLOB NOT NULL, blob_s BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS challenges(sid BLOB PRIMARY KEY, order_id TEXT NOT NULL, package_id TEXT NOT NULL,
    challenge_cbor BLOB NOT NULL, accepted INTEGER NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS responses(sid BLOB PRIMARY KEY, sig_a BLOB NOT NULL, sig_uv BLOB);
CREATE TABLE IF NOT EXISTS results(sid BLOB PRIMARY KEY, decision TEXT NOT NULL, level TEXT, t_i INTEGER);
CREATE TABLE IF NOT EXISTS handover_acks(sid BLOB PRIMARY KEY, stmt_cbor BLOB NOT NULL, sig_da BLOB NOT NULL);
