-- Asset/connector tables as created by main at 2ae5f0e (P0 head, m0017 applied): sqlite3 schema dump. Booting this with the P1 code must apply m0018-m0024 and nothing else.
CREATE TABLE assets (
	id VARCHAR NOT NULL, 
	dedup_key VARCHAR(300) NOT NULL, 
	hostname VARCHAR(300), 
	hostname_short VARCHAR(300), 
	ip VARCHAR(64), 
	mac VARCHAR(32), 
	asset_type VARCHAR(14), 
	os VARCHAR(200), 
	os_version VARCHAR(100), 
	criticality VARCHAR(8), 
	exposure VARCHAR(8), 
	owner VARCHAR(200), 
	tags JSON, 
	user_set_fields JSON, 
	vlan VARCHAR(50), 
	switch_port VARCHAR(100), 
	nac_status VARCHAR(50), 
	edr_agent_present BOOLEAN, 
	edr_health VARCHAR(50), 
	last_edr_alert_at DATETIME, 
	active_alert_count INTEGER, 
	sources JSON, 
	risk_score FLOAT, 
	risk_factors JSON, 
	first_seen DATETIME DEFAULT CURRENT_TIMESTAMP, 
	last_seen DATETIME DEFAULT CURRENT_TIMESTAMP, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_asset_dedup UNIQUE (dedup_key)
);
CREATE INDEX ix_assets_hostname_short ON assets (hostname_short);
CREATE INDEX ix_assets_dedup_key ON assets (dedup_key);
CREATE INDEX ix_assets_ip ON assets (ip);
CREATE INDEX ix_assets_hostname ON assets (hostname);
CREATE TABLE asset_alerts (
	id VARCHAR NOT NULL, 
	asset_id VARCHAR NOT NULL, 
	source VARCHAR(50), 
	external_id VARCHAR(200), 
	title VARCHAR(500), 
	severity VARCHAR(20), 
	status VARCHAR(50), 
	technique VARCHAR(100), 
	detected_at DATETIME, 
	raw JSON, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP, 
	PRIMARY KEY (id), 
	FOREIGN KEY(asset_id) REFERENCES assets (id) ON DELETE CASCADE
);
CREATE INDEX ix_asset_alerts_asset_id ON asset_alerts (asset_id);
CREATE TABLE asset_software (
	id VARCHAR NOT NULL, 
	asset_id VARCHAR NOT NULL, 
	name VARCHAR(300) NOT NULL, 
	version VARCHAR(100), 
	vendor VARCHAR(200), 
	source VARCHAR(50), 
	cpe VARCHAR(300), 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP, 
	PRIMARY KEY (id), 
	FOREIGN KEY(asset_id) REFERENCES assets (id) ON DELETE CASCADE
);
CREATE INDEX ix_asset_software_asset_id ON asset_software (asset_id);
CREATE TABLE asset_vulns (
	id VARCHAR NOT NULL, 
	asset_id VARCHAR NOT NULL, 
	cve VARCHAR(50) NOT NULL, 
	title VARCHAR(500), 
	cvss_score FLOAT, 
	epss FLOAT, 
	kev BOOLEAN, 
	source VARCHAR(50), 
	severity VARCHAR(10), 
	risk_score FLOAT, 
	status VARCHAR(20), 
	external_id VARCHAR(200), 
	first_seen DATETIME, 
	last_seen DATETIME, 
	closed_at DATETIME, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_assetvuln UNIQUE (asset_id, cve), 
	FOREIGN KEY(asset_id) REFERENCES assets (id) ON DELETE CASCADE
);
CREATE INDEX ix_asset_vulns_status ON asset_vulns (status);
CREATE INDEX ix_asset_vulns_asset_id ON asset_vulns (asset_id);
CREATE INDEX ix_asset_vulns_cve ON asset_vulns (cve);
CREATE TABLE asset_alerts_vm_backup(
  id TEXT,
  asset_id TEXT,
  source TEXT,
  external_id TEXT,
  title TEXT,
  severity TEXT,
  status TEXT,
  technique TEXT,
  detected_at NUM,
  raw NUM,
  created_at NUM
);
CREATE TABLE connectors (
	id VARCHAR NOT NULL, 
	name VARCHAR(200) NOT NULL, 
	kind VARCHAR(21) NOT NULL, 
	enabled BOOLEAN, 
	base_url VARCHAR(500), 
	config JSON, 
	secrets_enc JSON, 
	last_sync_at DATETIME, 
	last_sync_status VARCHAR(30), 
	last_sync_message TEXT, 
	last_sync_stats JSON, 
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP, 
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP, 
	PRIMARY KEY (id)
);
CREATE TABLE pentest_schema_migrations (name VARCHAR(100) PRIMARY KEY);
-- one-time markers a booted 2ae5f0e database holds (m0013 / m0015 / m0016), so only m0018+ work runs on the next boot
INSERT INTO pentest_schema_migrations (name) VALUES ('m0013_owner_backfill'), ('m0015_vm_alerts_cleanup'), ('m0016_hostname_norm');
