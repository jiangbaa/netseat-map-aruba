-- =============================================================================
-- NetSeat Map: 企業互動式座位圖與實體網路拓撲系統 - PostgreSQL 建表腳本
-- 通用架構：支援多樓層/區域平面圖、L2/L3 拓撲、遠端埠位控制、資安阻斷與稽核日誌
-- =============================================================================

-- 1. 樓層與區域平面圖設定表
CREATE TABLE IF NOT EXISTS floorplans (
    floor           VARCHAR(16) PRIMARY KEY,
    building_floor  VARCHAR(16) NOT NULL DEFAULT 'Floor-A',
    unit_code       VARCHAR(16) NOT NULL DEFAULT 'Zone-1',
    display_name    VARCHAR(120) NOT NULL,
    dept_summary    VARCHAR(160),
    rack_count      INTEGER NOT NULL DEFAULT 1,
    idf_room        VARCHAR(48),
    image_url       TEXT,
    width_px        INTEGER DEFAULT 1200,
    height_px       INTEGER DEFAULT 720,
    updated_at      TIMESTAMPTZ DEFAULT NOW()
);

-- 2. 網路設備與伺服器表 (network_devices)
CREATE TABLE IF NOT EXISTS network_devices (
    switch_id           VARCHAR(40) PRIMARY KEY,
    hostname            VARCHAR(128) NOT NULL UNIQUE,
    mgmt_ip             INET NOT NULL,
    vendor              VARCHAR(64) NOT NULL,
    model               VARCHAR(140) NOT NULL,
    os_version          VARCHAR(64),
    port_count          INTEGER NOT NULL DEFAULT 48,
    uplink_count        INTEGER NOT NULL DEFAULT 4,
    port_speed_spec     VARCHAR(32) DEFAULT '1G PoE+',
    poe_capable         BOOLEAN DEFAULT TRUE,
    device_role         VARCHAR(32) DEFAULT 'access_switch', -- firewall / core_switch / access_switch / wireless_ap / server
    floor               VARCHAR(16) REFERENCES floorplans(floor) ON UPDATE CASCADE,
    idf_room            VARCHAR(48),
    rack_name           VARCHAR(48),
    rack_unit           VARCHAR(24),
    parent_device_id    VARCHAR(40),
    uplink_port         VARCHAR(32),
    parent_port         VARCHAR(32),
    device_status       VARCHAR(16) NOT NULL DEFAULT 'up',
    cpu_pct             NUMERIC(5,2) DEFAULT 0.0,
    mem_pct             NUMERIC(5,2) DEFAULT 0.0,
    pos_x               NUMERIC(5,2),
    pos_y               NUMERIC(5,2),
    connected_clients   INTEGER DEFAULT 0,
    zabbix_host_id      VARCHAR(32),
    serial_number       VARCHAR(64),
    asset_tag           VARCHAR(48),
    purchase_date       DATE,
    warranty_expiry     DATE,
    maintenance_vendor  VARCHAR(96),
    maintenance_contract_no VARCHAR(64),
    maintenance_expiry  DATE,
    snmp_enabled        BOOLEAN DEFAULT TRUE,
    snmp_version        VARCHAR(8),
    snmp_community      VARCHAR(64),
    led_mode            VARCHAR(16) DEFAULT 'normal',
    ap_vlan             INTEGER,
    ap_mac              VARCHAR(32),
    ssh_enabled         BOOLEAN DEFAULT TRUE,
    rest_api_enabled    BOOLEAN DEFAULT TRUE,
    created_at          TIMESTAMPTZ DEFAULT NOW()
);

-- 3. 配線跳接表 (patch_panels)
CREATE TABLE IF NOT EXISTS patch_panels (
    jack_id         VARCHAR(32) PRIMARY KEY,
    idf_room        VARCHAR(48) NOT NULL,
    rack_name       VARCHAR(48) DEFAULT 'Rack-01',
    patch_panel_pos VARCHAR(32),
    switch_id       VARCHAR(40) NOT NULL REFERENCES network_devices(switch_id) ON UPDATE CASCADE,
    switch_port     VARCHAR(32) NOT NULL,
    notes           TEXT,
    UNIQUE (switch_id, switch_port)
);

-- 4. 平面座位表 (seats)
CREATE TABLE IF NOT EXISTS seats (
    seat_id         VARCHAR(32) PRIMARY KEY,
    floor           VARCHAR(16) NOT NULL REFERENCES floorplans(floor) ON UPDATE CASCADE,
    zone            VARCHAR(64),
    seat_type       VARCHAR(24) NOT NULL DEFAULT 'workstation',
    pos_x           NUMERIC(5,2) NOT NULL CHECK (pos_x >= 0 AND pos_x <= 100),
    pos_y           NUMERIC(5,2) NOT NULL CHECK (pos_y >= 0 AND pos_y <= 100),
    jack_id         VARCHAR(32) UNIQUE REFERENCES patch_panels(jack_id) ON UPDATE CASCADE ON DELETE SET NULL,
    expected_mac    MACADDR,
    updated_at      TIMESTAMPTZ DEFAULT NOW()
);

-- 5. 人員分機表 (employees)
CREATE TABLE IF NOT EXISTS employees (
    emp_id          VARCHAR(32) PRIMARY KEY,
    name            VARCHAR(64) NOT NULL,
    dept            VARCHAR(64) NOT NULL,
    title           VARCHAR(64),
    ext_number      VARCHAR(16) UNIQUE,
    email           VARCHAR(128),
    ad_account      VARCHAR(64),
    seat_id         VARCHAR(32) UNIQUE REFERENCES seats(seat_id) ON UPDATE CASCADE ON DELETE SET NULL,
    updated_at      TIMESTAMPTZ DEFAULT NOW()
);

-- 5b. Client 端電腦資產與硬碟健康度表 (client_assets)
CREATE TABLE IF NOT EXISTS client_assets (
    asset_id            VARCHAR(40) PRIMARY KEY,
    hostname            VARCHAR(128) NOT NULL,
    seat_id             VARCHAR(32) REFERENCES seats(seat_id) ON UPDATE CASCADE ON DELETE SET NULL,
    floor               VARCHAR(16),
    emp_name            VARCHAR(64),
    dept                VARCHAR(64),
    mac_address         VARCHAR(32),
    ip_address          VARCHAR(48),
    manufacturer        VARCHAR(64),
    model               VARCHAR(128),
    serial_number       VARCHAR(64),
    asset_tag           VARCHAR(48),
    os_name             VARCHAR(96),
    cpu_model           VARCHAR(128),
    cpu_cores           INTEGER DEFAULT 8,
    ram_gb              INTEGER DEFAULT 16,
    storage_summary     VARCHAR(128),
    disk_model          VARCHAR(128),
    disk_type           VARCHAR(32) DEFAULT 'NVMe SSD',
    disk_health_status  VARCHAR(24) NOT NULL DEFAULT 'healthy', -- healthy / warning / critical / unknown
    disk_health_pct     INTEGER DEFAULT 100,
    disk_temp_c         INTEGER DEFAULT 36,
    disk_bad_sectors    INTEGER DEFAULT 0,
    disk_power_on_hours INTEGER DEFAULT 0,
    disk_detail         TEXT,
    purchase_date       DATE,
    warranty_expiry     DATE,
    report_source       VARCHAR(32) DEFAULT 'powershell_gpo',
    last_reported_at    TIMESTAMPTZ DEFAULT NOW()
);

-- 6. 動態偵測快取與流量遙測表 (active_bindings)
CREATE TABLE IF NOT EXISTS active_bindings (
    switch_id           VARCHAR(40) NOT NULL REFERENCES network_devices(switch_id) ON DELETE CASCADE,
    switch_port         VARCHAR(32) NOT NULL,
    port_role           VARCHAR(24) DEFAULT 'access',
    port_description    VARCHAR(140),
    mac_address         MACADDR,
    mac_vendor          VARCHAR(64),
    ip_address          INET,
    dhcp_hostname       VARCHAR(96),
    vlan                INTEGER,
    admin_status        VARCHAR(16) NOT NULL DEFAULT 'up',
    port_status         VARCHAR(16) NOT NULL DEFAULT 'down',
    speed_mbps          VARCHAR(16),
    rx_mbps             NUMERIC(8,2) DEFAULT 0.0,
    tx_mbps             NUMERIC(8,2) DEFAULT 0.0,
    utilization_pct     NUMERIC(5,2) DEFAULT 0.0,
    packet_loss_pct     NUMERIC(5,2) DEFAULT 0.0,
    crc_errors          INTEGER DEFAULT 0,
    lldp_device_type    VARCHAR(32),
    lldp_neighbor       VARCHAR(128),
    lldp_remote_port    VARCHAR(40),
    mac_count           INTEGER DEFAULT 1,
    tagged_vlans        VARCHAR(160),
    poe_status          VARCHAR(24) DEFAULT 'off',
    poe_watts           NUMERIC(5,2) DEFAULT 0.0,
    quarantined         BOOLEAN DEFAULT FALSE,
    anomaly_flag        BOOLEAN DEFAULT FALSE,
    anomaly_reason      TEXT,
    last_seen           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (switch_id, switch_port)
);

-- 7. 設備插拔、IP 變更與座位異動歷史軌跡表 (device_history)
CREATE TABLE IF NOT EXISTS device_history (
    history_id      BIGSERIAL PRIMARY KEY,
    event_type      VARCHAR(32) NOT NULL,
    seat_id         VARCHAR(32),
    switch_id       VARCHAR(40),
    switch_port     VARCHAR(32),
    mac_address     VARCHAR(32),
    ip_address      VARCHAR(48),
    old_value       TEXT,
    new_value       TEXT,
    detail          TEXT NOT NULL,
    created_at      TIMESTAMPTZ DEFAULT NOW()
);

-- 8. 維運與告警稽核日誌表 (audit_logs)
CREATE TABLE IF NOT EXISTS audit_logs (
    log_id          BIGSERIAL PRIMARY KEY,
    event_type      VARCHAR(32) NOT NULL,
    operator        VARCHAR(64) DEFAULT 'system',
    target_ref      VARCHAR(64),
    detail          TEXT NOT NULL,
    severity        VARCHAR(16) DEFAULT 'info',
    graylog_sent    BOOLEAN DEFAULT FALSE,
    created_at      TIMESTAMPTZ DEFAULT NOW()
);

-- 9. 系統策略與整合設定表 (system_settings)
CREATE TABLE IF NOT EXISTS system_settings (
    setting_key     VARCHAR(64) PRIMARY KEY,
    setting_value   TEXT NOT NULL,
    updated_at      TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_employees_name ON employees(name);
CREATE INDEX IF NOT EXISTS idx_employees_ext ON employees(ext_number);
CREATE INDEX IF NOT EXISTS idx_employees_dept ON employees(dept);
CREATE INDEX IF NOT EXISTS idx_seats_floor ON seats(floor);
CREATE INDEX IF NOT EXISTS idx_patch_panels_switch ON patch_panels(switch_id, switch_port);
CREATE INDEX IF NOT EXISTS idx_active_bindings_mac ON active_bindings(mac_address);
CREATE INDEX IF NOT EXISTS idx_active_bindings_ip ON active_bindings(ip_address);
CREATE INDEX IF NOT EXISTS idx_active_bindings_status ON active_bindings(port_status, anomaly_flag);
CREATE INDEX IF NOT EXISTS idx_device_history_created ON device_history(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);

CREATE OR REPLACE VIEW v_seat_topology AS
SELECT
    s.seat_id,
    s.floor,
    s.zone,
    s.seat_type,
    s.pos_x,
    s.pos_y,
    s.jack_id,
    s.expected_mac,
    e.emp_id,
    e.name AS emp_name,
    e.dept,
    e.title,
    e.ext_number,
    e.email,
    e.ad_account,
    p.idf_room,
    p.rack_name,
    p.patch_panel_pos,
    p.switch_id,
    p.switch_port,
    nd.hostname AS switch_hostname,
    nd.mgmt_ip AS switch_mgmt_ip,
    nd.vendor AS switch_vendor,
    nd.model AS switch_model,
    nd.device_status AS switch_status,
    ab.port_role,
    ab.port_description,
    ab.mac_address,
    ab.mac_vendor,
    ab.ip_address,
    ab.dhcp_hostname,
    ab.vlan,
    COALESCE(ab.admin_status, 'up') AS admin_status,
    COALESCE(ab.port_status, 'unpatched') AS port_status,
    ab.speed_mbps,
    ab.rx_mbps,
    ab.tx_mbps,
    ab.utilization_pct,
    ab.packet_loss_pct,
    ab.crc_errors,
    ab.lldp_device_type,
    ab.lldp_neighbor,
    ab.poe_status,
    ab.poe_watts,
    COALESCE(ab.quarantined, FALSE) AS quarantined,
    COALESCE(ab.anomaly_flag, FALSE) AS anomaly_flag,
    ab.anomaly_reason,
    ab.last_seen
FROM seats s
LEFT JOIN employees e ON e.seat_id = s.seat_id
LEFT JOIN patch_panels p ON p.jack_id = s.jack_id
LEFT JOIN network_devices nd ON nd.switch_id = p.switch_id
LEFT JOIN active_bindings ab ON ab.switch_id = p.switch_id AND ab.switch_port = p.switch_port;
