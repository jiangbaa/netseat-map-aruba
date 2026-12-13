-- =============================================================================
-- NetSeat Map: 企業互動式座位圖與實體網路拓撲系統 - PostgreSQL 建表腳本
-- 針對 Aruba CX 6100 (48P) 與 Aruba CX 8100 (24P 10G) 最佳化
-- =============================================================================

-- 1. 樓層平面圖設定表 (輔助表)
CREATE TABLE IF NOT EXISTS floorplans (
    floor           VARCHAR(16) PRIMARY KEY,
    display_name    VARCHAR(100) NOT NULL,
    image_url       TEXT,
    width_px        INTEGER DEFAULT 1200,
    height_px       INTEGER DEFAULT 720,
    updated_at      TIMESTAMPTZ DEFAULT NOW()
);

-- 2. 網路設備表 (network_devices)
CREATE TABLE IF NOT EXISTS network_devices (
    switch_id       VARCHAR(32) PRIMARY KEY,       -- 例如: 'SW-5F-6100-01', 'CORE-8100-01'
    hostname        VARCHAR(128) NOT NULL UNIQUE,
    mgmt_ip         INET NOT NULL,
    vendor          VARCHAR(64) NOT NULL,          -- 例如: 'Aruba AOS-CX'
    model           VARCHAR(128) NOT NULL,         -- 例如: 'Aruba CX 6100 48G Class4 PoE 4SFP+', 'Aruba CX 8100 24x10G SFP+ 4x40/100G'
    port_count      INTEGER NOT NULL DEFAULT 48,   -- 主要存取/下行埠數 (6100=48, 8100=24)
    uplink_count    INTEGER NOT NULL DEFAULT 4,    -- 上行高速埠數 (6100=4x10G SFP+, 8100=4x40/100G QSFP28)
    port_speed_spec VARCHAR(32) DEFAULT '1G',      -- '1G PoE+' / '10G SFP+'
    poe_capable     BOOLEAN DEFAULT TRUE,
    device_role     VARCHAR(32) DEFAULT 'access_switch', -- access_switch / core_switch / firewall
    idf_room        VARCHAR(32),
    snmp_enabled    BOOLEAN DEFAULT TRUE,
    ssh_enabled     BOOLEAN DEFAULT TRUE,
    rest_api_enabled BOOLEAN DEFAULT TRUE,
    created_at      TIMESTAMPTZ DEFAULT NOW()
);

-- 3. 配線跳接表 (patch_panels)
CREATE TABLE IF NOT EXISTS patch_panels (
    jack_id         VARCHAR(32) PRIMARY KEY,
    idf_room        VARCHAR(32) NOT NULL,
    patch_panel_pos VARCHAR(32),
    switch_id       VARCHAR(32) NOT NULL REFERENCES network_devices(switch_id) ON UPDATE CASCADE,
    switch_port     VARCHAR(32) NOT NULL,          -- Aruba AOS-CX 格式: '1/1/1' ~ '1/1/48' (6100), '1/1/1' ~ '1/1/24' (8100)
    notes           TEXT,
    UNIQUE (switch_id, switch_port)
);

-- 4. 平面座位表 (seats)
CREATE TABLE IF NOT EXISTS seats (
    seat_id         VARCHAR(32) PRIMARY KEY,
    floor           VARCHAR(16) NOT NULL REFERENCES floorplans(floor) ON UPDATE CASCADE,
    zone            VARCHAR(64),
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
    seat_id         VARCHAR(32) UNIQUE REFERENCES seats(seat_id) ON UPDATE CASCADE ON DELETE SET NULL,
    updated_at      TIMESTAMPTZ DEFAULT NOW()
);

-- 6. 動態偵測快取表 (active_bindings)
CREATE TABLE IF NOT EXISTS active_bindings (
    switch_id           VARCHAR(32) NOT NULL REFERENCES network_devices(switch_id) ON DELETE CASCADE,
    switch_port         VARCHAR(32) NOT NULL,
    port_role           VARCHAR(24) DEFAULT 'access', -- access / uplink / trunk / server
    port_description    VARCHAR(128),                 -- 交換器介面描述 (interface description)
    mac_address         MACADDR,
    ip_address          INET,
    vlan                INTEGER,
    port_status         VARCHAR(16) NOT NULL DEFAULT 'down',
    speed_mbps          VARCHAR(16),                  -- '1000M' / '10G' / '100G' / 'auto'
    lldp_device_type    VARCHAR(32),
    lldp_neighbor       VARCHAR(128),
    poe_status          VARCHAR(24) DEFAULT 'off',
    poe_watts           NUMERIC(5,2) DEFAULT 0.0,
    anomaly_flag        BOOLEAN DEFAULT FALSE,
    anomaly_reason      TEXT,
    last_seen           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (switch_id, switch_port)
);

-- 7. 維運與告警稽核日誌表 (audit_logs)
CREATE TABLE IF NOT EXISTS audit_logs (
    log_id          BIGSERIAL PRIMARY KEY,
    event_type      VARCHAR(32) NOT NULL,
    operator        VARCHAR(64) DEFAULT 'system',
    target_ref      VARCHAR(64),
    detail          TEXT NOT NULL,
    severity        VARCHAR(16) DEFAULT 'info',
    created_at      TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_employees_name ON employees(name);
CREATE INDEX IF NOT EXISTS idx_employees_ext ON employees(ext_number);
CREATE INDEX IF NOT EXISTS idx_seats_floor ON seats(floor);
CREATE INDEX IF NOT EXISTS idx_patch_panels_switch ON patch_panels(switch_id, switch_port);
CREATE INDEX IF NOT EXISTS idx_active_bindings_mac ON active_bindings(mac_address);
CREATE INDEX IF NOT EXISTS idx_active_bindings_ip ON active_bindings(ip_address);
CREATE INDEX IF NOT EXISTS idx_active_bindings_status ON active_bindings(port_status, anomaly_flag);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);

CREATE OR REPLACE VIEW v_seat_topology AS
SELECT
    s.seat_id,
    s.floor,
    s.zone,
    s.pos_x,
    s.pos_y,
    s.jack_id,
    s.expected_mac,
    e.emp_id,
    e.name AS emp_name,
    e.dept,
    e.title,
    e.ext_number,
    p.idf_room,
    p.patch_panel_pos,
    p.switch_id,
    p.switch_port,
    nd.hostname AS switch_hostname,
    nd.mgmt_ip AS switch_mgmt_ip,
    nd.vendor AS switch_vendor,
    nd.model AS switch_model,
    ab.port_role,
    ab.port_description,
    ab.mac_address,
    ab.ip_address,
    ab.vlan,
    COALESCE(ab.port_status, 'unpatched') AS port_status,
    ab.speed_mbps,
    ab.lldp_device_type,
    ab.lldp_neighbor,
    ab.poe_status,
    ab.poe_watts,
    COALESCE(ab.anomaly_flag, FALSE) AS anomaly_flag,
    ab.anomaly_reason,
    ab.last_seen
FROM seats s
LEFT JOIN employees e ON e.seat_id = s.seat_id
LEFT JOIN patch_panels p ON p.jack_id = s.jack_id
LEFT JOIN network_devices nd ON nd.switch_id = p.switch_id
LEFT JOIN active_bindings ab ON ab.switch_id = p.switch_id AND ab.switch_port = p.switch_port;
