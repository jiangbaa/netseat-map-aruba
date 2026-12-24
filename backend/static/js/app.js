/* NetSeat Map Frontend Controller — 5 Core Modules
 * 1. Seat & Floorplan Mapping (PNG/SVG/DXF upload, Wireless AP layer, drag-drop, jack/patch binding)
 * 2. L2/L3 Auto-Discovery Topology & Root Cause Analysis (Firewall -> Core -> Access -> AP & Servers)
 * 3. Switch Front-Panel Chassis & MDF/IDF Rack Elevation
 * 4. Remote Port Control (Enable/Disable, PoE Bounce, VLAN Switch, Quarantine) & Security / Rogue Detection
 * 5. NMS Traffic Bottlenecks, Device Movement History & GELF Audit Logs
 */

const state = {
  health: null,
  floors: [],
  allSeats: [],
  devices: [],
  topology: { nodes: [], edges: [], rca_by_device: {} },
  racks: [],
  rogues: [],
  traffic: { thresholds: { traffic_warn_pct: 75, packet_loss_warn_pct: 0.5 }, bottleneck_count: 0, links: [] },
  history: [],
  logs: [],
  settings: {},

  activeView: 'floorplan',
  activeFloor: '',
  statusFilter: 'all',
  deptFilter: 'all',
  vlanFilter: 'all',
  layerAp: true,
  layerJack: true,
  layerCable: true,

  selectedSeatId: '',
  selectedApId: null,
  selectedSwitchId: '',
  switchPortsCache: {},
  selectedPortInfo: null,

  selectedTopoDeviceId: '',
  topoFilter: 'all',
  chassisVlanFilter: 'all',
  activeRca: null,
  editMode: false,
};

// 高對比 VLAN 色彩表：確保同一 VLAN 在所有交換器與拓撲圖上永遠呈現相同專屬顏色
const VLAN_COLOR_PALETTE = [
  { bg: '#14532d', border: '#22c55e', text: '#dcfce7', chip: '#16a34a', soft: '#dcfce7' }, // 翠綠
  { bg: '#1e3a8a', border: '#60a5fa', text: '#dbeafe', chip: '#2563eb', soft: '#dbeafe' }, // 寶藍
  { bg: '#581c87', border: '#c084fc', text: '#f3e8ff', chip: '#9333ea', soft: '#f3e8ff' }, // 亮紫
  { bg: '#831843', border: '#f472b6', text: '#fce7f3', chip: '#db2777', soft: '#fce7f3' }, // 玫紅
  { bg: '#155e75', border: '#22d3ee', text: '#cffafe', chip: '#0891b2', soft: '#cffafe' }, // 青藍
  { bg: '#713f12', border: '#facc15', text: '#fef9c3', chip: '#ca8a04', soft: '#fef9c3' }, // 金黃
  { bg: '#365314', border: '#a3e635', text: '#ecfccb', chip: '#65a30d', soft: '#ecfccb' }, // 萊姆綠
  { bg: '#701a75', border: '#e879f9', text: '#fae8ff', chip: '#c026d3', soft: '#fae8ff' }, // 紫紅
  { bg: '#064e3b', border: '#34d399', text: '#d1fae5', chip: '#059669', soft: '#d1fae5' }, // 碧綠
  { bg: '#312e81', border: '#818cf8', text: '#e0e7ff', chip: '#4f46e5', soft: '#e0e7ff' }, // 靛藍
  { bg: '#7c2d12', border: '#fb923c', text: '#ffedd5', chip: '#ea580c', soft: '#ffedd5' }, // 暖橘
  { bg: '#4c0519', border: '#fb7185', text: '#ffe4e6', chip: '#e11d48', soft: '#ffe4e6' }, // 緋紅
];

const VLAN_FIXED_INDEX = { 1: 8, 10: 0, 20: 1, 30: 2, 40: 3, 50: 4, 60: 5, 70: 6, 80: 7, 99: 9, 100: 10, 200: 11 };

function getVlanColor(vlan) {
  const num = Number(vlan);
  if (!Number.isFinite(num) || num <= 0) {
    return { bg: '#1e293b', border: '#64748b', text: '#e2e8f0', chip: '#64748b', soft: '#f1f5f9' };
  }
  const idx = VLAN_FIXED_INDEX[num] !== undefined
    ? VLAN_FIXED_INDEX[num]
    : Math.abs((num * 7 + 3) % VLAN_COLOR_PALETTE.length);
  return VLAN_COLOR_PALETTE[idx];
}

const VLAN_OPTIONS = [
  { id: 10, label: 'VLAN 10 — 一般辦公網段' },
  { id: 20, label: 'VLAN 20 — 語音話機網段' },
  { id: 30, label: 'VLAN 30 — 專案/工程網段' },
  { id: 40, label: 'VLAN 40 — 事務機/物聯網' },
  { id: 50, label: 'VLAN 50 — 隔離專網' },
  { id: 60, label: 'VLAN 60 — 無線 AP 網段' },
  { id: 99, label: 'VLAN 99 — 未分配空位' },
  { id: 999, label: 'VLAN 999 — 資安隔離 (Quarantine)' },
];

const IDF_POINT = { x: 88, y: 74 };

function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.remove('show'), 3600);
}

let useStaticMock = Boolean(window.NetSeatStaticMock && window.NetSeatStaticMock.isStaticHost());

async function api(path, opts = {}) {
  if (useStaticMock && window.NetSeatStaticMock) {
    return window.NetSeatStaticMock.handle(path, opts);
  }
  const isForm = opts.body instanceof FormData;
  const hasJsonBody = opts.body !== undefined && !isForm;
  const headers = hasJsonBody ? { 'Content-Type': 'application/json', ...(opts.headers || {}) } : { ...(opts.headers || {}) };
  try {
    const res = await fetch(path, { ...opts, headers });
    if (!res.ok) {
      if (res.status === 404 && path === '/api/health' && window.NetSeatStaticMock) {
        useStaticMock = true;
        return window.NetSeatStaticMock.handle(path, opts);
      }
      let detail = `HTTP ${res.status}`;
      try { const j = await res.json(); detail = j.detail || detail; } catch {}
      const httpErr = new Error(detail);
      httpErr.isHttpError = true;
      throw httpErr;
    }
    return res.json();
  } catch (err) {
    if (!err.isHttpError && path === '/api/health' && window.NetSeatStaticMock && window.NetSeatStaticMock.isStaticHost()) {
      useStaticMock = true;
      return window.NetSeatStaticMock.handle(path, opts);
    }
    throw err;
  }
}

async function loadSwitchPorts(switchId) {
  if (!switchId) return null;
  try {
    const data = await api(`/api/devices/${encodeURIComponent(switchId)}/ports`);
    state.switchPortsCache[switchId] = data;
    return data;
  } catch (err) {
    if (state.switchPortsCache[switchId]) return state.switchPortsCache[switchId];
    throw err;
  }
}

async function loadAllData() {
  const health = await api('/api/health');
  const [floors, seats, devices, topology, racks, rogues, traffic, history, logs, sysSettings, allPorts, infraAssets, clientAssets, apsData] = await Promise.all([
    api('/api/floors'),
    api('/api/seats'),
    api('/api/devices'),
    api('/api/topology'),
    api('/api/racks'),
    api('/api/security/rogues'),
    api('/api/monitoring/traffic'),
    api('/api/history?limit=120'),
    api('/api/audit-logs?limit=80'),
    api('/api/settings'),
    api('/api/devices/all/ports'),
    api('/api/assets/infra'),
    api('/api/clients'),
    api('/api/aps'),
  ]);
  state.health = health;
  state.floors = floors;
  state.allSeats = seats;
  state.devices = devices;
  state.topology = topology;
  state.racks = racks;
  state.rogues = rogues;
  state.traffic = traffic;
  state.history = history;
  state.logs = logs;
  state.settings = sysSettings;
  state.switchPortsCache = allPorts || {};
  state.infraAssets = infraAssets || { summary: { total: 0, expired: 0, expiring_soon: 0, active: 0, warn_days: 60 }, items: [] };
  state.clientAssets = clientAssets || { summary: { total: 0, healthy: 0, warning: 0, critical: 0 }, items: [] };
  state.apsData = apsData || { summary: { total: 0, up: 0, down: 0, led_blinking: 0, led_off: 0, total_clients: 0, total_poe_watts: 0 }, items: [], cores: [], switches: [] };

  // Auto-select initial floor, seat, switch, and topology device dynamically
  if (!state.activeFloor || !floors.some(f => f.floor === state.activeFloor)) {
    state.activeFloor = floors[0] ? floors[0].floor : '';
  }
  if (!state.selectedSeatId || !seats.some(s => s.seat_id === state.selectedSeatId)) {
    const first = seats.find(s => s.floor === state.activeFloor) || seats[0];
    state.selectedSeatId = first ? first.seat_id : '';
  }
  if (!state.selectedSwitchId || !state.switchPortsCache[state.selectedSwitchId]) {
    const firstSw = devices.find(d => d.device_role === 'access_switch') || devices.find(d => d.device_role === 'core_switch');
    state.selectedSwitchId = firstSw ? firstSw.switch_id : Object.keys(state.switchPortsCache)[0] || '';
  }
  if (!state.selectedTopoDeviceId || !topology.nodes.some(n => n.id === state.selectedTopoDeviceId)) {
    const core = topology.nodes.find(n => n.device_role === 'core_switch') || topology.nodes[0];
    state.selectedTopoDeviceId = core ? core.id : '';
  }

  renderChrome();
  renderCurrentView();
}

function switchView(viewName) {
  state.activeView = viewName;
  document.querySelectorAll('.mod-tab').forEach(b => b.classList.toggle('active', b.dataset.view === viewName));
  document.querySelectorAll('.view-pane').forEach(p => p.classList.toggle('active', p.id === `view-${viewName}`));
  renderCurrentView();
}

function renderChrome() {
  const h = state.health;
  if (!h) return;
  const badge = document.getElementById('modeBadge');
  const isProd = h.discovery_mode === 'production';
  badge.className = `env-badge ${isProd ? 'prod' : ''}`;
  badge.textContent = isProd ? `正式內網模式 (${h.database_engine})` : `模擬展示模式 (${h.database_engine})`;

  document.getElementById('navSeatCount').textContent = h.environment_summary.total_seats;
  document.getElementById('navDevCount').textContent = h.environment_summary.total_devices;
  document.getElementById('navRogueCount').textContent = state.rogues.length;
  document.getElementById('navBottleCount').textContent = state.traffic.bottleneck_count;

  const contractAlerts = (state.infraAssets?.summary?.expired || 0) + (state.infraAssets?.summary?.expiring_soon || 0);
  const diskAlerts = (state.clientAssets?.summary?.critical || 0) + (state.clientAssets?.summary?.warning || 0);
  const assetBadge = document.getElementById('navAssetAlertCount');
  if (assetBadge) assetBadge.textContent = contractAlerts + diskAlerts;
  const apBadge = document.getElementById('navApCount');
  if (apBadge) apBadge.textContent = state.apsData?.summary?.total || 0;

  const upSeats = state.allSeats.filter(s => s.health_status === 'normal').length;
  document.getElementById('topKpiStrip').innerHTML = `
    <span>已指派人員 <strong>${h.environment_summary.total_employees}</strong></span>
    <span>在線座位 <strong>${upSeats}/${h.environment_summary.total_seats}</strong></span>
    <span>無線 AP <strong>${state.apsData?.summary?.up || 0}/${state.apsData?.summary?.total || 0}</strong></span>
    <span>合約到期預警 <strong style="color:${contractAlerts ? 'var(--warn)' : 'var(--ok)'}">${contractAlerts}</strong></span>
    <span>硬碟異常 <strong style="color:${diskAlerts ? 'var(--err)' : 'var(--ok)'}">${diskAlerts}</strong></span>
    <span>非法告警 <strong style="color:${state.rogues.length ? 'var(--err)' : 'var(--ok)'}">${state.rogues.length}</strong></span>
  `;
}

function renderCurrentView() {
  if (state.activeView === 'floorplan') renderFloorplanView();
  else if (state.activeView === 'topology') renderTopologyView();
  else if (state.activeView === 'chassis') renderChassisAndRacksView();
  else if (state.activeView === 'security') renderSecurityView();
  else if (state.activeView === 'monitoring') renderMonitoringView();
  else if (state.activeView === 'assets') renderAssetsView();
  else if (state.activeView === 'aps') renderApsView();
}

/* ============================================================================
 * MODULE 1: SEAT & FLOORPLAN MAPPING
 * ============================================================================ */
function drawFloorSvg(floorObj) {
  const svg = document.getElementById('floorSvg');
  const customImg = document.getElementById('customBgImg');
  const resetBtn = document.getElementById('btnResetBg');

  if (floorObj && floorObj.image_url) {
    customImg.src = floorObj.image_url;
    customImg.style.display = 'block';
    svg.style.display = 'none';
    resetBtn.style.display = 'inline-flex';
    return;
  }
  customImg.style.display = 'none';
  resetBtn.style.display = 'none';
  svg.style.display = 'block';

  const fl = floorObj ? floorObj.floor : state.activeFloor;
  const isTwoRack = floorObj && floorObj.rack_count >= 2;
  const swDev = state.devices.find(d => d.floor === fl && d.device_role === 'access_switch');
  const coreDev = state.devices.find(d => d.floor === fl && d.device_role === 'core_switch');
  const servers = state.devices.filter(d => d.floor === fl && d.device_role === 'server');

  const rackSvg = isTwoRack ? `
    <rect x="910" y="422" width="246" height="252" rx="10" fill="#0f172a" stroke="#1e293b" stroke-width="2"/>
    <text x="926" y="448" fill="#f8fafc" font-size="13.5" font-weight="700">${esc(floorObj.idf_room)} (${floorObj.rack_count} 機櫃)</text>
    <rect x="924" y="460" width="218" height="86" rx="6" fill="#1e293b" stroke="#38bdf8"/>
    <text x="934" y="480" fill="#38bdf8" font-size="11.5" font-family="monospace" font-weight="700">Rack-01 網路設備櫃</text>
    <text x="934" y="499" fill="#e2e8f0" font-size="11">${coreDev ? 'Core Switch / Edge Firewall' : 'Patch Panel (PP1 / PP2)'}</text>
    <text x="934" y="516" fill="#86efac" font-size="11" font-family="monospace">${swDev ? esc(swDev.switch_id) : 'Access Switch'}</text>
    <text x="934" y="534" fill="#94a3b8" font-size="10">Uplink 10G LAG → Core</text>
    <rect x="924" y="556" width="218" height="104" rx="6" fill="#1e293b" stroke="#a3e635"/>
    <text x="934" y="576" fill="#bef264" font-size="11.5" font-family="monospace" font-weight="700">Rack-02 伺服器機櫃</text>
    ${servers.slice(0, 4).map((sv, i) => `<text x="934" y="${596 + i * 16}" fill="#cbd5e1" font-size="10" font-family="monospace">• ${esc(sv.switch_id)} (${esc((sv.os_version || '').slice(0, 14))})</text>`).join('')}
  ` : `
    <rect x="910" y="450" width="246" height="224" rx="10" fill="#0f172a" stroke="#1e293b" stroke-width="2"/>
    <text x="926" y="478" fill="#f8fafc" font-size="13.5" font-weight="700">${esc(floorObj ? floorObj.idf_room : fl + '-IDF')} (1 機櫃)</text>
    <rect x="924" y="494" width="218" height="118" rx="6" fill="#1e293b" stroke="#38bdf8"/>
    <text x="934" y="516" fill="#38bdf8" font-size="11.5" font-family="monospace" font-weight="700">Rack-01 網路機櫃</text>
    <text x="934" y="538" fill="#86efac" font-size="11.5" font-family="monospace">${swDev ? esc(swDev.switch_id) : 'Access Switch'}</text>
    <text x="934" y="558" fill="#cbd5e1" font-size="11">Access Switch 48P PoE+</text>
    <text x="934" y="578" fill="#cbd5e1" font-size="11">Patch Panel PP1 / PP2</text>
    <text x="934" y="598" fill="#38bdf8" font-size="10.5" font-family="monospace">10G LAG → Core Switch</text>
    <text x="926" y="646" fill="#94a3b8" font-size="11">管理 IP: ${swDev ? esc(swDev.mgmt_ip) : ''}</text>
  `;

  const apCircles = (state.layerAp && floorObj && floorObj.aps) ? floorObj.aps.map(ap => `
    <circle cx="${ap.pos_x * 12}" cy="${ap.pos_y * 7.2}" r="145" fill="#0ea5e9" fill-opacity="0.06" stroke="#38bdf8" stroke-dasharray="6 5" stroke-width="1.2"/>
  `).join('') : '';

  svg.innerHTML = `
    <rect x="18" y="18" width="1164" height="684" rx="14" fill="#ffffff" stroke="#cbd5e1" stroke-width="2"/>
    <rect x="38" y="42" width="762" height="296" rx="10" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.4"/>
    <text x="56" y="68" fill="#475569" font-size="14" font-weight="700">${esc(fl)} 北側辦公座位區</text>
    <rect x="68" y="156" width="702" height="28" rx="5" fill="#e2e8f0" opacity="0.5"/>
    <rect x="68" y="286" width="702" height="28" rx="5" fill="#e2e8f0" opacity="0.5"/>
    <text x="320" y="368" fill="#94a3b8" font-size="12.5" letter-spacing="5">主要走道 MAIN CORRIDOR</text>
    <rect x="38" y="390" width="762" height="284" rx="10" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.4"/>
    <text x="56" y="416" fill="#475569" font-size="14" font-weight="700">${esc(fl)} 南側辦公座位區</text>
    <rect x="68" y="446" width="702" height="28" rx="5" fill="#e2e8f0" opacity="0.5"/>
    <rect x="68" y="548" width="702" height="28" rx="5" fill="#e2e8f0" opacity="0.5"/>
    <rect x="822" y="42" width="334" height="220" rx="10" fill="#eff6ff" stroke="#93c5fd" stroke-width="1.4"/>
    <text x="840" y="70" fill="#1e40af" font-size="14" font-weight="700">${esc(fl)} 會議室（語音/視訊）</text>
    <rect x="875" y="110" width="230" height="106" rx="20" fill="#dbeafe" stroke="#93c5fd"/>
    <rect x="822" y="278" width="334" height="130" rx="10" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.4"/>
    <text x="840" y="304" fill="#475569" font-size="13.5" font-weight="700">公共事務機 / 影印區</text>
    ${rackSvg}
    ${apCircles}
  `;
}

function renderFloorplanView() {
  const unitWrap = document.getElementById('unitPills');
  unitWrap.innerHTML = state.floors.map(f => `
    <button class="unit-btn ${f.floor === state.activeFloor ? 'active' : ''}" data-floor="${esc(f.floor)}">
      ${esc(f.floor)}
      <span class="rack-tag">${f.rack_count}櫃</span>
      ${f.stats.anomaly ? `<span class="dot dot-anomaly" title="異常 ${f.stats.anomaly}"></span>` : ''}
    </button>
  `).join('');
  unitWrap.querySelectorAll('.unit-btn').forEach(btn => {
    btn.onclick = () => {
      state.activeFloor = btn.dataset.floor;
      state.selectedApId = null;
      const firstSeat = state.allSeats.find(s => s.floor === state.activeFloor);
      if (firstSeat) state.selectedSeatId = firstSeat.seat_id;
      const flSw = state.devices.find(d => d.floor === state.activeFloor && d.device_role === 'access_switch');
      if (flSw) state.selectedSwitchId = flSw.switch_id;
      renderFloorplanView();
    };
  });

  const floorObj = state.floors.find(f => f.floor === state.activeFloor);
  const floorSeats = state.allSeats.filter(s => s.floor === state.activeFloor);

  const deptSel = document.getElementById('deptFilter');
  const depts = [...new Set(floorSeats.map(s => s.dept).filter(Boolean))];
  const curDept = depts.includes(state.deptFilter) ? state.deptFilter : 'all';
  state.deptFilter = curDept;
  deptSel.innerHTML = `<option value="all">本區域全部部門 (${depts.length})</option>` +
    depts.map(d => `<option value="${esc(d)}" ${d === curDept ? 'selected' : ''}>${esc(d)}</option>`).join('');

  const counts = {
    all: floorSeats.length,
    normal: floorSeats.filter(s => s.health_status === 'normal').length,
    anomaly: floorSeats.filter(s => s.health_status === 'anomaly').length,
    blocked: floorSeats.filter(s => s.health_status === 'blocked').length,
    down: floorSeats.filter(s => s.health_status === 'down').length,
    vacant: floorSeats.filter(s => s.health_status === 'vacant').length,
  };
  const pillItems = [
    { key: 'all', label: `全部 ${counts.all}`, dot: '' },
    { key: 'normal', label: `在線 ${counts.normal}`, dot: 'dot-normal' },
    { key: 'anomaly', label: `非法/異常 ${counts.anomaly}`, dot: 'dot-anomaly' },
    { key: 'blocked', label: `已停用/隔離 ${counts.blocked}`, dot: 'dot-blocked' },
    { key: 'down', label: `斷線 ${counts.down}`, dot: 'dot-down' },
    { key: 'vacant', label: `空位 ${counts.vacant}`, dot: 'dot-vacant' },
  ];
  const spWrap = document.getElementById('statusPills');
  spWrap.innerHTML = pillItems.map(it => `
    <button class="pill ${state.statusFilter === it.key ? 'active' : ''}" data-st="${it.key}">
      ${it.dot ? `<span class="dot ${it.dot}"></span>` : ''}${it.label}
    </button>
  `).join('');
  spWrap.querySelectorAll('.pill').forEach(b => {
    b.onclick = () => { state.statusFilter = b.dataset.st; renderFloorplanView(); };
  });

  document.getElementById('mapTitle').textContent = floorObj ? floorObj.display_name : state.activeFloor;
  document.getElementById('mapSub').textContent = floorObj
    ? `${floorObj.dept_summary || ''} · 人員 ${floorObj.stats.employees} / ${floorObj.stats.total} 座位 · 無線 AP × ${floorObj.stats.ap_count} (無線終端 ${floorObj.stats.wireless_clients})`
    : '';

  const rcaBanner = document.getElementById('rcaFloorBanner');
  if (state.activeRca) {
    const impactedOnFloor = state.activeRca.impacted_seat_ids.filter(id => floorSeats.some(s => s.seat_id === id));
    document.getElementById('rcaFloorMsg').textContent =
      `RCA 故障模擬 [${state.activeRca.root_device.switch_id}]：影響 ${state.activeRca.summary.impacted_employees_count} 位人員 / ${state.activeRca.summary.impacted_seats_count} 座位（本區域標示 ${impactedOnFloor.length} 座位）`;
    rcaBanner.classList.add('show');
  } else {
    rcaBanner.classList.remove('show');
  }

  drawFloorSvg(floorObj);
  const layer = document.getElementById('seatLayer');
  layer.innerHTML = '';
  const rcaSet = new Set(state.activeRca ? state.activeRca.impacted_seat_ids : []);

  floorSeats.forEach(seat => {
    const matchStatus = state.statusFilter === 'all' || seat.health_status === state.statusFilter;
    const matchDept = state.deptFilter === 'all' || seat.dept === state.deptFilter;
    const matchVlan = state.vlanFilter === 'all' || String(seat.vlan) === String(state.vlanFilter);
    const visible = matchStatus && matchDept && matchVlan;

    const node = document.createElement('div');
    node.className = [
      'seat-node',
      `status-${seat.health_status}`,
      seat.seat_id === state.selectedSeatId && !state.selectedApId ? 'selected' : '',
      !visible ? 'dimmed' : '',
      rcaSet.has(seat.seat_id) ? 'rca-impact' : '',
    ].join(' ');
    node.style.left = `${seat.pos_x}%`;
    node.style.top = `${seat.pos_y}%`;
    node.title = `${seat.seat_id} · ${seat.emp_name || seat.seat_type} · ${seat.jack_id || ''} → ${seat.switch_id || ''}:${seat.switch_port || ''}`;

    const labelName = seat.emp_name || (seat.seat_type === 'printer' ? '事務機' : seat.seat_type === 'meeting' ? '會議室' : '空位');
    const subText = state.layerJack
      ? (seat.switch_port ? `P${seat.switch_port.split('/').pop()}·${seat.jack_id ? seat.jack_id.split('-').pop() : ''}` : '未跳線')
      : (seat.ext_number ? `#${seat.ext_number}` : `V${seat.vlan ?? '-'}`);

    node.innerHTML = `
      <div class="seat-top"><span>${esc(seat.seat_id.split('-').pop())}</span><span class="dot dot-${seat.health_status}"></span></div>
      <div class="seat-name">${esc(labelName)}</div>
      <div class="seat-sub">${esc(subText)}</div>
    `;

    node.addEventListener('click', () => {
      if (node._justDragged) { node._justDragged = false; return; }
      state.selectedApId = null;
      state.selectedSeatId = seat.seat_id;
      renderFloorplanView();
    });

    node.addEventListener('pointerdown', (e) => {
      if (!state.editMode) return;
      e.preventDefault();
      const rect = document.getElementById('mapStage').getBoundingClientRect();
      let moved = false;
      node.classList.add('dragging');
      node.setPointerCapture(e.pointerId);
      const onMove = (ev) => {
        moved = true;
        seat.pos_x = Number(Math.min(95, Math.max(4, ((ev.clientX - rect.left) / rect.width) * 100)).toFixed(1));
        seat.pos_y = Number(Math.min(93, Math.max(6, ((ev.clientY - rect.top) / rect.height) * 100)).toFixed(1));
        node.style.left = `${seat.pos_x}%`;
        node.style.top = `${seat.pos_y}%`;
        if (state.selectedSeatId === seat.seat_id) renderLinkOverlay();
      };
      const onUp = async (ev) => {
        node.classList.remove('dragging');
        node.releasePointerCapture(ev.pointerId);
        node.removeEventListener('pointermove', onMove);
        node.removeEventListener('pointerup', onUp);
        if (moved) {
          node._justDragged = true;
          try {
            await api(`/api/seats/${encodeURIComponent(seat.seat_id)}`, {
              method: 'PATCH',
              body: JSON.stringify({ pos_x: seat.pos_x, pos_y: seat.pos_y }),
            });
            showToast(`已儲存 ${seat.seat_id} 座標 (${seat.pos_x}%, ${seat.pos_y}%)`);
            renderSeatInspector();
          } catch (err) { showToast(`座標儲存失敗：${err.message}`); }
        }
      };
      node.addEventListener('pointermove', onMove);
      node.addEventListener('pointerup', onUp);
    });
    layer.appendChild(node);
  });

  if (state.layerAp && floorObj && floorObj.aps) {
    floorObj.aps.forEach(ap => {
      const apEl = document.createElement('button');
      apEl.className = `ap-node ${ap.device_status === 'down' || ap.port_status !== 'up' ? 'ap-down' : ''} ${state.selectedApId === ap.switch_id ? 'selected' : ''}`;
      apEl.style.left = `${ap.pos_x}%`;
      apEl.style.top = `${ap.pos_y}%`;
      apEl.innerHTML = `<span>◉</span><span>${esc(ap.switch_id)} (${ap.connected_clients})</span>`;
      apEl.title = `${ap.switch_id} · ${ap.parent_device_id}:${ap.parent_port} · PoE ${ap.poe_watts}W`;
      apEl.onclick = () => { state.selectedApId = ap.switch_id; renderFloorplanView(); };
      layer.appendChild(apEl);
    });
  }

  renderLinkOverlay();
  renderSeatInspector();
}

function renderLinkOverlay() {
  const svg = document.getElementById('linkOverlay');
  if (!state.layerCable) { svg.innerHTML = ''; return; }
  if (state.selectedApId) {
    const fl = state.floors.find(f => f.floor === state.activeFloor);
    const ap = fl && fl.aps ? fl.aps.find(a => a.switch_id === state.selectedApId) : null;
    if (!ap) { svg.innerHTML = ''; return; }
    svg.innerHTML = `
      <line x1="${ap.pos_x}" y1="${ap.pos_y}" x2="${IDF_POINT.x}" y2="${IDF_POINT.y}" stroke="#0284c7" stroke-width="0.45" stroke-dasharray="1.1 0.8"/>
      <circle cx="${IDF_POINT.x}" cy="${IDF_POINT.y}" r="1.1" fill="#0284c7"/>
    `;
    return;
  }
  const seat = state.allSeats.find(s => s.seat_id === state.selectedSeatId && s.floor === state.activeFloor);
  if (!seat || !seat.switch_id) { svg.innerHTML = ''; return; }
  const stroke = seat.health_status === 'anomaly' ? '#d97706' : (seat.health_status === 'down' || seat.health_status === 'blocked') ? '#dc2626' : '#1d4ed8';
  svg.innerHTML = `
    <line x1="${seat.pos_x}" y1="${seat.pos_y}" x2="${IDF_POINT.x}" y2="${IDF_POINT.y}" stroke="${stroke}" stroke-width="0.45" stroke-dasharray="1.1 0.8" opacity="0.9"/>
    <circle cx="${IDF_POINT.x}" cy="${IDF_POINT.y}" r="1.1" fill="${stroke}"/>
  `;
}

function renderSeatInspector() {
  const body = document.getElementById('inspectorBody');
  const title = document.getElementById('inspectorTitle');
  const badge = document.getElementById('inspectorBadge');

  if (state.selectedApId) {
    const fl = state.floors.find(f => f.floor === state.activeFloor);
    const ap = fl && fl.aps ? fl.aps.find(a => a.switch_id === state.selectedApId) : null;
    if (ap) {
      title.textContent = '無線基地台 (AP) 詳情';
      badge.textContent = ap.switch_id;
      body.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <div>
            <div style="font-size:16px;font-weight:700;">${esc(ap.switch_id)}</div>
            <div style="font-size:12px;color:var(--text-muted);">${esc(ap.model)}</div>
          </div>
          <span class="status-chip ${ap.port_status === 'up' ? 'chip-normal' : 'chip-down'}">${ap.port_status === 'up' ? '● 在線服務中' : '● 離線'}</span>
        </div>
        <div class="section-block">
          <div class="section-label"><span>上行交換器與 PoE+ 供電</span><span class="mono">VLAN 60</span></div>
          <div class="kv-grid">
            <div class="kv-k">管理 IP</div><div class="kv-v mono">${esc(ap.mgmt_ip)}</div>
            <div class="kv-k">上層交換器</div><div class="kv-v mono">${esc(ap.parent_device_id)}</div>
            <div class="kv-k">實體埠位</div><div class="kv-v mono" style="color:var(--primary)">${esc(ap.parent_port)}</div>
            <div class="kv-k">PoE+ 供電</div><div class="kv-v mono">${esc(ap.poe_status)} (${ap.poe_watts}W)</div>
            <div class="kv-k">無線連線數</div><div class="kv-v mono">${ap.connected_clients} 台終端</div>
          </div>
        </div>
        <div class="section-block">
          <div class="section-label"><span>無線 AP 一鍵遠端維運</span></div>
          <div class="ops-row">
            <button id="btnApPoeBounce" class="btn btn-sm btn-warn">⚡ 重啟 AP PoE+ 供電</button>
            <button id="btnApJumpSw" class="btn btn-sm btn-primary">🔌 檢視交換器實體埠</button>
          </div>
          <pre id="cliPreview" class="cli-preview"></pre>
        </div>
      `;
      document.getElementById('btnApPoeBounce').onclick = async () => {
        try {
          const res = await api(`/api/ports/${encodeURIComponent(ap.parent_device_id)}/${ap.parent_port}/poe-bounce`, {
            method: 'POST', body: JSON.stringify({ operator: 'it-admin', reason: `重啟無線基地台 ${ap.switch_id}` }),
          });
          showToast(res.message);
          await loadAllData();
          const el = document.getElementById('cliPreview');
          if (el && res.commands_preview) { el.textContent = res.commands_preview.join('\n'); el.classList.add('show'); }
        } catch (err) { showToast(`操作失敗：${err.message}`); }
      };
      document.getElementById('btnApJumpSw').onclick = () => jumpToSwitchPort(ap.parent_device_id, ap.parent_port);
      return;
    }
  }

  title.textContent = '座位與埠位雙向詳情';
  const seat = state.allSeats.find(s => s.seat_id === state.selectedSeatId);
  if (!seat) {
    badge.textContent = '請點選座位';
    body.innerHTML = '<div style="padding:32px;text-align:center;color:var(--text-muted);">點選左側座位或無線 AP 檢視實體拓撲與遠端埠位控制。</div>';
    return;
  }

  badge.textContent = `${seat.floor} · ${seat.seat_id}`;
  const chipMap = {
    normal: ['chip-normal', '● 正常連線 (UP)'],
    anomaly: ['chip-anomaly', '▲ 非法設備告警'],
    blocked: ['chip-blocked', '⛔ 已停用 / 隔離'],
    down: ['chip-down', '● Port Down'],
    vacant: ['chip-vacant', '○ 空位'],
  };
  const [chipCls, chipText] = chipMap[seat.health_status] || chipMap.vacant;
  const isEnabled = seat.admin_status !== 'down' && seat.port_status !== 'admin-down';

  body.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;">
      <div>
        <div style="font-size:16.5px;font-weight:700;">${esc(seat.emp_name || (seat.seat_type === 'meeting' ? '會議室資訊座' : seat.seat_type === 'printer' ? '公共事務機專線' : '未指派空位'))}
          ${seat.ext_number ? `<span class="mono" style="color:var(--primary)">#${esc(seat.ext_number)}</span>` : ''}
        </div>
        <div style="font-size:12px;color:var(--text-muted);">${esc(seat.dept || seat.zone)} ${seat.title ? `· ${esc(seat.title)}` : ''} ${seat.ad_account ? `· ${esc(seat.ad_account)}` : ''}</div>
      </div>
      <span class="status-chip ${chipCls}">${chipText}</span>
    </div>

    ${(seat.anomaly_flag || seat.quarantined || seat.anomaly_reason) ? `
      <div class="alert-box ${seat.quarantined || seat.health_status === 'blocked' ? 'critical' : ''}">
        <strong>異常 / 資安說明：</strong>${esc(seat.anomaly_reason || '偵測到非預期裝置接入')}
        <div class="ops-row">
          ${seat.anomaly_flag && seat.mac_address ? `<button id="btnApproveMac" class="btn btn-sm btn-ok">✓ 核准此 MAC 白名單</button>` : ''}
          ${seat.switch_id && seat.switch_port && !seat.quarantined && seat.anomaly_flag ? `<button id="btnQuickQuarantine" class="btn btn-sm btn-danger">⛔ 立即阻斷此非法設備</button>` : ''}
          ${seat.switch_id && seat.switch_port && seat.quarantined ? `<button id="btnUnblockPort" class="btn btn-sm btn-ok">↺ 解除隔離並恢復</button>` : ''}
        </div>
      </div>
    ` : ''}

    <div class="section-block">
      <div class="section-label">
        <span>一、實體接線（資訊座 ↔ 配線架 ↔ 交換器）</span>
        ${seat.switch_id && seat.switch_port ? `<button id="btnJumpToChassis" class="btn btn-sm" style="padding:2px 7px;font-size:11px;">🔌 反查交換器面板</button>` : ''}
      </div>
      <div class="kv-grid">
        <div class="kv-k">資訊插座</div><div class="kv-v mono">${esc(seat.jack_id || '—')}</div>
        <div class="kv-k">機房 / 跳線架</div><div class="kv-v mono">${esc(seat.idf_room || '—')} ${seat.patch_panel_pos ? `/ ${esc(seat.patch_panel_pos)}` : ''}</div>
        <div class="kv-k">交換器設備</div><div class="kv-v mono">${esc(seat.switch_id || '—')} (${esc(seat.switch_mgmt_ip || '—')})</div>
        <div class="kv-k">實體埠號</div><div class="kv-v mono" style="color:var(--primary)">${esc(seat.switch_port || '—')} (${esc(seat.speed_mbps || 'auto')})</div>
      </div>
    </div>

    <div class="section-block">
      <div class="section-label"><span>二、即時探索與流量遙測（SNMP / LLDP / ARP / DHCP）</span><span class="mono">VLAN ${seat.vlan ?? '—'}</span></div>
      <div class="kv-grid">
        <div class="kv-k">即時 IP / 主機</div><div class="kv-v mono">${esc(seat.ip_address || '—')} ${seat.dhcp_hostname ? `(${esc(seat.dhcp_hostname)})` : ''}</div>
        <div class="kv-k">偵測 MAC</div><div class="kv-v mono">${esc(seat.mac_address || '—')} ${seat.mac_vendor ? `<span style="color:var(--text-muted)">(${esc(seat.mac_vendor)})</span>` : ''}</div>
        <div class="kv-k">核准資產 MAC</div><div class="kv-v mono">${esc(seat.expected_mac || '未綁定')}</div>
        <div class="kv-k">LLDP 裝置</div><div class="kv-v">${esc(seat.lldp_device_type || '—')} ${seat.lldp_neighbor ? `<span class="mono" style="color:var(--text-muted)">(${esc(seat.lldp_neighbor)})</span>` : ''}</div>
        <div class="kv-k">PoE 供電</div><div class="kv-v mono">${esc(seat.poe_status || 'off')} ${seat.poe_watts ? `(${seat.poe_watts}W)` : ''}</div>
        <div class="kv-k">即時流量</div><div class="kv-v mono">Rx ${seat.rx_mbps || 0} / Tx ${seat.tx_mbps || 0} Mbps (${seat.utilization_pct || 0}%)</div>
      </div>
    </div>

    ${(() => {
      const pc = (state.clientAssets?.items || []).find(c => c.seat_id === seat.seat_id);
      if (!pc) return '';
      const dCls = pc.disk_health_status === 'critical' ? 'chip-critical' : pc.disk_health_status === 'warning' ? 'chip-warning' : 'chip-normal';
      return `
        <div class="section-block" ${pc.disk_health_status !== 'healthy' ? 'style="border-color:#fca5a5;background:#fef2f2;"' : ''}>
          <div class="section-label">
            <span>電腦硬體與硬碟健康度 (${esc(pc.asset_id)})</span>
            <span class="status-chip ${dCls}">硬碟 ${pc.disk_health_pct}% · ${esc(pc.disk_health_status.toUpperCase())}</span>
          </div>
          <div class="kv-grid">
            <div class="kv-k">型號 / 序號</div><div class="kv-v">${esc(pc.model || '—')} <span class="mono" style="color:var(--text-muted)">(${esc(pc.serial_number || '—')})</span></div>
            <div class="kv-k">CPU / RAM</div><div class="kv-v mono">${esc(pc.cpu_model || '—')} · ${pc.ram_gb || '—'}GB</div>
            <div class="kv-k">硬碟 / 溫度</div><div class="kv-v mono">${esc(pc.storage_summary || '—')} · ${pc.disk_temp_c ?? '—'}°C (錯誤 ${pc.disk_bad_sectors || 0})</div>
          </div>
          ${pc.disk_health_status !== 'healthy' ? `<div style="margin-top:6px;font-size:11.5px;color:#991b1b;"><strong>⚠ 硬碟異常：</strong>${esc(pc.disk_detail || '')}</div>` : ''}
        </div>
      `;
    })()}

    <div class="section-block">
      <div class="section-label"><span>三、交換器一鍵埠位遠端控制</span><span class="mono">Admin: ${isEnabled ? 'UP' : 'DOWN'}</span></div>
      ${seat.switch_id && seat.switch_port ? `
        <div class="ops-row">
          <button id="btnTogglePortAdmin" class="btn btn-sm ${isEnabled ? 'btn-danger' : 'btn-ok'}">
            ${isEnabled ? '⏻ 關閉埠位 (Shutdown)' : '▶ 啟用埠位 (No Shutdown)'}
          </button>
          <button id="btnBouncePoe" class="btn btn-sm btn-warn">⚡ 重啟 PoE 供電</button>
        </div>
        <div class="ops-row">
          <select id="vlanSelect" style="flex:1;">
            ${VLAN_OPTIONS.map(v => `<option value="${v.id}" ${seat.vlan === v.id ? 'selected' : ''}>${esc(v.label)}</option>`).join('')}
          </select>
          <button id="btnChangeVlan" class="btn btn-sm btn-primary">切換 VLAN</button>
        </div>
        <pre id="cliPreview" class="cli-preview"></pre>
      ` : '<div style="font-size:12px;color:var(--text-muted);">尚未指派交換器實體埠位。</div>'}
    </div>

    <div class="section-block">
      <div class="section-label"><span>四、座位與人員異動</span><span class="mono">(${seat.pos_x}%, ${seat.pos_y}%)</span></div>
      <div class="ops-row">
        <input id="editEmpName" type="text" placeholder="人員姓名（清空釋出空位）" value="${esc(seat.emp_name || '')}" style="flex:1;" />
        <input id="editEmpExt" type="text" placeholder="分機" value="${esc(seat.ext_number || '')}" style="width:76px;" />
      </div>
      <div class="ops-row">
        <input id="editEmpDept" type="text" placeholder="部門名稱" value="${esc(seat.dept || '')}" style="flex:1;" />
        <button id="btnSaveEmp" class="btn btn-sm btn-primary">儲存異動</button>
      </div>
    </div>
  `;

  const showCli = (res) => {
    const el = document.getElementById('cliPreview');
    if (el && res.commands_preview) { el.textContent = res.commands_preview.join('\n'); el.classList.add('show'); }
  };

  const btnJumpSw = document.getElementById('btnJumpToChassis');
  if (btnJumpSw) btnJumpSw.onclick = () => jumpToSwitchPort(seat.switch_id, seat.switch_port);

  const btnAdmin = document.getElementById('btnTogglePortAdmin');
  if (btnAdmin) {
    btnAdmin.onclick = async () => {
      try {
        const res = await api(`/api/ports/${encodeURIComponent(seat.switch_id)}/${seat.switch_port}/admin-state`, {
          method: 'POST',
          body: JSON.stringify({ enabled: !isEnabled, operator: 'it-admin', reason: `座位 ${seat.seat_id} 手動${isEnabled ? '停用' : '啟用'}` }),
        });
        showToast(res.message);
        await loadAllData();
        showCli(res);
      } catch (err) { showToast(`執行失敗：${err.message}`); }
    };
  }

  const btnPoe = document.getElementById('btnBouncePoe');
  if (btnPoe) {
    btnPoe.onclick = async () => {
      try {
        const res = await api(`/api/ports/${encodeURIComponent(seat.switch_id)}/${seat.switch_port}/poe-bounce`, {
          method: 'POST', body: JSON.stringify({ operator: 'it-admin', reason: `座位 ${seat.seat_id} 重啟 PoE` }),
        });
        showToast(res.message);
        await loadAllData();
        showCli(res);
      } catch (err) { showToast(`執行失敗：${err.message}`); }
    };
  }

  const btnVlan = document.getElementById('btnChangeVlan');
  if (btnVlan) {
    btnVlan.onclick = async () => {
      const vlan = Number(document.getElementById('vlanSelect').value);
      try {
        const res = await api(`/api/ports/${encodeURIComponent(seat.switch_id)}/${seat.switch_port}/vlan`, {
          method: 'POST', body: JSON.stringify({ vlan, operator: 'it-admin', reason: `座位 ${seat.seat_id} VLAN 變更` }),
        });
        showToast(res.message);
        await loadAllData();
        showCli(res);
      } catch (err) { showToast(`執行失敗：${err.message}`); }
    };
  }

  const btnApprove = document.getElementById('btnApproveMac');
  if (btnApprove) {
    btnApprove.onclick = async () => {
      await api(`/api/seats/${encodeURIComponent(seat.seat_id)}`, { method: 'PATCH', body: JSON.stringify({ expected_mac: seat.mac_address }) });
      await api('/api/discovery/scan', { method: 'POST', body: JSON.stringify({ simulate_event: false, operator: 'it-admin' }) });
      showToast(`已核准 ${seat.mac_address} 為 ${seat.seat_id} 白名單資產`);
      await loadAllData();
    };
  }

  const btnQuar = document.getElementById('btnQuickQuarantine');
  if (btnQuar) {
    btnQuar.onclick = async () => {
      const res = await api(`/api/ports/${encodeURIComponent(seat.switch_id)}/${seat.switch_port}/quarantine`, {
        method: 'POST', body: JSON.stringify({ quarantine: true, mode: 'shutdown', operator: 'it-admin', reason: `座位 ${seat.seat_id} 非法設備阻斷` }),
      });
      showToast(res.message);
      await loadAllData();
      showCli(res);
    };
  }

  const btnUnblock = document.getElementById('btnUnblockPort');
  if (btnUnblock) {
    btnUnblock.onclick = async () => {
      const res = await api(`/api/ports/${encodeURIComponent(seat.switch_id)}/${seat.switch_port}/quarantine`, {
        method: 'POST', body: JSON.stringify({ quarantine: false, mode: 'shutdown', operator: 'it-admin' }),
      });
      showToast(res.message);
      await loadAllData();
      showCli(res);
    };
  }

  document.getElementById('btnSaveEmp').onclick = async () => {
    try {
      await api(`/api/seats/${encodeURIComponent(seat.seat_id)}`, {
        method: 'PATCH',
        body: JSON.stringify({
          emp_name: document.getElementById('editEmpName').value,
          ext_number: document.getElementById('editEmpExt').value || null,
          dept: document.getElementById('editEmpDept').value || null,
        }),
      });
      showToast(`已更新 ${seat.seat_id} 人員綁定並寫入歷史軌跡`);
      await loadAllData();
    } catch (err) { showToast(`更新失敗：${err.message}`); }
  };
}

async function jumpToSwitchPort(switchId, switchPort) {
  state.selectedSwitchId = switchId;
  const data = state.switchPortsCache[switchId] || await loadSwitchPorts(switchId);
  state.selectedPortInfo = data ? data.ports.find(p => p.switch_port === switchPort) || null : null;
  switchView('chassis');
}

function jumpToSeat(floor, seatId) {
  state.activeFloor = floor;
  state.selectedSeatId = seatId;
  state.selectedApId = null;
  switchView('floorplan');
}

/* ============================================================================
 * MODULE 2: L2 / L3 TOPOLOGY & ROOT CAUSE ANALYSIS (RCA)
 * ============================================================================ */
function computeLocalRcaFallback(deviceId) {
  const nodes = state.topology.nodes || [];
  const byId = Object.fromEntries(nodes.map(n => [n.id, n]));
  const root = byId[deviceId];
  if (!root) return null;
  const children = {};
  nodes.forEach(n => {
    if (n.parent_device_id) {
      if (!children[n.parent_device_id]) children[n.parent_device_id] = [];
      children[n.parent_device_id].push(n);
    }
  });
  const impactedIds = [];
  const q = [deviceId];
  const seen = new Set([deviceId]);
  while (q.length) {
    const cur = q.shift();
    impactedIds.push(cur);
    (children[cur] || []).forEach(c => {
      if (!seen.has(c.id)) { seen.add(c.id); q.push(c.id); }
    });
  }
  const impactedSet = new Set(impactedIds);
  const impactedDevs = impactedIds.map(i => byId[i]).filter(Boolean);
  const impactedSeats = state.allSeats.filter(s => s.switch_id && impactedSet.has(s.switch_id));
  const deptCounts = {};
  const floorCounts = {};
  let empCount = 0;
  impactedSeats.forEach(s => {
    floorCounts[s.floor] = (floorCounts[s.floor] || 0) + 1;
    if (s.emp_name) {
      empCount += 1;
      const d = s.dept || '未分類';
      deptCounts[d] = (deptCounts[d] || 0) + 1;
    }
  });
  const aps = impactedDevs.filter(d => d.device_role === 'wireless_ap');
  const srvs = impactedDevs.filter(d => d.device_role === 'server');
  const severity = ['firewall', 'core_switch'].includes(root.device_role) ? 'critical' : root.device_role === 'access_switch' ? 'high' : 'medium';
  return {
    root_device: { switch_id: root.id, model: root.model, device_role: root.device_role, floor: root.floor, idf_room: root.idf_room, device_status: root.device_status },
    severity,
    recommendation: severity === 'critical'
      ? '此為核心骨幹節點，故障將造成全區斷網！建議立即檢查主機房雙電源與 LACP 光纖模組。'
      : `將影響 ${root.floor || ''} 下游連線與設備，請檢查 ${root.idf_room || '機櫃'} 電源與上行光纖鏈路。`,
    summary: {
      impacted_devices_count: impactedDevs.length,
      impacted_aps_count: aps.length,
      impacted_servers_count: srvs.length,
      impacted_seats_count: impactedSeats.length,
      impacted_employees_count: empCount,
      impacted_wireless_clients: aps.reduce((a, b) => a + (b.connected_clients || 0), 0),
      floors_affected: Object.keys(floorCounts).sort(),
    },
    by_department: Object.entries(deptCounts).sort((a, b) => b[1] - a[1]).map(([dept, employees]) => ({ dept, employees })),
    impacted_device_ids: impactedIds,
    impacted_seat_ids: impactedSeats.map(s => s.seat_id),
  };
}

function renderTopologyView() {
  const svg = document.getElementById('topologySvg');
  const filterBar = document.getElementById('topoFilterBar');
  const { nodes = [], edges = [] } = state.topology || {};
  const impactedSet = new Set(state.activeRca ? state.activeRca.impacted_device_ids : []);

  // 彙整全網所有 VLAN 與 Hub 埠數供互動篩選列使用
  const allVlans = (state.topology && state.topology.all_vlans && state.topology.all_vlans.length)
    ? state.topology.all_vlans
    : [...new Set(nodes.flatMap(n => n.active_vlans || []))].sort((a, b) => a - b);
  const totalHubPorts = nodes.reduce((acc, n) => acc + (n.hub_ports_count || 0), 0);

  if (filterBar) {
    const f = state.topoFilter || 'all';
    filterBar.innerHTML = `
      <span style="font-weight:700;color:var(--text-muted);">拓撲高亮篩選：</span>
      <button class="vlan-pill ${f === 'all' ? 'active' : ''}" data-topo-filter="all">全部顯示</button>
      <button class="vlan-pill ${f === 'link:uplink' ? 'active' : ''}" data-topo-filter="link:uplink" style="border-color:#2563eb;color:#1d4ed8;"><span class="vlan-swatch" style="background:#2563eb;"></span>⬆ Uplink</button>
      <button class="vlan-pill ${f === 'link:trunk' ? 'active' : ''}" data-topo-filter="link:trunk" style="border-color:#7c3aed;color:#6d28d9;"><span class="vlan-swatch" style="background:#7c3aed;"></span>⇄ Trunk</button>
      <button class="vlan-pill ${f === 'link:ap' ? 'active' : ''}" data-topo-filter="link:ap" style="border-color:#0d9488;color:#0f766e;"><span class="vlan-swatch" style="background:#0d9488;"></span>📶 無線 AP</button>
      <button class="vlan-pill ${f === 'role:hub' ? 'active' : ''}" data-topo-filter="role:hub" style="border-color:#ea580c;color:#c2410c;"><span class="vlan-swatch" style="background:#ea580c;"></span>⑂ 疑似接 Hub (${totalHubPorts})</button>
      ${allVlans.length ? '<span style="color:var(--border-strong);">|</span><span style="font-weight:700;color:var(--text-muted);">依 VLAN 辨識跨交換器：</span>' : ''}
      ${allVlans.map(v => {
        const vc = getVlanColor(v);
        const isAct = f === `vlan:${v}`;
        return `<button class="vlan-pill ${isAct ? 'active' : ''}" data-topo-filter="vlan:${v}" style="border-color:${vc.chip};background:${isAct ? vc.soft : '#fff'};color:${vc.bg};"><span class="vlan-swatch" style="background:${vc.chip};"></span>VLAN ${v}</button>`;
      }).join('')}
    `;
    filterBar.querySelectorAll('[data-topo-filter]').forEach(btn => {
      btn.onclick = () => {
        const next = btn.dataset.topoFilter;
        state.topoFilter = (state.topoFilter === next && next !== 'all') ? 'all' : next;
        renderTopologyView();
      };
    });
  }

  if (!nodes.length) {
    svg.setAttribute('viewBox', '0 0 1180 320');
    svg.innerHTML = `<text x="590" y="160" text-anchor="middle" fill="#64748b" font-size="14">尚未納管網路設備：請點擊右上角「＋ 新增設備」加入交換器、防火牆或無線 AP。</text>`;
    renderTopoInspector();
    return;
  }

  // 建立子節點 -> 有效父節點對照，讓子設備依父節點 X 座標排序以大幅減少連線交錯
  const effectiveParent = {};
  edges.forEach(e => {
    if (!effectiveParent[e.target]) effectiveParent[e.target] = e.source;
  });
  nodes.forEach(n => {
    if (!effectiveParent[n.id] && (n.effective_parent_id || n.parent_device_id)) {
      effectiveParent[n.id] = n.effective_parent_id || n.parent_device_id;
    }
  });

  // 依角色分層，保留充裕寬高放 VLAN 色塊與 Hub 標記，避免卡片重疊
  const knownRoles = new Set(['firewall', 'core_switch', 'access_switch', 'wireless_ap', 'server']);
  const tierDefs = [
    { key: 'firewall', label: '邊界防火牆（Edge Firewall）', color: '#b45309', items: nodes.filter(n => n.device_role === 'firewall'), w: 240, h: 68, maxCols: 4, gapX: 34, rowGapY: 32 },
    { key: 'core_switch', label: '核心層交換器（Core Switches）', color: '#1d4ed8', items: nodes.filter(n => n.device_role === 'core_switch'), w: 256, h: 86, maxCols: 4, gapX: 34, rowGapY: 34 },
    { key: 'access_switch', label: '接入層交換器（Access Switches · 含 VLAN 與 Hub 偵測）', color: '#0f766e', items: nodes.filter(n => n.device_role === 'access_switch'), w: 214, h: 96, maxCols: 5, gapX: 30, rowGapY: 42 },
    { key: 'wireless_ap', label: '無線基地台（Wireless AP · 依 LLDP 連接交換器）', color: '#0369a1', items: nodes.filter(n => n.device_role === 'wireless_ap'), w: 152, h: 64, maxCols: 7, gapX: 22, rowGapY: 30 },
    { key: 'server', label: '伺服器與監控主機（Servers & Hosts）', color: '#475569', items: nodes.filter(n => n.device_role === 'server' || !knownRoles.has(n.device_role)), w: 204, h: 60, maxCols: 5, gapX: 26, rowGapY: 28 },
  ].filter(t => t.items.length > 0);

  const padX = 52;
  let canvasW = 1220;
  tierDefs.forEach(t => {
    const cols = Math.min(t.maxCols, t.items.length);
    const neededW = cols * t.w + Math.max(0, cols - 1) * t.gapX + padX * 2;
    if (neededW > canvasW) canvasW = neededW;
  });

  const pos = {};
  const nodeBoxes = [];
  const tierHeaders = [];
  let curY = 26;
  const tierGapY = 98; // 充裕層距，確保連線埠號標籤與同列 Trunk 弧線完全不遮擋卡片

  tierDefs.forEach((tier, tIdx) => {
    const sorted = [...tier.items].sort((a, b) => {
      const pa = pos[effectiveParent[a.id]];
      const pb = pos[effectiveParent[b.id]];
      const ax = pa ? pa.x : 99999;
      const bx = pb ? pb.x : 99999;
      if (ax !== bx) return ax - bx;
      const fa = String(a.floor || '');
      const fb = String(b.floor || '');
      if (fa !== fb) return fa.localeCompare(fb);
      return a.id.localeCompare(b.id);
    });

    tierHeaders.push({ y: curY + 12, label: `${tier.label}（${sorted.length}）`, color: tier.color });
    curY += 28;

    const cols = Math.min(tier.maxCols, sorted.length);
    const rowsCount = Math.ceil(sorted.length / cols);
    for (let r = 0; r < rowsCount; r++) {
      const slice = sorted.slice(r * cols, (r + 1) * cols);
      const rowW = slice.length * tier.w + Math.max(0, slice.length - 1) * tier.gapX;
      const startX = (canvasW - rowW) / 2;
      const cy = curY + tier.h / 2;
      slice.forEach((n, ci) => {
        const cx = Math.round(startX + tier.w / 2 + ci * (tier.w + tier.gapX));
        const pObj = { x: cx, y: Math.round(cy), w: tier.w, h: tier.h, rowKey: `${tier.key}-${r}` };
        pos[n.id] = pObj;
        nodeBoxes.push({ l: cx - tier.w / 2 - 4, r: cx + tier.w / 2 + 4, t: pObj.y - tier.h / 2 - 4, b: pObj.y + tier.h / 2 + 4 });
      });
      curY += tier.h + (r < rowsCount - 1 ? tier.rowGapY : 0);
    }
    if (tIdx < tierDefs.length - 1) curY += tierGapY;
  });

  const canvasH = Math.max(520, curY + 42);
  svg.setAttribute('viewBox', `0 0 ${canvasW} ${canvasH}`);
  svg.style.minWidth = `${Math.min(canvasW, 1400)}px`;

  // 判斷目前篩選條件下，節點與連線是否需要高亮
  const activeFilter = state.topoFilter || 'all';
  const filterVlan = activeFilter.startsWith('vlan:') ? Number(activeFilter.slice(5)) : null;
  const filterLink = activeFilter.startsWith('link:') ? activeFilter.slice(5) : null;
  const filterHub = activeFilter === 'role:hub';
  const nodeById = Object.fromEntries(nodes.map(n => [n.id, n]));

  const isEdgeHighlighted = (e) => {
    if (activeFilter === 'all') return true;
    if (filterVlan !== null) {
      const eVlans = e.vlans || [];
      const srcV = nodeById[e.source]?.active_vlans || [];
      const tgtV = nodeById[e.target]?.active_vlans || [];
      return eVlans.includes(filterVlan) || (srcV.includes(filterVlan) && tgtV.includes(filterVlan));
    }
    if (filterLink) return (e.link_type || (e.inferred ? 'inferred' : 'uplink')) === filterLink;
    if (filterHub) return false;
    return true;
  };
  const isNodeHighlighted = (n) => {
    if (activeFilter === 'all') return true;
    if (filterVlan !== null) return (n.active_vlans || []).includes(filterVlan);
    if (filterHub) return (n.hub_ports_count || 0) > 0;
    if (filterLink) return edges.some(e => (e.source === n.id || e.target === n.id) && isEdgeHighlighted(e));
    return true;
  };

  // 避障式連線標籤定位器：優先在層間走廊與連線兩端尋找完全不與卡片或其他標籤重疊的座標
  const placedLabels = [];
  const boxesOverlap = (a, b) => !(a.r <= b.l || b.r <= a.l || a.b <= b.t || b.b <= a.t);
  const placeLabelFree = (anchors, bw, bh) => {
    const offsets = [
      [0, 0], [0, -19], [0, 19], [-42, 0], [42, 0],
      [-42, -19], [42, -19], [-42, 19], [42, 19],
      [0, -38], [0, 38], [-84, 0], [84, 0],
      [-84, -19], [84, -19], [-84, 19], [84, 19],
      [-126, 0], [126, 0], [0, -56], [0, 56],
    ];
    for (const [ax, ay] of anchors) {
      for (const [dx, dy] of offsets) {
        const cx = Math.max(bw / 2 + 8, Math.min(canvasW - bw / 2 - 8, ax + dx));
        const cy = Math.max(bh / 2 + 8, Math.min(canvasH - bh / 2 - 8, ay + dy));
        const box = { l: cx - bw / 2 - 2, r: cx + bw / 2 + 2, t: cy - bh / 2 - 2, b: cy + bh / 2 + 2 };
        if (!nodeBoxes.some(nb => boxesOverlap(box, nb)) && !placedLabels.some(lb => boxesOverlap(box, lb))) {
          placedLabels.push(box);
          return { x: cx, y: cy };
        }
      }
    }
    return null; // 寧可省略標籤（滑鼠懸停仍顯示完整 tooltip），也絕不覆蓋設備卡片或其他標籤
  };

  // 繪製連線（Uplink=藍 / Trunk=紫 / AP=青綠 / Server=灰藍 / Inferred=虛線灰）
  let edgesHtml = '';
  let edgeLabelsHtml = '';
  edges.forEach((e, idx) => {
    const p1 = pos[e.source];
    const p2 = pos[e.target];
    if (!p1 || !p2) return;
    const isImpacted = impactedSet.has(e.target);
    const isDown = e.status === 'down' || isImpacted;
    const isInferred = Boolean(e.inferred);
    const ltype = e.link_type || (isInferred ? 'inferred' : 'uplink');
    const hi = isEdgeHighlighted(e);

    let color = '#2563eb'; // Uplink 藍
    if (ltype === 'trunk') color = '#7c3aed'; // Trunk 紫
    else if (ltype === 'ap') color = '#0d9488'; // AP 青綠
    else if (ltype === 'server') color = '#475569';
    else if (isInferred) color = '#94a3b8';
    if (filterVlan !== null && hi) color = getVlanColor(filterVlan).chip;
    if (e.congested) color = '#d97706';
    if (isDown) color = '#dc2626';

    const dash = isDown ? '6 4' : isInferred ? '4 3' : '';
    const strokeW = (filterVlan !== null && hi) ? 3.0 : (ltype === 'trunk' || e.speed === '10G' ? 2.4 : isInferred ? 1.4 : 1.9);
    const op = hi ? (isInferred ? '0.68' : '0.9') : '0.14';

    let pathD = '';
    let labelAnchors = [];
    if (Math.abs(p1.y - p2.y) < 12) {
      // 同列設備互連（例如 Access Switch 之間 LLDP Trunk）：上方清楚弧線，絕不穿過卡片
      const yTop = p1.y - p1.h / 2;
      const archLift = 30 + (idx % 3) * 16;
      const archY = Math.max(20, yTop - archLift);
      pathD = `M ${p1.x} ${yTop} Q ${(p1.x + p2.x) / 2} ${archY} ${p2.x} ${yTop}`;
      const midX = (p1.x + p2.x) / 2;
      const apexY = (yTop + archY) / 2 - 4;
      labelAnchors = [
        [midX, apexY],
        [midX, yTop - 16],
        [p1.x + (p2.x - p1.x) * 0.25, apexY],
        [p1.x + (p2.x - p1.x) * 0.75, apexY],
      ];
    } else {
      const upper = p1.y < p2.y ? p1 : p2;
      const lower = p1.y < p2.y ? p2 : p1;
      const x1 = upper.x;
      const y1 = upper.y + upper.h / 2;
      const x2 = lower.x;
      const y2 = lower.y - lower.h / 2;
      const midY = y1 + (y2 - y1) * 0.5;
      pathD = `M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}`;
      // 優先放在目標設備正上方走廊（最容易對應到該台設備），其次中段與上端走廊
      labelAnchors = [
        [x2, y2 - 16],
        [x2, y2 - 36],
        [(x1 + x2) / 2, midY],
        [x1, y1 + 16],
      ];
    }

    const spShort = e.source_port ? String(e.source_port).split(',')[0].trim() : '';
    const tpShort = e.target_port ? String(e.target_port).split(',')[0].trim() : '';
    const tooltipTxt = `${e.source}${spShort ? ':' + spShort : ''} ↔ ${e.target}${tpShort ? ':' + tpShort : ''} · ${ltype.toUpperCase()}${e.vlans?.length ? ' · VLAN ' + e.vlans.join(',') : ''}`;
    edgesHtml += `<path d="${pathD}" fill="none" stroke="${color}" stroke-width="${strokeW}" stroke-dasharray="${dash}" opacity="${op}"><title>${esc(tooltipTxt)}</title></path>`;

    // 建立精簡且不重疊的埠位 / Trunk / 負載標籤
    let lbl = '';
    let lblBg = '#ffffff';
    let lblBorder = color;
    let lblText = color;
    if (e.congested) {
      lbl = `${e.utilization_pct}%·丟包${e.packet_loss_pct}%`;
      lblBg = '#fef3c7'; lblBorder = '#f59e0b'; lblText = '#b45309';
    } else if (!isInferred && (spShort || tpShort)) {
      const prefix = ltype === 'trunk' ? '⇄ ' : ltype === 'uplink' ? '⬆ ' : '';
      if (spShort && tpShort && ltype !== 'ap') lbl = `${prefix}${spShort}↔${tpShort}`;
      else if (ltype === 'ap' && spShort) lbl = `${spShort}${e.vlans?.[0] ? `·V${e.vlans[0]}` : ''}`;
      else lbl = `${prefix}${spShort || tpShort}`;
      if (ltype === 'trunk') { lblBg = '#f5f3ff'; lblBorder = '#8b5cf6'; lblText = '#5b21b6'; }
      else if (ltype === 'uplink') { lblBg = '#eff6ff'; lblBorder = '#3b82f6'; lblText = '#1d4ed8'; }
      else if (ltype === 'ap') { lblBg = '#f0fdfa'; lblBorder = '#14b8a6'; lblText = '#0f766e'; }
    }
    if (lbl && hi) {
      const bw = Math.max(48, lbl.length * 5.8 + 12);
      const bh = 16;
      const lp = placeLabelFree(labelAnchors, bw, bh);
      if (lp) {
        edgeLabelsHtml += `
          <g opacity="${hi ? '0.96' : '0.15'}">
            <rect x="${lp.x - bw / 2}" y="${lp.y - bh / 2}" width="${bw}" height="${bh}" rx="4" fill="${lblBg}" stroke="${lblBorder}" stroke-width="1"/>
            <text x="${lp.x}" y="${lp.y + 3}" text-anchor="middle" font-size="8.8" font-family="monospace" font-weight="700" fill="${lblText}">${esc(lbl)}</text>
          </g>
        `;
      }
    }
  });

  // 輔助繪製交換器卡片內的 VLAN 色彩小標籤（方便跨交換器一眼辨識共用 VLAN）
  const renderVlanMiniPills = (vlans, startX, startY, maxW) => {
    if (!vlans || !vlans.length) return '';
    let html = '';
    let cx = startX;
    const shown = vlans.slice(0, 5);
    shown.forEach(v => {
      const vc = getVlanColor(v);
      const txt = `V${v}`;
      const pw = txt.length * 5.6 + 8;
      if (cx + pw > startX + maxW) return;
      const isAct = filterVlan === v;
      html += `
        <rect x="${cx}" y="${startY}" width="${pw}" height="14" rx="3.5" fill="${vc.chip}" stroke="${isAct ? '#0f172a' : 'none'}" stroke-width="${isAct ? 1.5 : 0}"/>
        <text x="${cx + pw / 2}" y="${startY + 10}" text-anchor="middle" font-size="8.2" font-family="monospace" font-weight="700" fill="#ffffff">${txt}</text>
      `;
      cx += pw + 3;
    });
    if (vlans.length > shown.length && cx + 22 <= startX + maxW) {
      html += `<text x="${cx + 2}" y="${startY + 10}" font-size="8.2" font-family="monospace" fill="#64748b">+${vlans.length - shown.length}</text>`;
    }
    return html;
  };

  let nodesHtml = '';
  nodes.forEach(n => {
    const p = pos[n.id];
    if (!p) return;
    const isSel = n.id === state.selectedTopoDeviceId;
    const isImpacted = impactedSet.has(n.id);
    const isDown = n.device_status === 'down';
    const isWarn = n.device_status === 'degraded' || n.anomalies > 0;
    const hi = isNodeHighlighted(n);

    let fill = '#ffffff';
    let stroke = '#94a3b8';
    let titleColor = '#0f172a';
    if (n.device_role === 'firewall') { fill = '#fffbeb'; stroke = '#d97706'; }
    else if (n.device_role === 'core_switch') { fill = '#eff6ff'; stroke = '#1d4ed8'; }
    else if (n.device_role === 'access_switch') { fill = '#ffffff'; stroke = '#0f766e'; }
    else if (n.device_role === 'wireless_ap') { fill = '#f0fdfa'; stroke = '#0d9488'; }
    else if (n.device_role === 'server') { fill = '#f8fafc'; stroke = '#475569'; }
    if (filterVlan !== null && hi) stroke = getVlanColor(filterVlan).chip;
    if (filterHub && hi) { fill = '#fff7ed'; stroke = '#ea580c'; }
    if (isDown || isImpacted) { fill = '#fee2e2'; stroke = '#dc2626'; titleColor = '#991b1b'; }

    const x = p.x - p.w / 2;
    const y = p.y - p.h / 2;
    const dotColor = isDown ? '#dc2626' : isWarn ? '#d97706' : '#16a34a';
    const opAttr = hi ? '' : 'opacity="0.22"';

    if (n.device_role === 'wireless_ap') {
      const apVlan = (n.active_vlans && n.active_vlans[0]) || null;
      nodesHtml += `
        <g class="topo-node" data-dev="${esc(n.id)}" ${opAttr}>
          <rect x="${x}" y="${y}" width="${p.w}" height="${p.h}" rx="8" fill="${fill}" stroke="${isSel ? '#0f172a' : stroke}" stroke-width="${isSel ? 2.6 : 1.6}"/>
          <circle cx="${x + 12}" cy="${y + 16}" r="3.8" fill="${dotColor}"/>
          <text x="${x + 22}" y="${y + 19}" font-size="10.2" font-family="monospace" font-weight="800" fill="${titleColor}">${esc(n.id.slice(0, 15))}</text>
          <text x="${x + 11}" y="${y + 35}" font-size="9.2" font-family="monospace" fill="#334155">${esc(n.mgmt_ip || '—')}</text>
          <text x="${x + 11}" y="${y + 51}" font-size="8.8" font-family="monospace" fill="#0f766e">${esc(n.parent_port ? `Port ${n.parent_port}` : (n.floor || 'Wi-Fi AP'))}${apVlan ? ` · V${apVlan}` : ''}</text>
        </g>
      `;
    } else if (n.device_role === 'server') {
      const osShort = String(n.os_version || n.model || '').slice(0, 22);
      nodesHtml += `
        <g class="topo-node" data-dev="${esc(n.id)}" ${opAttr}>
          <rect x="${x}" y="${y}" width="${p.w}" height="${p.h}" rx="8" fill="${fill}" stroke="${isSel ? '#0f172a' : stroke}" stroke-width="${isSel ? 2.6 : 1.5}"/>
          <circle cx="${x + 12}" cy="${y + 17}" r="4" fill="${dotColor}"/>
          <text x="${x + 22}" y="${y + 21}" font-size="10.5" font-family="monospace" font-weight="700" fill="${titleColor}">${esc(n.id.slice(0, 18))}</text>
          <text x="${x + 12}" y="${y + 37}" font-size="9.5" font-family="monospace" fill="#475569">${esc(n.mgmt_ip || '—')}</text>
          <text x="${x + 12}" y="${y + 51}" font-size="9" fill="#64748b">${esc(osShort)}</text>
        </g>
      `;
    } else if (n.device_role === 'access_switch') {
      const hubBadge = n.hub_ports_count
        ? `<rect x="${x + p.w - 48}" y="${y + 6}" width="42" height="16" rx="4" fill="#ffedd5" stroke="#ea580c"/><text x="${x + p.w - 27}" y="${y + 17}" text-anchor="middle" font-size="8.6" font-weight="700" fill="#c2410c">⑂H×${n.hub_ports_count}</text>`
        : (n.anomalies ? `<rect x="${x + p.w - 30}" y="${y + 6}" width="24" height="16" rx="4" fill="#fef3c7" stroke="#f59e0b"/><text x="${x + p.w - 18}" y="${y + 17}" text-anchor="middle" font-size="9" font-weight="700" fill="#b45309">⚠${n.anomalies}</text>` : '');
      nodesHtml += `
        <g class="topo-node" data-dev="${esc(n.id)}" ${opAttr}>
          <rect x="${x}" y="${y}" width="${p.w}" height="${p.h}" rx="9" fill="${fill}" stroke="${isSel ? '#0f172a' : stroke}" stroke-width="${isSel ? 3 : 1.9}"/>
          <circle cx="${x + 13}" cy="${y + 17}" r="4.3" fill="${dotColor}"/>
          <text x="${x + 23}" y="${y + 21}" font-size="11" font-family="monospace" font-weight="800" fill="${titleColor}">${esc(n.id.slice(0, 16))}</text>
          ${hubBadge}
          <text x="${x + 11}" y="${y + 39}" font-size="9.6" font-family="monospace" fill="#334155">${esc(n.mgmt_ip || '—')} · ${esc(n.floor || '—')}</text>
          <text x="${x + 11}" y="${y + 55}" font-size="9.2" font-family="monospace" fill="#64748b">UP ${n.ports_up}/${n.ports_total} · PoE ${n.poe_watts}W${n.ap_ports_count ? ` · AP×${n.ap_ports_count}` : ''}</text>
          ${renderVlanMiniPills(n.active_vlans, x + 10, y + 68, p.w - 20)}
        </g>
      `;
    } else if (n.device_role === 'core_switch') {
      nodesHtml += `
        <g class="topo-node" data-dev="${esc(n.id)}" ${opAttr}>
          <rect x="${x}" y="${y}" width="${p.w}" height="${p.h}" rx="9" fill="${fill}" stroke="${isSel ? '#0f172a' : stroke}" stroke-width="${isSel ? 3 : 2}"/>
          <circle cx="${x + 14}" cy="${y + 18}" r="4.5" fill="${dotColor}"/>
          <text x="${x + 26}" y="${y + 22}" font-size="11.5" font-family="monospace" font-weight="800" fill="${titleColor}">${esc(n.id.slice(0, 20))}</text>
          <text x="${x + 14}" y="${y + 39}" font-size="9.8" font-family="monospace" fill="#334155">${esc(n.mgmt_ip)} · ${esc(n.idf_room || n.floor || '—')}</text>
          <text x="${x + 14}" y="${y + 54}" font-size="9.2" font-family="monospace" fill="#64748b">${esc(String(n.model || '').slice(0, 28))}</text>
          ${renderVlanMiniPills(n.active_vlans, x + 12, y + 63, p.w - 24)}
        </g>
      `;
    } else {
      nodesHtml += `
        <g class="topo-node" data-dev="${esc(n.id)}" ${opAttr}>
          <rect x="${x}" y="${y}" width="${p.w}" height="${p.h}" rx="9" fill="${fill}" stroke="${isSel ? '#0f172a' : stroke}" stroke-width="${isSel ? 3 : 1.8}"/>
          <circle cx="${x + 14}" cy="${y + 19}" r="4.5" fill="${dotColor}"/>
          <text x="${x + 26}" y="${y + 23}" font-size="11.5" font-family="monospace" font-weight="800" fill="${titleColor}">${esc(n.id.slice(0, 20))}</text>
          <text x="${x + 14}" y="${y + 41}" font-size="10" font-family="monospace" fill="#334155">${esc(n.mgmt_ip)} · ${esc(n.idf_room || n.floor || '—')}</text>
          <text x="${x + 14}" y="${y + 56}" font-size="9.5" font-family="monospace" fill="#64748b">${esc(String(n.model || '').slice(0, 26))}</text>
        </g>
      `;
    }
  });

  const headersHtml = tierHeaders.map(h => `<text x="18" y="${h.y}" fill="${h.color}" font-size="11.5" font-weight="700">${esc(h.label)}</text>`).join('');
  svg.innerHTML = `
    ${headersHtml}
    ${edgesHtml}
    ${nodesHtml}
    ${edgeLabelsHtml}
  `;

  svg.querySelectorAll('.topo-node').forEach(el => {
    el.onclick = () => {
      state.selectedTopoDeviceId = el.dataset.dev;
      renderTopologyView();
    };
  });

  renderTopoInspector();
}

function renderTopoInspector() {
  const box = document.getElementById('topoInspector');
  const badge = document.getElementById('rcaTargetBadge');
  const dev = state.topology.nodes.find(n => n.id === state.selectedTopoDeviceId);
  if (!dev) {
    badge.textContent = '請點選設備';
    box.innerHTML = '<div style="padding:24px;color:var(--text-muted);text-align:center;">點選拓撲圖上的任一設備，檢視詳情與根因影響評估。</div>';
    return;
  }
  badge.textContent = dev.id;
  const rca = (state.topology.rca_by_device && state.topology.rca_by_device[dev.id]) || computeLocalRcaFallback(dev.id);
  if (!rca) return;
  const isDown = dev.device_status === 'down';

  box.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
      <div>
        <div style="font-size:16px;font-weight:700;">${esc(dev.id)}</div>
        <div style="font-size:12px;color:var(--text-muted);">${esc(dev.model)}</div>
      </div>
      <span class="status-chip chip-${dev.device_status}">${dev.device_status.toUpperCase()}</span>
    </div>

    <div class="section-block">
      <div class="section-label"><span>設備基本資訊與健康指標</span><span class="mono">${esc(dev.floor || '—')}</span></div>
      <div class="kv-grid">
        <div class="kv-k">管理 IP</div><div class="kv-v mono">${esc(dev.mgmt_ip)}</div>
        <div class="kv-k">OS / 角色</div><div class="kv-v mono">${esc(dev.os_version || dev.device_role)}</div>
        <div class="kv-k">機房 / 機櫃</div><div class="kv-v">${esc(dev.idf_room || '—')} / ${esc(dev.rack_name || '—')} (${esc(dev.rack_unit || '—')})</div>
        <div class="kv-k">上行連線</div><div class="kv-v mono">${esc(dev.parent_device_id || 'WAN')} ${dev.parent_port ? `(${esc(dev.parent_port)})` : ''}</div>
        <div class="kv-k">CPU / RAM</div><div class="kv-v mono">${dev.cpu_pct}% / ${dev.mem_pct}%</div>
      </div>
      <div class="ops-row">
        ${dev.device_role === 'access_switch' || dev.device_role === 'core_switch' ? `<button id="btnTopoOpenChassis" class="btn btn-sm btn-primary">🔌 開啟交換器實體面板</button>` : ''}
        ${dev.floor ? `<button id="btnTopoOpenFloor" class="btn btn-sm">🗺️ 前往 ${esc(dev.floor)} 座位圖</button>` : ''}
      </div>
    </div>

    <div class="section-block" style="border-color:#fca5a5;background:#fef2f2;">
      <div class="section-label" style="color:#991b1b;">
        <span>根因分析與影響評估 (RCA Blast Radius)</span>
        <span class="status-chip chip-${rca.severity === 'critical' ? 'critical' : 'warning'}">${rca.severity.toUpperCase()}</span>
      </div>
      <div class="kv-grid" style="margin-bottom:8px;">
        <div class="kv-k">受影響座位</div><div class="kv-v mono" style="color:#b91c1c;">${rca.summary.impacted_seats_count} 個座位 (${rca.summary.impacted_employees_count} 位人員)</div>
        <div class="kv-k">受影響 AP</div><div class="kv-v mono">${rca.summary.impacted_aps_count} 台 AP (${rca.summary.impacted_wireless_clients} 無線終端)</div>
        <div class="kv-k">受影響伺服器</div><div class="kv-v mono">${rca.summary.impacted_servers_count} 台</div>
        <div class="kv-k">影響區域</div><div class="kv-v mono">${rca.summary.floors_affected.join(', ') || '無直接座位'}</div>
      </div>
      ${rca.by_department.length ? `
        <div style="font-size:11.5px;margin-bottom:8px;">
          <strong>受影響部門：</strong>
          ${rca.by_department.map(d => `<span class="badge-count alert" style="margin:2px;">${esc(d.dept)} (${d.employees}人)</span>`).join('')}
        </div>
      ` : ''}
      <div style="font-size:11.5px;color:#7f1d1d;background:#fff;padding:7px 9px;border-radius:6px;border:1px solid #fecaca;">
        <strong>維運建議：</strong>${esc(rca.recommendation)}
      </div>
      <div class="ops-row">
        <button id="btnHighlightRca" class="btn btn-sm btn-danger">🎯 於座位圖標示影響範圍</button>
        <button id="btnSimOffline" class="btn btn-sm ${isDown ? 'btn-ok' : 'btn-warn'}">
          ${isDown ? '↺ 恢復設備上線 (UP)' : '⚡ 模擬此設備斷線 (DOWN)'}
        </button>
      </div>
    </div>
  `;

  const btnCh = document.getElementById('btnTopoOpenChassis');
  if (btnCh) btnCh.onclick = async () => { state.selectedSwitchId = dev.id; await loadSwitchPorts(dev.id); switchView('chassis'); };
  const btnFl = document.getElementById('btnTopoOpenFloor');
  if (btnFl) btnFl.onclick = () => { state.activeFloor = dev.floor; switchView('floorplan'); };

  document.getElementById('btnHighlightRca').onclick = () => {
    state.activeRca = rca;
    if (rca.summary.floors_affected.length > 0) state.activeFloor = rca.summary.floors_affected[0];
    showToast(`已標示 ${dev.id} 故障影響範圍：${rca.summary.impacted_employees_count} 位人員 / ${rca.summary.impacted_seats_count} 座位`);
    switchView('floorplan');
  };

  document.getElementById('btnSimOffline').onclick = async () => {
    const nextStatus = isDown ? 'up' : 'down';
    const res = await api(`/api/devices/${encodeURIComponent(dev.id)}/simulate-status`, {
      method: 'POST', body: JSON.stringify({ status: nextStatus, operator: 'it-admin' }),
    });
    state.activeRca = nextStatus === 'down' ? res.impact : null;
    showToast(`設備 ${dev.id} 已切換為 ${nextStatus.toUpperCase()}`);
    await loadAllData();
  };
}

/* ============================================================================
 * MODULE 3: SWITCH CHASSIS FRONT PANEL & MDF/IDF RACK ELEVATIONS
 * ============================================================================ */
async function renderChassisAndRacksView() {
  const container = document.getElementById('chassisContainer');
  const switches = state.devices.filter(d => d.device_role === 'core_switch' || d.device_role === 'access_switch');
  if (!state.switchPortsCache[state.selectedSwitchId] && state.selectedSwitchId) {
    await loadSwitchPorts(state.selectedSwitchId);
  }
  const data = state.switchPortsCache[state.selectedSwitchId];
  if (!data) { container.innerHTML = '<div style="padding:20px;color:var(--text-muted);">尚無納管交換器資料。</div>'; return; }

  const { device, ports } = data;
  const isCore = device.device_role === 'core_switch';
  const mainPorts = ports.filter(p => p.port_num <= device.port_count);
  const uplinkPorts = ports.filter(p => p.port_num > device.port_count);

  const groups = [];
  for (let i = 0; i < mainPorts.length; i += 12) groups.push(mainPorts.slice(i, i + 12));

  const isHubPort = (p) => {
    if (p.port_status !== 'up') return false;
    if (p.port_role === 'hub') return true;
    const isPhone = String(p.lldp_device_type || '').toLowerCase().includes('phone');
    return p.port_role === 'access' && !isPhone && Number(p.mac_count || 0) >= 2;
  };

  const portVlans = (p) => {
    const raw = Array.isArray(p.vlans_list) && p.vlans_list.length
      ? p.vlans_list
      : (p.vlan ? [p.vlan] : []);
    return Array.from(new Set(raw.map(Number).filter(v => Number.isFinite(v) && v > 0))).sort((a, b) => a - b);
  };

  const activeFilter = state.chassisVlanFilter || 'all';
  const matchesFilter = (p) => {
    if (activeFilter === 'all') return true;
    if (activeFilter === 'role:uplink') return p.port_status === 'up' && p.port_role === 'uplink';
    if (activeFilter === 'role:trunk') return p.port_status === 'up' && p.port_role === 'trunk';
    if (activeFilter === 'role:hub') return isHubPort(p);
    if (activeFilter === 'role:ap') return p.port_status === 'up' && p.port_role === 'ap';
    if (activeFilter.startsWith('vlan:')) {
      const targetVlan = Number(activeFilter.slice(5));
      return p.port_status === 'up' && portVlans(p).includes(targetVlan);
    }
    return true;
  };

  // 統計全交換器 VLAN 分佈（便於跨 Switch 對照相同 VLAN 所在埠位）
  const vlanCrossSwitch = new Map();
  switches.forEach(sw => {
    const swData = state.switchPortsCache[sw.switch_id];
    const swPorts = swData ? swData.ports || [] : [];
    const perSwCount = new Map();
    swPorts.forEach(p => {
      if (p.port_status !== 'up') return;
      portVlans(p).forEach(v => {
        perSwCount.set(v, (perSwCount.get(v) || 0) + 1);
      });
    });
    perSwCount.forEach((cnt, v) => {
      if (!vlanCrossSwitch.has(v)) vlanCrossSwitch.set(v, { total: 0, current: 0, switches: [] });
      const entry = vlanCrossSwitch.get(v);
      entry.total += cnt;
      if (sw.switch_id === device.switch_id) entry.current = cnt;
      entry.switches.push({ switch_id: sw.switch_id, floor: sw.floor || '', count: cnt });
    });
  });
  const sortedVlans = Array.from(vlanCrossSwitch.keys()).sort((a, b) => a - b);

  const roleCounts = {
    uplink: ports.filter(p => p.port_status === 'up' && p.port_role === 'uplink').length,
    trunk: ports.filter(p => p.port_status === 'up' && p.port_role === 'trunk').length,
    hub: ports.filter(isHubPort).length,
    ap: ports.filter(p => p.port_status === 'up' && p.port_role === 'ap').length,
  };

  const roleBadgeMeta = (p) => {
    if (p.quarantined || p.port_status === 'admin-down') return { cls: 'p-blocked', tag: 'BLK', label: '停用 / 隔離', style: '', led: '' };
    if (p.anomaly_flag) return { cls: 'p-anomaly', tag: '!', label: '異常 / 非法裝置', style: '', led: '' };
    if (p.port_status === 'up') {
      if (p.port_role === 'uplink') return { cls: 'p-uplink-up', tag: '⬆', label: 'Uplink 上行埠', style: '', led: '' };
      if (p.port_role === 'trunk') return { cls: 'p-trunk-up', tag: '⇄', label: 'Trunk 幹道埠', style: '', led: '' };
      if (isHubPort(p)) return { cls: 'p-hub-up', tag: `⑂${Math.max(2, Number(p.mac_count || 2))}`, label: `疑似下接 Hub (${p.mac_count || 2} MAC)`, style: '', led: '' };
      if (p.port_role === 'ap') return { cls: 'p-ap-up', tag: 'AP', label: '無線 AP 埠', style: '', led: '' };
      if (p.port_role === 'server') return { cls: 'p-server-up', tag: 'SRV', label: '伺服器埠', style: '', led: '' };
      const vc = getVlanColor(p.vlan);
      return {
        cls: 'p-up',
        tag: p.vlan ? `V${p.vlan}` : 'UP',
        label: `Access 終端埠 (VLAN ${p.vlan || '—'})`,
        style: `background:${vc.bg};border-color:${vc.border};color:${vc.text};`,
        led: `background:${vc.border};`,
      };
    }
    if (p.seat_id) return { cls: 'p-down-patched', tag: '—', label: '已跳接離線', style: '', led: '' };
    return { cls: '', tag: '', label: '閒置空埠', style: '', led: '' };
  };

  const renderCell = (p) => {
    const meta = roleBadgeMeta(p);
    const isSel = state.selectedPortInfo && state.selectedPortInfo.switch_id === p.switch_id && state.selectedPortInfo.switch_port === p.switch_port;
    const matched = matchesFilter(p);
    const filterCls = activeFilter === 'all' ? '' : (matched ? 'vlan-focus' : 'vlan-dim');
    const vList = portVlans(p);
    const vlanText = vList.length ? `VLAN ${vList.join(',')}` : '無 VLAN';
    const lldpText = p.lldp_neighbor ? ` · LLDP: ${p.lldp_neighbor}${p.lldp_remote_port ? ' (' + p.lldp_remote_port + ')' : ''}` : '';
    const macText = Number(p.mac_count || 0) >= 2 ? ` · ${p.mac_count} MAC` : '';
    const tip = `${p.switch_port} · ${meta.label} · ${vlanText}${macText}${lldpText} · ${p.emp_name || p.port_description || p.port_status}`;
    return `
      <button class="port-cell ${meta.cls} ${filterCls} ${isSel ? 'active-port' : ''}"
        style="${meta.style}" data-port="${esc(p.switch_port)}" title="${esc(tip)}">
        <span class="port-led" style="${meta.led}"></span>
        <span>${p.port_num}</span>
        <span class="port-tag">${esc(meta.tag)}</span>
      </button>
    `;
  };

  const sel = state.selectedPortInfo && state.selectedPortInfo.switch_id === device.switch_id
    ? state.selectedPortInfo
    : ports.find(p => p.port_status === 'up') || ports[0];

  const selMeta = sel ? roleBadgeMeta(sel) : null;
  const selVlans = sel ? portVlans(sel) : [];
  const activeVlanNum = activeFilter.startsWith('vlan:') ? Number(activeFilter.slice(5)) : null;
  const activeVlanCross = activeVlanNum && vlanCrossSwitch.has(activeVlanNum) ? vlanCrossSwitch.get(activeVlanNum) : null;

  container.innerHTML = `
    <div style="display:flex;flex-wrap:wrap;gap:6px;">
      ${switches.map(d => {
        const swData = state.switchPortsCache[d.switch_id];
        const swPorts = swData ? swData.ports || [] : [];
        const swHubs = swPorts.filter(isHubPort).length;
        const swHasActiveVlan = activeVlanNum ? swPorts.some(p => p.port_status === 'up' && portVlans(p).includes(activeVlanNum)) : false;
        const vcHighlight = activeVlanNum ? getVlanColor(activeVlanNum) : null;
        return `
          <button class="btn btn-sm ${d.switch_id === state.selectedSwitchId ? 'btn-primary' : ''}"
            style="${swHasActiveVlan && d.switch_id !== state.selectedSwitchId ? `border-color:${vcHighlight.chip};box-shadow:0 0 0 1px ${vcHighlight.chip};` : ''}"
            data-sw="${esc(d.switch_id)}">
            ${esc(d.switch_id)} (${esc(d.floor || '')}) · UP ${d.stats.ports_up}/${d.stats.total_ports}
            ${swHubs ? `<span class="badge-count" style="background:#ffedd5;color:#9a3412;">⑂${swHubs}</span>` : ''}
            ${d.stats.ports_anomaly ? `<span class="dot dot-anomaly"></span>` : ''}
          </button>
        `;
      }).join('')}
    </div>

    <div class="vlan-filter-bar" style="border:1px solid var(--border);border-radius:8px;">
      <span style="font-weight:700;color:var(--text-muted);">🎨 角色 / 跨 Switch VLAN 色彩篩選：</span>
      <button class="vlan-pill ${activeFilter === 'all' ? 'active' : ''}" data-cfilter="all">全部埠位</button>
      <button class="vlan-pill ${activeFilter === 'role:uplink' ? 'active' : ''}" data-cfilter="role:uplink" style="border-color:#0284c7;">
        <span class="vlan-swatch" style="background:#0284c7;"></span>⬆ Uplink (${roleCounts.uplink})
      </button>
      <button class="vlan-pill ${activeFilter === 'role:trunk' ? 'active' : ''}" data-cfilter="role:trunk" style="border-color:#7c3aed;">
        <span class="vlan-swatch" style="background:#7c3aed;"></span>⇄ Trunk (${roleCounts.trunk})
      </button>
      <button class="vlan-pill ${activeFilter === 'role:hub' ? 'active' : ''}" data-cfilter="role:hub" style="border-color:#ea580c;">
        <span class="vlan-swatch" style="background:#ea580c;"></span>⑂ 疑似接 Hub (${roleCounts.hub})
      </button>
      <button class="vlan-pill ${activeFilter === 'role:ap' ? 'active' : ''}" data-cfilter="role:ap" style="border-color:#0d9488;">
        <span class="vlan-swatch" style="background:#0d9488;"></span>📶 無線 AP (${roleCounts.ap})
      </button>
      ${sortedVlans.map(v => {
        const vc = getVlanColor(v);
        const info = vlanCrossSwitch.get(v);
        const key = `vlan:${v}`;
        return `
          <button class="vlan-pill ${activeFilter === key ? 'active' : ''}" data-cfilter="${key}"
            style="border-color:${vc.chip};background:${activeFilter === key ? vc.soft : '#fff'};"
            title="全網共 ${info.total} 個埠位使用 VLAN ${v}（本機 ${info.current} 埠）">
            <span class="vlan-swatch" style="background:${vc.chip};"></span>VLAN ${v} (${info.current}/${info.total})
          </button>
        `;
      }).join('')}
      ${activeVlanCross ? `
        <div style="flex-basis:100%;margin-top:4px;padding-top:6px;border-top:1px dashed var(--border);display:flex;flex-wrap:wrap;align-items:center;gap:6px;font-size:11.5px;">
          <strong style="color:${getVlanColor(activeVlanNum).chip};">🔎 跨交換器 VLAN ${activeVlanNum} 分佈：</strong>
          ${activeVlanCross.switches.map(item => `
            <button class="btn btn-sm ${item.switch_id === device.switch_id ? 'btn-primary' : ''}" data-sw-jump="${esc(item.switch_id)}" style="padding:2px 8px;font-size:11px;">
              ${esc(item.switch_id)} (${esc(item.floor)})：${item.count} 埠
            </button>
          `).join('')}
        </div>
      ` : ''}
    </div>

    <div class="chassis-box">
      <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;font-size:12px;">
        <div>
          <strong style="font-size:14px;color:#38bdf8;">${esc(device.switch_id)}</strong>
          <span style="margin-left:8px;color:#cbd5e1;">${esc(device.model)}</span>
        </div>
        <div class="mono" style="color:#94a3b8;">
          IP: ${esc(device.mgmt_ip)} · ${esc(device.idf_room)} · ${esc(device.rack_name || '')} (${esc(device.rack_unit || '')})
        </div>
      </div>
      <div class="chassis-grid">
        ${groups.map(grp => `<div class="port-group">${grp.map(renderCell).join('')}</div>`).join('')}
        ${uplinkPorts.length ? `<div class="port-group" style="border-color:#0284c7;">${uplinkPorts.map(renderCell).join('')}</div>` : ''}
      </div>
      <div style="margin-top:8px;display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;font-size:11px;color:#94a3b8;" class="mono">
        <span>${isCore ? `Port 1/1/1~1/1/${device.port_count} : 核心下連與伺服器光纖埠` : `Port 1/1/1~1/1/${device.port_count} : 依 VLAN 著色存取埠 · 橘色 ⑂N 代表偵測多 MAC 疑似下接 Hub`}</span>
        <span>${uplinkPorts.length ? `右側藍框 : Uplink (⬆) / Trunk (⇄) 高速光纖埠` : ''}</span>
      </div>
    </div>

    ${sel ? `
      <div style="padding:12px 14px;border-radius:8px;border:1px solid var(--border);background:var(--surface-alt);display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;font-size:12.5px;">
        <div style="display:flex;flex-wrap:wrap;gap:10px 14px;align-items:center;">
          <strong class="mono" style="color:var(--primary);">${esc(sel.switch_id)} · ${esc(sel.switch_port)}</strong>
          <span class="status-chip ${sel.quarantined ? 'chip-blocked' : sel.anomaly_flag ? 'chip-anomaly' : sel.port_status === 'up' ? 'chip-normal' : 'chip-vacant'}">
            ${sel.port_status.toUpperCase()} · ${esc(sel.speed_mbps || 'auto')}
          </span>
          <span class="status-chip" style="background:${isHubPort(sel) ? '#ffedd5;color:#9a3412' : sel.port_role === 'trunk' ? '#ede9fe;color:#5b21b6' : sel.port_role === 'uplink' ? '#e0f2fe;color:#0369a1' : sel.port_role === 'ap' ? '#ccfbf1;color:#0f766e' : '#e2e8f0;color:#334155'};">
            ${esc(selMeta.label)}
          </span>
          <span><strong>描述：</strong>${esc(sel.port_description || '—')}</span>
          <span style="display:inline-flex;align-items:center;gap:4px;flex-wrap:wrap;"><strong>VLAN：</strong>${
            selVlans.length
              ? selVlans.map(v => {
                  const vc = getVlanColor(v);
                  return `<span class="mono" style="padding:1px 6px;border-radius:999px;font-size:11px;font-weight:700;background:${vc.soft};color:${vc.bg};border:1px solid ${vc.chip};">V${v}</span>`;
                }).join('')
              : '<span class="mono">—</span>'
          }</span>
          <span><strong>MAC 數：</strong><span class="mono" style="${Number(sel.mac_count || 0) >= 2 && isHubPort(sel) ? 'color:#c2410c;font-weight:800;' : ''}">${sel.mac_count ?? (sel.mac_address ? 1 : 0)}${isHubPort(sel) ? '（疑似下接 Hub）' : ''}</span></span>
          <span><strong>IP：</strong><span class="mono">${esc(sel.ip_address || '—')}</span></span>
          <span><strong>MAC：</strong><span class="mono">${esc(sel.mac_address || '—')}</span></span>
          ${sel.lldp_neighbor ? `<span><strong>LLDP 對端：</strong><span class="mono" style="color:var(--primary);">${esc(sel.lldp_neighbor)}${sel.lldp_remote_port ? ` (${esc(sel.lldp_remote_port)})` : ''}</span></span>` : ''}
          <span><strong>流量：</strong><span class="mono">${sel.rx_mbps}/${sel.tx_mbps}M (${sel.utilization_pct}%)</span></span>
          ${sel.seat_id ? `<span><strong>對應座位：</strong><strong style="color:var(--primary)">${esc(sel.floor)} ${esc(sel.seat_id)} (${esc(sel.emp_name || '空位')})</strong></span>` : ''}
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          ${sel.seat_id ? `<button class="btn btn-sm btn-primary" id="btnChassisJumpSeat">🗺️ 瞬間定位至座位 ${esc(sel.seat_id)}</button>` : ''}
          <button class="btn btn-sm ${sel.admin_status === 'down' ? 'btn-ok' : 'btn-danger'}" id="btnChassisTogglePort">
            ${sel.admin_status === 'down' ? '▶ 啟用 Port' : '⏻ 關閉 Port'}
          </button>
          ${device.poe_capable ? `<button class="btn btn-sm btn-warn" id="btnChassisPoe">⚡ 重啟 PoE</button>` : ''}
        </div>
      </div>
    ` : ''}
  `;

  container.querySelectorAll('[data-sw]').forEach(btn => {
    btn.onclick = async () => {
      state.selectedSwitchId = btn.dataset.sw;
      state.selectedPortInfo = null;
      if (!state.switchPortsCache[state.selectedSwitchId]) await loadSwitchPorts(state.selectedSwitchId);
      renderChassisAndRacksView();
    };
  });

  container.querySelectorAll('[data-sw-jump]').forEach(btn => {
    btn.onclick = async () => {
      state.selectedSwitchId = btn.dataset.swJump;
      state.selectedPortInfo = null;
      if (!state.switchPortsCache[state.selectedSwitchId]) await loadSwitchPorts(state.selectedSwitchId);
      renderChassisAndRacksView();
    };
  });

  container.querySelectorAll('[data-cfilter]').forEach(btn => {
    btn.onclick = () => {
      state.chassisVlanFilter = btn.dataset.cfilter;
      renderChassisAndRacksView();
    };
  });

  container.querySelectorAll('.port-cell').forEach(btn => {
    btn.onclick = () => {
      state.selectedPortInfo = ports.find(x => x.switch_port === btn.dataset.port);
      renderChassisAndRacksView();
    };
  });

  const btnJump = document.getElementById('btnChassisJumpSeat');
  if (btnJump && sel && sel.seat_id) btnJump.onclick = () => jumpToSeat(sel.floor, sel.seat_id);

  const btnToggle = document.getElementById('btnChassisTogglePort');
  if (btnToggle && sel) {
    btnToggle.onclick = async () => {
      const enable = sel.admin_status === 'down';
      const res = await api(`/api/ports/${encodeURIComponent(sel.switch_id)}/${sel.switch_port}/admin-state`, {
        method: 'POST', body: JSON.stringify({ enabled: enable, operator: 'it-admin' }),
      });
      showToast(res.message);
      await loadAllData();
      state.selectedPortInfo = state.switchPortsCache[sel.switch_id].ports.find(x => x.switch_port === sel.switch_port);
      renderChassisAndRacksView();
    };
  }

  const btnPoe = document.getElementById('btnChassisPoe');
  if (btnPoe && sel) {
    btnPoe.onclick = async () => {
      const res = await api(`/api/ports/${encodeURIComponent(sel.switch_id)}/${sel.switch_port}/poe-bounce`, {
        method: 'POST', body: JSON.stringify({ operator: 'it-admin' }),
      });
      showToast(res.message);
      await loadAllData();
    };
  }

  const racksWrap = document.getElementById('racksContainer');
  racksWrap.innerHTML = state.racks.map(room => `
    <div class="rack-room-card">
      <div class="card-header">
        <div>
          <strong style="font-size:13.5px;">${esc(room.floor)} · ${esc(room.idf_room)}</strong>
          <div style="font-size:11px;color:var(--text-muted);">資訊座跳接數：${room.patch_jacks_count} 孔</div>
        </div>
        <span class="status-chip ${room.rack_count >= 2 ? 'chip-info' : 'chip-vacant'}">${room.rack_count} 個機櫃</span>
      </div>
      <div class="rack-cabinets">
        ${room.racks.map(cab => `
          <div class="rack-cabinet">
            <div class="rack-cab-title">${esc(cab.rack_name)}</div>
            <div class="rack-unit-item role-patch">
              <div class="mono" style="color:#94a3b8;">U41 · Patch Panel PP1 / PP2</div>
              <div style="font-size:10px;color:#64748b;">配線架 (${room.patch_jacks_count} 資訊座)</div>
            </div>
            ${cab.devices.map(d => `
              <div class="rack-unit-item role-${d.device_role}" data-rack-dev="${esc(d.switch_id)}" data-rack-role="${esc(d.device_role)}">
                <div style="display:flex;justify-content:space-between;align-items:center;">
                  <strong class="mono">${esc(d.rack_unit)} · ${esc(d.switch_id)}</strong>
                  <span class="dot ${d.device_status === 'up' ? 'dot-ok' : d.device_status === 'down' ? 'dot-err' : 'dot-warn'}"></span>
                </div>
                <div style="font-size:10px;color:#cbd5e1;">${esc(d.os_version || d.model)}</div>
                <div class="mono" style="font-size:9.5px;color:#94a3b8;">${esc(d.mgmt_ip)} · CPU ${d.cpu_pct}%</div>
              </div>
            `).join('')}
          </div>
        `).join('')}
      </div>
    </div>
  `).join('');

  racksWrap.querySelectorAll('[data-rack-dev]').forEach(el => {
    el.onclick = async () => {
      const id = el.dataset.rackDev;
      const role = el.dataset.rackRole;
      if (role === 'core_switch' || role === 'access_switch') {
        state.selectedSwitchId = id;
        state.selectedPortInfo = null;
        if (!state.switchPortsCache[id]) await loadSwitchPorts(id);
        renderChassisAndRacksView();
        window.scrollTo({ top: 0, behavior: 'smooth' });
      } else {
        state.selectedTopoDeviceId = id;
        switchView('topology');
      }
    };
  });
}

/* ============================================================================
 * MODULE 4: SECURITY & ROGUE DEVICE DETECTION
 * ============================================================================ */
function renderSecurityView() {
  const autoBlockEl = document.getElementById('toggleAutoBlock');
  autoBlockEl.checked = Boolean(state.settings.auto_block_rogue);
  document.getElementById('lblQuarantineVlan').textContent = state.settings.quarantine_vlan || 999;

  const activeRogues = state.rogues.filter(r => r.anomaly_flag && !r.quarantined).length;
  const blockedCount = state.rogues.filter(r => r.quarantined).length;

  document.getElementById('secSummaryRow').innerHTML = `
    <div class="metric-box"><div class="metric-label">待處理非法接入告警</div><div class="metric-val" style="color:${activeRogues ? 'var(--err)' : 'var(--ok)'}">${activeRogues}</div></div>
    <div class="metric-box"><div class="metric-label">已資安阻斷 / 隔離埠位</div><div class="metric-val" style="color:var(--warn)">${blockedCount}</div></div>
    <div class="metric-box"><div class="metric-label">自動阻斷策略 (Auto-Block)</div><div class="metric-val" style="font-size:16px;margin-top:8px;color:${state.settings.auto_block_rogue ? 'var(--ok)' : 'var(--text-muted)'}">${state.settings.auto_block_rogue ? '已啟用 (VLAN ' + state.settings.quarantine_vlan + ')' : '僅告警 (手動阻斷)'}</div></div>
    <div class="metric-box"><div class="metric-label">納管核准資產 MAC 數</div><div class="metric-val">${state.allSeats.filter(s => s.expected_mac).length}</div></div>
  `;

  const wrap = document.getElementById('roguesTableWrap');
  if (!state.rogues.length) {
    wrap.innerHTML = '<div style="padding:36px;text-align:center;color:var(--ok);font-weight:600;">目前所有區域均無未授權設備接入。</div>';
    return;
  }

  wrap.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>區域/座位</th><th>使用人員</th><th>Switch / Port</th><th>偵測 MAC / 廠商</th>
          <th>核准 MAC</th><th>IP / VLAN</th><th>狀態</th><th>異常說明</th><th>資安處置</th>
        </tr>
      </thead>
      <tbody>
        ${state.rogues.map(r => `
          <tr>
            <td class="mono"><strong>${esc(r.floor)} · ${esc(r.seat_id)}</strong><br/><span style="color:var(--text-muted)">${esc(r.jack_id || '')}</span></td>
            <td>${esc(r.emp_name || '空位')} ${r.dept ? `<br/><span style="font-size:11px;color:var(--text-muted)">${esc(r.dept)}</span>` : ''}</td>
            <td class="mono">${esc(r.switch_id)}<br/>${esc(r.switch_port)}</td>
            <td class="mono" style="color:var(--err);font-weight:700;">${esc(r.mac_address || '—')}<br/><span style="color:var(--text-muted);font-weight:400;">${esc(r.mac_vendor || r.lldp_neighbor || '')}</span></td>
            <td class="mono">${esc(r.expected_mac || '無 (空位)')}</td>
            <td class="mono">${esc(r.ip_address || '—')}<br/>VLAN ${r.vlan ?? '—'}</td>
            <td><span class="status-chip ${r.quarantined ? 'chip-blocked' : 'chip-anomaly'}">${r.quarantined ? '已阻斷/隔離' : '非法接入'}</span></td>
            <td style="white-space:normal;max-width:260px;">${esc(r.anomaly_reason || '')}</td>
            <td>
              <div style="display:flex;gap:5px;flex-wrap:wrap;">
                <button class="btn btn-sm" data-sec-jump="${esc(r.floor)}|${esc(r.seat_id)}">🗺️ 定位</button>
                ${!r.quarantined ? `
                  <button class="btn btn-sm btn-danger" data-sec-block="${esc(r.switch_id)}|${esc(r.switch_port)}|shutdown">⛔ 關閉阻斷</button>
                  <button class="btn btn-sm btn-warn" data-sec-block="${esc(r.switch_id)}|${esc(r.switch_port)}|quarantine_vlan">隔離 V999</button>
                ` : `
                  <button class="btn btn-sm btn-ok" data-sec-unblock="${esc(r.switch_id)}|${esc(r.switch_port)}">↺ 解除阻斷</button>
                `}
                ${r.mac_address ? `<button class="btn btn-sm btn-ok" data-sec-approve="${esc(r.seat_id)}|${esc(r.mac_address)}">✓ 核准</button>` : ''}
              </div>
            </td>
          </tr>
        `).join('')}
      </tbody>
    </table>
  `;

  wrap.querySelectorAll('[data-sec-jump]').forEach(b => {
    b.onclick = () => { const [fl, sid] = b.dataset.secJump.split('|'); jumpToSeat(fl, sid); };
  });
  wrap.querySelectorAll('[data-sec-block]').forEach(b => {
    b.onclick = async () => {
      const [sw, pt, mode] = b.dataset.secBlock.split('|');
      const res = await api(`/api/ports/${encodeURIComponent(sw)}/${pt}/quarantine`, {
        method: 'POST', body: JSON.stringify({ quarantine: true, mode, operator: 'it-admin' }),
      });
      showToast(res.message);
      await loadAllData();
    };
  });
  wrap.querySelectorAll('[data-sec-unblock]').forEach(b => {
    b.onclick = async () => {
      const [sw, pt] = b.dataset.secUnblock.split('|');
      const res = await api(`/api/ports/${encodeURIComponent(sw)}/${pt}/quarantine`, {
        method: 'POST', body: JSON.stringify({ quarantine: false, mode: 'shutdown', operator: 'it-admin' }),
      });
      showToast(res.message);
      await loadAllData();
    };
  });
  wrap.querySelectorAll('[data-sec-approve]').forEach(b => {
    b.onclick = async () => {
      const [sid, mac] = b.dataset.secApprove.split('|');
      await api(`/api/seats/${encodeURIComponent(sid)}`, { method: 'PATCH', body: JSON.stringify({ expected_mac: mac }) });
      await api('/api/discovery/scan', { method: 'POST', body: JSON.stringify({ simulate_event: false, operator: 'it-admin' }) });
      showToast(`已將 ${mac} 核准加入 ${sid} 資產白名單`);
      await loadAllData();
    };
  });
}

/* ============================================================================
 * MODULE 5: NMS TRAFFIC BOTTLENECKS, DEVICE HISTORY & GELF AUDIT LOGS
 * ============================================================================ */
function renderMonitoringView() {
  const th = state.traffic.thresholds;
  document.getElementById('zabbixMeta').textContent =
    `監控來源：${state.health?.integrations.zabbix_url || ''} · 告警門檻：頻寬 ≥ ${th.traffic_warn_pct}% 或封包遺失 ≥ ${th.packet_loss_warn_pct}% · 目前預警 ${state.traffic.bottleneck_count} 條`;
  document.getElementById('graylogMeta').textContent =
    `GELF 日誌端點：${state.health?.integrations.graylog_gelf_url || ''}`;

  const tWrap = document.getElementById('trafficTableWrap');
  tWrap.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>狀態</th><th>區域</th><th>設備與埠號</th><th>角色</th><th>鏈路描述 / LLDP 鄰居</th>
          <th>速率</th><th>Rx / Tx (Mbps)</th><th>頻寬利用率</th><th>封包遺失 / CRC</th>
        </tr>
      </thead>
      <tbody>
        ${state.traffic.links.map(l => {
          const barCls = l.severity === 'critical' ? 'crit' : l.severity === 'warning' ? 'warn' : '';
          return `
            <tr class="clickable" data-tr-sw="${esc(l.switch_id)}" data-tr-pt="${esc(l.switch_port)}">
              <td><span class="status-chip chip-${l.severity === 'normal' ? 'normal' : l.severity === 'critical' ? 'critical' : 'warning'}">${l.severity === 'normal' ? '正常' : '瓶頸預警'}</span></td>
              <td class="mono">${esc(l.floor || '—')}</td>
              <td class="mono"><strong>${esc(l.switch_id)}</strong> · ${esc(l.switch_port)}</td>
              <td class="mono">${esc(l.port_role)}</td>
              <td>${esc(l.port_description || l.lldp_neighbor || '—')}</td>
              <td class="mono">${esc(l.speed_mbps || '—')}</td>
              <td class="mono">${l.rx_mbps} / ${l.tx_mbps}</td>
              <td class="mono"><span class="util-bar-wrap"><span class="util-bar ${barCls}" style="width:${Math.min(100, l.utilization_pct)}%"></span></span>${l.utilization_pct}%</td>
              <td class="mono" style="color:${l.packet_loss_pct >= th.packet_loss_warn_pct ? 'var(--err)' : 'inherit'};font-weight:${l.packet_loss_pct >= th.packet_loss_warn_pct ? '700' : '400'};">${l.packet_loss_pct}% / ${l.crc_errors || 0}</td>
            </tr>
          `;
        }).join('')}
      </tbody>
    </table>
  `;
  tWrap.querySelectorAll('tr.clickable').forEach(tr => {
    tr.onclick = () => jumpToSwitchPort(tr.dataset.trSw, tr.dataset.trPt);
  });

  const hType = document.getElementById('historyTypeFilter').value;
  const histRows = hType === 'all' ? state.history : state.history.filter(x => x.event_type === hType);
  document.getElementById('historyTableWrap').innerHTML = `
    <table>
      <thead><tr><th>時間 (UTC)</th><th>類型</th><th>座位 / 埠位</th><th>變更前後</th><th>詳細內容</th></tr></thead>
      <tbody>
        ${histRows.map(h => `
          <tr>
            <td class="mono">${esc(String(h.created_at || '').replace('T', ' ').slice(0, 19))}</td>
            <td><span class="status-chip ${h.event_type.includes('rogue') || h.event_type.includes('block') ? 'chip-critical' : h.event_type === 'link_down' ? 'chip-warning' : 'chip-info'}">${esc(h.event_type)}</span></td>
            <td class="mono">${esc(h.seat_id || '—')}<br/>${esc(h.switch_id || '')} ${esc(h.switch_port || '')}</td>
            <td class="mono" style="white-space:normal;">${h.old_value ? `${esc(h.old_value)} → ` : ''}${esc(h.new_value || '—')}</td>
            <td style="white-space:normal;">${esc(h.detail)}</td>
          </tr>
        `).join('')}
      </tbody>
    </table>
  `;

  document.getElementById('auditLogsWrap').innerHTML = `
    <table>
      <thead><tr><th>時間 (UTC)</th><th>等級</th><th>事件 / 操作者</th><th>目標</th><th>GELF</th><th>內容</th></tr></thead>
      <tbody>
        ${state.logs.map(l => `
          <tr>
            <td class="mono">${esc(String(l.created_at || '').replace('T', ' ').slice(0, 19))}</td>
            <td><span class="status-chip chip-${l.severity === 'critical' ? 'critical' : l.severity === 'warning' ? 'warning' : 'normal'}">${esc(l.severity)}</span></td>
            <td class="mono">${esc(l.event_type)}<br/><span style="color:var(--text-muted)">${esc(l.operator)}</span></td>
            <td class="mono">${esc(l.target_ref || '—')}</td>
            <td class="mono">${l.graylog_sent ? '✓ 已送' : '預覽'}</td>
            <td style="white-space:normal;">${esc(l.detail)}</td>
          </tr>
        `).join('')}
      </tbody>
    </table>
  `;
}

/* ============================================================================
 * GLOBAL BI-DIRECTIONAL SEARCH & EVENT LISTENERS
 * ============================================================================ */
function initEvents() {
  document.querySelectorAll('.mod-tab').forEach(btn => {
    btn.onclick = () => switchView(btn.dataset.view);
  });

  const searchInput = document.getElementById('searchInput');
  const searchClear = document.getElementById('searchClear');
  const dropdown = document.getElementById('searchDropdown');

  const updateSearch = () => {
    const q = searchInput.value.trim().toLowerCase();
    searchClear.style.display = q ? 'block' : 'none';
    if (!q) { dropdown.classList.remove('show'); return; }

    const seatHits = state.allSeats.filter(s =>
      [s.seat_id, s.floor, s.zone, s.emp_name, s.dept, s.ext_number, s.jack_id, s.patch_panel_pos, s.switch_id, s.switch_port, s.ip_address, s.mac_address, s.expected_mac, s.dhcp_hostname]
        .some(v => String(v || '').toLowerCase().includes(q))
    ).slice(0, 10);

    const devHits = state.devices.filter(d =>
      [d.switch_id, d.hostname, d.mgmt_ip, d.model, d.floor, d.idf_room]
        .some(v => String(v || '').toLowerCase().includes(q))
    ).slice(0, 5);

    if (!seatHits.length && !devHits.length) {
      dropdown.innerHTML = '<div style="padding:12px;color:var(--text-muted);text-align:center;">找不到符合的人員、座位、IP、MAC 或交換器埠位</div>';
      dropdown.classList.add('show');
      return;
    }

    dropdown.innerHTML = [
      ...seatHits.map(s => `
        <div class="search-hit" data-hit-seat="${esc(s.floor)}|${esc(s.seat_id)}">
          <div>
            <strong>${esc(s.emp_name || '空位')}</strong> ${s.ext_number ? `<span class="mono">#${esc(s.ext_number)}</span>` : ''}
            <span class="mono" style="color:var(--primary);margin-left:4px;">${esc(s.floor)} · ${esc(s.seat_id)}</span>
            <div class="mono" style="font-size:11px;color:var(--text-muted);">${esc(s.switch_id || '')}:${esc(s.switch_port || '')} · ${esc(s.ip_address || '—')} · ${esc(s.mac_address || '—')}</div>
          </div>
          <span class="status-chip chip-${s.health_status}">${s.health_status.toUpperCase()}</span>
        </div>
      `),
      ...devHits.map(d => `
        <div class="search-hit" data-hit-dev="${esc(d.switch_id)}|${esc(d.device_role)}|${esc(d.floor || '')}">
          <div>
            <strong>${esc(d.switch_id)}</strong> <span style="color:var(--text-muted)">${esc(d.model)}</span>
            <div class="mono" style="font-size:11px;color:var(--text-muted);">${esc(d.mgmt_ip)} · ${esc(d.floor || '—')} · ${esc(d.idf_room || '')}</div>
          </div>
          <span class="status-chip chip-info">${esc(d.device_role)}</span>
        </div>
      `),
    ].join('');
    dropdown.classList.add('show');

    dropdown.querySelectorAll('[data-hit-seat]').forEach(el => {
      el.onclick = () => {
        const [fl, sid] = el.dataset.hitSeat.split('|');
        dropdown.classList.remove('show');
        jumpToSeat(fl, sid);
      };
    });
    dropdown.querySelectorAll('[data-hit-dev]').forEach(el => {
      el.onclick = async () => {
        const [id, role, fl] = el.dataset.hitDev.split('|');
        dropdown.classList.remove('show');
        if (role === 'core_switch' || role === 'access_switch') {
          state.selectedSwitchId = id;
          if (!state.switchPortsCache[id]) await loadSwitchPorts(id);
          switchView('chassis');
        } else if (role === 'wireless_ap' && fl) {
          state.activeFloor = fl;
          state.selectedApId = id;
          switchView('floorplan');
        } else {
          state.selectedTopoDeviceId = id;
          switchView('topology');
        }
      };
    });
  };

  searchInput.addEventListener('input', updateSearch);
  searchClear.onclick = () => { searchInput.value = ''; searchClear.style.display = 'none'; dropdown.classList.remove('show'); };
  document.addEventListener('click', (e) => { if (!e.target.closest('.search-box')) dropdown.classList.remove('show'); });

  const triggerScan = async () => {
    try {
      showToast('正在執行全網拓撲探索與監控指標同步...');
      const res = await api('/api/discovery/scan', { method: 'POST', body: JSON.stringify({ simulate_event: true, operator: 'it-admin' }) });
      document.getElementById('scanMeta').textContent = `最近掃描: ${res.scanned_at.replace('T', ' ').slice(0, 19)} UTC`;
      showToast(res.message);
      await loadAllData();
    } catch (err) { showToast(`掃描失敗：${err.message}`); }
  };
  document.getElementById('btnScan').onclick = triggerScan;
  document.getElementById('btnScanSecurity').onclick = triggerScan;

  document.getElementById('deptFilter').onchange = (e) => { state.deptFilter = e.target.value; renderFloorplanView(); };
  document.getElementById('vlanFilter').onchange = (e) => { state.vlanFilter = e.target.value; renderFloorplanView(); };
  document.getElementById('layerAp').onchange = (e) => { state.layerAp = e.target.checked; renderFloorplanView(); };
  document.getElementById('layerJack').onchange = (e) => { state.layerJack = e.target.checked; renderFloorplanView(); };
  document.getElementById('layerCable').onchange = (e) => { state.layerCable = e.target.checked; renderLinkOverlay(); };

  const toggleEdit = (on) => {
    state.editMode = on;
    document.getElementById('btnEditMode').classList.toggle('btn-active', on);
    document.getElementById('editBanner').classList.toggle('show', on);
  };
  document.getElementById('btnEditMode').onclick = () => toggleEdit(!state.editMode);
  document.getElementById('btnFinishEdit').onclick = () => toggleEdit(false);
  document.getElementById('btnClearRca').onclick = () => { state.activeRca = null; renderFloorplanView(); };

  document.getElementById('bgUpload').onchange = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const fd = new FormData();
    fd.append('file', file);
    try {
      const res = await api(`/api/floors/${encodeURIComponent(state.activeFloor)}/image`, { method: 'POST', body: fd });
      showToast(`已上傳並儲存 ${state.activeFloor} 平面圖${res.dxf_converted ? '（CAD DXF 已自動轉為 SVG）' : ''}`);
      await loadAllData();
    } catch (err) { showToast(`平面圖上傳失敗：${err.message}`); }
    e.target.value = '';
  };
  document.getElementById('btnResetBg').onclick = async () => {
    await api(`/api/floors/${encodeURIComponent(state.activeFloor)}/image`, { method: 'DELETE' });
    showToast(`已恢復 ${state.activeFloor} 系統內建向量平面圖`);
    await loadAllData();
  };

  const modal = document.getElementById('addSeatModal');
  document.getElementById('btnOpenAddSeat').onclick = () => {
    const flTag = state.activeFloor.replace(/[^A-Za-z0-9]/g, '');
    const nextIdx = state.allSeats.filter(s => s.floor === state.activeFloor).length + 1;
    const sw = state.devices.find(d => d.floor === state.activeFloor && d.device_role === 'access_switch');
    document.getElementById('newSeatId').value = `${flTag}-S${String(nextIdx).padStart(2, '0')}`;
    document.getElementById('newJackId').value = `${flTag}-J${String(nextIdx).padStart(2, '0')}`;
    document.getElementById('newPatchPos').value = `PP2-P${String((nextIdx % 24) + 1).padStart(2, '0')}`;
    document.getElementById('newSwitchId').value = sw ? sw.switch_id : '';
    document.getElementById('newSwitchPort').value = `1/1/${Math.min(42, nextIdx + 2)}`;
    modal.classList.add('show');
  };
  document.getElementById('btnCloseAddModal').onclick = () => modal.classList.remove('show');
  document.getElementById('btnCancelAddSeat').onclick = () => modal.classList.remove('show');
  document.getElementById('btnConfirmAddSeat').onclick = async () => {
    try {
      const payload = {
        seat_id: document.getElementById('newSeatId').value.trim(),
        floor: state.activeFloor,
        zone: document.getElementById('newSeatZone').value.trim() || '新增辦公區',
        pos_x: 50,
        pos_y: 48,
        jack_id: document.getElementById('newJackId').value.trim() || null,
        patch_panel_pos: document.getElementById('newPatchPos').value.trim() || null,
        switch_id: document.getElementById('newSwitchId').value.trim() || null,
        switch_port: document.getElementById('newSwitchPort').value.trim() || null,
      };
      const created = await api('/api/seats', { method: 'POST', body: JSON.stringify(payload) });
      modal.classList.remove('show');
      state.selectedSeatId = created.seat_id;
      showToast(`已新增座位 ${created.seat_id}，可開啟拖拉編輯調整位置`);
      await loadAllData();
    } catch (err) { showToast(`新增失敗：${err.message}`); }
  };

  document.getElementById('csvImportInput').onchange = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const fd = new FormData();
    fd.append('file', file);
    try {
      const res = await api('/api/import/csv', { method: 'POST', body: fd });
      showToast(`已成功匯入 ${res.imported_rows} 筆 CSV 盤點資料`);
      await loadAllData();
    } catch (err) { showToast(`CSV 匯入失敗：${err.message}`); }
    e.target.value = '';
  };
  document.getElementById('btnExportCsv').onclick = () => {
    if (useStaticMock && window.NetSeatStaticMock) window.NetSeatStaticMock.exportCsv('audit');
    else window.location.href = '/api/export/audit-csv';
  };
  document.getElementById('btnExportHistory').onclick = () => {
    if (useStaticMock && window.NetSeatStaticMock) window.NetSeatStaticMock.exportCsv('history');
    else window.location.href = '/api/export/history-csv';
  };
  document.getElementById('btnExportLogs').onclick = () => {
    if (useStaticMock && window.NetSeatStaticMock) window.NetSeatStaticMock.exportCsv('logs');
    else window.location.href = '/api/export/logs-csv';
  };

  document.getElementById('btnRefreshTopo').onclick = async () => { await loadAllData(); showToast('已更新 L2/L3 拓撲即時狀態'); };
  const btnSyncLldpTopo = document.getElementById('btnSyncLldpTopo');
  if (btnSyncLldpTopo) {
    btnSyncLldpTopo.onclick = async () => {
      try {
        showToast('正在透過 show lldp neighbors / SNMP LLDP 同步交換器與 AP 拓撲連線...');
        const res = await api('/api/topology/sync-lldp', { method: 'POST', body: JSON.stringify({ operator: 'it-admin' }) });
        showToast(res.message || 'LLDP 拓撲連線同步完成');
        await loadAllData();
      } catch (err) {
        showToast(`LLDP 同步失敗：${err.message}`);
      }
    };
  }

  document.getElementById('toggleAutoBlock').onchange = async (e) => {
    const res = await api('/api/settings', { method: 'PATCH', body: JSON.stringify({ auto_block_rogue: e.target.checked }) });
    state.settings = res;
    showToast(e.target.checked ? '已啟用非法設備自動阻斷策略 (VLAN ' + res.quarantine_vlan + ')' : '已切換為僅告警模式');
    renderSecurityView();
  };

  document.getElementById('btnSyncZabbix').onclick = async () => {
    const res = await api('/api/integrations/zabbix/sync', { method: 'POST' });
    showToast(res.message);
    await loadAllData();
  };
  document.getElementById('btnTestGraylog').onclick = async () => {
    const res = await api('/api/integrations/graylog/test', { method: 'POST' });
    showToast(`GELF 1.1 [${res.transport}]：${res.sent ? '成功送出至 ' + res.endpoint : res.endpoint}`);
  };
  document.getElementById('historyTypeFilter').onchange = () => renderMonitoringView();

  // Module 6: Infra Contracts & Client Hardware / Disk Health listeners
  document.getElementById('infraContractFilter').onchange = () => renderAssetsView();
  document.getElementById('clientHealthFilter').onchange = () => renderAssetsView();
  document.getElementById('clientSearchInput').oninput = () => renderAssetsView();

  document.getElementById('btnNotifyContracts').onclick = async () => {
    const res = await api('/api/assets/contracts/notify', { method: 'POST' });
    showToast(res.message);
    await loadAllData();
  };
  document.getElementById('btnExportInfraCsv').onclick = () => {
    if (useStaticMock && window.NetSeatStaticMock) window.NetSeatStaticMock.exportCsv('infra');
    else window.location.href = '/api/export/infra-assets-csv';
  };
  document.getElementById('btnExportClientsCsv').onclick = () => {
    if (useStaticMock && window.NetSeatStaticMock) window.NetSeatStaticMock.exportCsv('clients');
    else window.location.href = '/api/export/clients-csv';
  };

  const infraModal = document.getElementById('editInfraModal');
  document.getElementById('btnCloseInfraModal').onclick = () => infraModal.classList.remove('show');
  document.getElementById('btnCancelInfraModal').onclick = () => infraModal.classList.remove('show');
  document.getElementById('btnSaveInfraModal').onclick = async () => {
    const id = document.getElementById('editInfraId').value;
    try {
      await api(`/api/assets/infra/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: JSON.stringify({
          serial_number: document.getElementById('editInfraSn').value.trim() || null,
          asset_tag: document.getElementById('editInfraTag').value.trim() || null,
          purchase_date: document.getElementById('editInfraPurchase').value || null,
          warranty_expiry: document.getElementById('editInfraWarranty').value || null,
          maintenance_vendor: document.getElementById('editInfraVendor').value.trim() || null,
          maintenance_contract_no: document.getElementById('editInfraContractNo').value.trim() || null,
          maintenance_expiry: document.getElementById('editInfraMaintExp').value || null,
          snmp_version: document.getElementById('editInfraSnmpVer').value || 'auto',
          snmp_community: document.getElementById('editInfraSnmpComm').value.trim() || null,
        }),
      });
      infraModal.classList.remove('show');
      showToast(`已更新 ${id} 序號、合約與 SNMP 設定`);
      await loadAllData();
    } catch (err) { showToast(`更新失敗：${err.message}`); }
  };

  const guideModal = document.getElementById('diskGuideModal');
  document.getElementById('btnOpenDiskGuide').onclick = () => guideModal.classList.add('show');
  document.getElementById('btnCloseDiskGuide').onclick = () => guideModal.classList.remove('show');

  const addDevModal = document.getElementById('addDeviceModal');
  const openAddDev = (presetRole = null) => {
    const dl = document.getElementById('parentDeviceDatalist');
    if (dl) {
      const sws = (state.devices || []).filter(d => ['firewall', 'core_switch', 'access_switch'].includes(d.device_role));
      dl.innerHTML = sws.map(d => `<option value="${esc(d.switch_id)}">${esc(d.switch_id)} (${esc(d.mgmt_ip || '')}${d.floor ? ' · ' + esc(d.floor) : ''})</option>`).join('');
    }
    ['newDevId', 'newDevIp', 'newDevModel', 'newDevFloor', 'newDevIdf', 'newDevParent', 'newDevParentPort', 'newDevApVlan', 'newDevSn', 'newDevPurchase', 'newDevMaintExp', 'newDevSnmpComm'].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.value = '';
    });
    document.getElementById('newDevSnmpVer').value = 'auto';
    if (presetRole === 'wireless_ap') {
      document.getElementById('newDevRole').value = 'wireless_ap';
      document.getElementById('newDevVendor').value = 'wireless_ap';
      document.getElementById('newDevPorts').value = '1';
      document.getElementById('newDevModel').value = 'Enterprise Wi-Fi AP';
    } else {
      document.getElementById('newDevRole').value = 'access_switch';
      document.getElementById('newDevVendor').value = 'aruba_aoscx';
      document.getElementById('newDevPorts').value = '48';
    }
    addDevModal.classList.add('show');
    const firstInput = document.getElementById('newDevId');
    if (firstInput) firstInput.focus();
  };
  const syncApsFromSwitches = async () => {
    try {
      showToast('正在從交換器埠位同步無線 AP 與 LLDP 連線...');
      const res = await api('/api/aps/sync-from-switches', { method: 'POST' });
      showToast(res.message || `已同步 ${res.synced_aps || 0} 顆無線 AP`);
      await loadAllData();
    } catch (err) { showToast(`同步 AP 失敗：${err.message}`); }
  };

  const bindClick = (id, fn) => { const el = document.getElementById(id); if (el) el.onclick = fn; };
  bindClick('btnOpenAddDeviceTopo', () => openAddDev());
  bindClick('btnOpenAddDeviceAsset', () => openAddDev());
  bindClick('btnCloseAddDevModal', () => addDevModal.classList.remove('show'));
  bindClick('btnCancelAddDev', () => addDevModal.classList.remove('show'));
  document.addEventListener('click', (e) => {
    if (e.target.closest('[data-open-add-ap]')) { e.preventDefault(); openAddDev('wireless_ap'); }
    else if (e.target.closest('[data-sync-aps]')) { e.preventDefault(); syncApsFromSwitches(); }
  });
  document.getElementById('btnConfirmAddDev').onclick = async () => {
    const sid = document.getElementById('newDevId').value.trim();
    const ip = document.getElementById('newDevIp').value.trim();
    if (!sid || !ip) { showToast('請填寫設備 ID 與管理 IP'); return; }
    const vlanRaw = document.getElementById('newDevApVlan').value.trim();
    try {
      await api('/api/devices', {
        method: 'POST',
        body: JSON.stringify({
          switch_id: sid,
          mgmt_ip: ip,
          device_role: document.getElementById('newDevRole').value,
          vendor: document.getElementById('newDevVendor').value,
          model: document.getElementById('newDevModel').value.trim() || 'Managed Switch',
          floor: document.getElementById('newDevFloor').value.trim() || null,
          idf_room: document.getElementById('newDevIdf').value.trim() || null,
          parent_device_id: document.getElementById('newDevParent').value.trim() || null,
          parent_port: document.getElementById('newDevParentPort').value.trim() || null,
          ap_vlan: vlanRaw ? Number(vlanRaw) : null,
          port_count: Number(document.getElementById('newDevPorts').value) || 48,
          serial_number: document.getElementById('newDevSn').value.trim() || null,
          purchase_date: document.getElementById('newDevPurchase').value || null,
          maintenance_expiry: document.getElementById('newDevMaintExp').value || null,
          snmp_version: document.getElementById('newDevSnmpVer').value || 'auto',
          snmp_community: document.getElementById('newDevSnmpComm').value.trim() || null,
        }),
      });
      addDevModal.classList.remove('show');
      showToast(`已新增納管設備 ${sid} (${ip})，拓撲已自動連線並排版`);
      await loadAllData();
    } catch (err) { showToast(`新增設備失敗：${err.message}`); }
  };

  // Module 7: Wireless AP Monitor, Direct Per-AP SSH Login & LED Locate listeners
  document.getElementById('apSearchInput').oninput = () => renderApsView();
  document.getElementById('apFloorFilter').onchange = () => renderApsView();
  document.getElementById('apStatusFilter').onchange = () => renderApsView();
  document.getElementById('btnCloseApCli').onclick = () => { document.getElementById('apLedCliWrap').style.display = 'none'; };
  document.getElementById('btnExportApsCsv').onclick = () => {
    if (useStaticMock && window.NetSeatStaticMock) window.NetSeatStaticMock.exportCsv('aps');
    else window.location.href = '/api/export/aps-csv';
  };

  const apLoginModal = document.getElementById('apLoginModal');
  const getApSshCreds = () => {
    try { return JSON.parse(sessionStorage.getItem('netseat_ap_ssh_session') || '{}'); }
    catch { return {}; }
  };
  const saveApSshCreds = (user, pass, port) => {
    const remember = document.getElementById('apSshRememberSession')?.checked;
    if (remember && user && pass) {
      sessionStorage.setItem('netseat_ap_ssh_session', JSON.stringify({ username: user, password: pass, port: Number(port) || 22 }));
    } else if (!remember) {
      sessionStorage.removeItem('netseat_ap_ssh_session');
    }
  };

  window.openApLoginModal = (apId, hintMsg = null, presetCmd = null) => {
    const ap = (state.apsData?.items || []).find(a => a.ap_id === apId);
    const saved = getApSshCreds();
    document.getElementById('apSshTargetId').value = apId;
    document.getElementById('apLoginTitle').textContent = `獨立登入單台 AP：${apId}`;
    document.getElementById('apLoginSubtitle').textContent = ap
      ? `連接交換器：${ap.parent_switch_id || '—'} · Port ${ap.parent_port || '—'} · VLAN ${ap.vlan ?? '—'}`
      : '透過 SSH 直接連線至單台 AP 下達 LED 或 CLI 指令';
    document.getElementById('apSshHost').value = (ap && ap.mgmt_ip && ap.mgmt_ip !== '0.0.0.0') ? ap.mgmt_ip : '';
    document.getElementById('apSshPort').value = saved.port || 22;
    document.getElementById('apSshUser').value = saved.username || '';
    document.getElementById('apSshPass').value = saved.password || '';
    if (presetCmd) document.getElementById('apSshCustomCmds').value = presetCmd;
    const outEl = document.getElementById('apSshTerminalOut');
    const stEl = document.getElementById('apSshExecState');
    if (hintMsg) {
      outEl.style.color = '#fbbf24';
      outEl.textContent = hintMsg;
      stEl.textContent = '請確認 IP 與帳密';
    } else {
      outEl.style.color = '#bef264';
      outEl.textContent = '請輸入此台 AP 的 SSH 帳密（或留空使用 .env 預設），並點選上方 LED 按鈕或執行自訂指令...';
      stEl.textContent = '待命';
    }
    apLoginModal.classList.add('show');
  };

  const runApModalLed = async (mode) => {
    const apId = document.getElementById('apSshTargetId').value;
    const host = document.getElementById('apSshHost').value.trim() || null;
    const port = Number(document.getElementById('apSshPort').value) || 22;
    const username = document.getElementById('apSshUser').value.trim() || null;
    const password = document.getElementById('apSshPass').value || null;
    saveApSshCreds(username, password, port);
    const outEl = document.getElementById('apSshTerminalOut');
    const stEl = document.getElementById('apSshExecState');
    stEl.textContent = `連線 ${host || apId} 執行中...`;
    outEl.style.color = '#93c5fd';
    outEl.textContent = `正在獨立 SSH 登入 ${host || apId}:${port} 下達 LED (${mode}) 指令...`;
    try {
      const res = await api(`/api/aps/${encodeURIComponent(apId)}/led`, {
        method: 'POST',
        body: JSON.stringify({ mode, operator: 'it-admin', host, port, username, password }),
      });
      showToast(res.message);
      stEl.textContent = res.remote_executed ? '✅ 實體 AP 執行成功' : '⚠ 未套用至實體 AP';
      outEl.style.color = res.remote_executed ? '#bef264' : '#fca5a5';
      const blocks = [];
      if (res.error_detail) blocks.push(`[診斷訊息] ${res.error_detail}`);
      if (res.ssh_output) blocks.push(res.ssh_output);
      else if (res.commands_preview?.length) blocks.push(res.commands_preview.join('\n'));
      outEl.textContent = blocks.join('\n\n') || res.message;
      await loadAllData();
    } catch (err) {
      stEl.textContent = '❌ 執行失敗';
      outEl.style.color = '#fca5a5';
      outEl.textContent = err.message;
      showToast(`LED 控制失敗：${err.message}`);
    }
  };

  bindClick('btnCloseApLoginModal', () => apLoginModal.classList.remove('show'));
  bindClick('btnCancelApLoginModal', () => apLoginModal.classList.remove('show'));
  bindClick('btnApModalBlink', () => runApModalLed('blink'));
  bindClick('btnApModalNormal', () => runApModalLed('normal'));
  bindClick('btnApModalOff', () => runApModalLed('off'));
  document.querySelectorAll('[data-ap-preset-cmd]').forEach(btn => {
    btn.onclick = () => {
      document.getElementById('apSshCustomCmds').value = btn.dataset.apPresetCmd;
    };
  });
  bindClick('btnApModalExec', async () => {
    const apId = document.getElementById('apSshTargetId').value;
    const host = document.getElementById('apSshHost').value.trim() || null;
    const port = Number(document.getElementById('apSshPort').value) || 22;
    const username = document.getElementById('apSshUser').value.trim() || null;
    const password = document.getElementById('apSshPass').value || null;
    const cmds = document.getElementById('apSshCustomCmds').value.split('\n').map(s => s.trim()).filter(Boolean);
    if (!cmds.length) { showToast('請輸入至少一行 CLI 指令'); return; }
    saveApSshCreds(username, password, port);
    const outEl = document.getElementById('apSshTerminalOut');
    const stEl = document.getElementById('apSshExecState');
    stEl.textContent = `連線 ${host || apId} 執行中...`;
    outEl.style.color = '#93c5fd';
    outEl.textContent = `正在獨立 SSH 登入 ${host || apId}:${port} 執行自訂指令...`;
    try {
      const res = await api(`/api/aps/${encodeURIComponent(apId)}/ssh-exec`, {
        method: 'POST',
        body: JSON.stringify({ commands: cmds, operator: 'it-admin', host, port, username, password }),
      });
      showToast(res.message);
      stEl.textContent = res.remote_executed ? '✅ 指令執行完成' : '⚠ 指令執行異常';
      outEl.style.color = res.remote_executed ? '#bef264' : '#fca5a5';
      outEl.textContent = (res.error_detail ? `[診斷訊息] ${res.error_detail}\n\n` : '') + (res.ssh_output || res.message);
      await loadAllData();
    } catch (err) {
      stEl.textContent = '❌ 執行失敗';
      outEl.style.color = '#fca5a5';
      outEl.textContent = err.message;
      showToast(`SSH 執行失敗：${err.message}`);
    }
  });

  // Module 7B: Wireless Client MAC Trace & Roaming/Disconnect Diagnostics
  const macScopeEl = document.getElementById('macTraceScope');
  const syncMacScopeInputs = () => {
    const v = macScopeEl ? macScopeEl.value : 'all_aps';
    const flW = document.getElementById('macTraceFloorWrap');
    const apW = document.getElementById('macTraceApWrap');
    const ctW = document.getElementById('macTraceCtrlWrap');
    if (flW) flW.style.display = v === 'floor' ? 'block' : 'none';
    if (apW) apW.style.display = v === 'single_ap' ? 'block' : 'none';
    if (ctW) ctW.style.display = v === 'controller' ? 'block' : 'none';
  };
  if (macScopeEl) macScopeEl.onchange = syncMacScopeInputs;
  syncMacScopeInputs();

  const btnToggleCreds = document.getElementById('btnToggleMacSshCreds');
  if (btnToggleCreds) {
    btnToggleCreds.onclick = () => {
      const row = document.getElementById('macTraceCredsRow');
      const show = row.style.display === 'none';
      row.style.display = show ? 'flex' : 'none';
      if (show) {
        const saved = getApSshCreds();
        if (!document.getElementById('macTraceSshUser').value && saved.username) {
          document.getElementById('macTraceSshUser').value = saved.username;
        }
        if (!document.getElementById('macTraceSshPass').value && saved.password) {
          document.getElementById('macTraceSshPass').value = saved.password;
        }
        if (saved.port) document.getElementById('macTraceSshPort').value = saved.port;
      }
    };
  }

  const runMacTrace = async () => {
    const macVal = document.getElementById('macTraceInput').value.trim();
    if (!macVal) {
      showToast('請輸入欲查詢的終端 MAC Address 或 IP 位址（例如 10.0.60.142 或 aa:bb:cc:11:22:01）');
      document.getElementById('macTraceInput').focus();
      return;
    }
    const scope = document.getElementById('macTraceScope').value;
    const floor = document.getElementById('macTraceFloor').value;
    const apId = document.getElementById('macTraceApSelect').value;
    const controllerHost = document.getElementById('macTraceControllerIp').value.trim() || null;
    const cliProfile = document.getElementById('macTraceProfile').value;
    const focus = document.getElementById('macTraceFocus').value;

    const saved = getApSshCreds();
    const inputUser = document.getElementById('macTraceSshUser').value.trim();
    const inputPass = document.getElementById('macTraceSshPass').value;
    const inputPort = Number(document.getElementById('macTraceSshPort').value) || saved.port || 22;
    const username = inputUser || saved.username || null;
    const password = inputPass || saved.password || null;

    if (document.getElementById('macTraceRememberCreds')?.checked && inputUser && inputPass) {
      sessionStorage.setItem('netseat_ap_ssh_session', JSON.stringify({ username: inputUser, password: inputPass, port: inputPort }));
    }

    const wrap = document.getElementById('macTraceResultWrap');
    wrap.style.display = 'block';
    wrap.innerHTML = `<div style="padding:14px;border-radius:8px;background:#eff6ff;border:1px solid #bfdbfe;color:#1e40af;font-size:12.5px;">
      ⏳ 正在自動連線無線 AP / 控制器並執行診斷指令集（查詢目標：<strong class="mono">${esc(macVal)}</strong>，若為 IP 將自動反查 MAC）...請稍候數秒
    </div>`;

    try {
      const res = await api('/api/aps/client-trace', {
        method: 'POST',
        body: JSON.stringify({
          mac_address: macVal,
          scope,
          floor: scope === 'floor' ? floor : null,
          ap_id: scope === 'single_ap' ? apId : null,
          controller_host: controllerHost,
          cli_profile: cliProfile,
          focus,
          port: inputPort,
          username,
          password,
          operator: 'it-admin',
        }),
      });
      state.lastMacTrace = res;
      if (res.needs_credentials && !useStaticMock) {
        document.getElementById('macTraceCredsRow').style.display = 'flex';
      }
      renderMacTraceResult(res);
      showToast(res.message || 'MAC 無線連線診斷完成');
    } catch (err) {
      wrap.innerHTML = `<div class="diag-card sev-critical"><strong>❌ 查詢失敗：</strong>${esc(err.message)}</div>`;
      showToast(`MAC 查詢失敗：${err.message}`);
    }
  };

  const btnRunMac = document.getElementById('btnRunMacTrace');
  if (btnRunMac) btnRunMac.onclick = runMacTrace;
  const macInput = document.getElementById('macTraceInput');
  if (macInput) {
    macInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') runMacTrace(); });
  }

  const btnPreviewCmds = document.getElementById('btnPreviewMacCmds');
  if (btnPreviewCmds) {
    btnPreviewCmds.onclick = async () => {
      const macVal = document.getElementById('macTraceInput').value.trim() || 'aa:bb:cc:11:22:01';
      const cliProfile = document.getElementById('macTraceProfile').value;
      const focus = document.getElementById('macTraceFocus').value;
      try {
        const res = await api(`/api/aps/client-trace/commands?mac=${encodeURIComponent(macVal)}&cli_profile=${encodeURIComponent(cliProfile)}&focus=${encodeURIComponent(focus)}`);
        renderMacCmdPreview(res);
      } catch (err) {
        showToast(`指令預覽失敗：${err.message}`);
      }
    };
  }

  document.querySelectorAll('[data-mac-sample]').forEach(btn => {
    btn.onclick = () => {
      document.getElementById('macTraceInput').value = btn.dataset.macSample;
      runMacTrace();
    };
  });
}

/* ============================================================================
 * MODULE 6: INFRA ASSET LIFECYCLE / CONTRACTS & CLIENT HARDWARE / DISK HEALTH
 * ============================================================================ */
function renderAssetsView() {
  const infra = state.infraAssets || { summary: { total: 0, expired: 0, expiring_soon: 0, active: 0, warn_days: 60 }, items: [] };
  const clients = state.clientAssets || { summary: { total: 0, healthy: 0, warning: 0, critical: 0 }, items: [] };

  document.getElementById('contractMeta').textContent =
    `提前 ${infra.summary.warn_days || 60} 天自動預警 · 已過期 ${infra.summary.expired} 台 · 即將到期 ${infra.summary.expiring_soon} 台 · 有效 ${infra.summary.active} 台`;

  document.getElementById('assetSummaryRow').innerHTML = `
    <div class="metric-box"><div class="metric-label">基礎設備維護已過期</div><div class="metric-val" style="color:${infra.summary.expired ? 'var(--err)' : 'var(--ok)'}">${infra.summary.expired}</div></div>
    <div class="metric-box"><div class="metric-label">合約即將到期 (≤${infra.summary.warn_days || 60}天)</div><div class="metric-val" style="color:${infra.summary.expiring_soon ? 'var(--warn)' : 'var(--ok)'}">${infra.summary.expiring_soon}</div></div>
    <div class="metric-box"><div class="metric-label">納管 Client 電腦總數</div><div class="metric-val">${clients.summary.total}</div></div>
    <div class="metric-box"><div class="metric-label">硬碟危險 (Critical)</div><div class="metric-val" style="color:${clients.summary.critical ? 'var(--err)' : 'var(--ok)'}">${clients.summary.critical}</div></div>
    <div class="metric-box"><div class="metric-label">硬碟預警 (Warning)</div><div class="metric-val" style="color:${clients.summary.warning ? 'var(--warn)' : 'var(--ok)'}">${clients.summary.warning}</div></div>
  `;

  // A. Infra Assets & Contracts Table
  const cFilter = document.getElementById('infraContractFilter').value;
  const infraRows = cFilter === 'all' ? infra.items : infra.items.filter(x => x.maintenance_status === cFilter);
  const infraWrap = document.getElementById('infraAssetsWrap');
  infraWrap.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>合約狀態</th><th>設備 ID / 角色</th><th>型號 / SNMP</th><th>序號 (S/N) / 財編</th>
          <th>購買日期</th><th>原廠保固</th><th>維護廠商 / 合約編號</th><th>維護到期日 (倒數)</th><th>操作</th>
        </tr>
      </thead>
      <tbody>
        ${infraRows.map(d => {
          const stChip = d.maintenance_status === 'expired' ? ['chip-critical', '已過期']
            : d.maintenance_status === 'expiring_soon' ? ['chip-warning', '即將到期']
            : d.maintenance_status === 'active' ? ['chip-normal', '有效'] : ['chip-vacant', '未設定'];
          const daysText = d.days_until_expiry === null || d.days_until_expiry === undefined ? '—'
            : (d.days_until_expiry < 0 ? `已逾期 ${Math.abs(d.days_until_expiry)} 天` : `剩餘 ${d.days_until_expiry} 天`);
          const snmpTag = d.snmp_version ? `SNMPv${esc(d.snmp_version)}` : 'SNMP 預設';
          return `
            <tr>
              <td><span class="status-chip ${stChip[0]}">${stChip[1]}</span></td>
              <td class="mono"><strong>${esc(d.switch_id)}</strong><br/><span style="color:var(--text-muted)">${esc(d.device_role)} · ${esc(d.floor || '—')}</span></td>
              <td>${esc(d.model)}<br/><span class="mono" style="font-size:11px;color:var(--primary);">${snmpTag} · ${esc(d.mgmt_ip || '')}</span></td>
              <td class="mono">${esc(d.serial_number || '—')}<br/><span style="color:var(--text-muted)">${esc(d.asset_tag || '')}</span></td>
              <td class="mono">${esc(d.purchase_date || '—')}</td>
              <td class="mono">${esc(d.warranty_expiry || '—')}</td>
              <td>${esc(d.maintenance_vendor || '—')}<br/><span class="mono" style="color:var(--text-muted)">${esc(d.maintenance_contract_no || '')}</span></td>
              <td class="mono" style="color:${d.maintenance_status === 'expired' ? 'var(--err)' : d.maintenance_status === 'expiring_soon' ? 'var(--warn)' : 'inherit'};font-weight:${d.maintenance_status !== 'active' ? '700' : '400'};">
                ${esc(d.maintenance_expiry || '—')}<br/><span>${daysText}</span>
              </td>
              <td style="white-space:nowrap;">
                <button class="btn btn-sm" data-edit-infra="${esc(d.switch_id)}">✎ 編輯/SNMP</button>
                <button class="btn btn-sm btn-danger" data-del-dev="${esc(d.switch_id)}" title="刪除此設備">🗑️</button>
              </td>
            </tr>
          `;
        }).join('')}
      </tbody>
    </table>
  `;

  infraWrap.querySelectorAll('[data-del-dev]').forEach(btn => {
    btn.onclick = async () => {
      const sid = btn.dataset.delDev;
      if (!confirm(`確定要刪除納管設備 ${sid} 嗎？`)) return;
      try {
        await api(`/api/devices/${encodeURIComponent(sid)}`, { method: 'DELETE' });
        showToast(`已刪除設備 ${sid}`);
        await loadAllData();
      } catch (err) { showToast(`刪除失敗：${err.message}`); }
    };
  });

  infraWrap.querySelectorAll('[data-edit-infra]').forEach(btn => {
    btn.onclick = () => {
      const item = infra.items.find(x => x.switch_id === btn.dataset.editInfra);
      if (!item) return;
      document.getElementById('editInfraId').value = item.switch_id;
      document.getElementById('editInfraTitle').textContent = `編輯設備資產、合約與 SNMP — ${item.switch_id}`;
      document.getElementById('editInfraSn').value = item.serial_number || '';
      document.getElementById('editInfraTag').value = item.asset_tag || '';
      document.getElementById('editInfraPurchase').value = item.purchase_date || '';
      document.getElementById('editInfraWarranty').value = item.warranty_expiry || '';
      document.getElementById('editInfraVendor').value = item.maintenance_vendor || '';
      document.getElementById('editInfraContractNo').value = item.maintenance_contract_no || '';
      document.getElementById('editInfraMaintExp').value = item.maintenance_expiry || '';
      document.getElementById('editInfraSnmpVer').value = item.snmp_version || 'auto';
      document.getElementById('editInfraSnmpComm').value = item.snmp_community || '';
      document.getElementById('editInfraModal').classList.add('show');
    };
  });

  // B. Client Hardware & SMART Disk Health Table
  const hFilter = document.getElementById('clientHealthFilter').value;
  const q = document.getElementById('clientSearchInput').value.trim().toLowerCase();
  let cRows = clients.items;
  if (hFilter === 'alerts') cRows = cRows.filter(x => x.disk_health_status === 'critical' || x.disk_health_status === 'warning');
  else if (hFilter !== 'all') cRows = cRows.filter(x => x.disk_health_status === hFilter);
  if (q) {
    cRows = cRows.filter(x => [x.asset_id, x.hostname, x.seat_id, x.emp_name, x.dept, x.model, x.serial_number, x.cpu_model, x.storage_summary, x.ip_address]
      .some(v => String(v || '').toLowerCase().includes(q)));
  }

  const cWrap = document.getElementById('clientAssetsWrap');
  cWrap.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>硬碟狀態</th><th>電腦 / 財編</th><th>座位與人員</th><th>廠牌型號 / 序號</th>
          <th>CPU</th><th>RAM</th><th>硬碟容量與類型</th><th>S.M.A.R.T. 健康度 / 溫度 / 錯誤</th><th>來源 / 說明</th>
        </tr>
      </thead>
      <tbody>
        ${cRows.map(c => {
          const hChip = c.disk_health_status === 'critical' ? ['chip-critical', '危險 CRITICAL']
            : c.disk_health_status === 'warning' ? ['chip-warning', '預警 WARNING'] : ['chip-normal', '健康 OK'];
          const barCls = c.disk_health_status === 'critical' ? 'crit' : c.disk_health_status === 'warning' ? 'warn' : '';
          return `
            <tr ${c.seat_id && c.floor ? `class="clickable" data-client-jump="${esc(c.floor)}|${esc(c.seat_id)}"` : ''}>
              <td><span class="status-chip ${hChip[0]}">${hChip[1]}</span></td>
              <td class="mono"><strong>${esc(c.hostname)}</strong><br/><span style="color:var(--text-muted)">${esc(c.asset_tag || c.asset_id)} · ${esc(c.ip_address || '—')}</span></td>
              <td>${esc(c.emp_name || '—')}<br/><span class="mono" style="color:var(--primary)">${esc(c.floor || '')} ${esc(c.seat_id || '未綁定')}</span></td>
              <td>${esc(c.model || '—')}<br/><span class="mono" style="color:var(--text-muted)">${esc(c.serial_number || '—')}</span></td>
              <td>${esc(c.cpu_model || '—')}<br/><span class="mono" style="color:var(--text-muted)">${c.cpu_cores ? c.cpu_cores + ' Cores' : ''}</span></td>
              <td class="mono"><strong>${c.ram_gb || '—'} GB</strong></td>
              <td class="mono">${esc(c.storage_summary || '—')}<br/><span style="color:var(--text-muted)">${esc(c.disk_type || '')}</span></td>
              <td class="mono">
                <span class="util-bar-wrap"><span class="util-bar ${barCls}" style="width:${Math.min(100, c.disk_health_pct || 0)}%"></span></span><strong>${c.disk_health_pct ?? '—'}%</strong>
                <div style="font-size:11px;color:${c.disk_bad_sectors ? 'var(--err)' : 'var(--text-muted)'};">${c.disk_temp_c ?? '—'}°C · 錯誤 ${c.disk_bad_sectors || 0} · ${c.disk_power_on_hours || 0}h</div>
              </td>
              <td style="white-space:normal;max-width:260px;">
                <span class="mono" style="color:var(--text-muted);font-size:11px;">[${esc(c.report_source || 'manual')}]</span> ${esc(c.disk_detail || '')}
              </td>
            </tr>
          `;
        }).join('')}
      </tbody>
    </table>
  `;
  cWrap.querySelectorAll('[data-client-jump]').forEach(tr => {
    tr.onclick = () => { const [fl, sid] = tr.dataset.clientJump.split('|'); jumpToSeat(fl, sid); };
  });
}

/* ============================================================================
 * MODULE 7: WIRELESS AP MONITORING, ARCHITECTURE DIAGRAM & LED LOCATE CONTROL
 * ============================================================================ */
function renderApArchitectureSvg(apsData, visibleAps) {
  const svg = document.getElementById('apArchSvg');
  const cores = apsData.cores || [];
  const allSwitches = apsData.switches || [];
  const connectedSwIds = new Set(visibleAps.map(a => a.parent_switch_id).filter(Boolean));
  const switches = connectedSwIds.size
    ? allSwitches.filter(s => connectedSwIds.has(s.switch_id))
    : allSwitches;

  // 若有 AP 指向未在 access_switches 清單中的設備（例如 Core Switch 直連），一併補上
  const extraSw = [];
  connectedSwIds.forEach(sid => {
    if (!switches.some(s => s.switch_id === sid) && !cores.some(c => c.switch_id === sid)) {
      const dev = state.devices.find(d => d.switch_id === sid);
      extraSw.push({
        switch_id: sid,
        mgmt_ip: dev ? dev.mgmt_ip : '',
        model: dev ? dev.model : 'Switch',
        floor: dev ? dev.floor : '',
        parent_device_id: dev ? dev.parent_device_id : null,
        device_status: dev ? dev.device_status : 'up',
      });
    }
  });
  const swList = [...switches, ...extraSw];

  if (!cores.length && !swList.length && !visibleAps.length) {
    svg.setAttribute('viewBox', '0 0 1180 260');
    svg.innerHTML = `<text x="590" y="130" text-anchor="middle" fill="#64748b" font-size="14">尚未納管無線 AP：可點選右上角「🔄 從交換器同步 AP」或「＋ 新增無線 AP」。</text>`;
    return;
  }

  // 動態零重疊分層排版（核心層 -> PoE+ 交換器層 -> 無線 AP 層）
  const padX = 40;
  const tiers = [
    { key: 'core', label: `核心層（Core Switch · ${cores.length}）`, color: '#1d4ed8', items: cores, idKey: 'switch_id', w: 244, h: 60, maxCols: 4, gapX: 28, rowGapY: 20 },
    { key: 'sw', label: `供電接入層（PoE+ Access Switches · ${swList.length}）`, color: '#0f766e', items: swList, idKey: 'switch_id', w: 204, h: 64, maxCols: 5, gapX: 22, rowGapY: 22 },
    { key: 'ap', label: `無線基地台層（Wireless AP · ${visibleAps.length}）`, color: '#0369a1', items: visibleAps, idKey: 'ap_id', w: 154, h: 84, maxCols: 7, gapX: 18, rowGapY: 22 },
  ].filter(t => t.items.length > 0);

  let svgW = 1180;
  tiers.forEach(t => {
    const cols = Math.min(t.maxCols, t.items.length);
    const wNeed = cols * t.w + Math.max(0, cols - 1) * t.gapX + padX * 2;
    if (wNeed > svgW) svgW = wNeed;
  });

  const pos = {};
  const headers = [];
  let curY = 24;
  const tierGapY = 66;

  tiers.forEach((t, tIdx) => {
    const sorted = [...t.items].sort((a, b) => {
      const paId = t.key === 'ap' ? a.parent_switch_id : a.parent_device_id;
      const pbId = t.key === 'ap' ? b.parent_switch_id : b.parent_device_id;
      const ax = paId && pos[paId] ? pos[paId].x : 99999;
      const bx = pbId && pos[pbId] ? pos[pbId].x : 99999;
      if (ax !== bx) return ax - bx;
      return String(a[t.idKey]).localeCompare(String(b[t.idKey]));
    });
    headers.push({ y: curY + 12, label: t.label, color: t.color });
    curY += 24;

    const cols = Math.min(t.maxCols, sorted.length);
    const rowsN = Math.ceil(sorted.length / cols);
    for (let r = 0; r < rowsN; r++) {
      const slice = sorted.slice(r * cols, (r + 1) * cols);
      const rowW = slice.length * t.w + Math.max(0, slice.length - 1) * t.gapX;
      const startX = (svgW - rowW) / 2;
      const cy = curY + t.h / 2;
      slice.forEach((item, ci) => {
        const cx = Math.round(startX + t.w / 2 + ci * (t.w + t.gapX));
        pos[item[t.idKey]] = { x: cx, y: Math.round(cy), w: t.w, h: t.h };
      });
      curY += t.h + (r < rowsN - 1 ? t.rowGapY : 0);
    }
    if (tIdx < tiers.length - 1) curY += tierGapY;
  });

  const svgH = Math.max(320, curY + 32);
  svg.setAttribute('viewBox', `0 0 ${svgW} ${svgH}`);

  let edgesHtml = '';
  const primaryCoreId = cores[0]?.switch_id || null;
  const primarySwId = swList[0]?.switch_id || primaryCoreId;

  // Core -> Access Switch links (含自動階層連線)
  swList.forEach(s => {
    const pId = (s.parent_device_id && pos[s.parent_device_id]) ? s.parent_device_id : (primaryCoreId && primaryCoreId !== s.switch_id ? primaryCoreId : null);
    if (pId && pos[pId] && pos[s.switch_id]) {
      const p1 = pos[pId], p2 = pos[s.switch_id];
      const x1 = p1.x, y1 = p1.y + p1.h / 2, x2 = p2.x, y2 = p2.y - p2.h / 2;
      const midY = y1 + (y2 - y1) * 0.5;
      const inferred = s.parent_device_id !== pId;
      edgesHtml += `<path d="M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}" fill="none" stroke="${inferred ? '#64748b' : '#3b82f6'}" stroke-width="${inferred ? 1.5 : 2.1}" stroke-dasharray="${inferred ? '4 3' : ''}" opacity="0.78"/>`;
    }
  });

  // Switch -> AP links (with Port + VLAN label)
  visibleAps.forEach(ap => {
    const targetParent = (ap.parent_switch_id && pos[ap.parent_switch_id]) ? ap.parent_switch_id : primarySwId;
    const p1 = targetParent ? pos[targetParent] : null;
    const p2 = pos[ap.ap_id];
    if (!p1 || !p2) return;
    const isDown = ap.device_status !== 'up';
    const isBlink = ap.led_mode === 'blink';
    const inferred = ap.parent_switch_id !== targetParent;
    const stroke = isDown ? '#dc2626' : isBlink ? '#f59e0b' : inferred ? '#64748b' : '#0284c7';
    const dash = isDown ? '5 4' : inferred ? '4 3' : '';
    const x1 = p1.x, y1 = p1.y + p1.h / 2;
    const x2 = p2.x, y2 = p2.y - p2.h / 2;
    const midY = y1 + (y2 - y1) * 0.52;
    const mx = x1 + (x2 - x1) * 0.5;
    const my = midY;
    const lbl = inferred ? '未指定埠' : `${ap.parent_port || 'Port?'}${ap.vlan ? ` · V${ap.vlan}` : ''}`;
    const bw = Math.max(58, lbl.length * 6.2 + 10);
    edgesHtml += `
      <path d="M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}" fill="none" stroke="${stroke}" stroke-width="${isBlink ? 2.4 : 1.7}" stroke-dasharray="${dash}" opacity="0.88"/>
      <rect x="${mx - bw / 2}" y="${my - 8}" width="${bw}" height="16" rx="4" fill="${isBlink ? '#fef3c7' : '#ffffff'}" stroke="${stroke}" stroke-width="1"/>
      <text x="${mx}" y="${my + 3}" text-anchor="middle" font-size="9.2" font-family="monospace" font-weight="700" fill="${isDown ? '#b91c1c' : isBlink ? '#b45309' : inferred ? '#475569' : '#0369a1'}">${esc(lbl)}</text>
    `;
  });

  let nodesHtml = '';
  cores.forEach(c => {
    const p = pos[c.switch_id];
    if (!p) return;
    const x = p.x - p.w / 2, y = p.y - p.h / 2;
    nodesHtml += `
      <g class="topo-node" data-arch-sw="${esc(c.switch_id)}">
        <rect x="${x}" y="${y}" width="${p.w}" height="${p.h}" rx="9" fill="#eff6ff" stroke="#1d4ed8" stroke-width="2"/>
        <circle cx="${x + 14}" cy="${y + 18}" r="4.5" fill="${c.device_status === 'down' ? '#dc2626' : '#16a34a'}"/>
        <text x="${x + 26}" y="${y + 22}" font-size="11.5" font-family="monospace" font-weight="800" fill="#1e3a8a">${esc(c.switch_id.slice(0, 20))}</text>
        <text x="${x + 14}" y="${y + 42}" font-size="10" font-family="monospace" fill="#475569">${esc(c.mgmt_ip)} · Core Switch</text>
      </g>
    `;
  });

  swList.forEach(s => {
    const p = pos[s.switch_id];
    if (!p) return;
    const x = p.x - p.w / 2, y = p.y - p.h / 2;
    const isDown = s.device_status === 'down';
    nodesHtml += `
      <g class="topo-node" data-arch-sw="${esc(s.switch_id)}">
        <rect x="${x}" y="${y}" width="${p.w}" height="${p.h}" rx="8" fill="${isDown ? '#fee2e2' : '#ffffff'}" stroke="${isDown ? '#dc2626' : '#0f766e'}" stroke-width="1.8"/>
        <circle cx="${x + 13}" cy="${y + 18}" r="4.2" fill="${isDown ? '#dc2626' : '#16a34a'}"/>
        <text x="${x + 24}" y="${y + 22}" font-size="11" font-family="monospace" font-weight="800" fill="#0f172a">${esc(s.switch_id.slice(0, 17))}</text>
        <text x="${x + 13}" y="${y + 40}" font-size="9.8" font-family="monospace" fill="#475569">${esc(s.mgmt_ip || '—')} · ${esc(s.floor || '')}</text>
        <text x="${x + 13}" y="${y + 55}" font-size="9.5" fill="#0f766e">PoE+ 交換器 · 連接 ${visibleAps.filter(a => a.parent_switch_id === s.switch_id).length} 顆 AP</text>
      </g>
    `;
  });

  visibleAps.forEach(ap => {
    const p = pos[ap.ap_id];
    if (!p) return;
    const x = p.x - p.w / 2, y = p.y - p.h / 2;
    const isDown = ap.device_status !== 'up';
    const isBlink = ap.led_mode === 'blink';
    const isOff = ap.led_mode === 'off';
    const fill = isDown ? '#fee2e2' : isBlink ? '#fffbeb' : isOff ? '#f1f5f9' : '#f0f9ff';
    const stroke = isDown ? '#dc2626' : isBlink ? '#f59e0b' : isOff ? '#475569' : '#0284c7';
    const ledColor = isDown ? '#dc2626' : isBlink ? '#f59e0b' : isOff ? '#64748b' : '#16a34a';
    const ledBadge = isBlink ? '💡 閃爍定位' : isOff ? '🌙 LED關' : '🔆 正常';
    nodesHtml += `
      <g class="topo-node" data-arch-ap="${esc(ap.ap_id)}">
        <rect x="${x}" y="${y}" width="${p.w}" height="${p.h}" rx="8" fill="${fill}" stroke="${stroke}" stroke-width="${isBlink ? 2.4 : 1.6}"/>
        <circle cx="${x + 13}" cy="${y + 16}" r="4.5" fill="${ledColor}" class="${isBlink ? 'ap-led-blink-pulse' : ''}"/>
        <text x="${x + 23}" y="${y + 20}" font-size="10.8" font-family="monospace" font-weight="800" fill="${isDown ? '#991b1b' : '#0f172a'}">${esc(ap.ap_id.slice(0, 15))}</text>
        <text x="${x + 10}" y="${y + 37}" font-size="9.6" font-family="monospace" fill="#334155">${esc(ap.mgmt_ip || '—')}</text>
        <text x="${x + 10}" y="${y + 52}" font-size="9.4" font-family="monospace" fill="#0369a1">VLAN ${ap.vlan ?? '—'} · ${ap.poe_watts ? ap.poe_watts + 'W' : esc(ap.speed_mbps)}</text>
        <text x="${x + 10}" y="${y + 70}" font-size="9.4" font-weight="700" fill="${isBlink ? '#b45309' : isOff ? '#475569' : '#15803d'}">${ledBadge}${ap.connected_clients ? ` · ${ap.connected_clients}終端` : ''}</text>
      </g>
    `;
  });

  const headersHtml = headers.map(h => `<text x="18" y="${h.y}" fill="${h.color}" font-size="11.5" font-weight="700">${esc(h.label)}</text>`).join('');
  svg.innerHTML = `
    ${headersHtml}
    ${edgesHtml}
    ${nodesHtml}
  `;

  svg.querySelectorAll('[data-arch-sw]').forEach(el => {
    el.onclick = async () => {
      const swId = el.dataset.archSw;
      state.selectedSwitchId = swId;
      if (!state.switchPortsCache[swId]) await loadSwitchPorts(swId);
      switchView('chassis');
    };
  });
  svg.querySelectorAll('[data-arch-ap]').forEach(el => {
    el.onclick = () => {
      const apId = el.dataset.archAp;
      const row = document.querySelector(`[data-ap-row="${CSS.escape(apId)}"]`);
      if (row) {
        row.scrollIntoView({ behavior: 'smooth', block: 'center' });
        row.style.background = '#fef9c3';
        setTimeout(() => { row.style.background = ''; }, 1800);
      }
    };
  });
}

function renderApsView() {
  const apsData = state.apsData || { summary: { total: 0, up: 0, down: 0, led_blinking: 0, led_off: 0, total_clients: 0, total_poe_watts: 0 }, items: [], cores: [], switches: [] };
  const s = apsData.summary;

  document.getElementById('apSummaryRow').innerHTML = `
    <div class="metric-box"><div class="metric-label">納管無線 AP 總數</div><div class="metric-val">${s.total}</div></div>
    <div class="metric-box"><div class="metric-label">在線 AP (UP)</div><div class="metric-val" style="color:var(--ok)">${s.up}</div></div>
    <div class="metric-box"><div class="metric-label">離線／異常 AP</div><div class="metric-val" style="color:${s.down ? 'var(--err)' : 'var(--ok)'}">${s.down}</div></div>
    <div class="metric-box"><div class="metric-label">LED 閃爍定位中</div><div class="metric-val" style="color:${s.led_blinking ? 'var(--warn)' : 'var(--text-muted)'}">${s.led_blinking}</div></div>
    <div class="metric-box"><div class="metric-label">無線終端總數</div><div class="metric-val" style="color:var(--primary)">${s.total_clients}</div></div>
    <div class="metric-box"><div class="metric-label">AP PoE 總供電</div><div class="metric-val">${s.total_poe_watts}W</div></div>
  `;

  // Populate floor filter dynamically
  const flSel = document.getElementById('apFloorFilter');
  const prevFl = flSel.value || 'all';
  const apFloors = [...new Set(apsData.items.map(a => a.floor).filter(Boolean))];
  flSel.innerHTML = `<option value="all">全部樓層/區域 (${apFloors.length})</option>` +
    apFloors.map(fl => `<option value="${esc(fl)}" ${fl === prevFl ? 'selected' : ''}>${esc(fl)}</option>`).join('');

  // Sync MAC wireless trace scope dropdowns & demo chips
  const traceFlSel = document.getElementById('macTraceFloor');
  if (traceFlSel) {
    const prevTfl = traceFlSel.value || 'all';
    traceFlSel.innerHTML = `<option value="all">全部區域 (${apFloors.length})</option>` +
      apFloors.map(fl => `<option value="${esc(fl)}" ${fl === prevTfl ? 'selected' : ''}>${esc(fl)}</option>`).join('');
  }
  const traceApSel = document.getElementById('macTraceApSelect');
  if (traceApSel) {
    const prevTap = traceApSel.value || '';
    traceApSel.innerHTML = apsData.items.length
      ? apsData.items.map(a => `<option value="${esc(a.ap_id)}" ${a.ap_id === prevTap ? 'selected' : ''}>${esc(a.ap_id)} (${esc(a.mgmt_ip || '0.0.0.0')})</option>`).join('')
      : '<option value="">尚無 AP</option>';
  }
  const demoChipsEl = document.getElementById('macTraceDemoChips');
  if (demoChipsEl) {
    const isProdLive = !useStaticMock && state.health && state.health.discovery_mode === 'production';
    demoChipsEl.style.display = isProdLive ? 'none' : 'flex';
  }

  const fFloor = flSel.value;
  const fStatus = document.getElementById('apStatusFilter').value;
  const q = document.getElementById('apSearchInput').value.trim().toLowerCase();

  let rows = apsData.items;
  if (fFloor !== 'all') rows = rows.filter(a => a.floor === fFloor);
  if (fStatus === 'blink') rows = rows.filter(a => a.led_mode === 'blink');
  else if (fStatus === 'off') rows = rows.filter(a => a.led_mode === 'off');
  else if (fStatus !== 'all') rows = rows.filter(a => a.device_status === fStatus);
  if (q) {
    rows = rows.filter(a =>
      [a.ap_id, a.hostname, a.mgmt_ip, a.mac_address, a.vlan, a.model, a.floor, a.location, a.parent_switch_id, a.parent_port, a.serial_number]
        .some(v => String(v || '').toLowerCase().includes(q))
    );
  }

  renderApArchitectureSvg(apsData, rows);

  const wrap = document.getElementById('apsTableWrap');
  if (!rows.length) {
    wrap.innerHTML = `
      <div style="padding:26px;text-align:center;color:var(--text-muted);display:flex;flex-direction:column;align-items:center;gap:10px;">
        <div>目前尚無符合條件的無線 AP。若交換器面板已看到 AP 連線，可按「從交換器同步 AP」立即匯入，或手動新增。</div>
        <div style="display:flex;gap:8px;">
          <button class="btn btn-sm" data-sync-aps>🔄 從交換器同步 AP</button>
          <button class="btn btn-sm btn-primary" data-open-add-ap>＋ 新增無線 AP</button>
        </div>
      </div>`;
    return;
  }

  wrap.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>狀態</th>
          <th>AP 名稱 / 型號 / 位置</th>
          <th>AP IP / MAC</th>
          <th>VLAN / 速率</th>
          <th>連接交換器 &amp; Port（點擊跳轉）</th>
          <th>PoE 供電 / 無線終端</th>
          <th>LED 燈開關與定位查詢</th>
          <th>快速操作</th>
        </tr>
      </thead>
      <tbody>
        ${rows.map(ap => {
          const isUp = ap.device_status === 'up';
          const led = ap.led_mode || 'normal';
          const ledChip = led === 'blink'
            ? '<span class="status-chip chip-warning ap-led-blink-pulse">💡 閃爍定位中</span>'
            : led === 'off'
              ? '<span class="status-chip chip-vacant">🌙 LED 已關閉</span>'
              : '<span class="status-chip chip-normal">🔆 正常亮燈</span>';
          return `
            <tr data-ap-row="${esc(ap.ap_id)}">
              <td><span class="status-chip ${isUp ? 'chip-normal' : 'chip-critical'}">${isUp ? 'UP' : 'DOWN'}</span></td>
              <td>
                <strong class="mono">${esc(ap.ap_id)}</strong>
                <div style="font-size:11px;color:var(--text-muted);">${esc(ap.model)} · ${esc(ap.floor || '—')} (${esc(ap.location || '—')})</div>
              </td>
              <td class="mono">
                <strong>${esc(ap.mgmt_ip || '—')}</strong>
                <div style="font-size:11px;color:var(--text-muted);">${esc(ap.mac_address || '—')}</div>
              </td>
              <td class="mono">
                <strong>VLAN ${ap.vlan ?? '—'}</strong>
                <div style="font-size:11px;color:var(--text-muted);">${esc(ap.speed_mbps || '—')}</div>
              </td>
              <td class="mono">
                ${ap.parent_switch_id
                  ? `<button class="btn btn-sm" data-ap-jump-sw="${esc(ap.parent_switch_id)}|${esc(ap.parent_port || '')}" title="跳轉至交換器實體面板檢視埠位">🔌 ${esc(ap.parent_switch_id)} · ${esc(ap.parent_port || '—')}</button>`
                  : '<span style="color:var(--text-muted)">未綁定交換器</span>'}
              </td>
              <td class="mono">
                ${ap.poe_watts ? `<strong>${ap.poe_watts}W</strong> (${esc(ap.poe_status)})` : esc(ap.poe_status || '—')}
                <div style="font-size:11px;color:var(--primary);">${ap.connected_clients} 台無線終端</div>
              </td>
              <td>
                <div style="margin-bottom:4px;">${ledChip}</div>
                <div class="led-btn-group">
                  <button class="btn btn-sm btn-led-blink ${led === 'blink' ? 'active' : ''}" data-ap-led="${esc(ap.ap_id)}|blink" title="讓 AP LED 閃爍，方便抬頭尋找實體 AP">💡 閃爍定位</button>
                  <button class="btn btn-sm btn-led-normal ${led === 'normal' ? 'active' : ''}" data-ap-led="${esc(ap.ap_id)}|normal" title="開啟正常 LED 狀態燈">🔆 開燈</button>
                  <button class="btn btn-sm btn-led-off ${led === 'off' ? 'active' : ''}" data-ap-led="${esc(ap.ap_id)}|off" title="關閉 LED 指示燈（暗燈模式）">🌙 關燈</button>
                </div>
              </td>
              <td style="white-space:nowrap;">
                <button class="btn btn-sm btn-primary" data-ap-ssh-login="${esc(ap.ap_id)}" title="獨立 SSH 登入此單台 AP 控制 LED 或下達 CLI 指令">🔑 單台登入</button>
                ${ap.parent_switch_id && ap.parent_port
                  ? `<button class="btn btn-sm btn-warn" data-ap-poe="${esc(ap.parent_switch_id)}|${esc(ap.parent_port)}|${esc(ap.ap_id)}" title="透過交換器埠位重啟 AP PoE 供電">⚡ 重啟PoE</button>`
                  : ''}
                <button class="btn btn-sm btn-danger" data-ap-del="${esc(ap.ap_id)}" title="刪除此 AP">🗑️</button>
              </td>
            </tr>
          `;
        }).join('')}
      </tbody>
    </table>
  `;

  wrap.querySelectorAll('[data-ap-ssh-login]').forEach(btn => {
    btn.onclick = () => window.openApLoginModal(btn.dataset.apSshLogin);
  });

  wrap.querySelectorAll('[data-ap-led]').forEach(btn => {
    btn.onclick = async () => {
      const [apId, mode] = btn.dataset.apLed.split('|');
      let saved = {};
      try { saved = JSON.parse(sessionStorage.getItem('netseat_ap_ssh_session') || '{}'); } catch { saved = {}; }
      const apObj = rows.find(a => a.ap_id === apId);
      const isLive = !useStaticMock;
      const missingIp = !apObj || !apObj.mgmt_ip || apObj.mgmt_ip === '0.0.0.0';
      const missingCreds = isLive && !apsData.ap_ssh_configured && !(saved.username && saved.password);
      if (isLive && (missingIp || missingCreds)) {
        const hint = missingIp
          ? `AP ${apId} 尚未取得有效管理 IP，請填入實際 IP 與 SSH 帳密後直接按上方按鈕執行。`
          : `尚未輸入單台 AP 的 SSH 登入帳密（亦未在 .env 設定預設帳密）。請輸入帳密後點選上方 LED 按鈕，勾選暫存後即可直接點擊清單按鈕控制其他 AP。`;
        window.openApLoginModal(apId, hint, mode === 'blink' ? 'ap-leds blink' : mode === 'off' ? 'configure terminal\nled-off\nend\ncommit apply' : 'ap-leds normal');
        return;
      }
      try {
        showToast(`正在獨立 SSH 登入 ${apId} 執行 LED (${mode})...`);
        const res = await api(`/api/aps/${encodeURIComponent(apId)}/led`, {
          method: 'POST',
          body: JSON.stringify({
            mode,
            operator: 'it-admin',
            port: saved.port || 22,
            username: saved.username || null,
            password: saved.password || null,
          }),
        });
        showToast(res.message);
        const titleEl = document.getElementById('apLedCliTitle');
        const codeEl = document.getElementById('apLedCliCode');
        titleEl.textContent = `AP ${apId} (${res.mgmt_ip || ''}) — ${res.remote_executed ? '✅ 已獨立 SSH 套用至實體 AP' : '⚠ 未能套用至實體 AP（請確認連線與帳密）'}`;
        titleEl.style.color = res.remote_executed ? '#4ade80' : '#fbbf24';
        const lines = [];
        if (res.error_detail) lines.push(`[診斷訊息] ${res.error_detail}`);
        if (res.ssh_output) lines.push('--- AP 真實 SSH 終端輸出 ---\n' + res.ssh_output);
        if (res.commands_preview && res.commands_preview.length) lines.push('--- 對應單台 AP CLI 指令 ---\n' + res.commands_preview.join('\n'));
        codeEl.textContent = lines.join('\n\n');
        document.getElementById('apLedCliWrap').style.display = 'block';
        if (res.needs_credentials && !useStaticMock) {
          window.openApLoginModal(apId, res.error_detail || res.message);
        }
        await loadAllData();
      } catch (err) { showToast(`LED 控制失敗：${err.message}`); }
    };
  });

  wrap.querySelectorAll('[data-ap-jump-sw]').forEach(btn => {
    btn.onclick = async () => {
      const [swId, swPort] = btn.dataset.apJumpSw.split('|');
      state.selectedSwitchId = swId;
      if (!state.switchPortsCache[swId]) await loadSwitchPorts(swId);
      const cached = state.switchPortsCache[swId];
      if (cached && swPort) {
        const found = (cached.ports || []).find(p => p.switch_port === swPort);
        if (found) state.selectedPortInfo = found;
      }
      switchView('chassis');
    };
  });

  wrap.querySelectorAll('[data-ap-poe]').forEach(btn => {
    btn.onclick = async () => {
      const [swId, swPort, apId] = btn.dataset.apPoe.split('|');
      if (!confirm(`確定要對 ${swId} Port ${swPort} 執行 PoE 供電重啟以重新開機 ${apId} 嗎？`)) return;
      try {
        const res = await api(`/api/ports/${encodeURIComponent(swId)}/${swPort}/poe-bounce`, {
          method: 'POST',
          body: JSON.stringify({ operator: 'it-admin', reason: `無線 AP ${apId} 遠端重啟` }),
        });
        showToast(res.message);
        await loadAllData();
      } catch (err) { showToast(`PoE 重啟失敗：${err.message}`); }
    };
  });

  wrap.querySelectorAll('[data-ap-del]').forEach(btn => {
    btn.onclick = async () => {
      const apId = btn.dataset.apDel;
      if (!confirm(`確定要刪除無線 AP ${apId} 嗎？`)) return;
      try {
        await api(`/api/devices/${encodeURIComponent(apId)}`, { method: 'DELETE' });
        showToast(`已刪除無線 AP ${apId}`);
        await loadAllData();
      } catch (err) { showToast(`刪除失敗：${err.message}`); }
    };
  });
}

function renderMacCmdPreview(data) {
  const wrap = document.getElementById('macTraceResultWrap');
  if (!wrap || !data) return;
  const cmds = data.commands || [];
  const plainBundle = cmds.map(c => c.cmd).join('\n');
  const targetLabel = data.resolved_from_ip
    ? `IP: ${data.resolved_from_ip}${data.mac_address ? ` ➜ MAC: ${data.mac_address}` : '（執行時將即時向 AP 反查 MAC）'}`
    : `MAC: ${data.mac_address || data.query_input || ''}`;
  wrap.style.display = 'block';
  wrap.innerHTML = `
    <div class="cli-cmd-card">
      <div class="cli-cmd-head">
        <strong style="color:#38bdf8;">📋 自動產生之無線查詢指令組（${esc(targetLabel)} · ${data.cli_profile === 'controller' ? 'Mobility Controller AOS' : 'Instant AP / Virtual Controller'}）</strong>
        <div style="display:flex;gap:6px;">
          <button id="btnCopyMacCmds" class="btn btn-sm btn-primary">📄 一鍵複製全部指令</button>
          <button id="btnCloseMacTrace" class="btn btn-sm">✕ 關閉</button>
        </div>
      </div>
      <div style="padding:10px 12px;display:flex;flex-direction:column;gap:6px;background:#0f172a;">
        ${cmds.map((c, idx) => `
          <div style="display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;padding:6px 9px;border-radius:6px;background:#1e293b;border:1px solid #334155;">
            <span class="mono" style="color:#bef264;font-weight:700;">${idx + 1}. ${esc(c.cmd)}</span>
            <span style="font-size:11.5px;color:#94a3b8;">${esc(c.purpose)}</span>
          </div>
        `).join('')}
      </div>
    </div>
  `;
  const btnCopy = document.getElementById('btnCopyMacCmds');
  if (btnCopy) {
    btnCopy.onclick = async () => {
      try {
        await navigator.clipboard.writeText(plainBundle);
        showToast(`已複製 ${cmds.length} 道無線診斷指令至剪貼簿`);
      } catch {
        showToast('瀏覽器限制自動複製，請手動選取上方指令');
      }
    };
  }
  const btnClose = document.getElementById('btnCloseMacTrace');
  if (btnClose) btnClose.onclick = () => { wrap.style.display = 'none'; };
}

function renderMacTraceResult(res) {
  const wrap = document.getElementById('macTraceResultWrap');
  if (!wrap || !res) return;
  wrap.style.display = 'block';

  const sum = res.summary || {};
  const assoc = res.association || null;
  const asset = res.local_asset || null;
  const diags = res.diagnostics || [];
  const path = res.roaming_path || [];
  const timeline = res.timeline || [];
  const perAp = res.per_ap_results || [];
  const cmdTpl = res.commands_template || [];
  const plainBundle = cmdTpl.map(c => c.cmd).join('\n');

  const signalPct = (rssi, snr) => {
    if (rssi !== null && rssi !== undefined) return Math.max(8, Math.min(100, Math.round(((rssi + 95) / 55) * 100)));
    if (snr !== null && snr !== undefined) return Math.max(8, Math.min(100, Math.round((snr / 45) * 100)));
    return 0;
  };
  const signalColor = (q) => ({ excellent: '#16a34a', good: '#22c55e', fair: '#d97706', poor: '#dc2626' }[q] || '#64748b');

  const assocHtml = assoc ? `
    <div class="mac-assoc-grid">
      <div class="mac-stat-card">
        <div class="mac-stat-k">目前所屬無線 AP</div>
        <div class="mac-stat-v mono" style="color:var(--primary);">${esc(assoc.ap_id)}</div>
        <div style="font-size:11px;color:var(--text-muted);margin-top:2px;">
          ${esc(assoc.ap_ip || '')}${assoc.floor ? ` · ${esc(assoc.floor)}` : ''}
          ${assoc.switch_id ? `<br/><span class="mono">${esc(assoc.switch_id)}:${esc(assoc.switch_port || '')}</span>` : ''}
        </div>
      </div>
      <div class="mac-stat-card">
        <div class="mac-stat-k">訊號強度（RSSI / SNR）</div>
        <div class="mac-stat-v mono" style="color:${signalColor(assoc.signal_quality)};">
          ${assoc.rssi_dbm !== null && assoc.rssi_dbm !== undefined ? `${assoc.rssi_dbm} dBm` : '—'}
          <span style="font-size:12px;font-weight:700;">/ SNR ${assoc.snr_db ?? '—'} dB</span>
        </div>
        <div style="font-size:11px;font-weight:700;color:${signalColor(assoc.signal_quality)};">${esc(assoc.signal_label || '未知')}</div>
        <div class="signal-meter"><div class="signal-meter-fill" style="width:${signalPct(assoc.rssi_dbm, assoc.snr_db)}%;background:${signalColor(assoc.signal_quality)};"></div></div>
      </div>
      <div class="mac-stat-card">
        <div class="mac-stat-k">SSID / 頻段 / 頻道</div>
        <div class="mac-stat-v">${esc(assoc.ssid || '—')}</div>
        <div class="mono" style="font-size:11.5px;color:var(--text-muted);margin-top:2px;">
          ${esc(assoc.band || '—')} · Ch ${esc(assoc.channel || '—')} · VLAN ${assoc.vlan ?? '—'}
        </div>
      </div>
      <div class="mac-stat-card">
        <div class="mac-stat-k">連線速率 &amp; 重試率</div>
        <div class="mac-stat-v mono">
          ${assoc.tx_rate_mbps != null ? `${assoc.tx_rate_mbps}M` : '—'}
          <span style="font-size:12px;color:var(--text-muted);">/ Rx ${assoc.rx_rate_mbps != null ? `${assoc.rx_rate_mbps}M` : '—'}</span>
        </div>
        <div style="font-size:11.5px;margin-top:2px;font-weight:700;color:${(assoc.retry_pct || 0) >= 20 ? 'var(--err)' : 'var(--ok)'};">
          重試率：${assoc.retry_pct != null ? `${assoc.retry_pct}%` : '—'} · 連線 ${esc(assoc.uptime || '—')}
        </div>
      </div>
      <div class="mac-stat-card">
        <div class="mac-stat-k">終端 IP / 跨 AP 切換</div>
        <div class="mac-stat-v mono">${esc(assoc.client_ip || asset?.ip_address || '—')}</div>
        <div style="font-size:11.5px;margin-top:2px;color:${sum.is_ping_pong ? 'var(--err)' : 'var(--text-muted)'};font-weight:${sum.is_ping_pong ? '700' : '500'};">
          跨 AP 切換 ${sum.ap_switch_count || 0} 次 · 斷線 ${sum.disconnect_count || 0} 筆
        </div>
      </div>
      ${asset ? `
        <div class="mac-stat-card">
          <div class="mac-stat-k">對應使用者 / 座位</div>
          <div class="mac-stat-v" style="font-size:14px;">${esc(asset.emp_name || asset.hostname || '—')}</div>
          <div style="font-size:11px;color:var(--text-muted);margin-top:2px;">
            ${esc(asset.dept || '')}${asset.seat_id ? ` · ${esc(asset.floor || '')} ${esc(asset.seat_id)}` : ''}
          </div>
        </div>
      ` : ''}
    </div>
  ` : '';

  const diagHtml = diags.length ? `
    <div class="diag-list">
      ${diags.map(d => `
        <div class="diag-card sev-${esc(d.severity || 'warning')}">
          <div style="font-weight:800;margin-bottom:3px;">
            ${d.severity === 'critical' ? '🚨' : d.severity === 'ok' ? '✅' : '⚠️'} ${esc(d.title)}
          </div>
          <div style="margin-bottom:4px;">${esc(d.detail)}</div>
          <div style="font-size:12px;opacity:0.95;"><strong>建議處置：</strong>${esc(d.recommendation)}</div>
        </div>
      `).join('')}
    </div>
  ` : '';

  const roamFlowHtml = path.length ? `
    <div style="margin-bottom:12px;">
      <div style="font-size:12px;font-weight:700;color:var(--text-muted);margin-bottom:6px;">
        🔀 跨 AP 漫遊與切換路徑（共歷經 ${sum.unique_aps_touched || path.length} 顆 AP，切換 ${sum.ap_switch_count || 0} 次${sum.is_ping_pong ? ' · ⚠️ 乒乓漫遊' : ''}）
      </div>
      <div class="roam-flow">
        ${path.map((hop, idx) => `
          ${idx > 0 ? '<span class="roam-arrow">➜</span>' : ''}
          <div class="roam-hop hop-${esc(hop.event_type)}">
            <div style="display:flex;justify-content:space-between;gap:6px;align-items:center;">
              <strong class="mono">${esc(hop.ap_id)}</strong>
              <span class="mono" style="font-size:10px;color:var(--text-muted);">${esc(hop.timestamp)}</span>
            </div>
            <div style="font-size:11px;color:var(--text-muted);">${esc(hop.event_label || hop.event_type)}</div>
            <div class="mono" style="font-size:10.5px;color:${hop.rssi_dbm != null && hop.rssi_dbm <= -74 ? '#dc2626' : '#0f766e'};">
              ${hop.rssi_dbm != null ? `${hop.rssi_dbm}dBm` : ''}${hop.snr_db != null ? ` / SNR ${hop.snr_db}` : ''}${hop.reason_code != null ? ` · R${hop.reason_code}` : ''}
            </div>
          </div>
        `).join('')}
      </div>
    </div>
  ` : '';

  const timelineHtml = timeline.length ? `
    <div style="margin-bottom:12px;">
      <div style="font-size:12px;font-weight:700;color:var(--text-muted);margin-bottom:6px;">
        📜 無線漫遊 / 斷線 / 驗證事件時間軸（共 ${timeline.length} 筆，已自動對照 802.11 Reason Code）
      </div>
      <div class="table-scroll" style="max-height:260px;border:1px solid var(--border);border-radius:8px;">
        <table>
          <thead>
            <tr>
              <th>時間</th>
              <th>AP</th>
              <th>事件類型</th>
              <th>訊號 (RSSI/SNR)</th>
              <th>802.11 Reason Code 與中文原因</th>
              <th>原始紀錄來源 / 摘要</th>
            </tr>
          </thead>
          <tbody>
            ${timeline.map(ev => `
              <tr>
                <td class="mono">${esc(ev.timestamp)}</td>
                <td class="mono"><strong>${esc(ev.ap_id)}</strong></td>
                <td>
                  <span class="status-chip ${ev.severity === 'critical' ? 'chip-down' : ev.severity === 'warning' ? 'chip-anomaly' : ev.severity === 'ok' ? 'chip-normal' : 'chip-info'}">
                    ${esc(ev.event_label)}
                  </span>
                </td>
                <td class="mono">${ev.rssi_dbm != null ? `${ev.rssi_dbm} dBm` : '—'}${ev.snr_db != null ? ` / ${ev.snr_db}` : ''}</td>
                <td style="white-space:normal;min-width:220px;">
                  ${ev.reason_code != null
                    ? `<strong class="mono" style="color:${ev.severity === 'critical' ? 'var(--err)' : 'var(--warn)'};">Reason ${ev.reason_code}</strong> ${esc(ev.reason_text || '')}${ev.reason_hint ? `<div style="font-size:11px;color:var(--text-muted);">${esc(ev.reason_hint)}</div>` : ''}`
                    : '<span style="color:var(--text-muted);">—</span>'}
                </td>
                <td class="mono" style="white-space:normal;max-width:340px;font-size:11px;color:var(--text-muted);">
                  <span class="badge-count">${esc(ev.source)}</span> ${esc(ev.detail)}
                </td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    </div>
  ` : '';

  const perApHtml = perAp.length ? `
    <details ${perAp.some(x => x.status === 'error') || !timeline.length ? 'open' : ''}>
      <summary style="cursor:pointer;font-size:12px;font-weight:700;color:var(--primary);margin-bottom:8px;">
        💻 檢視各 AP / 控制器自動執行之 CLI 指令與原始回傳（已查詢 ${res.reachable_targets_count}/${res.queried_targets_count} 台）
      </summary>
      <div style="margin-top:8px;">
        ${perAp.map(ap => `
          <div class="cli-cmd-card">
            <div class="cli-cmd-head">
              <div>
                <strong class="mono" style="color:#38bdf8;">${esc(ap.ap_id)} (${esc(ap.ap_ip)})</strong>
                ${ap.matched_client ? '<span class="status-chip chip-normal" style="margin-left:6px;">目前終端所在 AP</span>' : ''}
                ${ap.status === 'error' ? `<span class="status-chip chip-down" style="margin-left:6px;">連線失敗</span>` : ''}
              </div>
              <span style="font-size:11px;color:#94a3b8;">執行 ${(ap.commands || []).length} 道查詢指令</span>
            </div>
            ${ap.status === 'error'
              ? `<div class="cli-cmd-body" style="color:#fca5a5;">${esc(ap.error || 'SSH 連線失敗')}</div>`
              : (ap.commands || []).map(c => `
                  <div style="border-top:1px solid #334155;padding:7px 11px;">
                    <div style="display:flex;justify-content:space-between;gap:8px;font-size:11.5px;margin-bottom:4px;">
                      <span class="mono" style="color:#38bdf8;font-weight:700;">$ ${esc(c.cmd)}</span>
                      <span style="color:#94a3b8;">${esc(c.error_msg || c.purpose || '')}</span>
                    </div>
                    ${c.matched_lines && c.matched_lines.length ? `
                      <div style="font-size:11px;color:#fde68a;margin-bottom:4px;">關鍵符合行（含此終端）：</div>
                      <pre class="cli-cmd-body" style="padding:5px 8px;background:#020617;border-radius:4px;margin:0 0 4px;">${esc(c.matched_lines.join('\n'))}</pre>
                    ` : ''}
                    <details>
                      <summary style="cursor:pointer;font-size:11px;color:#94a3b8;">展開完整 CLI 原始輸出</summary>
                      <pre class="cli-cmd-body" style="padding:6px 0 0;margin:0;color:#cbd5e1;">${esc(c.output || '(無輸出)')}</pre>
                    </details>
                  </div>
                `).join('')}
          </div>
        `).join('')}
      </div>
    </details>
  ` : '';

  const resolvedHeader = res.resolved_from_ip
    ? `<span class="status-chip chip-info" style="margin-right:4px;">IP ${esc(res.resolved_from_ip)}</span> ➜ <span class="mono" style="color:var(--primary);font-weight:800;">${esc(res.mac_address || '未反查到 MAC')}</span>`
    : `<span class="mono" style="color:var(--primary);font-weight:800;">${esc(res.mac_address || res.query_input || '—')}</span>`;

  wrap.innerHTML = `
    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;padding-bottom:8px;border-bottom:1px solid var(--border);">
      <div style="font-size:12.5px;">
        <strong>查詢對象：</strong>${resolvedHeader}
        <span class="status-chip ${sum.associated ? 'chip-normal' : 'chip-vacant'}" style="margin-left:6px;">
          ${sum.associated ? `在線 (${esc(sum.current_ap)})` : '目前未在線'}
        </span>
        <span style="margin-left:8px;font-size:11.5px;color:var(--text-muted);">
          已自動查詢 ${res.reachable_targets_count}/${res.queried_targets_count} 台無線設備 · 執行 ${cmdTpl.length} 道指令
        </span>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;">
        <button id="btnCopyTraceBundle" class="btn btn-sm">📋 複製自動查詢 CLI 指令</button>
        <button id="btnCloseMacTraceRes" class="btn btn-sm">✕ 收合結果</button>
      </div>
    </div>
    ${assocHtml}
    ${diagHtml}
    ${roamFlowHtml}
    ${timelineHtml}
    ${perApHtml}
  `;

  const btnCopy = document.getElementById('btnCopyTraceBundle');
  if (btnCopy) {
    btnCopy.onclick = async () => {
      try {
        await navigator.clipboard.writeText(plainBundle);
        showToast(`已複製 ${cmdTpl.length} 道無線診斷指令至剪貼簿`);
      } catch {
        showToast('請改按「📋 查詢指令」手動複製');
      }
    };
  }
  const btnClose = document.getElementById('btnCloseMacTraceRes');
  if (btnClose) btnClose.onclick = () => { wrap.style.display = 'none'; };
}

initEvents();
loadAllData().catch(err => showToast(`初始化失敗：${err.message}`));
