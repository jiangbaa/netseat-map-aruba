/* NetSeat Map Browser Static Demo Adapter (for GitHub Pages / Static Preview)
 * Automatically activates ONLY when no FastAPI backend is reachable (e.g., *.github.io).
 * Uses strictly generic, de-identified Area-A / Area-B demo data.
 */
(function () {
  function nowIso(minAgo = 0) {
    return new Date(Date.now() - minAgo * 60000).toISOString().slice(0, 19) + 'Z';
  }

  function createInitialStore() {
    const now = nowIso(0);
    const floors = [
      { floor: 'Area-A', building_floor: 'Area-A', unit_code: 'A', display_name: '範例區域 A（含主機房範例）', dept_summary: '範例部門 A / 範例部門 B', rack_count: 2, idf_room: 'MDF-Room-A', image_url: null },
      { floor: 'Area-B', building_floor: 'Area-B', unit_code: 'B', display_name: '範例區域 B（含樓層機櫃範例）', dept_summary: '範例部門 C / 範例部門 D', rack_count: 1, idf_room: 'IDF-Room-B', image_url: null },
    ];

    const devices = [
      { switch_id: 'FW-EDGE-01', hostname: 'fw-edge-01.example.local', mgmt_ip: '10.0.254.254', vendor: 'Enterprise Firewall', model: 'Next-Gen Edge Firewall (Demo)', os_version: 'Firewall OS', port_count: 8, uplink_count: 2, port_speed_spec: '10G SFP+', poe_capable: false, device_role: 'firewall', floor: 'Area-A', idf_room: 'MDF-Room-A', rack_name: 'Rack-01 (網路機櫃)', rack_unit: 'U42', parent_device_id: null, uplink_port: 'eth1/1', parent_port: 'WAN-01', device_status: 'up', cpu_pct: 21.0, mem_pct: 38.0, connected_clients: 0 },
      { switch_id: 'SW-CORE-01', hostname: 'sw-core-01.example.local', mgmt_ip: '10.0.254.1', vendor: 'Managed Switch', model: 'Core Switch 24P 10G SFP+ (Demo)', os_version: 'Switch OS', port_count: 24, uplink_count: 4, port_speed_spec: '10G SFP+', poe_capable: false, device_role: 'core_switch', floor: 'Area-A', idf_room: 'MDF-Room-A', rack_name: 'Rack-01 (網路機櫃)', rack_unit: 'U40', parent_device_id: 'FW-EDGE-01', uplink_port: '1/1/15-16', parent_port: 'ae1', device_status: 'up', cpu_pct: 16.5, mem_pct: 34.2, connected_clients: 0 },
      { switch_id: 'SW-ACC-A1', hostname: 'sw-acc-a1.example.local', mgmt_ip: '10.0.254.11', vendor: 'Managed Switch', model: 'Access Switch 48P PoE+ 4SFP+ (Demo)', os_version: 'Switch OS', port_count: 48, uplink_count: 4, port_speed_spec: '1G PoE+', poe_capable: true, device_role: 'access_switch', floor: 'Area-A', idf_room: 'MDF-Room-A', rack_name: 'Rack-01 (網路機櫃)', rack_unit: 'U36', parent_device_id: 'SW-CORE-01', uplink_port: '1/1/49-50', parent_port: '1/1/1,1/1/2', device_status: 'up', cpu_pct: 18.5, mem_pct: 36.0, connected_clients: 0 },
      { switch_id: 'SW-ACC-B1', hostname: 'sw-acc-b1.example.local', mgmt_ip: '10.0.254.12', vendor: 'Managed Switch', model: 'Access Switch 48P PoE+ 4SFP+ (Demo)', os_version: 'Switch OS', port_count: 48, uplink_count: 4, port_speed_spec: '1G PoE+', poe_capable: true, device_role: 'access_switch', floor: 'Area-B', idf_room: 'IDF-Room-B', rack_name: 'Rack-01 (網路機櫃)', rack_unit: 'U38', parent_device_id: 'SW-CORE-01', uplink_port: '1/1/49-50', parent_port: '1/1/3,1/1/4', device_status: 'degraded', cpu_pct: 48.0, mem_pct: 55.0, connected_clients: 0 },
      { switch_id: 'SRV-DIR-01', hostname: 'dir-01.example.local', mgmt_ip: '10.0.100.10', vendor: 'Server', model: 'Enterprise Server', os_version: 'AD / DHCP / DNS Service', port_count: 2, uplink_count: 0, port_speed_spec: '10G SFP+', poe_capable: false, device_role: 'server', floor: 'Area-A', idf_room: 'MDF-Room-A', rack_name: 'Rack-02 (伺服器機櫃)', rack_unit: 'U36', parent_device_id: 'SW-CORE-01', uplink_port: 'NIC-01', parent_port: '1/1/17', device_status: 'up', cpu_pct: 24.0, mem_pct: 48.0, connected_clients: 0 },
      { switch_id: 'SRV-NMS-01', hostname: 'nms-01.example.local', mgmt_ip: '10.0.100.21', vendor: 'Server', model: 'Monitoring Server', os_version: 'NMS Monitoring (SNMP/API)', port_count: 2, uplink_count: 0, port_speed_spec: '10G SFP+', poe_capable: false, device_role: 'server', floor: 'Area-A', idf_room: 'MDF-Room-A', rack_name: 'Rack-02 (伺服器機櫃)', rack_unit: 'U34', parent_device_id: 'SW-CORE-01', uplink_port: 'NIC-01', parent_port: '1/1/18', device_status: 'up', cpu_pct: 22.5, mem_pct: 52.0, connected_clients: 0 },
      { switch_id: 'SRV-LOG-01', hostname: 'log-01.example.local', mgmt_ip: '10.0.100.22', vendor: 'Server', model: 'Log Server', os_version: 'Syslog / GELF Collector', port_count: 2, uplink_count: 0, port_speed_spec: '10G SFP+', poe_capable: false, device_role: 'server', floor: 'Area-A', idf_room: 'MDF-Room-A', rack_name: 'Rack-02 (伺服器機櫃)', rack_unit: 'U32', parent_device_id: 'SW-CORE-01', uplink_port: 'NIC-01', parent_port: '1/1/19', device_status: 'up', cpu_pct: 29.0, mem_pct: 58.0, connected_clients: 0 },
      { switch_id: 'AP-A-01', hostname: 'ap-a-01.example.local', mgmt_ip: '10.0.60.11', vendor: 'Wireless AP', model: 'Enterprise Wi-Fi AP (PoE+ Demo)', os_version: 'AP OS', port_count: 1, uplink_count: 0, port_speed_spec: '2.5G PoE+', poe_capable: false, device_role: 'wireless_ap', floor: 'Area-A', idf_room: 'Area-A Ceiling (West)', rack_name: 'Ceiling Mount', rack_unit: '—', parent_device_id: 'SW-ACC-A1', uplink_port: 'eth0', parent_port: '1/1/45', device_status: 'up', cpu_pct: 19.0, mem_pct: 42.0, pos_x: 25.0, pos_y: 32.0, connected_clients: 15 },
      { switch_id: 'AP-A-02', hostname: 'ap-a-02.example.local', mgmt_ip: '10.0.60.12', vendor: 'Wireless AP', model: 'Enterprise Wi-Fi AP (PoE+ Demo)', os_version: 'AP OS', port_count: 1, uplink_count: 0, port_speed_spec: '2.5G PoE+', poe_capable: false, device_role: 'wireless_ap', floor: 'Area-A', idf_room: 'Area-A Ceiling (East)', rack_name: 'Ceiling Mount', rack_unit: '—', parent_device_id: 'SW-ACC-A1', uplink_port: 'eth0', parent_port: '1/1/46', device_status: 'up', cpu_pct: 22.0, mem_pct: 44.0, pos_x: 52.0, pos_y: 68.0, connected_clients: 17 },
      { switch_id: 'AP-B-01', hostname: 'ap-b-01.example.local', mgmt_ip: '10.0.60.13', vendor: 'Wireless AP', model: 'Enterprise Wi-Fi AP (PoE+ Demo)', os_version: 'AP OS', port_count: 1, uplink_count: 0, port_speed_spec: '2.5G PoE+', poe_capable: false, device_role: 'wireless_ap', floor: 'Area-B', idf_room: 'Area-B Ceiling (West)', rack_name: 'Ceiling Mount', rack_unit: '—', parent_device_id: 'SW-ACC-B1', uplink_port: 'eth0', parent_port: '1/1/45', device_status: 'up', cpu_pct: 18.0, mem_pct: 41.0, pos_x: 25.0, pos_y: 32.0, connected_clients: 18 },
      { switch_id: 'AP-B-02', hostname: 'ap-b-02.example.local', mgmt_ip: '10.0.60.14', vendor: 'Wireless AP', model: 'Enterprise Wi-Fi AP (PoE+ Demo)', os_version: 'AP OS', port_count: 1, uplink_count: 0, port_speed_spec: '2.5G PoE+', poe_capable: false, device_role: 'wireless_ap', floor: 'Area-B', idf_room: 'Area-B Ceiling (East)', rack_name: 'Ceiling Mount', rack_unit: '—', parent_device_id: 'SW-ACC-B1', uplink_port: 'eth0', parent_port: '1/1/46', device_status: 'up', cpu_pct: 21.0, mem_pct: 45.0, pos_x: 52.0, pos_y: 68.0, connected_clients: 20 },
    ];

    const bindings = [];
    // Core 28 ports
    for (let p = 1; p <= 28; p++) {
      bindings.push({
        switch_id: 'SW-CORE-01', switch_port: `1/1/${p}`, port_num: p,
        port_role: p > 24 ? 'uplink' : 'trunk',
        port_description: p > 24 ? '40/100G Uplink Reserved' : '10G SFP+ Available',
        mac_address: null, mac_vendor: null, ip_address: null, dhcp_hostname: null,
        vlan: 1, admin_status: 'up', port_status: 'down', speed_mbps: 'auto',
        rx_mbps: 0, tx_mbps: 0, utilization_pct: 0, packet_loss_pct: 0, crc_errors: 0,
        lldp_device_type: null, lldp_neighbor: null, poe_status: 'n/a', poe_watts: 0,
        quarantined: false, anomaly_flag: false, anomaly_reason: null, last_seen: now,
      });
    }
    const setPort = (sw, sp, patch) => {
      const target = bindings.find(b => b.switch_id === sw && b.switch_port === sp);
      if (target) Object.assign(target, patch);
    };
    setPort('SW-CORE-01', '1/1/1', { port_description: 'LAG1 -> SW-ACC-A1 (1/1/49)', ip_address: '10.0.254.11', mac_address: '02:00:5e:61:01:01', vlan: 254, port_status: 'up', speed_mbps: '10G', rx_mbps: 1710, tx_mbps: 1140, utilization_pct: 28.5, lldp_device_type: 'Access Switch', lldp_neighbor: 'sw-acc-a1.example.local' });
    setPort('SW-CORE-01', '1/1/2', { port_description: 'LAG1 -> SW-ACC-A1 (1/1/50)', ip_address: '10.0.254.11', mac_address: '02:00:5e:61:01:02', vlan: 254, port_status: 'up', speed_mbps: '10G', rx_mbps: 1520, tx_mbps: 1010, utilization_pct: 25.3, lldp_device_type: 'Access Switch', lldp_neighbor: 'sw-acc-a1.example.local' });
    setPort('SW-CORE-01', '1/1/3', { port_description: 'LAG2 -> SW-ACC-B1 (1/1/49)', ip_address: '10.0.254.12', mac_address: '02:00:5e:61:02:01', vlan: 254, port_status: 'up', speed_mbps: '10G', rx_mbps: 4944, tx_mbps: 3296, utilization_pct: 82.4, packet_loss_pct: 0.65, crc_errors: 9, lldp_device_type: 'Access Switch', lldp_neighbor: 'sw-acc-b1.example.local' });
    setPort('SW-CORE-01', '1/1/4', { port_description: 'LAG2 -> SW-ACC-B1 (1/1/50)', ip_address: '10.0.254.12', mac_address: '02:00:5e:61:02:02', vlan: 254, port_status: 'up', speed_mbps: '10G', rx_mbps: 1950, tx_mbps: 1300, utilization_pct: 32.5, lldp_device_type: 'Access Switch', lldp_neighbor: 'sw-acc-b1.example.local' });
    setPort('SW-CORE-01', '1/1/15', { port_role: 'uplink', port_description: 'AE1 -> FW-EDGE-01 (eth1/7)', ip_address: '10.0.254.254', mac_address: '02:00:5e:00:01:01', vlan: 254, port_status: 'up', speed_mbps: '10G', rx_mbps: 980, tx_mbps: 620, utilization_pct: 16.0, lldp_device_type: 'Firewall', lldp_neighbor: 'fw-edge-01.example.local' });
    setPort('SW-CORE-01', '1/1/16', { port_role: 'uplink', port_description: 'AE1 -> FW-EDGE-01 (eth1/8)', ip_address: '10.0.254.254', mac_address: '02:00:5e:00:01:02', vlan: 254, port_status: 'up', speed_mbps: '10G', rx_mbps: 820, tx_mbps: 510, utilization_pct: 13.3, lldp_device_type: 'Firewall', lldp_neighbor: 'fw-edge-01.example.local' });
    setPort('SW-CORE-01', '1/1/17', { port_role: 'server', port_description: 'SRV-DIR-01 (AD/DHCP/DNS)', ip_address: '10.0.100.10', mac_address: '02:00:5e:10:00:10', vlan: 100, port_status: 'up', speed_mbps: '10G', rx_mbps: 420, tx_mbps: 310, utilization_pct: 7.3, lldp_device_type: 'Server', lldp_neighbor: 'dir-01.example.local' });
    setPort('SW-CORE-01', '1/1/18', { port_role: 'server', port_description: 'SRV-NMS-01 (NMS Monitoring)', ip_address: '10.0.100.21', mac_address: '02:00:5e:10:00:21', vlan: 100, port_status: 'up', speed_mbps: '10G', rx_mbps: 310, tx_mbps: 140, utilization_pct: 4.5, lldp_device_type: 'Server', lldp_neighbor: 'nms-01.example.local' });
    setPort('SW-CORE-01', '1/1/19', { port_role: 'server', port_description: 'SRV-LOG-01 (Log Collector)', ip_address: '10.0.100.22', mac_address: '02:00:5e:10:00:22', vlan: 100, port_status: 'up', speed_mbps: '10G', rx_mbps: 520, tx_mbps: 110, utilization_pct: 6.3, lldp_device_type: 'Server', lldp_neighbor: 'log-01.example.local' });

    const seats = [];
    const areaDefs = [
      { floor: 'Area-A', tag: 'A', sw: 'SW-ACC-A1', idf: 'MDF-Room-A', subnet: '10.0.10', ext: 1001, depts: ['範例部門 A', '範例部門 B'], vlans: [10, 30], rogueSeat: 'A-S03', downSeat: 'A-S06' },
      { floor: 'Area-B', tag: 'B', sw: 'SW-ACC-B1', idf: 'IDF-Room-B', subnet: '10.0.20', ext: 2001, depts: ['範例部門 C', '範例部門 D'], vlans: [10, 50], rogueSeat: 'B-S07', downSeat: 'B-S04' },
    ];

    areaDefs.forEach((ad, aIdx) => {
      for (let p = 1; p <= 52; p++) {
        const isUp = p === 49 || p === 50;
        const isCong = ad.tag === 'B' && p === 49;
        bindings.push({
          switch_id: ad.sw, switch_port: `1/1/${p}`, port_num: p,
          port_role: p > 48 ? 'uplink' : 'access',
          port_description: isUp ? `Uplink LAG${aIdx + 1} -> SW-CORE-01` : (p > 48 ? '10G SFP+ Spare' : 'Unused Access Port'),
          mac_address: isUp ? `02:00:5e:81:0${aIdx + 1}:0${p - 48}` : null,
          mac_vendor: isUp ? 'Switch Vendor' : null,
          ip_address: isUp ? '10.0.254.1' : null, dhcp_hostname: isUp ? 'sw-core-01.example.local' : null,
          vlan: p > 48 ? 254 : 99, admin_status: 'up', port_status: isUp ? 'up' : 'down',
          speed_mbps: isUp ? '10G' : 'auto',
          rx_mbps: isCong ? 3296 : (isUp ? 1140 : 0), tx_mbps: isCong ? 4944 : (isUp ? 1710 : 0),
          utilization_pct: isCong ? 82.4 : (isUp ? 28.5 : 0),
          packet_loss_pct: isCong ? 0.65 : 0, crc_errors: isCong ? 9 : 0,
          lldp_device_type: isUp ? 'Core Switch' : null, lldp_neighbor: isUp ? 'sw-core-01.example.local' : null,
          poe_status: 'off', poe_watts: 0, quarantined: false, anomaly_flag: false,
          anomaly_reason: isCong ? '上行鏈路負載偏高 (82.4%) 且封包遺失率 0.65%' : null, last_seen: now,
        });
      }
      // AP ports
      setPort(ad.sw, '1/1/45', { port_role: 'ap', port_description: `AP-${ad.tag}-01 (Wireless AP · West)`, mac_address: `02:00:5e:aa:0${aIdx + 1}:01`, mac_vendor: 'Wireless AP', ip_address: `10.0.60.${11 + aIdx * 2}`, vlan: 60, port_status: 'up', speed_mbps: '1000M', rx_mbps: 64, tx_mbps: 118, utilization_pct: 18.2, lldp_device_type: 'Wireless AP', lldp_neighbor: `AP-${ad.tag}-01`, poe_status: 'delivering', poe_watts: 15.7 });
      setPort(ad.sw, '1/1/46', { port_role: 'ap', port_description: `AP-${ad.tag}-02 (Wireless AP · East)`, mac_address: `02:00:5e:aa:0${aIdx + 1}:02`, mac_vendor: 'Wireless AP', ip_address: `10.0.60.${12 + aIdx * 2}`, vlan: 60, port_status: 'up', speed_mbps: '1000M', rx_mbps: 72, tx_mbps: 132, utilization_pct: 20.4, lldp_device_type: 'Wireless AP', lldp_neighbor: `AP-${ad.tag}-02`, poe_status: 'delivering', poe_watts: 16.9 });

      const xs = [10, 20, 30, 40, 50, 60];
      const ys = [24, 42];
      let idx = 1;
      ys.forEach((y, rIdx) => {
        xs.forEach(x => {
          const sid = `${ad.tag}-S${String(idx).padStart(2, '0')}`;
          const jid = `${ad.tag}-J${String(idx).padStart(2, '0')}`;
          const sp = `1/1/${idx}`;
          const hasEmp = idx <= 10;
          const dept = ad.depts[rIdx];
          const vlan = ad.vlans[rIdx];
          const expMac = hasEmp ? `02:00:5e:0${aIdx + 1}:${String(idx).padStart(2, '0')}:a1` : null;
          const empName = hasEmp ? `範例同仁 ${ad.tag}${String(idx).padStart(2, '0')}` : null;
          const extNum = hasEmp ? String(ad.ext + idx - 1) : null;

          seats.push({
            seat_id: sid, floor: ad.floor, zone: `工作區 ${ad.tag}${rIdx + 1}`,
            seat_type: hasEmp ? 'workstation' : 'vacant', pos_x: x, pos_y: y,
            jack_id: jid, expected_mac: expMac, emp_id: hasEmp ? `DEMO${aIdx + 1}${String(idx).padStart(2, '0')}` : null,
            emp_name: empName, dept: hasEmp ? dept : null, title: hasEmp ? '專員' : null,
            ext_number: extNum, ad_account: hasEmp ? `demo\\user_${ad.tag.toLowerCase()}${idx}` : null,
            idf_room: ad.idf, rack_name: 'Rack-01', patch_panel_pos: `PP1-P${String(idx).padStart(2, '0')}`,
            switch_id: ad.sw, switch_port: sp,
          });

          if (sid === ad.rogueSeat) {
            setPort(ad.sw, sp, {
              port_description: `${jid} / ${sid} (${empName})`,
              mac_address: ad.tag === 'A' ? '02:de:ad:be:01:03' : 'c8:2a:14:00:02:07',
              mac_vendor: ad.tag === 'A' ? 'Unknown Vendor' : 'Consumer Switch',
              ip_address: `${ad.subnet}.${180 + idx}`, dhcp_hostname: ad.tag === 'A' ? 'Unauthorized-Laptop' : 'Mini-Switch-Demo',
              vlan, port_status: 'up', speed_mbps: '1000M', rx_mbps: 28.4, tx_mbps: 12.1, utilization_pct: 4.1,
              lldp_device_type: 'Rogue Device', lldp_neighbor: ad.tag === 'A' ? 'Unauthorized-Laptop' : 'Mini-Switch-Demo',
              anomaly_flag: true, anomaly_reason: ad.tag === 'A' ? 'MAC 與資產登錄不符，偵測到未授權終端裝置' : '隔離網段偵測到未授權小型交換器接入',
            });
          } else if (sid === ad.downSeat) {
            setPort(ad.sw, sp, {
              port_description: `${jid} / ${sid} (${empName})`, vlan, port_status: 'down', poe_status: 'searching',
              anomaly_reason: 'Port Link Down（終端離線或網路線鬆脫）',
            });
          } else if (hasEmp) {
            const phone = idx % 3 !== 0;
            setPort(ad.sw, sp, {
              port_description: `${jid} / ${sid} (${empName})`, mac_address: expMac, mac_vendor: 'Workstation PC',
              ip_address: `${ad.subnet}.${100 + idx}`, dhcp_hostname: `PC-${ad.tag}-${String(idx).padStart(2, '0')}`,
              vlan, port_status: 'up', speed_mbps: '1000M', rx_mbps: 12 + idx * 2, tx_mbps: 5 + idx, utilization_pct: Number(((17 + idx * 3) / 10).toFixed(1)),
              lldp_device_type: phone ? 'IP Phone + PC' : 'PC', lldp_neighbor: phone ? `IP-Phone (Ext ${extNum})` : `PC-${ad.tag}-${String(idx).padStart(2, '0')}`,
              poe_status: phone ? 'delivering' : 'off', poe_watts: phone ? 5.2 : 0,
            });
          } else {
            setPort(ad.sw, sp, { port_description: `${jid} / ${sid} (預留空位)`, vlan: 99, port_status: 'down' });
          }
          idx++;
        });
      });

      // Meeting & Printer
      seats.push(
        { seat_id: `${ad.tag}-M01`, floor: ad.floor, zone: `${ad.floor} 會議室`, seat_type: 'meeting', pos_x: 82.5, pos_y: 23.5, jack_id: `${ad.tag}-JM01`, expected_mac: `02:00:5e:99:0${aIdx + 1}:43`, emp_id: null, emp_name: null, dept: null, title: null, ext_number: null, ad_account: null, idf_room: ad.idf, rack_name: 'Rack-01', patch_panel_pos: 'PP2-P19', switch_id: ad.sw, switch_port: '1/1/43' },
        { seat_id: `${ad.tag}-P01`, floor: ad.floor, zone: `${ad.floor} 公共事務區`, seat_type: 'printer', pos_x: 82.5, pos_y: 50.0, jack_id: `${ad.tag}-JP01`, expected_mac: `02:00:5e:88:0${aIdx + 1}:44`, emp_id: null, emp_name: null, dept: null, title: null, ext_number: null, ad_account: null, idf_room: ad.idf, rack_name: 'Rack-01', patch_panel_pos: 'PP2-P20', switch_id: ad.sw, switch_port: '1/1/44' }
      );
      setPort(ad.sw, '1/1/43', { port_description: `${ad.tag}-JM01 / 會議室話機`, mac_address: `02:00:5e:99:0${aIdx + 1}:43`, mac_vendor: 'IP Phone', ip_address: `10.0.20.${51 + aIdx}`, dhcp_hostname: `CONF-${ad.tag}`, vlan: 20, port_status: 'up', speed_mbps: '1000M', rx_mbps: 8.4, tx_mbps: 7.2, utilization_pct: 1.6, lldp_device_type: 'IP Phone', lldp_neighbor: `Conference-Phone (${ad.floor})`, poe_status: 'delivering', poe_watts: 11.2 });
      setPort(ad.sw, '1/1/44', { port_description: `${ad.tag}-JP01 / 事務機專線`, mac_address: `02:00:5e:88:0${aIdx + 1}:44`, mac_vendor: 'Printer', ip_address: `10.0.40.${21 + aIdx}`, dhcp_hostname: `PRN-${ad.tag}`, vlan: 40, port_status: 'up', speed_mbps: '1000M', rx_mbps: 2.4, tx_mbps: 0.9, utilization_pct: 0.3, lldp_device_type: 'Printer', lldp_neighbor: `Network-Printer (${ad.floor})` });
    });

    const history = [
      { history_id: 4, event_type: 'rogue_detected', seat_id: 'B-S07', switch_id: 'SW-ACC-B1', switch_port: '1/1/7', mac_address: 'c8:2a:14:00:02:07', ip_address: '10.0.20.187', old_value: '02:00:5e:02:07:a1', new_value: 'c8:2a:14:00:02:07', detail: '範例區域 B 座位 B-S07 偵測到未授權小型交換器接入', created_at: nowIso(15) },
      { history_id: 3, event_type: 'rogue_detected', seat_id: 'A-S03', switch_id: 'SW-ACC-A1', switch_port: '1/1/3', mac_address: '02:de:ad:be:01:03', ip_address: '10.0.10.183', old_value: '02:00:5e:01:03:a1', new_value: '02:de:ad:be:01:03', detail: '範例區域 A 座位 A-S03 偵測到未登錄終端裝置 MAC', created_at: nowIso(35) },
      { history_id: 2, event_type: 'ip_change', seat_id: 'A-S02', switch_id: 'SW-ACC-A1', switch_port: '1/1/2', mac_address: '02:00:5e:01:02:a1', ip_address: '10.0.10.102', old_value: '10.0.10.145', new_value: '10.0.10.102 (DHCP)', detail: 'DHCP 租約更新配發新 IP 位址', created_at: nowIso(90) },
      { history_id: 1, event_type: 'link_down', seat_id: 'A-S06', switch_id: 'SW-ACC-A1', switch_port: '1/1/6', mac_address: '02:00:5e:01:06:a1', ip_address: null, old_value: 'up (1000M)', new_value: 'down', detail: 'SNMP/LLDP 偵測到 Port 1/1/6 離線', created_at: nowIso(120) },
    ];

    const logs = [
      { log_id: 3, event_type: 'scan', operator: 'scheduler', target_ref: 'ALL', detail: '完成範例拓撲自動探索（GitHub Pages 靜態展示模式）', severity: 'info', graylog_sent: true, created_at: nowIso(5) },
      { log_id: 2, event_type: 'traffic_alert', operator: 'nms-sync', target_ref: 'SW-ACC-B1:1/1/49', detail: '監控預警：上行鏈路 1/1/49 頻寬使用率達 82.4%，封包遺失率 0.65%', severity: 'warning', graylog_sent: true, created_at: nowIso(10) },
      { log_id: 1, event_type: 'rogue_alert', operator: 'scheduler', target_ref: 'SW-ACC-B1:1/1/7', detail: '資安告警：座位 B-S07 偵測到未授權裝置接入', severity: 'critical', graylog_sent: true, created_at: nowIso(15) },
    ];

    const settings = { auto_block_rogue: false, quarantine_vlan: 999, traffic_warn_pct: 75, packet_loss_warn_pct: 0.5, graylog_enabled: true, zabbix_enabled: true };

    return { floors, devices, bindings, seats, history, logs, settings };
  }

  let store = createInitialStore();

  function addLog(event_type, operator, target_ref, detail, severity = 'info') {
    store.logs.unshift({ log_id: Date.now(), event_type, operator, target_ref, detail, severity, graylog_sent: false, created_at: nowIso(0) });
  }
  function addHistory(item) {
    store.history.unshift({ history_id: Date.now(), created_at: nowIso(0), ...item });
  }

  function joinSeat(s) {
    const dev = store.devices.find(d => d.switch_id === s.switch_id);
    const b = store.bindings.find(x => x.switch_id === s.switch_id && x.switch_port === s.switch_port) || {};
    const out = {
      ...s,
      switch_hostname: dev ? dev.hostname : null,
      switch_mgmt_ip: dev ? dev.mgmt_ip : null,
      switch_status: dev ? dev.device_status : 'up',
      mac_address: b.mac_address || null,
      mac_vendor: b.mac_vendor || null,
      ip_address: b.ip_address || null,
      dhcp_hostname: b.dhcp_hostname || null,
      vlan: b.vlan ?? null,
      admin_status: b.admin_status || 'up',
      port_status: b.port_status || 'unpatched',
      speed_mbps: b.speed_mbps || 'auto',
      rx_mbps: b.rx_mbps || 0,
      tx_mbps: b.tx_mbps || 0,
      utilization_pct: b.utilization_pct || 0,
      packet_loss_pct: b.packet_loss_pct || 0,
      lldp_device_type: b.lldp_device_type || null,
      lldp_neighbor: b.lldp_neighbor || null,
      poe_status: b.poe_status || 'off',
      poe_watts: b.poe_watts || 0,
      quarantined: Boolean(b.quarantined),
      anomaly_flag: Boolean(b.anomaly_flag),
      anomaly_reason: b.anomaly_reason || null,
      last_seen: b.last_seen || nowIso(0),
    };
    if (out.switch_status === 'down') { out.health_status = 'down'; out.anomaly_reason = `所屬交換器 ${out.switch_id} 離線`; }
    else if (out.quarantined || out.admin_status === 'down' || out.port_status === 'admin-down') out.health_status = 'blocked';
    else if (out.anomaly_flag) out.health_status = 'anomaly';
    else if (out.port_status === 'up') out.health_status = 'normal';
    else if (out.emp_id || out.seat_type === 'meeting' || out.seat_type === 'printer') out.health_status = 'down';
    else out.health_status = 'vacant';
    return out;
  }

  function computeRca(deviceId) {
    const byId = Object.fromEntries(store.devices.map(d => [d.switch_id, d]));
    const root = byId[deviceId];
    if (!root) return null;
    const children = {};
    store.devices.forEach(d => {
      if (d.parent_device_id) {
        if (!children[d.parent_device_id]) children[d.parent_device_id] = [];
        children[d.parent_device_id].push(d);
      }
    });
    const impactedIds = [];
    const q = [deviceId];
    const seen = new Set([deviceId]);
    while (q.length) {
      const cur = q.shift();
      impactedIds.push(cur);
      (children[cur] || []).forEach(c => { if (!seen.has(c.switch_id)) { seen.add(c.switch_id); q.push(c.switch_id); } });
    }
    const impSet = new Set(impactedIds);
    const impDevs = impactedIds.map(i => byId[i]);
    const impSeats = store.seats.filter(s => impSet.has(s.switch_id));
    const depts = {};
    const fls = new Set();
    let emps = 0;
    impSeats.forEach(s => { fls.add(s.floor); if (s.emp_name) { emps++; depts[s.dept || '未分類'] = (depts[s.dept || '未分類'] || 0) + 1; } });
    const aps = impDevs.filter(d => d.device_role === 'wireless_ap');
    const srvs = impDevs.filter(d => d.device_role === 'server');
    const sev = ['firewall', 'core_switch'].includes(root.device_role) ? 'critical' : root.device_role === 'access_switch' ? 'high' : 'medium';
    return {
      root_device: { switch_id: root.switch_id, model: root.model, device_role: root.device_role, floor: root.floor, idf_room: root.idf_room, device_status: root.device_status },
      severity: sev,
      recommendation: sev === 'critical' ? '核心節點故障將造成全區連線中斷，請檢查主機房雙電源與上行光纖。' : `將影響 ${root.floor || ''} 下游連線，請優先檢查 ${root.idf_room || '機櫃'} 電源與上行鏈路。`,
      summary: { impacted_devices_count: impDevs.length, impacted_aps_count: aps.length, impacted_servers_count: srvs.length, impacted_seats_count: impSeats.length, impacted_employees_count: emps, impacted_wireless_clients: aps.reduce((a, b) => a + (b.connected_clients || 0), 0), floors_affected: [...fls].sort() },
      by_department: Object.entries(depts).map(([dept, employees]) => ({ dept, employees })),
      impacted_device_ids: impactedIds,
      impacted_seat_ids: impSeats.map(s => s.seat_id),
    };
  }

  function getDevicePortsPayload(swId) {
    const dev = store.devices.find(d => d.switch_id === swId);
    if (!dev) return null;
    const ports = store.bindings.filter(b => b.switch_id === swId).sort((a, b) => a.port_num - b.port_num).map(b => {
      const seat = store.seats.find(s => s.switch_id === b.switch_id && s.switch_port === b.switch_port);
      return { ...b, jack_id: seat?.jack_id || null, seat_id: seat?.seat_id || null, floor: seat?.floor || null, emp_name: seat?.emp_name || null, ext_number: seat?.ext_number || null, dept: seat?.dept || null };
    });
    return { device: dev, ports };
  }

  async function handle(path, opts = {}) {
    const method = (opts.method || 'GET').toUpperCase();
    const cleanPath = path.split('?')[0];
    const body = opts.body && !(opts.body instanceof FormData) ? JSON.parse(opts.body) : opts.body;

    if (cleanPath === '/api/health') {
      const allSeats = store.seats.map(joinSeat);
      return {
        status: 'ok', version: '2.0.0-pages', discovery_mode: 'static-demo', database_engine: 'GitHub Pages 靜態展示',
        environment_summary: { floors_units: store.floors.length, total_seats: allSeats.length, total_employees: allSeats.filter(s => s.emp_id).length, total_devices: store.devices.length, active_rogues: allSeats.filter(s => s.anomaly_flag).length },
        integrations: { zabbix_url: '靜態展示模式（無須後端）', zabbix_enabled: true, graylog_gelf_url: '靜態展示模式（本機預覽）', graylog_enabled: true },
      };
    }

    if (cleanPath === '/api/floors' && method === 'GET') {
      return store.floors.map(f => {
        const fs = store.seats.filter(s => s.floor === f.floor).map(joinSeat);
        const aps = store.devices.filter(d => d.floor === f.floor && d.device_role === 'wireless_ap').map(ap => {
          const bp = store.bindings.find(b => b.switch_id === ap.parent_device_id && b.switch_port === ap.parent_port) || {};
          return { ...ap, poe_watts: bp.poe_watts || 0, poe_status: bp.poe_status || 'delivering', port_status: bp.port_status || 'up' };
        });
        return {
          ...f, aps,
          stats: {
            total: fs.length, employees: fs.filter(s => s.emp_id).length,
            normal: fs.filter(s => s.health_status === 'normal').length,
            anomaly: fs.filter(s => s.health_status === 'anomaly').length,
            blocked: fs.filter(s => s.health_status === 'blocked').length,
            down: fs.filter(s => s.health_status === 'down').length,
            vacant: fs.filter(s => s.health_status === 'vacant').length,
            ap_count: aps.length, wireless_clients: aps.reduce((a, b) => a + (b.connected_clients || 0), 0),
          },
        };
      });
    }

    const floorImgMatch = cleanPath.match(/^\/api\/floors\/([^/]+)\/image$/);
    if (floorImgMatch) {
      const flName = decodeURIComponent(floorImgMatch[1]);
      const flObj = store.floors.find(f => f.floor === flName);
      if (method === 'DELETE' && flObj) { flObj.image_url = null; return { status: 'ok', image_url: null }; }
      if (method === 'POST' && flObj && body instanceof FormData) {
        const file = body.get('file');
        const url = URL.createObjectURL(file);
        flObj.image_url = url;
        addLog('floorplan_upload', 'demo-user', flName, `套用瀏覽器預覽平面圖 (${file.name})`);
        return { status: 'ok', floor: flName, image_url: url, dxf_converted: false };
      }
    }

    if (cleanPath === '/api/seats' && method === 'GET') return store.seats.map(joinSeat);
    if (cleanPath === '/api/seats' && method === 'POST') {
      const s = { ...body, emp_id: null, emp_name: null, dept: null, title: null, ext_number: null, idf_room: store.floors.find(f => f.floor === body.floor)?.idf_room || 'IDF', rack_name: 'Rack-01' };
      store.seats.push(s);
      addLog('seat_create', 'demo-user', s.seat_id, `於 ${s.floor} 新增範例座位`);
      return joinSeat(s);
    }

    const seatMatch = cleanPath.match(/^\/api\/seats\/([^/]+)$/);
    if (seatMatch && method === 'PATCH') {
      const sid = decodeURIComponent(seatMatch[1]);
      const s = store.seats.find(x => x.seat_id === sid);
      if (!s) throw new Error('找不到座位');
      if (body.pos_x !== undefined) s.pos_x = body.pos_x;
      if (body.pos_y !== undefined) s.pos_y = body.pos_y;
      if (body.expected_mac !== undefined) s.expected_mac = body.expected_mac;
      if (body.emp_name !== undefined) {
        s.emp_name = body.emp_name.trim() || null;
        s.emp_id = s.emp_name ? (s.emp_id || 'DEMO999') : null;
        if (body.ext_number !== undefined) s.ext_number = body.ext_number;
        if (body.dept !== undefined) s.dept = body.dept;
        addHistory({ event_type: 'seat_move', seat_id: sid, switch_id: s.switch_id, switch_port: s.switch_port, new_value: s.emp_name || '空位', detail: `更新座位 ${sid} 人員綁定` });
      }
      return joinSeat(s);
    }

    if (cleanPath === '/api/devices' && method === 'GET') {
      return store.devices.map(d => {
        const ps = store.bindings.filter(b => b.switch_id === d.switch_id);
        return { ...d, stats: { total_ports: ps.length, ports_up: ps.filter(p => p.port_status === 'up').length, ports_down: ps.filter(p => p.port_status !== 'up').length, ports_anomaly: ps.filter(p => p.anomaly_flag).length, poe_watts_total: Number(ps.reduce((a, b) => a + (b.poe_watts || 0), 0).toFixed(1)) } };
      });
    }

    if (cleanPath === '/api/devices/all/ports') {
      const out = {};
      store.devices.filter(d => d.device_role === 'core_switch' || d.device_role === 'access_switch').forEach(d => { out[d.switch_id] = getDevicePortsPayload(d.switch_id); });
      return out;
    }

    const devPortMatch = cleanPath.match(/^\/api\/devices\/([^/]+)\/ports$/);
    if (devPortMatch) return getDevicePortsPayload(decodeURIComponent(devPortMatch[1]));

    const devSimMatch = cleanPath.match(/^\/api\/devices\/([^/]+)\/simulate-status$/);
    if (devSimMatch && method === 'POST') {
      const id = decodeURIComponent(devSimMatch[1]);
      const d = store.devices.find(x => x.switch_id === id);
      if (d) d.device_status = body.status;
      addLog('device_status_sim', 'demo-user', id, `設備 ${id} 模擬狀態切換為 ${body.status.toUpperCase()}`, body.status === 'down' ? 'critical' : 'info');
      return { status: 'ok', device_id: id, device_status: body.status, impact: computeRca(id) };
    }

    if (cleanPath === '/api/topology') {
      const nodes = store.devices.map(d => {
        const ps = store.bindings.filter(b => b.switch_id === d.switch_id);
        const ss = store.seats.filter(s => s.switch_id === d.switch_id);
        return { ...d, id: d.switch_id, ports_up: ps.filter(p => p.port_status === 'up').length, ports_total: ps.length, anomalies: ps.filter(p => p.anomaly_flag).length, seats_count: ss.length, employees_count: ss.filter(s => s.emp_id).length, poe_watts: Number(ps.reduce((a, b) => a + (b.poe_watts || 0), 0).toFixed(1)) };
      });
      const edges = [];
      store.devices.forEach(d => {
        if (!d.parent_device_id) return;
        const pps = String(d.parent_port || '').split(',').map(x => x.trim());
        const matched = store.bindings.filter(b => b.switch_id === d.parent_device_id && pps.includes(b.switch_port));
        const maxUtil = Math.max(0, ...matched.map(m => m.utilization_pct || 0));
        const maxLoss = Math.max(0, ...matched.map(m => m.packet_loss_pct || 0));
        edges.push({ source: d.parent_device_id, target: d.switch_id, source_port: d.parent_port, target_port: d.uplink_port, speed: matched[0]?.speed_mbps || d.port_speed_spec, status: d.device_status === 'down' ? 'down' : 'up', utilization_pct: maxUtil, packet_loss_pct: maxLoss, congested: maxUtil >= store.settings.traffic_warn_pct || maxLoss >= store.settings.packet_loss_warn_pct });
      });
      const rca_by_device = {};
      store.devices.forEach(d => { rca_by_device[d.switch_id] = computeRca(d.switch_id); });
      return { nodes, edges, rca_by_device };
    }

    if (cleanPath === '/api/racks') {
      return store.floors.map(f => {
        const flDevs = store.devices.filter(d => d.floor === f.floor && d.device_role !== 'wireless_ap');
        const byRack = {};
        flDevs.forEach(d => { const r = d.rack_name || 'Rack-01'; if (!byRack[r]) byRack[r] = []; byRack[r].push(d); });
        return { floor: f.floor, idf_room: f.idf_room, display_name: f.display_name, rack_count: f.rack_count, patch_jacks_count: store.seats.filter(s => s.floor === f.floor).length, racks: Object.entries(byRack).map(([rack_name, devices]) => ({ rack_name, devices })) };
      });
    }

    if (cleanPath === '/api/security/rogues') return store.seats.map(joinSeat).filter(s => s.anomaly_flag || s.quarantined);

    if (cleanPath === '/api/monitoring/traffic') {
      const links = store.bindings.filter(b => b.port_status === 'up' && (['uplink', 'trunk', 'server', 'ap'].includes(b.port_role) || b.utilization_pct >= store.settings.traffic_warn_pct))
        .sort((a, b) => b.utilization_pct - a.utilization_pct)
        .map(b => {
          const dev = store.devices.find(d => d.switch_id === b.switch_id);
          const sev = b.utilization_pct >= 90 || b.packet_loss_pct >= 1 ? 'critical' : (b.utilization_pct >= store.settings.traffic_warn_pct || b.packet_loss_pct >= store.settings.packet_loss_warn_pct ? 'warning' : 'normal');
          return { ...b, floor: dev?.floor || '—', severity: sev };
        });
      return { thresholds: { traffic_warn_pct: store.settings.traffic_warn_pct, packet_loss_warn_pct: store.settings.packet_loss_warn_pct }, bottleneck_count: links.filter(l => l.severity !== 'normal').length, links };
    }

    if (cleanPath === '/api/history') return store.history;
    if (cleanPath === '/api/audit-logs') return store.logs;
    if (cleanPath === '/api/settings') {
      if (method === 'PATCH') Object.assign(store.settings, body);
      return store.settings;
    }

    // Port controls
    const portAct = cleanPath.match(/^\/api\/ports\/([^/]+)\/(.+)\/(admin-state|poe-bounce|vlan|quarantine)$/);
    if (portAct && method === 'POST') {
      const [, rawSw, sp, action] = portAct;
      const sw = decodeURIComponent(rawSw);
      const b = store.bindings.find(x => x.switch_id === sw && x.switch_port === sp);
      if (!b) throw new Error('找不到指定埠位');
      if (action === 'admin-state') {
        b.admin_status = body.enabled ? 'up' : 'down';
        b.port_status = body.enabled ? 'up' : 'admin-down';
        b.quarantined = false;
        addLog(body.enabled ? 'port_enable' : 'port_disable', 'demo-user', `${sw}:${sp}`, `靜態展示模式：埠位${body.enabled ? '啟用' : '停用'}`);
        return { status: 'success', message: `[靜態展示] 已對 ${sw} Port ${sp} 執行 ${body.enabled ? 'no shutdown' : 'shutdown'}`, commands_preview: [`# Managed Switch (${sw})`, 'configure terminal', `interface ${sp}`, body.enabled ? '  no shutdown' : '  shutdown', 'end', 'write memory'] };
      }
      if (action === 'poe-bounce') {
        b.poe_status = 'delivering';
        addLog('poe_bounce', 'demo-user', `${sw}:${sp}`, '靜態展示模式：執行 PoE 供電重啟');
        return { status: 'success', message: `[靜態展示] 已對 ${sw} Port ${sp} 執行 PoE 重啟`, commands_preview: [`# Managed Switch (${sw})`, 'configure terminal', `interface ${sp}`, '  no power-over-ethernet', '  ! sleep 3s', '  power-over-ethernet', 'end'] };
      }
      if (action === 'vlan') {
        b.vlan = body.vlan;
        b.quarantined = body.vlan === store.settings.quarantine_vlan;
        addLog('vlan_change', 'demo-user', `${sw}:${sp}`, `靜態展示模式：切換 VLAN 至 ${body.vlan}`);
        return { status: 'success', message: `[靜態展示] 已將 ${sw} Port ${sp} 切換至 VLAN ${body.vlan}`, commands_preview: [`# Managed Switch (${sw})`, 'configure terminal', `interface ${sp}`, `  vlan access ${body.vlan}`, 'end', 'write memory'] };
      }
      if (action === 'quarantine') {
        b.quarantined = body.quarantine;
        if (body.quarantine) {
          if (body.mode === 'quarantine_vlan') b.vlan = store.settings.quarantine_vlan;
          else { b.admin_status = 'down'; b.port_status = 'admin-down'; }
          b.anomaly_reason = `已資安阻斷 (${body.mode})`;
        } else {
          b.admin_status = 'up'; b.port_status = 'up'; b.anomaly_flag = false; b.anomaly_reason = null;
        }
        addLog(body.quarantine ? 'rogue_block' : 'rogue_unblock', 'demo-user', `${sw}:${sp}`, body.quarantine ? '資安阻斷非法設備' : '解除隔離並恢復連線', body.quarantine ? 'critical' : 'info');
        return { status: 'success', message: `[靜態展示] 已${body.quarantine ? '阻斷/隔離' : '解除隔離'} ${sw} Port ${sp}`, commands_preview: [`# Managed Switch (${sw})`, `interface ${sp}`, body.quarantine ? (body.mode === 'quarantine_vlan' ? `  vlan access ${store.settings.quarantine_vlan}` : '  shutdown') : '  no shutdown'] };
      }
    }

    if (cleanPath === '/api/discovery/scan') {
      // Re-evaluate anomalies against expected_mac
      store.seats.forEach(s => {
        const b = store.bindings.find(x => x.switch_id === s.switch_id && x.switch_port === s.switch_port);
        if (b && b.port_status === 'up' && b.mac_address && s.expected_mac) {
          b.anomaly_flag = b.mac_address.toLowerCase() !== s.expected_mac.toLowerCase();
          if (!b.anomaly_flag) b.anomaly_reason = null;
        }
      });
      if (body && body.simulate_event) {
        const b = store.bindings.find(x => x.switch_id === 'SW-ACC-A1' && x.switch_port === '1/1/6');
        if (b && b.admin_status === 'up') {
          const goingUp = b.port_status !== 'up';
          b.port_status = goingUp ? 'up' : 'down';
          b.mac_address = goingUp ? '02:00:5e:01:06:a1' : null;
          b.ip_address = goingUp ? '10.0.10.106' : null;
          b.anomaly_reason = goingUp ? null : 'Port Link Down（終端離線或網路線鬆脫）';
          addHistory({ event_type: goingUp ? 'link_up' : 'link_down', seat_id: 'A-S06', switch_id: 'SW-ACC-A1', switch_port: '1/1/6', old_value: goingUp ? 'down' : 'up', new_value: goingUp ? 'up' : 'down', detail: `探索掃描偵測到 A-S06 狀態變更為 ${b.port_status}` });
        }
      }
      addLog('scan', 'demo-user', 'ALL', '完成靜態展示模式全區掃描');
      return { scanned_at: nowIso(0), message: '[靜態展示] 已完成拓撲與異常狀態掃描' };
    }

    if (cleanPath === '/api/integrations/zabbix/sync') {
      store.bindings.filter(b => b.port_status === 'up').forEach(b => {
        b.utilization_pct = Number(Math.max(0.5, Math.min(92, (b.utilization_pct || 5) + (Math.random() * 4 - 2))).toFixed(1));
      });
      addLog('nms_sync', 'demo-user', 'SRV-NMS-01', '已刷新靜態展示監控流量指標');
      return { message: '[靜態展示] 已更新鏈路流量與瓶頸預警指標' };
    }

    if (cleanPath === '/api/integrations/graylog/test') {
      return { sent: false, transport: 'static_demo_preview', endpoint: 'GitHub Pages 靜態展示模式（部署 Docker 後可轉發至 GELF 伺服器）' };
    }

    throw new Error(`Unsupported static demo route: ${method} ${cleanPath}`);
  }

  function downloadCsv(rows, headers, filename) {
    const csv = '\ufeff' + [headers.join(','), ...rows.map(r => headers.map(h => `"${String(r[h] ?? '').replace(/"/g, '""')}"`).join(','))].join('\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
    a.download = filename;
    a.click();
  }

  window.NetSeatStaticMock = {
    isStaticHost: () => location.hostname.endsWith('.github.io') || location.protocol === 'file:',
    handle,
    exportCsv(kind) {
      if (kind === 'audit') downloadCsv(store.seats.map(joinSeat), ['floor', 'seat_id', 'zone', 'emp_name', 'dept', 'ext_number', 'jack_id', 'switch_id', 'switch_port', 'port_status', 'vlan', 'ip_address', 'mac_address', 'anomaly_flag'], 'netseat_topology_demo.csv');
      else if (kind === 'history') downloadCsv(store.history, ['created_at', 'event_type', 'seat_id', 'switch_id', 'switch_port', 'old_value', 'new_value', 'detail'], 'netseat_history_demo.csv');
      else downloadCsv(store.logs, ['created_at', 'severity', 'event_type', 'operator', 'target_ref', 'detail'], 'netseat_logs_demo.csv');
    },
  };
})();
