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
      setPort(ad.sw, '1/1/43', { port_description: `${ad.tag}-JM01 / 會議室話機`, mac_address: `02:00:5e:99:0${aIdx + 1}:43`, mac_vendor: 'IP Phone', ip_address: `10.0.20.${51 + aIdx}`, dhcp_hostname: `CONF-${ad.tag}`, vlan: 20, port_status: 'up', speed_mbps: '1000M', rx_mbps: 8.4, tx_mbps: 7.2, utilization_pct: 1.6, lldp_device_type: 'IP Phone', lldp_neighbor: `Conference-Phone (${ad.floor})`, poe_status: 'delivering', poe_watts: 11.2, mac_count: 1 });
      setPort(ad.sw, '1/1/44', { port_description: `${ad.tag}-JP01 / 事務機專線`, mac_address: `02:00:5e:88:0${aIdx + 1}:44`, mac_vendor: 'Printer', ip_address: `10.0.40.${21 + aIdx}`, dhcp_hostname: `PRN-${ad.tag}`, vlan: 40, port_status: 'up', speed_mbps: '1000M', rx_mbps: 2.4, tx_mbps: 0.9, utilization_pct: 0.3, lldp_device_type: 'Printer', lldp_neighbor: `Network-Printer (${ad.floor})`, mac_count: 1 });
      // 示範疑似下接 Hub / 桌上型小型交換器埠位（單埠偵測到多筆 MAC）
      setPort(ad.sw, '1/1/42', { port_role: 'hub', port_description: `${ad.tag}-HUB / 疑似下接桌上型 Hub (偵測 3 筆 MAC)`, mac_address: `02:00:5e:77:0${aIdx + 1}:42`, mac_vendor: 'Desktop Hub / Mini-Switch', ip_address: `${ad.subnet}.242`, dhcp_hostname: `HUB-PORT-${ad.tag}`, vlan: ad.vlan, port_status: 'up', speed_mbps: '1000M', rx_mbps: 26.5, tx_mbps: 18.2, utilization_pct: 4.5, lldp_device_type: 'Hub / Multi-MAC', lldp_neighbor: `Multi-MAC (${3 + aIdx} hosts)`, mac_count: 3 + aIdx });
      // 示範交換器間 LLDP Trunk 跨樓層互連埠（攜帶多 VLAN）
      const peerSw = aIdx === 0 ? 'SW-ACC-B1' : 'SW-ACC-A1';
      setPort(ad.sw, '1/1/48', { port_role: 'trunk', port_description: `LLDP Trunk → ${peerSw} (1/1/48)`, vlan: 1, tagged_vlans: '10,20,30,40,60', port_status: 'up', speed_mbps: '10G', rx_mbps: 312.4, tx_mbps: 288.0, utilization_pct: 6.0, lldp_device_type: 'Switch', lldp_neighbor: peerSw, lldp_remote_port: '1/1/48', mac_count: 12 });
    });

    const dateOffset = (days) => {
      const dt = new Date(Date.now() + days * 86400000);
      return dt.toISOString().slice(0, 10);
    };

    const contractOffsets = {
      'FW-EDGE-01': [-12, '範例資安維護商 A', 'MA-FW-2024-01', '2023-06-15'],
      'SW-CORE-01': [24, '範例網路維運商 B', 'MA-SW-2024-02', '2023-08-01'],
      'SRV-DIR-01': [45, '範例系統整合商 C', 'MA-SRV-2024-03', '2023-10-10'],
      'SRV-NMS-01': [210, '範例系統整合商 C', 'MA-SRV-2025-04', '2024-03-20'],
      'SRV-LOG-01': [285, '範例系統整合商 C', 'MA-SRV-2025-05', '2024-05-12'],
      'SW-ACC-A1': [360, '範例網路維運商 B', 'MA-SW-2025-06', '2024-07-01'],
      'SW-ACC-B1': [410, '範例網路維運商 B', 'MA-SW-2025-07', '2024-07-01'],
    };
    devices.forEach((dev, idx) => {
      const dIdx = idx + 1;
      const [daysLeft, mVendor, mNo, pDate] = contractOffsets[dev.switch_id] || [300 + dIdx * 15, '範例硬體維護商 B', `MA-DEV-2025-${String(dIdx).padStart(2, '0')}`, '2024-09-01'];
      dev.serial_number = `SN-DEMO-${dev.switch_id.replace(/-/g, '')}-${1000 + dIdx}`;
      dev.asset_tag = `IT-INFRA-${String(dIdx).padStart(4, '0')}`;
      dev.purchase_date = pDate;
      dev.warranty_expiry = dateOffset(Math.max(daysLeft, 180));
      dev.maintenance_vendor = mVendor;
      dev.maintenance_contract_no = mNo;
      dev.maintenance_expiry = dateOffset(daysLeft);
    });

    const pcProfiles = [
      ['Business Desktop Pro', 'Desktop-M700', 'Intel Core i5-13500', 14, 16, '512GB NVMe SSD', 'NVMe M.2 512GB', 'NVMe SSD', 'Windows 11 Pro 24H2'],
      ['Workstation Tower', 'Workstation-W300', 'Intel Core i7-13700', 16, 32, '1TB NVMe SSD', 'NVMe PCIe4 1TB', 'NVMe SSD', 'Windows 11 Pro 24H2'],
      ['Enterprise Laptop', 'Book-E14 Gen5', 'Intel Core i5-1340P', 12, 16, '512GB NVMe SSD', 'NVMe M.2 512GB', 'NVMe SSD', 'Windows 11 Pro 24H2'],
      ['Standard Office PC', 'Desktop-S500', 'Intel Core i5-12400', 6, 16, '512GB SATA SSD + 1TB HDD', 'SATA SSD 512GB / 1TB HDD', 'SATA SSD', 'Windows 11 Pro 23H2'],
    ];
    const clientAssets = [];
    let cIdx = 1;
    seats.forEach(s => {
      if (!s.emp_name) return;
      const bnd = bindings.find(b => b.switch_id === s.switch_id && b.switch_port === s.switch_port);
      const [mfr, mdl, cpu, cores, ram, stor, dMdl, dType, osName] = pcProfiles[(cIdx - 1) % pcProfiles.length];
      let dSt = 'healthy', dPct = Math.max(78, 99 - (cIdx % 14)), dTemp = 33 + (cIdx % 9), dBad = 0, dHrs = 2400 + cIdx * 410, dDet = 'SMART 狀態正常 (Healthy)';
      if (s.seat_id === 'A-S04') {
        dSt = 'critical'; dPct = 18; dTemp = 56; dBad = 14; dHrs = 24820;
        dDet = 'SMART 危險預警：剩餘壽命僅 18%、偵測到 14 個重映射磁區且溫度偏高，建議立即備份並更換硬碟';
      } else if (s.seat_id === 'A-S08' || s.seat_id === 'B-S05') {
        dSt = 'warning'; dPct = 42; dTemp = 51; dBad = 3; dHrs = 18450;
        dDet = 'SMART 注意預警：硬碟磨損率升高（剩餘 42%）且有 3 筆讀寫重試錯誤，建議排程預防性更換';
      }
      const assetId = `PC-${s.seat_id}`;
      clientAssets.push({
        asset_id: assetId,
        hostname: (bnd && bnd.dhcp_hostname) ? bnd.dhcp_hostname : assetId,
        seat_id: s.seat_id,
        floor: s.floor,
        emp_name: s.emp_name,
        dept: s.dept,
        mac_address: s.expected_mac,
        ip_address: bnd ? bnd.ip_address : null,
        manufacturer: mfr,
        model: mdl,
        serial_number: `PC-SN-${20240000 + cIdx}`,
        asset_tag: `IT-PC-${String(cIdx).padStart(4, '0')}`,
        os_name: osName,
        cpu_model: cpu,
        cpu_cores: cores,
        ram_gb: ram,
        storage_summary: stor,
        disk_model: dMdl,
        disk_type: dType,
        disk_health_status: dSt,
        disk_health_pct: dPct,
        disk_temp_c: dTemp,
        disk_bad_sectors: dBad,
        disk_power_on_hours: dHrs,
        disk_detail: dDet,
        purchase_date: dSt !== 'healthy' ? '2023-05-15' : '2024-04-10',
        warranty_expiry: dSt !== 'healthy' ? '2026-05-15' : '2027-04-10',
        report_source: cIdx % 2 === 1 ? 'powershell_gpo' : 'zabbix_agent2',
        last_reported_at: nowIso(cIdx * 2),
      });
      cIdx++;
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

    const settings = { auto_block_rogue: false, quarantine_vlan: 999, traffic_warn_pct: 75, packet_loss_warn_pct: 0.5, contract_warn_days: 60, graylog_enabled: true, zabbix_enabled: true };

    return { floors, devices, bindings, seats, clientAssets, history, logs, settings };
  }

  let store = createInitialStore();

  function enrichInfraContract(dev) {
    const warnDays = Number(store.settings.contract_warn_days || 60);
    const expStr = dev.maintenance_expiry;
    let daysUntil = null;
    let status = 'unset';
    if (expStr) {
      const todayMs = Date.parse(new Date().toISOString().slice(0, 10) + 'T00:00:00Z');
      const expMs = Date.parse(expStr + 'T00:00:00Z');
      if (!Number.isNaN(expMs)) {
        daysUntil = Math.round((expMs - todayMs) / 86400000);
        if (daysUntil < 0) status = 'expired';
        else if (daysUntil <= warnDays) status = 'expiring_soon';
        else status = 'active';
      }
    }
    return { ...dev, days_until_expiry: daysUntil, maintenance_status: status };
  }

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

    if (cleanPath === '/api/devices' && method === 'POST') {
      const sid = body.switch_id.trim();
      const fl = (body.floor || '').trim() || null;
      if (fl && !store.floors.some(f => f.floor === fl)) {
        store.floors.push({ floor: fl, building_floor: fl, unit_code: '1', display_name: `${fl} 辦公區`, dept_summary: '', rack_count: 1, idf_room: body.idf_room || `${fl}-IDF`, image_url: null });
      }
      const dev = {
        switch_id: sid,
        hostname: body.hostname || `${sid.toLowerCase()}.local`,
        mgmt_ip: body.mgmt_ip,
        vendor: body.vendor || 'aruba_aoscx',
        model: body.model || 'Managed Switch',
        os_version: body.device_role,
        port_count: body.port_count || 48,
        uplink_count: body.uplink_count || 4,
        port_speed_spec: '1G PoE+',
        poe_capable: body.poe_capable !== false,
        device_role: body.device_role || 'access_switch',
        floor: fl,
        idf_room: body.idf_room || (fl ? `${fl}-IDF` : 'MDF'),
        rack_name: body.rack_name || 'Rack-01',
        rack_unit: body.rack_unit || 'U1',
        parent_device_id: body.parent_device_id || null,
        parent_port: body.parent_port || null,
        device_status: 'up',
        cpu_pct: 12.0,
        mem_pct: 28.0,
        connected_clients: 0,
        serial_number: body.serial_number || null,
        purchase_date: body.purchase_date || null,
        maintenance_expiry: body.maintenance_expiry || null,
        snmp_version: body.snmp_version === 'auto' ? null : (body.snmp_version || null),
        snmp_community: body.snmp_community || null,
        ap_vlan: body.ap_vlan || null,
        ap_mac: body.ap_mac || null,
        led_mode: 'normal',
      };
      const idx = store.devices.findIndex(d => d.switch_id === sid);
      if (idx >= 0) Object.assign(store.devices[idx], dev);
      else store.devices.push(dev);
      addLog('device_create', 'demo-user', sid, `新增設備 ${sid} (${dev.device_role} / ${dev.mgmt_ip})`);
      return { status: 'ok', device: dev };
    }

    const devDelMatch = cleanPath.match(/^\/api\/devices\/([^/]+)$/);
    if (devDelMatch && method === 'DELETE') {
      const sid = decodeURIComponent(devDelMatch[1]);
      store.devices = store.devices.filter(d => d.switch_id !== sid);
      store.bindings = store.bindings.filter(b => b.switch_id !== sid);
      addLog('device_delete', 'demo-user', sid, `刪除設備 ${sid}`, 'warning');
      return { status: 'ok', deleted: sid };
    }

    if (cleanPath === '/api/discovery/status' && method === 'GET') {
      return { discovery_mode: 'static-demo', inventory_exists: false, yaml_devices_count: 0, db_devices_count: store.devices.length, db_switches_count: store.devices.filter(d => d.device_role.includes('switch')).length, ssh_username_configured: false, ssh_password_configured: false };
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

    if (cleanPath === '/api/topology/sync-lldp' && method === 'POST') {
      const swCnt = store.devices.filter(d => d.device_role === 'core_switch' || d.device_role === 'access_switch').length;
      const apCnt = store.devices.filter(d => d.device_role === 'wireless_ap').length;
      return { status: 'ok', ssh_lldp_neighbors: 6, synced_aps: apCnt, linked_switches: swCnt, errors: [], message: `[靜態展示] LLDP 拓撲同步完成：已同步 ${apCnt} 顆無線 AP、${swCnt} 台交換器互連` };
    }

    if (cleanPath === '/api/topology') {
      const parseVlans = (v, tv) => {
        const s = new Set();
        if (v != null && Number(v) >= 1 && Number(v) <= 4094) s.add(Number(v));
        String(tv || '').split(',').forEach(x => { const n = Number(x.trim()); if (n >= 1 && n <= 4094) s.add(n); });
        return [...s].sort((a, b) => a - b);
      };
      const devById = Object.fromEntries(store.devices.map(d => [d.switch_id, d]));
      const devIds = new Set(Object.keys(devById));
      const allVlansSet = new Set();
      const nodes = store.devices.map(d => {
        const ps = store.bindings.filter(b => b.switch_id === d.switch_id);
        const ss = store.seats.filter(s => s.switch_id === d.switch_id);
        const validParent = (d.parent_device_id && devIds.has(d.parent_device_id) && d.parent_device_id !== d.switch_id) ? d.parent_device_id : null;
        const swVlans = new Set();
        ps.filter(p => p.port_status === 'up').forEach(p => parseVlans(p.vlan, p.tagged_vlans).forEach(v => { swVlans.add(v); allVlansSet.add(v); }));
        if (d.ap_vlan) { swVlans.add(Number(d.ap_vlan)); allVlansSet.add(Number(d.ap_vlan)); }
        const hubCnt = ps.filter(p => p.port_status === 'up' && (p.port_role === 'hub' || ((p.mac_count || 0) >= 2 && p.port_role === 'access'))).length;
        const trunkCnt = ps.filter(p => p.port_status === 'up' && p.port_role === 'trunk').length;
        const uplinkCnt = ps.filter(p => p.port_status === 'up' && p.port_role === 'uplink').length;
        const apCnt = ps.filter(p => p.port_status === 'up' && p.port_role === 'ap').length;
        return { ...d, id: d.switch_id, parent_device_id: validParent, effective_parent_id: validParent, ports_up: ps.filter(p => p.port_status === 'up').length, ports_total: ps.length, anomalies: ps.filter(p => p.anomaly_flag).length, seats_count: ss.length, employees_count: ss.filter(s => s.emp_id).length, poe_watts: Number(ps.reduce((a, b) => a + (b.poe_watts || 0), 0).toFixed(1)), active_vlans: [...swVlans].sort((a, b) => a - b), hub_ports_count: hubCnt, trunk_ports_count: trunkCnt, uplink_ports_count: uplinkCnt, ap_ports_count: apCnt };
      });
      const edges = [];
      const parentMap = {};
      const pairKey = (a, b) => (a < b ? `${a}|${b}` : `${b}|${a}`);
      const seenPairs = new Map();
      nodes.forEach(d => {
        if (!d.parent_device_id) return;
        const pps = String(d.parent_port || '').split(',').map(x => x.trim());
        const matched = store.bindings.filter(b => b.switch_id === d.parent_device_id && pps.includes(b.switch_port));
        const maxUtil = Math.max(0, ...matched.map(m => m.utilization_pct || 0));
        const maxLoss = Math.max(0, ...matched.map(m => m.packet_loss_pct || 0));
        const lVlans = new Set();
        matched.forEach(m => parseVlans(m.vlan, m.tagged_vlans).forEach(v => lVlans.add(v)));
        if (d.ap_vlan) lVlans.add(Number(d.ap_vlan));
        const ltype = d.device_role === 'wireless_ap' ? 'ap' : d.device_role === 'server' ? 'server' : matched.some(m => m.port_role === 'trunk') ? 'trunk' : 'uplink';
        parentMap[d.id] = d.parent_device_id;
        const eObj = { source: d.parent_device_id, target: d.id, source_port: d.parent_port, target_port: d.uplink_port || matched[0]?.lldp_remote_port || null, speed: matched[0]?.speed_mbps || d.port_speed_spec, status: d.device_status === 'down' ? 'down' : 'up', utilization_pct: maxUtil, packet_loss_pct: maxLoss, congested: maxUtil >= store.settings.traffic_warn_pct || maxLoss >= store.settings.packet_loss_warn_pct, inferred: false, lldp_verified: true, link_type: ltype, vlans: [...lVlans].sort((a, b) => a - b) };
        edges.push(eObj);
        seenPairs.set(pairKey(d.parent_device_id, d.id), eObj);
      });
      // LLDP 跨交換器 Trunk 互連線
      store.bindings.filter(b => b.port_status === 'up' && b.lldp_neighbor && devById[b.lldp_neighbor] && b.lldp_neighbor !== b.switch_id).forEach(b => {
        const pk = pairKey(b.switch_id, b.lldp_neighbor);
        const bVlans = parseVlans(b.vlan, b.tagged_vlans);
        if (seenPairs.has(pk)) {
          const ex = seenPairs.get(pk);
          ex.vlans = [...new Set([...(ex.vlans || []), ...bVlans])].sort((x, y) => x - y);
          return;
        }
        const eObj = { source: b.switch_id, target: b.lldp_neighbor, source_port: b.switch_port, target_port: b.lldp_remote_port || b.switch_port, speed: b.speed_mbps || '10G', status: 'up', utilization_pct: b.utilization_pct || 0, packet_loss_pct: b.packet_loss_pct || 0, congested: false, inferred: false, lldp_verified: true, link_type: b.port_role === 'trunk' ? 'trunk' : 'uplink', vlans: bVlans };
        edges.push(eObj);
        seenPairs.set(pk, eObj);
      });
      const fws = nodes.filter(n => n.device_role === 'firewall');
      const cores = nodes.filter(n => n.device_role === 'core_switch');
      const accs = nodes.filter(n => n.device_role === 'access_switch');
      const pFw = fws[0]?.id || null, pCore = cores[0]?.id || null, pAcc = accs[0]?.id || null;
      const rootId = pFw || pCore || pAcc || nodes[0]?.id || null;
      const wouldCycle = (ch, par) => {
        let cur = par; const seen = new Set([ch]);
        while (cur) { if (seen.has(cur)) return true; seen.add(cur); cur = parentMap[cur]; }
        return false;
      };
      nodes.forEach(n => {
        if (n.id === rootId || parentMap[n.id]) return;
        let cand = null;
        if (n.device_role === 'firewall') cand = pFw;
        else if (n.device_role === 'core_switch') cand = pFw || (pCore !== n.id ? pCore : null);
        else if (n.device_role === 'access_switch') cand = pCore || pFw || (pAcc !== n.id ? pAcc : null);
        else if (n.device_role === 'wireless_ap') cand = (accs.find(a => n.floor && a.floor === n.floor)?.id) || pAcc || pCore || pFw;
        else if (n.device_role === 'server') cand = ([...cores, ...accs].find(s => n.floor && s.floor === n.floor)?.id) || pCore || pAcc || pFw;
        else cand = rootId;
        if (cand && cand !== n.id && !seenPairs.has(pairKey(cand, n.id)) && !wouldCycle(n.id, cand)) {
          parentMap[n.id] = cand;
          n.effective_parent_id = cand;
          edges.push({ source: cand, target: n.id, source_port: null, target_port: null, speed: 'Auto', status: n.device_status === 'down' ? 'down' : 'up', utilization_pct: 0, packet_loss_pct: 0, congested: false, inferred: true, lldp_verified: false, link_type: 'inferred', vlans: [] });
        }
      });
      const rca_by_device = {};
      store.devices.forEach(d => { rca_by_device[d.switch_id] = computeRca(d.switch_id); });
      return { nodes, edges, all_vlans: [...allVlansSet].sort((a, b) => a - b), rca_by_device };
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

    // Module 6: Infra Assets & Maintenance Contracts
    if (cleanPath === '/api/assets/infra' && method === 'GET') {
      const warnDays = Number(store.settings.contract_warn_days || 60);
      const items = store.devices.map(enrichInfraContract).sort((a, b) => {
        const rank = { expired: 0, expiring_soon: 1, active: 2, unset: 3 };
        const ra = rank[a.maintenance_status] ?? 9;
        const rb = rank[b.maintenance_status] ?? 9;
        if (ra !== rb) return ra - rb;
        return (a.days_until_expiry ?? 99999) - (b.days_until_expiry ?? 99999);
      });
      return {
        summary: {
          total: items.length,
          expired: items.filter(x => x.maintenance_status === 'expired').length,
          expiring_soon: items.filter(x => x.maintenance_status === 'expiring_soon').length,
          active: items.filter(x => x.maintenance_status === 'active').length,
          warn_days: warnDays,
        },
        items,
      };
    }

    const infraPatchMatch = cleanPath.match(/^\/api\/assets\/infra\/([^/]+)$/);
    if (infraPatchMatch && method === 'PATCH') {
      const id = decodeURIComponent(infraPatchMatch[1]);
      const dev = store.devices.find(d => d.switch_id === id);
      if (!dev) throw new Error('找不到指定設備');
      const fields = ['serial_number', 'asset_tag', 'purchase_date', 'warranty_expiry', 'maintenance_vendor', 'maintenance_contract_no', 'maintenance_expiry', 'snmp_version', 'snmp_community'];
      fields.forEach(k => { if (body[k] !== undefined) dev[k] = body[k] === 'auto' ? null : body[k]; });
      addLog('infra_asset_update', 'demo-user', id, `更新設備資產、合約與 SNMP 設定（序號 ${dev.serial_number || '—'} / SNMP:${dev.snmp_version || '預設'}）`);
      return enrichInfraContract(dev);
    }

    if (cleanPath === '/api/assets/contracts/notify' && method === 'POST') {
      const warnDays = Number(store.settings.contract_warn_days || 60);
      const alerts = store.devices.map(enrichInfraContract).filter(x => x.maintenance_status === 'expired' || x.maintenance_status === 'expiring_soon');
      const expiredCnt = alerts.filter(x => x.maintenance_status === 'expired').length;
      const soonCnt = alerts.filter(x => x.maintenance_status === 'expiring_soon').length;
      const msg = `[靜態展示] 維護合約巡檢完成：共 ${alerts.length} 台需關注（已過期 ${expiredCnt} 台、${warnDays} 天內到期 ${soonCnt} 台），已寫入稽核告警紀錄`;
      addLog('contract_expiry_alert', 'demo-user', 'INFRA-CONTRACTS', msg, expiredCnt > 0 ? 'critical' : soonCnt > 0 ? 'warning' : 'info');
      return { status: 'ok', notified_count: alerts.length, message: msg, alerts };
    }

    // Module 6: Client Hardware Inventory & SMART Disk Health
    if (cleanPath === '/api/clients' && method === 'GET') {
      const rank = { critical: 0, warning: 1, healthy: 2, unknown: 3 };
      const items = [...store.clientAssets].sort((a, b) => {
        const ra = rank[a.disk_health_status] ?? 9;
        const rb = rank[b.disk_health_status] ?? 9;
        if (ra !== rb) return ra - rb;
        return (a.disk_health_pct ?? 999) - (b.disk_health_pct ?? 999);
      });
      return {
        summary: {
          total: items.length,
          healthy: items.filter(x => x.disk_health_status === 'healthy').length,
          warning: items.filter(x => x.disk_health_status === 'warning').length,
          critical: items.filter(x => x.disk_health_status === 'critical').length,
        },
        items,
      };
    }

    if (cleanPath === '/api/clients/report' && method === 'POST') {
      const macNorm = body.mac_address ? String(body.mac_address).trim().toLowerCase().replace(/-/g, ':') : null;
      const matchedSeat = macNorm ? store.seats.find(s => (s.expected_mac || '').toLowerCase() === macNorm) : null;
      const assetId = body.asset_id || (matchedSeat ? `PC-${matchedSeat.seat_id}` : `PC-${body.hostname}`);
      const existing = store.clientAssets.find(c => c.asset_id === assetId || c.hostname === body.hostname);
      const record = {
        asset_id: assetId,
        hostname: body.hostname,
        seat_id: body.seat_id || (matchedSeat ? matchedSeat.seat_id : null),
        floor: matchedSeat ? matchedSeat.floor : null,
        emp_name: matchedSeat ? matchedSeat.emp_name : null,
        dept: matchedSeat ? matchedSeat.dept : null,
        mac_address: macNorm,
        ip_address: body.ip_address || null,
        manufacturer: body.manufacturer || null,
        model: body.model || null,
        serial_number: body.serial_number || null,
        asset_tag: body.asset_tag || assetId,
        os_name: body.os_name || null,
        cpu_model: body.cpu_model || null,
        cpu_cores: body.cpu_cores || null,
        ram_gb: body.ram_gb || null,
        storage_summary: body.storage_summary || null,
        disk_model: body.disk_model || null,
        disk_type: body.disk_type || null,
        disk_health_status: body.disk_health_status || 'healthy',
        disk_health_pct: body.disk_health_pct ?? 100,
        disk_temp_c: body.disk_temp_c ?? null,
        disk_bad_sectors: body.disk_bad_sectors ?? 0,
        disk_power_on_hours: body.disk_power_on_hours ?? 0,
        disk_detail: body.disk_detail || 'SMART 狀態正常',
        purchase_date: body.purchase_date || null,
        warranty_expiry: body.warranty_expiry || null,
        report_source: body.report_source || 'powershell_gpo',
        last_reported_at: nowIso(0),
      };
      if (existing) Object.assign(existing, record);
      else store.clientAssets.push(record);
      if (record.disk_health_status === 'critical' || record.disk_health_status === 'warning') {
        addLog('disk_health_alert', 'client-agent', record.hostname, `Client 硬碟健康度告警 (${record.disk_health_status.toUpperCase()} / ${record.disk_health_pct}%)`, record.disk_health_status === 'critical' ? 'critical' : 'warning');
      }
      return { status: 'ok', asset: record };
    }

    // Module 7: Wireless AP Monitoring, Architecture & LED Locate Control
    if (cleanPath === '/api/aps' && method === 'GET') {
      const devById = Object.fromEntries(store.devices.map(d => [d.switch_id, d]));
      const aps = store.devices.filter(d => d.device_role === 'wireless_ap').map(ap => {
        const pDev = ap.parent_device_id ? devById[ap.parent_device_id] : null;
        const b = store.bindings.find(x => x.switch_id === ap.parent_device_id && x.switch_port === ap.parent_port) || null;
        const portStatus = b ? b.port_status : (ap.device_status === 'up' ? 'up' : 'down');
        const effStatus = (ap.device_status === 'down' || portStatus === 'down' || portStatus === 'admin-down') ? 'down' : 'up';
        return {
          ap_id: ap.switch_id,
          ap_name: ap.switch_id,
          hostname: ap.hostname || ap.switch_id,
          mgmt_ip: ap.mgmt_ip,
          mac_address: (b && b.mac_address) || ap.ap_mac || null,
          vlan: (b && b.vlan != null) ? b.vlan : (ap.ap_vlan ?? 60),
          model: ap.model || 'Enterprise Wi-Fi AP (Demo)',
          os_version: ap.os_version || 'AP OS',
          floor: ap.floor || (pDev ? pDev.floor : null),
          location: ap.idf_room || '—',
          serial_number: ap.serial_number || null,
          device_status: effStatus,
          led_mode: ap.led_mode || 'normal',
          connected_clients: ap.connected_clients || 0,
          parent_switch_id: ap.parent_device_id || null,
          parent_switch_ip: pDev ? pDev.mgmt_ip : null,
          parent_switch_model: pDev ? pDev.model : null,
          parent_port: ap.parent_port || null,
          port_status: portStatus,
          speed_mbps: (b && b.speed_mbps) || ap.port_speed_spec || '2.5G',
          poe_status: (b && b.poe_status) || (effStatus === 'up' ? 'delivering' : 'off'),
          poe_watts: (b && b.poe_watts) || 0,
          rx_mbps: (b && b.rx_mbps) || 0,
          tx_mbps: (b && b.tx_mbps) || 0,
          last_seen: (b && b.last_seen) || nowIso(0),
        };
      });
      const cores = store.devices.filter(d => d.device_role === 'core_switch').map(d => ({
        switch_id: d.switch_id, mgmt_ip: d.mgmt_ip, model: d.model, floor: d.floor, device_status: d.device_status,
      }));
      const switches = store.devices.filter(d => d.device_role === 'access_switch').map(d => ({
        switch_id: d.switch_id, mgmt_ip: d.mgmt_ip, model: d.model, floor: d.floor,
        parent_device_id: d.parent_device_id, parent_port: d.parent_port, device_status: d.device_status,
        ap_count: aps.filter(a => a.parent_switch_id === d.switch_id).length,
      }));
      return {
        summary: {
          total: aps.length,
          up: aps.filter(x => x.device_status === 'up').length,
          down: aps.filter(x => x.device_status !== 'up').length,
          led_blinking: aps.filter(x => x.led_mode === 'blink').length,
          led_off: aps.filter(x => x.led_mode === 'off').length,
          total_clients: aps.reduce((a, b) => a + (b.connected_clients || 0), 0),
          total_poe_watts: Number(aps.reduce((a, b) => a + (b.poe_watts || 0), 0).toFixed(1)),
        },
        items: aps,
        cores,
        switches,
        ap_ssh_configured: true,
      };
    }

    if (cleanPath === '/api/aps/sync-from-switches' && method === 'POST') {
      const cnt = store.devices.filter(d => d.device_role === 'wireless_ap').length;
      return { status: 'ok', synced_aps: cnt, linked_switches: 0, message: `[靜態展示] 已同步 ${cnt} 顆交換器連接之無線 AP` };
    }

    const apLedMatch = cleanPath.match(/^\/api\/aps\/([^/]+)\/led$/);
    if (apLedMatch && method === 'POST') {
      const apId = decodeURIComponent(apLedMatch[1]);
      const ap = store.devices.find(d => d.switch_id === apId && d.device_role === 'wireless_ap');
      if (!ap) throw new Error(`找不到無線 AP ${apId}`);
      if (body.host && body.host !== '0.0.0.0') ap.mgmt_ip = body.host;
      const mode = String(body.mode || 'normal').toLowerCase();
      ap.led_mode = mode;
      const labels = { blink: '閃爍定位 (Locate Blink)', off: '關閉 LED（暗燈模式）', normal: '正常亮燈 (Normal)' };
      const preview = mode === 'blink'
        ? [`# 獨立 SSH 登入單台 AP (${apId} / ${ap.mgmt_ip})`, `ssh ${body.username || 'admin'}@${ap.mgmt_ip}`, 'ap-leds blink']
        : mode === 'off'
          ? [`# 獨立 SSH 登入單台 AP (${apId} / ${ap.mgmt_ip})`, `ssh ${body.username || 'admin'}@${ap.mgmt_ip}`, 'configure terminal', '  led-off', 'end', 'commit apply']
          : [`# 獨立 SSH 登入單台 AP (${apId} / ${ap.mgmt_ip})`, `ssh ${body.username || 'admin'}@${ap.mgmt_ip}`, 'ap-leds normal'];
      const sshOut = `${apId}# ${mode === 'blink' ? 'ap-leds blink' : mode === 'off' ? 'configure terminal\n' + apId + '(config)# led-off\n' + apId + '(config)# end\n' + apId + '# commit apply' : 'ap-leds normal'}\n[靜態展示模擬輸出：成功]`;
      addLog('ap_led_control', 'demo-user', apId, `[靜態展示] 獨立登入 AP ${apId} LED → ${labels[mode] || mode}`);
      return { status: 'success', ap_id: apId, mgmt_ip: ap.mgmt_ip, led_mode: mode, remote_executed: true, needs_credentials: false, ssh_output: sshOut, message: `[靜態展示] AP ${apId} LED 已切換為【${labels[mode] || mode}】`, commands_preview: preview };
    }

    const apSshMatch = cleanPath.match(/^\/api\/aps\/([^/]+)\/ssh-exec$/);
    if (apSshMatch && method === 'POST') {
      const apId = decodeURIComponent(apSshMatch[1]);
      const ap = store.devices.find(d => d.switch_id === apId && d.device_role === 'wireless_ap');
      if (!ap) throw new Error(`找不到無線 AP ${apId}`);
      if (body.host && body.host !== '0.0.0.0') ap.mgmt_ip = body.host;
      const cmds = Array.isArray(body.commands) ? body.commands : [];
      const joined = cmds.join(' ').toLowerCase();
      if (joined.includes('ap-leds blink')) ap.led_mode = 'blink';
      else if (joined.includes('ap-leds normal') || joined.includes('no led-off')) ap.led_mode = 'normal';
      else if (joined.includes('led-off')) ap.led_mode = 'off';
      const sshOut = cmds.map(c => `${apId}# ${c}`).join('\n') + '\n[靜態展示模擬輸出：執行完成]';
      addLog('ap_ssh_exec', 'demo-user', apId, `[靜態展示] 獨立登入 AP ${apId} 執行：${cmds.join(' ; ')}`);
      return { status: 'success', ap_id: apId, mgmt_ip: ap.mgmt_ip, remote_executed: true, ssh_output: sshOut, message: `[靜態展示] 已於 ${apId} (${ap.mgmt_ip}) 執行 ${cmds.length} 行指令` };
    }

    const parseDemoClientQuery = (raw) => {
      const txt = String(raw || '').trim();
      const ipv4Re = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
      if (ipv4Re.test(txt)) return { type: 'ip', ip: txt, mac: null };
      const hex = txt.replace(/[^0-9a-fA-F]/g, '').toLowerCase();
      if (hex.length === 12) return { type: 'mac', ip: null, mac: hex.match(/.{2}/g).join(':') };
      throw new Error('格式不正確：請輸入有效 MAC Address（例如 aa:bb:cc:11:22:01）或 IPv4 位址（例如 10.0.60.142）');
    };
    const resolveDemoIpToMac = (ip) => {
      const fixed = { '10.0.60.142': 'aa:bb:cc:11:22:01', '10.0.60.158': 'aa:bb:cc:11:22:02', '10.0.60.175': 'aa:bb:cc:11:22:03' };
      if (fixed[ip]) return fixed[ip];
      const b = store.bindings.find(x => x.ip_address === ip && x.mac_address);
      if (b) return String(b.mac_address).toLowerCase();
      const c = store.clientAssets.find(x => x.ip_address === ip && x.mac_address);
      if (c) return String(c.mac_address).toLowerCase();
      const parts = ip.split('.').map(n => Number(n).toString(16).padStart(2, '0'));
      return `aa:bb:${parts[0]}:${parts[1]}:${parts[2]}:${parts[3]}`;
    };
    const buildDemoTraceCmds = (mac, profile, focus, ip = null) => {
      const macArg = mac || '<CLIENT_MAC>';
      const specs = profile === 'controller' ? [
        ...(ip ? [{ cmd: `show user-table ip ${ip}`, category: 'connection', purpose: `透過終端 IP (${ip}) 反查目前關聯之 AP、MAC、SSID 與角色` }] : []),
        { cmd: `show user-table mac ${macArg}`, category: 'connection', purpose: '查詢控制器終端清單（所屬 AP、IP、SSID、連線時長）' },
        { cmd: `show ap association client-mac ${macArg}`, category: 'signal', purpose: '查詢目前關聯 AP、頻段、頻道與訊號品質' },
        { cmd: `show ap client trail-info ${macArg}`, category: 'roaming', purpose: '查詢跨 AP 漫遊切換歷史軌跡與原因' },
        { cmd: `show ap debug client-stats ${macArg}`, category: 'signal', purpose: '查詢封包重試率、速率分佈與 RSSI 統計' },
        { cmd: `show ap debug auth-tracebuf mac ${macArg}`, category: 'disconnect', purpose: '查詢 802.11 Auth / Assoc / Deauth / Disassoc 與 Reason Code' },
        { cmd: 'show log wireless 80', category: 'log', purpose: '擷取近期無線日誌中與此終端相關之漫遊與斷線紀錄' },
      ] : [
        { cmd: 'show clients', category: 'connection', purpose: ip ? `查詢目前連線終端總表（以 IP ${ip} 自動反查 MAC、所屬 AP、訊號與速率）` : '查詢目前連線終端總表（所屬 AP、IP、SSID、訊號與速率）' },
        { cmd: 'show ap debug client-table', category: 'signal', purpose: '查詢 AP 端詳細無線終端表（SNR、RSSI、Retries、連線時長）' },
        { cmd: `show ap debug client-stats ${macArg}`, category: 'signal', purpose: '查詢即時 RSSI、速率分佈、重試次數與封包遺失統計' },
        { cmd: `show ap debug auth-tracebuf mac ${macArg}`, category: 'disconnect', purpose: '查詢 802.11 驗證、關聯、漫遊、Deauth/Disassoc 與斷線 Reason Code' },
        { cmd: `show ap client trail-info ${macArg}`, category: 'roaming', purpose: '查詢該 MAC 跨 AP 漫遊切換歷史軌跡' },
        { cmd: 'show log wireless 80', category: 'log', purpose: '擷取近期無線日誌並自動篩選此終端的漫遊 / 斷線紀錄' },
      ];
      if (focus === 'signal') return specs.filter(s => ['connection', 'signal'].includes(s.category));
      if (focus === 'roaming') return specs.filter(s => ['connection', 'roaming', 'disconnect', 'log'].includes(s.category));
      if (focus === 'disconnect') return specs.filter(s => ['connection', 'disconnect', 'log'].includes(s.category));
      return specs;
    };

    if (cleanPath === '/api/aps/client-trace/commands' && method === 'GET') {
      const qs = new URLSearchParams(path.split('?')[1] || '');
      const rawQ = qs.get('mac') || 'aa:bb:cc:11:22:01';
      const parsed = parseDemoClientQuery(rawQ);
      const mac = parsed.type === 'ip' ? resolveDemoIpToMac(parsed.ip) : parsed.mac;
      const profile = (qs.get('cli_profile') || 'instant').toLowerCase();
      const focus = (qs.get('focus') || 'all').toLowerCase();
      return { query_input: rawQ, query_type: parsed.type, resolved_from_ip: parsed.ip, mac_address: mac, cli_profile: profile, focus, commands: buildDemoTraceCmds(mac, profile, focus, parsed.ip) };
    }

    if (cleanPath === '/api/aps/client-trace' && method === 'POST') {
      const rawQ = body.query || body.mac_address;
      const parsed = parseDemoClientQuery(rawQ);
      const queryIp = parsed.ip;
      const mac = parsed.type === 'ip' ? resolveDemoIpToMac(queryIp) : parsed.mac;
      const profile = (body.cli_profile || 'instant').toLowerCase();
      const focus = (body.focus || 'all').toLowerCase();
      const scope = (body.scope || 'all_aps').toLowerCase();
      const cmdSpecs = buildDemoTraceCmds(mac, profile, focus, queryIp);
      const aps = store.devices.filter(d => d.device_role === 'wireless_ap');
      const ap1 = aps[0] || { switch_id: 'AP-A-01', mgmt_ip: '10.0.60.11', floor: 'Area-A', parent_device_id: 'SW-ACC-A1', parent_port: '1/1/45' };
      const ap2 = aps[1] || { switch_id: 'AP-A-02', mgmt_ip: '10.0.60.12', floor: 'Area-A', parent_device_id: 'SW-ACC-A1', parent_port: '1/1/46' };
      const ap3 = aps[2] || ap1;
      let scenario = 0;
      if (mac === 'aa:bb:cc:11:22:01') scenario = 0;
      else if (mac === 'aa:bb:cc:11:22:02') scenario = 1;
      else if (mac === 'aa:bb:cc:11:22:03') scenario = 2;
      else scenario = parseInt(mac.slice(-2), 16) % 3;

      const tAgo = (m) => new Date(Date.now() - m * 60000).toTimeString().slice(0, 8);
      const ipNote = queryIp ? `（由 IP ${queryIp} 自動反查 MAC ${mac}）` : '';
      const wrapMeta = (obj) => {
        obj.query_input = rawQ;
        obj.query_type = parsed.type;
        obj.resolved_from_ip = queryIp;
        obj.resolution_source = queryIp ? 'mock_ip_lookup' : null;
        if (queryIp && obj.association) obj.association.client_ip = queryIp;
        if (ipNote) obj.message = `${obj.message} ${ipNote}`;
        return obj;
      };
      if (scenario === 0) {
        const timeline = [
          { timestamp: tAgo(18), ap_id: ap1.switch_id, ap_ip: ap1.mgmt_ip, source: 'trail-info', event_type: 'assoc', event_label: '成功關聯 / 上線', severity: 'ok', reason_code: null, reason_text: null, reason_hint: null, rssi_dbm: -66, snr_db: 29, detail: `${ap1.switch_id} Assoc 5GHz Ch149 rssi=-66 snr=29` },
          { timestamp: tAgo(14), ap_id: ap1.switch_id, ap_ip: ap1.mgmt_ip, source: 'auth-tracebuf', event_type: 'disconnect', event_label: '斷線 / 離站 (Deauth/Disassoc)', severity: 'warning', reason_code: 8, reason_text: '終端主動離站切換 AP (Disassoc Leaving BSS)', reason_hint: '終端主動觸發漫遊切換至另一顆 AP；若短時間內反覆出現即為乒乓漫遊', rssi_dbm: -74, snr_db: 21, detail: `disassoc ${mac} ${ap1.switch_id} STA leaving BSS roam reason=8 rssi=-74` },
          { timestamp: tAgo(13), ap_id: ap2.switch_id, ap_ip: ap2.mgmt_ip, source: 'trail-info', event_type: 'roam', event_label: '跨 AP 漫遊切換 (Roam/Steer)', severity: 'warning', reason_code: null, reason_text: null, reason_hint: null, rssi_dbm: -72, snr_db: 23, detail: `${ap2.switch_id} Roam 5GHz Ch36 from ${ap1.switch_id} rssi=-72 snr=23` },
          { timestamp: tAgo(9), ap_id: ap1.switch_id, ap_ip: ap1.mgmt_ip, source: 'trail-info', event_type: 'roam', event_label: '跨 AP 漫遊切換 (Roam/Steer)', severity: 'warning', reason_code: null, reason_text: null, reason_hint: null, rssi_dbm: -71, snr_db: 24, detail: `${ap1.switch_id} Roam 5GHz Ch149 STA-Roam rssi=-71 snr=24` },
          { timestamp: tAgo(7), ap_id: ap2.switch_id, ap_ip: ap2.mgmt_ip, source: 'wireless-log', event_type: 'disconnect', event_label: '斷線 / 離站 (Deauth/Disassoc)', severity: 'critical', reason_code: 34, reason_text: '訊號過弱 / 遺失過多 ACK (Low ACK / Disassoc)', reason_hint: 'AP 連續未收到終端 ACK 回應而強制踢除，通常代表訊號嚴重衰減或同頻干擾', rssi_dbm: -75, snr_db: 20, detail: `Deauth from ${ap2.switch_id} client ${mac} reason=34 (low ack / weak signal rssi=-75)` },
          { timestamp: tAgo(4), ap_id: ap1.switch_id, ap_ip: ap1.mgmt_ip, source: 'auth-tracebuf', event_type: 'assoc', event_label: '成功關聯 / 上線', severity: 'ok', reason_code: null, reason_text: null, reason_hint: null, rssi_dbm: -69, snr_db: 26, detail: `station-up ${mac} ${ap1.switch_id} wpa2-key complete rssi=-69 snr=26` },
        ];
        const roaming_path = [
          { timestamp: tAgo(18), ap_id: ap1.switch_id, floor: ap1.floor, switch_id: ap1.parent_device_id, switch_port: ap1.parent_port, event_type: 'assoc', event_label: '初始連線', rssi_dbm: -66, snr_db: 29, reason_code: null },
          { timestamp: tAgo(13), ap_id: ap2.switch_id, floor: ap2.floor, switch_id: ap2.parent_device_id, switch_port: ap2.parent_port, event_type: 'roam', event_label: '漫遊切換', rssi_dbm: -72, snr_db: 23, reason_code: 8 },
          { timestamp: tAgo(9), ap_id: ap1.switch_id, floor: ap1.floor, switch_id: ap1.parent_device_id, switch_port: ap1.parent_port, event_type: 'roam', event_label: '跳回原 AP', rssi_dbm: -71, snr_db: 24, reason_code: null },
          { timestamp: tAgo(7), ap_id: ap2.switch_id, floor: ap2.floor, switch_id: ap2.parent_device_id, switch_port: ap2.parent_port, event_type: 'disconnect', event_label: '低訊號斷線', rssi_dbm: -75, snr_db: 20, reason_code: 34 },
          { timestamp: tAgo(4), ap_id: ap1.switch_id, floor: ap1.floor, switch_id: ap1.parent_device_id, switch_port: ap1.parent_port, event_type: 'current', event_label: '目前在線 AP', rssi_dbm: -69, snr_db: 26, reason_code: null },
        ];
        return wrapMeta({
          mode: 'mock', mac_address: mac, cli_profile: profile, focus, scope, commands_template: cmdSpecs,
          queried_targets_count: 2, reachable_targets_count: 2, needs_credentials: false,
          summary: { associated: true, current_ap: ap1.switch_id, ap_switch_count: 4, unique_aps_touched: 2, is_ping_pong: true, disconnect_count: 2, event_count: timeline.length },
          association: { ap_id: ap1.switch_id, ap_ip: ap1.mgmt_ip, floor: ap1.floor, switch_id: ap1.parent_device_id, switch_port: ap1.parent_port, client_ip: '10.0.60.142', ssid: 'Corp-WiFi', band: '5GHz', channel: '149+', rssi_dbm: -69, snr_db: 26, tx_rate_mbps: 433, rx_rate_mbps: 390, retry_pct: 23.0, vlan: 60, uptime: '00:04:12', signal_quality: 'fair', signal_label: '偏弱（易觸發漫遊）' },
          local_asset: { emp_name: '範例同仁 A01', dept: '資訊維運組', seat_id: 'A-S01', floor: ap1.floor, hostname: 'NB-DEMO01', model: 'Enterprise Laptop' },
          roaming_path, timeline,
          diagnostics: [
            { severity: 'critical', code: 'PING_PONG_ROAMING', title: `偵測到乒乓漫遊（Ping-Pong Roaming）：在 ${ap1.switch_id}, ${ap2.switch_id} 之間切換 4 次`, detail: `終端 ${mac} 在 18 分鐘內於兩顆 AP 間反覆跳動並伴隨 Reason 8 / 34 瞬斷。`, recommendation: '建議調降 2.4G Tx Power 並讓 5G 比 2.4G 高 6 dB、確認 ClientMatch 與 802.11k/v/r 漫遊設定，降低邊緣區重疊。' },
            { severity: 'warning', code: 'HIGH_RETRY', title: '無線封包重試率偏高（23.0%）', detail: '重試率超過 20%，容易導致語音或視訊會議卡頓。', recommendation: '建議檢查 Ch149 與 Ch36 鄰近干擾與頻道利用率。' },
          ],
          per_ap_results: [
            { ap_id: ap1.switch_id, ap_ip: ap1.mgmt_ip, status: 'ok', matched_client: true, commands: cmdSpecs.map(s => ({ ...s, has_error: false, matched_lines: [`${mac}  Corp-WiFi  ${ap1.switch_id}  Ch149+  RSSI -69dBm  SNR 26dB  Retry 23.0%`], output: `${ap1.switch_id}# ${s.cmd}\n${mac}  10.0.60.142  Corp-WiFi  ${ap1.switch_id}  Ch149+  RSSI -69dBm  SNR 26dB` })) },
            { ap_id: ap2.switch_id, ap_ip: ap2.mgmt_ip, status: 'ok', matched_client: false, commands: cmdSpecs.slice(3, 5).map(s => ({ ...s, has_error: false, matched_lines: [`${tAgo(7)} deauth ${mac} ${ap2.switch_id} reason=34 low-ack rssi=-75`], output: `${ap2.switch_id}# ${s.cmd}\n${tAgo(13)} reassoc-req ${mac} from ${ap1.switch_id} rssi=-72\n${tAgo(7)} deauth ${mac} reason=34 low-ack rssi=-75` })) },
          ],
          queried_at: new Date().toISOString(),
          message: `[靜態展示] 已自動執行 ${cmdSpecs.length} 道無線診斷指令：偵測到 ${mac} 在 ${ap1.switch_id} ↔ ${ap2.switch_id} 間發生乒乓漫遊與 2 筆斷線`,
        });
      }
      if (scenario === 1) {
        const timeline = [
          { timestamp: tAgo(25), ap_id: ap2.switch_id, ap_ip: ap2.mgmt_ip, source: 'auth-tracebuf', event_type: 'disconnect', event_label: '斷線 / 離站 (Deauth/Disassoc)', severity: 'critical', reason_code: 4, reason_text: '閒置逾時斷線 (Inactivity / Ageout)', reason_hint: 'AP 長時間未收到終端回應（常見於訊號死角、省電休眠或封包嚴重遺失）', rssi_dbm: -81, snr_db: 14, detail: `deauth ${mac} ${ap2.switch_id} inactivity ageout reason=4 rssi=-81 snr=14` },
          { timestamp: tAgo(24), ap_id: ap2.switch_id, ap_ip: ap2.mgmt_ip, source: 'auth-tracebuf', event_type: 'auth_fail', event_label: '驗證 / 交握異常', severity: 'critical', reason_code: 15, reason_text: '4-Way Handshake 金鑰交握逾時', reason_hint: '常見於訊號過弱導致 EAPOL 封包遺失，或 802.11r/PMF 相容性問題', rssi_dbm: -79, snr_db: 16, detail: `wpa2-key ${mac} ${ap2.switch_id} 4-way handshake timeout reason=15 rssi=-79` },
          { timestamp: tAgo(22), ap_id: ap2.switch_id, ap_ip: ap2.mgmt_ip, source: 'auth-tracebuf', event_type: 'assoc', event_label: '成功關聯 / 上線', severity: 'ok', reason_code: null, reason_text: null, reason_hint: null, rssi_dbm: -78, snr_db: 17, detail: `station-up ${mac} ${ap2.switch_id} assoc-resp success rssi=-78 snr=17` },
        ];
        return wrapMeta({
          mode: 'mock', mac_address: mac, cli_profile: profile, focus, scope, commands_template: cmdSpecs,
          queried_targets_count: 2, reachable_targets_count: 2, needs_credentials: false,
          summary: { associated: true, current_ap: ap2.switch_id, ap_switch_count: 0, unique_aps_touched: 1, is_ping_pong: false, disconnect_count: 2, event_count: timeline.length },
          association: { ap_id: ap2.switch_id, ap_ip: ap2.mgmt_ip, floor: ap2.floor, switch_id: ap2.parent_device_id, switch_port: ap2.parent_port, client_ip: '10.0.60.158', ssid: 'Corp-WiFi', band: '2.4GHz', channel: '6', rssi_dbm: -78, snr_db: 17, tx_rate_mbps: 72, rx_rate_mbps: 54, retry_pct: 32.5, vlan: 60, uptime: '00:22:05', signal_quality: 'poor', signal_label: '過弱（易斷線 / 丟包）' },
          local_asset: { emp_name: '範例同仁 A05', dept: '研發工程組', seat_id: 'A-S05', floor: ap2.floor, hostname: 'NB-DEMO02', model: 'Enterprise Laptop' },
          roaming_path: [{ timestamp: tAgo(22), ap_id: ap2.switch_id, floor: ap2.floor, switch_id: ap2.parent_device_id, switch_port: ap2.parent_port, event_type: 'current', event_label: '弱訊號黏滯', rssi_dbm: -78, snr_db: 17, reason_code: 4 }],
          timeline,
          diagnostics: [
            { severity: 'critical', code: 'WEAK_SIGNAL', title: '無線訊號過弱（RSSI -78 dBm / SNR 17 dB）', detail: `目前黏滯於 ${ap2.switch_id} 的 2.4GHz 頻道 6，低於 -74 dBm 警戒線。`, recommendation: '確認座位與 AP 遮擋物，建議啟用 Band Steering / 802.11v 協助導引至較近 AP 的 5GHz。' },
            { severity: 'critical', code: 'HIGH_RETRY', title: '無線封包重試率過高（32.5%）', detail: '2.4GHz 頻道干擾加上訊號過弱造成 4-Way Handshake 逾時 (Reason 15) 與閒置斷線 (Reason 4)。', recommendation: '優先引導終端切至 5GHz，並檢查 Ch6 同頻干擾。' },
          ],
          per_ap_results: [
            { ap_id: ap2.switch_id, ap_ip: ap2.mgmt_ip, status: 'ok', matched_client: true, commands: cmdSpecs.map(s => ({ ...s, has_error: false, matched_lines: [`${mac}  Corp-WiFi  ${ap2.switch_id}  Ch6(2.4G)  RSSI -78dBm  SNR 17dB  Retry 32.5%`], output: `${ap2.switch_id}# ${s.cmd}\n${mac}  10.0.60.158  Corp-WiFi  Ch6  RSSI -78dBm  SNR 17dB  Retry 32.5%` })) },
          ],
          queried_at: new Date().toISOString(),
          message: `[靜態展示] 完成查詢：${mac} 目前連於 ${ap2.switch_id}，訊號過弱 (-78 dBm) 且近期有 2 筆斷線/交握逾時`,
        });
      }
      const timeline = [
        { timestamp: tAgo(45), ap_id: ap3.switch_id, ap_ip: ap3.mgmt_ip, source: 'auth-tracebuf', event_type: 'assoc', event_label: '成功關聯 / 上線', severity: 'ok', reason_code: null, reason_text: null, reason_hint: null, rssi_dbm: -54, snr_db: 41, detail: `station-up ${mac} ${ap3.switch_id} assoc-resp success rssi=-54 snr=41` },
      ];
      return wrapMeta({
        mode: 'mock', mac_address: mac, cli_profile: profile, focus, scope, commands_template: cmdSpecs,
        queried_targets_count: 1, reachable_targets_count: 1, needs_credentials: false,
        summary: { associated: true, current_ap: ap3.switch_id, ap_switch_count: 0, unique_aps_touched: 1, is_ping_pong: false, disconnect_count: 0, event_count: 1 },
        association: { ap_id: ap3.switch_id, ap_ip: ap3.mgmt_ip, floor: ap3.floor, switch_id: ap3.parent_device_id, switch_port: ap3.parent_port, client_ip: '10.0.60.175', ssid: 'Corp-WiFi', band: '5GHz', channel: '100E', rssi_dbm: -54, snr_db: 41, tx_rate_mbps: 866, rx_rate_mbps: 780, retry_pct: 3.2, vlan: 60, uptime: '00:45:10', signal_quality: 'excellent', signal_label: '極佳' },
        local_asset: { emp_name: '範例同仁 B02', dept: '系統整合組', seat_id: 'B-S02', floor: ap3.floor, hostname: 'NB-DEMO03', model: 'Enterprise Laptop' },
        roaming_path: [{ timestamp: tAgo(45), ap_id: ap3.switch_id, floor: ap3.floor, switch_id: ap3.parent_device_id, switch_port: ap3.parent_port, event_type: 'current', event_label: '穩定連線中', rssi_dbm: -54, snr_db: 41, reason_code: null }],
        timeline,
        diagnostics: [{ severity: 'ok', code: 'HEALTHY', title: `無線連線狀態穩定（目前連於 ${ap3.switch_id}）`, detail: '5GHz 訊號極佳（-54 dBm / SNR 41 dB），重試率僅 3.2%，無漫遊抖動或斷線事件。', recommendation: '目前連線正常，無需調整。' }],
        per_ap_results: [
          { ap_id: ap3.switch_id, ap_ip: ap3.mgmt_ip, status: 'ok', matched_client: true, commands: cmdSpecs.map(s => ({ ...s, has_error: false, matched_lines: [`${mac}  Corp-WiFi  ${ap3.switch_id}  Ch100E(5G)  RSSI -54dBm  SNR 41dB  Retry 3.2%`], output: `${ap3.switch_id}# ${s.cmd}\n${mac}  10.0.60.175  Corp-WiFi  Ch100E  RSSI -54dBm  SNR 41dB` })) },
        ],
        queried_at: new Date().toISOString(),
        message: `[靜態展示] 完成查詢：${mac} 目前穩定連線於 ${ap3.switch_id}（5GHz / -54 dBm）`,
      });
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
      else if (kind === 'infra') downloadCsv(store.devices.map(enrichInfraContract), ['switch_id', 'device_role', 'floor', 'model', 'serial_number', 'asset_tag', 'purchase_date', 'warranty_expiry', 'maintenance_vendor', 'maintenance_contract_no', 'maintenance_expiry', 'days_until_expiry', 'maintenance_status'], 'netseat_infra_contracts_demo.csv');
      else if (kind === 'clients') downloadCsv(store.clientAssets, ['asset_id', 'hostname', 'floor', 'seat_id', 'emp_name', 'dept', 'manufacturer', 'model', 'serial_number', 'os_name', 'cpu_model', 'cpu_cores', 'ram_gb', 'storage_summary', 'disk_type', 'disk_health_status', 'disk_health_pct', 'disk_temp_c', 'disk_bad_sectors', 'disk_power_on_hours', 'report_source', 'disk_detail'], 'netseat_client_inventory_demo.csv');
      else if (kind === 'aps') {
        const aps = store.devices.filter(d => d.device_role === 'wireless_ap').map(ap => {
          const b = store.bindings.find(x => x.switch_id === ap.parent_device_id && x.switch_port === ap.parent_port) || {};
          return { ap_id: ap.switch_id, hostname: ap.hostname, device_status: ap.device_status, mgmt_ip: ap.mgmt_ip, mac_address: b.mac_address || ap.ap_mac || '', vlan: b.vlan ?? ap.ap_vlan ?? 60, model: ap.model, floor: ap.floor, location: ap.idf_room, parent_switch_id: ap.parent_device_id, parent_port: ap.parent_port, speed_mbps: b.speed_mbps || ap.port_speed_spec, poe_watts: b.poe_watts || 0, connected_clients: ap.connected_clients || 0, led_mode: ap.led_mode || 'normal', serial_number: ap.serial_number || '' };
        });
        downloadCsv(aps, ['ap_id', 'hostname', 'device_status', 'mgmt_ip', 'mac_address', 'vlan', 'model', 'floor', 'location', 'parent_switch_id', 'parent_port', 'speed_mbps', 'poe_watts', 'connected_clients', 'led_mode', 'serial_number'], 'netseat_wireless_aps_demo.csv');
      }
      else downloadCsv(store.logs, ['created_at', 'severity', 'event_type', 'operator', 'target_ref', 'detail'], 'netseat_logs_demo.csv');
    },
  };
})();
