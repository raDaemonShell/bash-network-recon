# `scan.json` schema — `netscan/report/v1`

```jsonc
{
  "schema": "netscan/report/v1",
  "scanner": { "name": "netscan", "version": "2.0.0" },
  "scan": {
    "id": "scan_2026-12-15_19-47-43_15832",
    "started": "2026-12-15T19:47:43+0800",   // ISO-8601 with offset
    "duration_seconds": 8,
    "targets": "192.168.18.0/24",             // spec as given
    "target_count": 254,                      // addresses after expansion/exclusion
    "ports": "top100",
    "port_count": 100,
    "discovery": "auto",                      // or "skipped (-Pn)" for `ports`
    "timeout_seconds": 1,
    "threads": 64
  },
  "summary": { "hosts_up": 5, "open_ports": 12, "hosts_with_open_ports": 4 },
  "hosts": [
    {
      "ip": "192.168.18.1",
      "hostname": "router.lan",               // reverse DNS or null
      "discovered_by": "arp",                 // arp | icmp | tcp/<port> | connect
      "mac": "f4:fb:b8:81:37:ee",             // null unless found by ARP
      "vendor": "HUAWEI TECHNOLOGIES CO.,LTD",
      "ports": [
        {
          "port": 443,
          "protocol": "tcp",
          "state": "open",                    // open | closed | filtered (latter two with --show-all)
          "service": "https",                 // nmap > banner fingerprint > port database
          "risk": "info",                     // high | medium | low | info (heuristic)
          "latency_ms": 4,
          "banner": null                      // sanitised single line, max 160 chars, or null
        }
      ]
    }
  ]
}
```

Fields are only added within `v1`; renaming or removing a field means a new schema version.
