# Sysmon samples from splunk/attack_data

Downloaded one file at a time (Git LFS objects via media.githubusercontent.com; the repository was
not cloned) on 2026-12-16, from https://github.com/splunk/attack_data at commit
1ab5319331778dda9070637eb5221225dfec853b. License: Apache-2.0 (Splunk). Files are unchanged.

| file | path in attack_data | sha256 | contents |
|---|---|---|---|
| sysmon_scanning_events.log | datasets/attack_techniques/T1595/sysmon_scanning_events/sysmon_scanning_events.log | 40a7d79315b446abe7d9d81a1f7d26a7c55006b623fe420b2dc78954424a2d79 | 64 Sysmon Event 3 (outbound TCP, powershell.exe) |
| vbc_dns_query.log | datasets/attack_techniques/T1071.004/vbc_dnsquery/vbc_dns_query.log | 57edefcbfadbe1954fa2867cbf5ad761e0f1a16097f9926d95c515358bc29f44 | 8 Sysmon Event 22 (vbc.exe lookups) |
| snapattack_windows.log | datasets/attack_techniques/T1071.004/windows_powershell_commands_from_dns_txt/snapattack_windows.log | fe06dd683cbce9ef0b6b7d9d3c3fd6f6cbd2b7918d9364226e889a51d41f6af9 | 1 PowerShell 4104 event (not Sysmon; negative test) |

Format: one `<Event>` XML element per line (Splunk XmlWinEventLog), the same XML that
`wevtutil qe ... /f:xml` prints.
