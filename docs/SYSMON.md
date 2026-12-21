# Sysmon evidence (Event 3 and Event 22)

nir reads two Sysmon events from a Windows computer:

| Sysmon event | what it says | what nir records |
|---|---|---|
| **3** Network connection | process, `SourceIp:SourcePort -> DestinationIp:DestinationPort`, `DestinationHostname` | a `tcp` **end** edge (connection up). Sysmon logs established connections only and has no SYN time, so the TCP connect time stays **unknown**. Inbound (`Initiated=false`) and UDP records are counted, not converted. |
| **22** DNS query | process, `QueryName`, `QueryStatus`, `QueryResults` | a `dns` **end** edge (lookup finished). The query start is not logged, so the DNS time stays **unknown**. A failed lookup shows its status, e.g. `9003 = name does not exist (NXDOMAIN)`. |

So Sysmon does not measure phases by itself. It tells you **which program** talked to **which
host**, when, and whether its DNS lookup failed. Put it next to a packet capture of the same
time to see the timings (each source is measured separately; nir reports the clock offset).

Joins are inferred and marked `~`: each outbound TCP connection is one request
(`sysmon:<computer>#<EventRecordID>`); a lookup is joined to the first connection of the
**same process** to the same name (or to one of the answer IPs) after it. Anything else is
listed, not joined. Each event's `detail` names the file line and `EventRecordID`, and the time
the record was written (`TimeCreated`). A `UtcTime` more than 5 s before `TimeCreated` is
flagged, because Sysmon has been seen to log a wrong `UtcTime` for very short-lived processes
([Microsoft Q&A 265713](https://learn.microsoft.com/en-us/answers/questions/265713/(sysmon)-utctime-and-other-fields-are-wrong-in-dns)).
Sources for the "established only" rule:
[Microsoft Q&A 753777](https://learn.microsoft.com/en-us/answers/questions/753777/sysmon-log-unsuccessful-network-connections).
Not yet done: checking these edges against a pcap of the same connections.

## Formats nir accepts (no extra software)

* **XML**: `wevtutil qe ... /f:xml`, PowerShell `$_.ToXml()`, Event Viewer "Save ... As" XML,
  Splunk `XmlWinEventLog`. UTF-8 or UTF-16 (PowerShell 5.1 `>` writes UTF-16; that is fine).
* **JSON** (a document, an array or one object per line): `evtx_dump`, Winlogbeat / Elastic,
  PowerShell `Get-WinEvent | ConvertTo-Json`, or flat `{"EventID": 3, "UtcTime": ...}` records.
* **EVTX**: on Windows nir calls Windows' own `wevtutil` to read it. On Linux/macOS export XML
  instead (nir bundles no EVTX parser).

## Export your own Sysmon log (Windows, PowerShell)

Sysmon must already be running with Event 3 and 22 enabled in its config (Event 3 is off in
many configs). Check: `Get-Service Sysmon*`. Reading the Sysmon log needs an **Administrator**
PowerShell. Nothing here installs anything.

**A. XML with PowerShell (recommended), last hour, only events 3 and 22:**

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3,22; StartTime=(Get-Date).AddHours(-1)} |
  ForEach-Object { $_.ToXml() } | Set-Content -Encoding UTF8 C:\Users\Asus\Desktop\sysmon.xml
```

**B. XML with wevtutil (newest 5000 events 3 and 22):**

```powershell
wevtutil qe Microsoft-Windows-Sysmon/Operational /q:"*[System[(EventID=3 or EventID=22)]]" /f:xml /rd:true /c:5000 > C:\Users\Asus\Desktop\sysmon.xml
```

**C. EVTX file (keeps everything, readable later in Event Viewer):**

```powershell
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\Users\Asus\Desktop\sysmon.evtx /q:"*[System[(EventID=3 or EventID=22)]]"
```

**D. Event Viewer (no typing):** Event Viewer > Applications and Services Logs > Microsoft >
Windows > Sysmon > Operational > *Filter Current Log...* > Event IDs `3,22` > OK, then *Save
Filtered Log File As...* (`.evtx`) or select the events and *Save Selected Events...*.

Then, from the nir folder:

```powershell
.\NIR.bat add C:\Users\Asus\Desktop\sysmon.xml --branch cairo-office --service web
# best: capture with Wireshark at the same time and add both together
.\NIR.bat add C:\Users\Asus\Desktop\nir-test.pcapng C:\Users\Asus\Desktop\sysmon.xml --branch cairo-office --service web
```

## بالمصري (باختصار)

* Sysmon بيقولك **أنهي برنامج** كلّم **أنهي موقع** وإمتى، ولو الـ DNS فشل. مش بيقيس وقت الـ DNS أو الـ TCP
  لوحده، فـ nir بيكتبهم **unknown** ومش بيخمّن. حطّه جنب ملف Wireshark من نفس الوقت عشان تشوف الأوقات.
* افتح PowerShell **كـ Administrator** واكتب الأمر A فوق (بيحفظ آخر ساعة من Event 3 و 22 في
  `sysmon.xml` على الـ Desktop). مفيش أي حاجة بتتسطّب.
* بعدين من فولدر nir: `.\NIR.bat add C:\Users\Asus\Desktop\sysmon.xml --branch cairo-office --service web`
