# byovd_loader — portabler BYOVD-Loader (Python)

Lädt einen **unsignierten Kernel-Treiber** auf Windows 10/11 — auch mit
aktivierter **Speicherintegrität (HVCI)** und **ohne Test-Signing-Mode** —
indem er die Kernel-Read/Write-Schwachstelle von Dells
**DBUtilDrv2.sys** (CVE-2021-21551-Familie) ausnutzt. Die PnP-Entfernung beendet das
Windows-Gerät, aber DBUtil akzeptiert keinen Service-Stop-Control; sein Modul bleibt
bis zum Reboot geladen. `dbutil.DBUtil.write()` ist daher noch nicht freigegeben.

## Warum DBUtilDrv2.sys (Stand: Dezember 2026)

| Kriterium | Capcom `capcom.sys` | Shimano `shimano64.sys` | **DBUtilDrv2.sys** |
|---|---|---|---|
| Signatur | CAPCOM (Symantec 2016, **revoked**) | Microsoft WHCP | **Microsoft WHCP (WHQL)** |
| Lädt unter HVCI | ❌ (`LoadsDespiteHVCI: FALSE`) | ✅ | ✅ |
| MS Driver-Blocklist | ❌ blockiert | ✅ (Stand 12/2026) | ✅ (Stand 12/2026) |
| Primitive | Shellcode-Exec | nur EPROCESS-DWORD-R/W (CRC-Bruteforce) | **beliebiges Kernel-R/W** |
| Alter Sample | 2016 | 2021 | 2019 / 2021 |

Quellen: [LOLDrivers `bb808089-5857-4df2-8998-753a7106cb44`](https://www.loldrivers.io),
[Rapid7 dellicious](https://github.com/jbaines-r7/dellicious),
[Mitchell Zakocs, CVE-2021-21551-Analyse](https://www.mitchellzakocs.com/blog/dbutil).
Gegenabgleich mit der aktuellen Microsoft-Blocklist
(`aka.ms/VulnerableDriverBlockList`, entpackt und per SHA256 geprüft) am
2026-12: **weder v2.5 noch v2.7 gelistet.**

## Wie es funktioniert

```
┌─────────────────┐   UpdateDriverForPlugAndPlayDevices
│ DBUtilDrv2.sys  │──────────────────────────────────────────► \\.\DBUtil_2_5
└─────────────────┘        (WHQL-signiert → lädt unter HVCI)
         │
         │  IOCTL 0x9B0C1EC4 (read) / 0x9B0C1EC8 (write)
         ▼
┌─────────────────────────────────────────────────────────────┐
│ 1. ntoskrnl-Basis via EnumDeviceDrivers                     │
│ 2. PsInitialSystemProcess aus On-Disk-Export-Table          │
│ 3. EPROCESS-Walk über ActiveProcessLinks (Offsets je Build) │
│ 4. CI!g_CiOptions = 0  (DSE-Bypass, aus CiInitialize        │
│    per RIP-relativem Pattern extrahiert)                    │
│ 5. sc create <svc> type=kernel binPath=<dein Treiber>       │
│ 6. g_CiOptions zurücksetzen                                 │
└─────────────────────────────────────────────────────────────┘
         │
         ▼
  Cleanup: Dienst-Key, SetupAPI.dev.log, DriverStore,
           (optional) System-/CodeIntegrity-Eventlog, Prefetch
```

## Live-Nachweis auf TURBO-VM4 (Build 26300, 2026-12-28)

Das hashgeprüfte Dell-v2.5-Paket erlaubte die Rootdevice-Installation, `CreateFileW(\\\\.\\DBUtil_2_5)` und einen 2-Byte-Read an der `ntoskrnl`-Basis mit dem erwarteten `MZ`-Header. Blizzard war beendet; kein eigener Treiber und kein DSE-Patch beteiligt. Der direkte SCM-Start erzeugt dagegen kein `DBUtil_2_5`-Gerät.

DBUtil akzeptiert den Service-Stop-Control nicht: Nach dem Test liefen das Modul aus dem direkten SCM-Versuch und das PnP-Modul weiter. Ein Reboot entlädt sie nur bei zuvor entfernten Starteinträgen; das Gerät allein zu entfernen reicht nicht. Der BYOVD-Schritt ist daher kein on-demand entladbarer Dienst. `write()` bleibt bis zur separaten Zielprüfung nicht freigegeben.

## Paketstruktur

```
byovd_loader/
├── loader.py              CLI-Einstiegspunkt
├── byovd/
│   ├── dbutil.py          DBUtilDrv2-Treiber (Hash-Check, IOCTLs)
│   ├── kernel.py          Kernel-R/W, ntoskrnl-Exports, EPROCESS-Walk
│   ├── dse.py             DSE-Bypass über CI!g_CiOptions
│   ├── service.py         SCM-Wrapper (create/start/stop/delete)
│   ├── cleanup.py         Spuren-Beseitigung
│   └── winapi.py          ctypes-Bindings
└── package/
    ├── DBUtilDrv2.sys     ← du lieferst den exakt verifizierten v2.5-Sample
    ├── DBUtilDrv2.inf
    ├── DBUtilDrv2.cat
    └── target/            ← dein unsignierter Treiber landet hier
```

## Verwendung

```bat
:: 1. DBUtilDrv2.sys (+ .inf, .cat) in package\ legen
::    erwartete SHA256:
::      v2.5: 2e6b339597a89e875f175023ed952aaac64e9d20d457bbc07acf1586e7fe2df8
::    v2.7 wird vom Installer mangels validiertem INF nicht angenommen.

:: 2. eigenen Treiber laden (aus raised Shell, kein Testmode nötig):
python loader.py load package\target\meintreiber.sys ^
       -n MeinDrv ^
       --dbutil-sys package\DBUtilDrv2.sys ^
       --clear-eventlog

:: 3. später entladen + Rest-Spuren entfernen:
python loader.py unload -n MeinDrv --clear-eventlog
```

Der Loader verifiziert die SHA256 des Exploit-Treibers **vor** jedem Load
und bricht ab, wenn die Datei unbekannt ist — kein blindes Laden.

## Voraussetzungen

* Windows 10 ≥ 1607 / Windows 11 (Builds 10240–26100 gemappt; 24H2-Offsets
  sind vor Erst-Use im Ziel-VM-Image zu verifizieren, siehe `_OFFSETS` in
  `loader.py`).
* Python 3.9+, nur ctypes/Stdlib — **keine pip-Abhängigkeiten**, portabel.
* Administrator (SCM + DeviceIoControl).

## Anti-Cheat-Hygiene (generisch)

`cleanup.py` entfernt/scrubt:

1. **Dienst-Registry-Key** `HKLM\SYSTEM\CurrentControlSet\Services\<name>`
2. **SetupAPI.dev.log** — Zeilen mit Treiber-/INF-Namen werden gefiltert
3. **DriverStore\FileRepository\dbutildrv2*** — Verzeichnis wird entfernt
4. **Eventlog** (optional, `--clear-eventlog`): System + CodeIntegrity/Operational
5. **Prefetch** des Loaders/der DBUtil-Binaries

Zusätzlich sind die klassischen Detectables von vornherein minimiert:

* DBUtilDrv2 wird über `UpdateDriverForPlugAndPlayDevices` als Root-Gerät installiert
  und anschließend via `SetupDiRemoveDevice` entfernt. Sein Modul unterstützt keinen
  Stop-Control und bleibt bis zum Reboot geladen; SetupAPI-/DriverStore-Aufräumarbeiten
  ersetzen diesen Unload nicht.
* Der Exploit-Treiber ist **WHQL-signiert** und lädt damit auch unter
  HVCI ohne jede Systemänderung; nach dem Load wird `g_CiOptions`
  wiederhergestellt, sodass das System im Normalzustand verbleibt.

## Grenzen / Risiken

* **Build-Offsets**: `_OFFSETS` ist statisch. Neue Win11-Builds (ab 26100)
  verschobene Offsets → vor produktivem Einsatz am Ziel prüfen (WinDbg:
  `dt nt!_EPROCESS UniqueProcessId`).
* **g_CiOptions-Patch und Secure Kernel**: Auf gepatchten Builds (Post-
  September-2022-Cumulatives) mit **aktivem** Secure Kernel kann der Patch
  der CI-Datenseite blockiert sein; dann bleibt als Weg nur das Leeren der
  Image-Notify-Routinen (in `dse.py` als Erweiterungspunkt vorbereitet).
* **Blocklist-Rotation**: Microsoft aktualisiert
  `aka.ms/VulnerableDriverBlockList` laufend. Vor jedem Einsatz gegen
  frisch gepatchte Images den Abgleich wiederholen.
* BSOD-Risiko bei falschen Offsets (R/W in falsche Kernel-Adressen).

## Rechtliches

Nur für eigene Forschungs-/Test-VMs verwenden. Das Ausnutzen von
verwundbaren Treibern auf Systemen Dritter ist in vielen Jurisdiktionen
illegal.
