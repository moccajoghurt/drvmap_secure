# VM4-Übergabe: DBUtil-Kernelaufruf und Manual-Mapping

**Snapshot: 28.12.2026 · Repository `C:\Users\man\git\drvmap_secure` · nicht produktionsreif**

Diese Datei ist der Einstieg für eine neue Session. Die bisher verwendeten
Temp-Skripte, der Triage-Dump und ihre SHA256-Werte liegen unter
`byovd_loader/research/vm4/`. Das ist eine Momentaufnahme der Forschung,
**kein fertiger oder auf irgendeinem beliebigen Host sicherer Loader**.

## Kurzfassung

Auf TURBO-VM4 funktioniert das exakt hashgeprüfte Dell-DBUtil-v2.5-Paket als
Kernel-**Read**-Primitive. Der virtuelle Direct-Write auf
`nt!NtAddAtom` hat dagegen auch mit unveränderten Originalbytes einen
`PAGE_FAULT_IN_NONPAGED_AREA (0x50)` ausgelöst. Der Triage-Dump beweist einen
Schreibzugriff auf einen gültigen, Read-Only Kerneltext-PTE. Es wurde **kein
eigener Ring-0-Aufruf erfolgreich ausgeführt**, kein Pool getestet und kein
Manual-Mapping implementiert. `driver_test/probe.c` wurde nicht normal geladen;
sein Health-/Unload-Vertrag ist ungetestet.

Als nächster Transportkandidat ist nur der physische
`MmMapIoSpace`-Alias vorgesehen, nicht eine Page-Table-Manipulation und kein
Schreiben auf Build-26300-DSE-/EPROCESS-/Funktionszeigeradressen.

## Auftrag und Freigaben

Ziel ist, eigenen Kernelcode per DBUtil ohne normalen Diensteintrag,
Testsigning oder dauerhaften DSE-Bypass per Manual-Mapping auszuführen.
Warden-Sichtbarkeit wird erst nach einem separat erfolgreichen Lifecycle-Test
betrachtet; TurboWoW-Produktionsintegration ersetzt keinen Kernel-Nachweis.

Der Nutzer hat VM4 ausdrücklich freigegeben: **„nutze VM4, kein backup nötig,
just do it“**, zuletzt **„mach weiter“**. Downloads und Extraktion gehören auf
`remote@192.168.1.115`; Payload-Ausführung nur auf VM4. Kein Spielkonto, keine
BIOS-Updates. Vor Kernel-Tests Blizzard-Prozesse und Autostarts beenden.

Der Download-Rechner wird über Hyper-V PowerShell Direct angesprochen. Die
vorhandenen Skripte holen den Gastbenutzer aus `TURBO-VM4.Notes`, das Passwort
aus `$env:TURBO_VM_PASSWORD` und den Python-Pfad im Gast aus
`C:\OfficeScripts\hub.json`. **Kein Passwort ist versioniert; nie Secrets aus
VM-Metadaten oder Shell-Ausgaben committen.**

## Harte Regeln für die Fortsetzung

- Keine ungeprüften Writes auf Kernel-, DSE-, EPROCESS-, Funktionszeiger-
  oder Page-Table-Adressen. Keine Wiederverwendung einer bootabhängigen VA,
  PA oder PFN.
- Erster Zielaufruf bleibt ausschließlich `PsGetCurrentThread`.
  Poolallokation, DSE, EPROCESS und Page Tables sind getrennte spätere Schritte.
- DBUtil nur mit dem unten genannten exakt validierten v2.5-SYS/INF-Paket;
  keine neue Driver-Binary und keine Übertragung der `malk`-Offsets.
- Einem physischen Kandidaten muss ein virtueller Inhaltsabgleich folgen.
  Ein PFN-/MMPFN-Snapshot ist **keine Schreibfreigabe** und keine stabil
  gültige PA-zu-VA-Identität.
- Publikation und Restore sind jeweils ein 8-Byte-ausgerichteter Qword-
  Write mit Read-back. Kein fremder bestehender Hook darf überschrieben
  werden. Vor Schreibzugriffen den exakten Gate-/Targetinhalt validieren.
- Die Live-/Disk-Symbole, Prologe und Kernelhash vor **jedem neuen Boot**
  neu vermessen und den Anweisungsguard bytegenau in korrekter Länge prüfen.
- Payload und Runner bekommen neue Namen; Source-, Download-Host- und
  Guest-Hashes werden vor dem Lauf abgeglichen. Nicht den alten Payload mit
  dem unveränderten Runner kopieren/ausführen.
- Kein `REFINED_VA_TO_PA_MATCH_OK` behaupten oder voraussetzen: dieser
  Nachweis fehlt genauso wie ein funktionierender Page-Table-Walk und PA→VA.
- `tests signing` und `nointegritychecks` blieben aus. Kein TurboWoW-Umbau
  als Ersatz für den fehlenden Kernelnachweis.

## Belegte VM4-Ergebnisse

### Read, Disk-Preflight und Paket

Der Disk-Preflight mit `refined-disk-validation.ps1` +
`refined-export-check.py` hat den Kernelhash, den PE-Parser und je einen
Einzel-Export/Prolog erfolgreich bestätigt:

| `ntoskrnl.exe`, Build 26300 | RVA |
|---|---:|
| `NtAddAtom` | `0x7cf010` |
| `PsGetCurrentThread` = `KeGetCurrentThread` | `0x4246b0` |
| `ExAllocatePool2` | `0xb800f0` |
| `ExFreePoolWithTag` | `0xb80870` |
| `MmGetVirtualForPhysical` | `0x6726f0` |

Diese RVAs sind ausschließlich mit dem unten genannten Kernelhash verwendbar
und ändern nicht die Bootbasis. Der Single-export-Parser in
`byovd_loader/byovd/pe_image.py` verarbeitet `SectionAlignment`, das
40-Byte-Exportverzeichnis und schmale symbolische Einzelauflösungen korrekt;
es existiert keine breite Payload-Exportenumeration.

`KernelRW._ntoskrnl_base_via_psapi()` über `EnumDeviceDrivers` funktioniert
in der verwendeten erhöhten VM-Session. Der Live-/Disk-Vergleich der
`NtAddAtom`- und `PsGetCurrentThread`-Prologe funktionierte. Nach dem ersten
Write-Fehler `ERROR_INVALID_PARAMETER (87)` las der Read-only-Check weiterhin
`PROLOGUE_UNCHANGED True` und `TARGET_UNMODIFIED True`. Der damalige
`UNCERTAIN`-Alarm bedeutete also **nicht**, dass ein Hook tatsächlich
installiert geblieben war.

Paket- und Kernelintegrität:

```text
ntoskrnl.exe: d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2
DBUtilDrv2.sys: 2e6b339597a89e875f175023ed952aaac64e9d20d457bbc07acf1586e7fe2df8
DBUtilDrv2.inf: 4e2aa67daab4c4acac3d6d13490f93d42516fa76b8fda87c880969fc793a3b42
DBUtilDrv2.cat: 4b93fc56db034bfebb227b1e2af1b5e71cc663ffeffe3b59618f634c22db579d
```

Die PnP-Installation erzeugt `\\.\DBUtil_2_5`; der direkte SCM-Start tut das
nicht. DBUtil akzeptiert keinen Service-Stop-Control. PnP-/DriverStore-/Log-
Cleanup ersetzt keinen Unload: das DBUtil-Modul bleibt bis zu einem Boot ohne
Startregistrierung geladen. Die virtuelle Read-Paketlänge ist `0x18 + size`;
Die Zieladresse steht bei `+8`, die Daten bei `+0x18`. Physische Requests
verwenden einen `0x10`-Byte-Header und dieselbe Positionskonvention (`PA +8`,
Daten `+0x10`). Die Requeststruktur muss jeweils erneut gegen den exakten
Driver-Disassembly-Pfad geprüft werden.

### Der dokumentierte Crash und der tatsächliche Befund

Am **28.12.2026 um 16:18:46** rebootete VM4 beim Restoretest mit unveränderten
Originalbytes auf `nt!NtAddAtom`. Das Ergebnis war **kein** erfolgreicher
Restoretest und **kein** fremder Hook.

Der Triage-Dump `refined-pagefault.dmp` ist 543 KB groß und lokal doppelt
verfügbar (Repo-Archiv und Temp-Pfad unten). Ursprung im Gast:
`C:\Windows\Minidump\122826-2234-01.dmp`. Er identifiziert den geladenen
Treiber als `C:\Windows\system32\drivers\DBUtilDrv2.sys`, mit dem erwarteten
SHA256. Kein fremder Treiber war beteiligt.

```text
Bugcheck 0x50 (0xfffff800cfbcf010, 3, 0xfffff800659f2b4c, 2)
Argument 1: nt + 0x7cf010 (NtAddAtom, in diesem Boot)
Argument 2: 3 = write to valid PTE
Argument 3: DBUtilDrv2 + 0x2b4c
RIP: mov qword ptr [rcx], rax im rückwärts gerichteten memmove
RCX = R11 = 0xfffff800cfbcf010
RAX = 0xe8c9334528ec8348 = unveränderter Originalprolog
R8 = 8
!pte der 2-MiB-Kerneltext-Largepage: --L-A--KREV
Large-Page-PFN dieses alten Boots: 0x100bcf (nicht wiederverwenden)
```

Der Direct-Write hat Quelle, Ziel und Länge korrekt übergeben und ist am
Schreiben auf Read-only-Kerneltext gescheitert. Die Read-Only-Eigenschaft
dieses virtuellen PTE sagt dagegen nicht aus, ob ein späterer physischer
`MmMapIoSpace`-Alias beschreibbar ist. Genau dieser Alias wird zuerst
**read-only** validiert.

### Nach dem Reboot

Neuere Boots meldeten die Kernelbasis `0xfffff806dd600000`. Sie ist kein
Konstantwert und darf nie erneut einprogrammiert werden. DBUtil lief nach dem
Neustart erneut. Es bleibt unbewiesen, ob die PnP-Registrierung sauber
entfernt wurde; vor weiteren Tests Boot, `Win32_SystemDriver`,
DBUtil-Dateihash, Startregistrierung und Bugcheck-/Dump-Material erneut
dokumentieren. `refined-after-call-status.ps1`, `refined-reset-diagnose.ps1`
und `refined-fetch-dump.ps1` enthalten die bisherigen Diagnostic-/Dump-Pfade
und keine Payload-Ausführung.

Für denselben Build wurden aus dem Disassembly bestätigt:
`MmGetVirtualForPhysical = 0x6726f0`, PFN-Datenbank
`0xffffde0000000008`, PTE-Basis `0xfffff68000000000`, MMPFN-Stride 48 Bytes.
Diese Adressen sind versions- und symbolgebunden, keine universellen Werte.
Ein Zugriff darauf braucht den exakten Kernelhash und Live-byteguard.

## Warum viele neuere Läufe keinen Lookup durchführten

Die letzten Läufe scheiterten vor dem MMPFN-Zugriff an einem eigenen falschen
47/63-Byte-Guardliteral für `MmGetVirtualForPhysical`. Die Endung mit
`488bc148c1e80c488d14404803d2...` wurde wiederholt gemeldet; das war keine
Änderung der Zielbytes durch einen Hook und kein Beleg für einen physischen
Zugriff. Der Source-/Download-Host-Hash des alten Payloads war zuletzt
`27d748...`; auch der Gast-Hash wurde zuletzt angezeigt. Diese Hashprüfung
bleibt Pflicht, obwohl der konkrete Fehler im In-code-Guard lag.

Mehrere wiederholte Textedits und Ausführungen des alten Payloads haben Zeit
verbraucht. Die neue Session darf diese Schleife nicht wiederholen:
`refined-minimal-check.py` und `refined-vm-call-direct.ps1` sind ein
**veraltetes Paar**; der alte Runner kopiert noch `refined-minimal-check.py`.

Der direkte physische IOCTL `0x9B0C1F40` schlug außerdem bereits mit
`DeviceIoControl [Errno 487]` fehl. Die statische DBUtil-Analyse zeigt den
physischen Pfad über `MmMapIoSpace(..., MmNonCached)`. Das ist kein Nachweis
dafür, dass der Python-Request funktioniert oder der Buffer-/Cache-Vertrag
vollständig korrekt ist.

## Nächster Schritt – strikt read-only

1. `byovd_loader/research/vm4/refined-physical-probe.py` als Vorlage unter
   einem **neuen** Remote-/Guest-Namen hashprüfen und den Runner auf genau
   diesen Namen umstellen. Vor der Ausführung den MMPFN-Lookup auf
   `query_memory_ranges(2)`, Fallback `(1)`, also die tatsächlich gemeldeten
   PFN-Ranges begrenzen. Nicht den darin noch fest codierten Scan
   `range(0x200000)` ungeprüft ausführen. Keine Page-Table-Writes.
2. Der kopierte Entwurf liest den exakten 47-Byte-
   `MmGetVirtualForPhysical`-Guard und prüft `ntoskrnl` per SHA256. Die
   Lookup-Arithmetik folgt der Live-Instruktion `sub; sar 0x10` mit
   **signierten 64-Bit-Zwischenwerten**. Das entworfene
   `reference = (0xfffff68000000000 << 25) - (1 << 64)` und die Reduktion
   des höchsten Bit bei `raw << 25` sind als Python-Arithmetik vor dem Lauf
   erneut gegen die Disassembly zu prüfen, nicht als bereits bewiesener
   PA→VA-Algorithmus anzusehen.
3. `refined-execute-on-vm.ps1` schreibt Guest-stdout/stderr getrennt über
   `Start-Process` und `python -B`; dieser Mechanismus kann für den neuen
   eindeutigen Payloadnamen wiederverwendet werden. `byovd`-Module stammen
   aus dem hashgeprüften Payload-Baum, nicht aus irgendeinem früheren
   `PYTHONPATH`-Rest oder Bytecodecache. Imports/Bytedumps/Hash vor dem Live-
   Request protokollieren. Den bisherigen Runner nicht unverändert starten.
4. Nur bei `db.read(mapped_va, 2) == b'MZ'` den physischen ersten Mapping-
   Kandidaten lesen. `BASE_PHYSICAL_MZ` muss `4d5a` sein. `487`, ein
   anderes Resultat oder ein ausbleibender Lookup ist eine dokumentierte
   Transportgrenze – **nicht** durch Schreibloops oder andere Adressen
   kompensieren.
5. Erst nach erfolgreicher Basisidentifikation die `NtAddAtom`-Seite
   physisch lesen und deren Live-Prolog mit dem Disk-Prolog vergleichen.
   Danach erst einen identischen 8-Byte-Original-Restoretest über den
   validierten Alias mit virtuellem Read-back durchführen. Ein erfolgreicher
   PFN-Treffer allein reicht dafür nicht.
6. Erst anschließend die bekannte 8-Byte-`E9 rel32`-Publication zu
   `PsGetCurrentThread` mit Gate-/Target-/Ownership-/Restorechecks einmal
   nutzen. Bei jedem Fehler zuerst Gatetransport und Systemzustand sichern.
7. Nach dem bewiesenen Call-Lifecycle: `ExAllocatePool2` mit
   `POOL_FLAG_NON_PAGED | POOL_FLAG_NON_PAGED_EXECUTE | POOL_FLAG_ZERO`
   (die Poolflagkombination im aktuellen WDK nochmals bestätigen), 4096 Bytes,
   separatem Tag und Marker; exakt `ExFreePoolWithTag` zur Freigabe.
   Erst danach Mapper, NX-/Section-Schutz, namenlose Probe, Health-/Unload-
   Vertrag und Cleanup. Erst nach diesem Nachweis über Warden-Oberfläche
   sprechen.

`refined-physical-probe.py` ist **nie ausgeführt worden**. Es darf kein
Wrappermarker falsch als Erfolg interpretiert werden: Marker wie
`MINIMAL_KERNEL_CALL_BEGIN/END` stammen aus dem Ausführungswrapper, nicht aus
einem bestätigten Ring-0-Call.

## Stand der einzelnen Dateien

- `byovd_loader/byovd/dbutil.py`: Read und gegen die Binärdisassembly
  angepasste virtuelle/physische Requestlayouts. Der Direct-Textwrite ist
  auf VM4 mit dem obigen Bugcheck nachgewiesen **nicht funktionsfähig**.
  `physical_read()` hat bisher `487` geliefert; `physical_write()` ist unbewiesen.
- `byovd_loader/byovd/winapi.py`: Setup/PnP-Handledefinitions, gemeinsamer
  gleich großer Input-/Output-IOCTL-Puffer, `ControlService`-Statusstruktur
  und Superfetch-Klassen/Range-/PFN-Code. Kein fertiger Translationproof.
- `byovd_loader/byovd/pe_image.py`: begrenzter validated File-only PE32+/
  Exportparser. `kernel.py` nutzt ihn für einzelne Exporte.
- `byovd_loader/byovd/call_gate.py`: Thread-Ownership-/Restorevertrag,
  höchstens vier `uint64`-Argumente an `NtAddAtom`. Die `argtypes`-Beschneidung
  wurde entfernt. **Noch kein Live-Aufruf dieser Version.** Die
  Full-prologue-Anforderung für `validate_target()` und der Zwischenzustand
  einer fehlgeschlagenen Publication müssen bei der Fortsetzung gezielt
  überprüft werden; kein Hinweis auf erfolgreiche Allocation/Ausführung.
- `byovd_loader/byovd/superfetch.py`: experimenteller PFN-Range-Snapshot und
  vorläufiger Physical-Walk. Keine validierte VA→PA-/PA→VA-Erkundung;
  `invalidate()` ist ausdrücklich nicht implementiert.
- `byovd_loader/README.md`: dokumentiert den belegten Read und die fehlende
  Entladbarkeit. Die alten generischen DSE-/Cleanup-Beschreibungen sind
  **nicht** der aktuelle Zielplan und kein VM4-Erfolgsnachweis.
- `loader.py`, `dse.py`, `cleanup.py`, `service.py`: bestehender älterer
  SCM-/DSE-Ansatz, nicht die Zielarchitektur. Keine Codeausführung damit
  darstellen.
- `driver_test/probe.c`: x64-WDK Health-Probe mit `AuxKlibQueryModuleInformation`,
  eingeschränktem Gerät, 60-Byte-Healthreport und `DriverUnload`.
  `build.ps1` baut sie; `health_test.ps1` beschreibt den geforderten
  Load/Health/Stop/Unload-Test. Kein erfolgreicher Live-Lifecycle;
  `probe.vm4.sys` wurde im Berichtsstand nie geladen. Ignored
  `driver_test/build/` enthält lokale Buildartefakte und ist nicht committet.

Die ignored BYOVD-Binaries (`byovd_loader/package/*.sys`, `*.cat`,
`package/target/*`) sind nicht im Commit. Der Commit bewahrt den Quellcode,
Skripte, die Übergabe und den kleinen Triage-Dump, **keine** zusätzlichen
Dell- oder Microsoft-Treiberpakete.

## Referenzmaterial außerhalb des Repos

Diese lokalen Kopien bleiben Bezugsmaterial, **keine ungeprüfte Vorlage**:

```text
C:\Users\man\AppData\Local\Temp\opencode\win26300\
    Microsoft-/DBUtil-Binaries für die statische Analyse; vor Wiederverwendung hashen.
C:\Users\man\AppData\Local\Temp\opencode\reference-malk\malk\dbutil.cpp
    DBUtil-/PA→VA-Referenz. README: nur Intel 10th gen/Win11 22H2,
    VT-rp-Einschränkungen – kein VM4-Nachweis.
C:\Users\man\AppData\Local\Temp\opencode\reference-hinv\src\hinv-core\hinv_byovd.cpp
    ReadOnly-/Mapping-Referenz. Keine funktionierende VM4-Übertragbarkeit behaupten.
C:\Users\man\AppData\Local\Temp\opencode\refined-query-disasm.txt
    Vorhandene `NtQuerySystemInformation`-Disassembly mit Exporten und
    `MmGetVirtualForPhysical`; im VM4-Forschungsarchiv gesichert.
```

Das Repo enthält die konkret verwendeten Dispatch-Skripte und disassembly-
bezogenen Fakten; erneute Arbeit beginnt bei **dieser Übergabe**, nicht bei
einer Reproduktion der früheren Sessionschleifen.

## Diagnostikpfade

`refined-disk-validation.ps1` ist der bisherige funktionierende Disk-/Export-
Preflight. `refined-reset-diagnose.ps1`, `refined-after-call-status.ps1` und
`refined-fetch-dump.ps1` prüfen Crash-/Treiber-/Bootinformationen und kopieren
bzw. verweisen auf den Dump. In ihnen stehen keine Passwörter. Neue Sessions
müssen die übernommenen Dateinamen und Ranges vor Nutzung erneut prüfen.

Das gezielt archivierte Dumpfile hat SHA256
`5af8428b6cef8923eed4a834fef16c58bbda3eb364950ee9e9f6e8307f827c0f`.
`refined-query-disasm.txt` enthält `NtQuerySystemInformation`-/Exportbelege
und bestätigt den `MmGetVirtualForPhysical`-Code; die DBUtil-Dispatch-/Copy-/Mapping-Analyse
liegt in den Python-Disassemblern und `refined-query-dissector.py` im Temp-
Ordner. Diese Dateien sind keine ausführbaren Kernel-Testroutinen.

## Gesicherte Hashliste

Die Originale wurden nach `byovd_loader/research/vm4/` kopiert. Ausschließlich
beim Superfetch-Arbeitsfragment wurde die zusätzliche Leerzeile am Dateiende
entfernt; die übrigen Dateien stimmen 1:1 mit ihren Originalen überein:

```text
58c15d92c75240e84b10fe701e19643cf34bb08dea80ffe45841a1b6bcc7e0e5  refined-physical-probe.py
27d7489340d9a970ea4aeb7415fee5594a3a32d9c0d2cc8b9a8bf9b6504c290d  refined-minimal-check.py
e10291539baeb5bf879b4e758034e188783a7c75c070e93672f3880c4fe0cb02  refined-vm-call-direct.ps1
faac0aac88a8417a5d99857dd78219757a7510d45764fc07c5ee68e084a1a494  refined-execute-on-vm.ps1
65dcbdcb28e7e55b32c5ff1aeee7d118c68abfd51f945b06b58baa58ce5df50b  refined-disk-validation.ps1
b6601fc960503dd4f8eb0725a621c93e4b707ec2f259e558476561dfb98636bc  refined-export-check.py
3732e312744d7f397dfd30cd4acca95bbb1dc3a53a3d5ff937f51916d5eaaf40  refined-dbutil-dispatch.py
4365d319fb8c78e0cdd39206d3942c64255cf76c3c8fa8d254d1c2afaed8a7f3  refined-dbutil-disasm.py
1fb228e3a6457f3bf841f385622ebd8c7a52755ea77afc77b51828854d8be319  refined-dbutil-ioctl-disasm.py
316a584a7b08b3a0d5b2a6c857fcc9fd78360f411b96408e7d84b42b027487e2  refined-call-runtime.py
44227646fbe02c043631eb21fd4c4502ca547fb3ed347b52958f804f00ce96bd  refined-reset-diagnose.ps1
dfce4300bfde7668f80329912121164122e9e3a4ceca79f09906544e1ac11dd1  refined-after-call-status.ps1
9704a3f81c0103fe994202aa2d9e2d7c7d59e1d5e5367433b0ac5279ce896f0f  refined-fetch-dump.ps1
7a3fca39a40106990b0110c2a9c048cea49f078d7596fea03f7cfde9189ea86d  refined-read-check-log.ps1
836a520fc08826fedb8fb14c5f634daced2aa4d09c4be56d43d6dc2051b28876  refined-query-disasm.txt
a5a3b61ef0cbd8baf542e8d81896cafa712ed9b6deec915c90803e808c6b8b66  refined-vm-superfetch-original.txt
5af8428b6cef8923eed4a834fef16c58bbda3eb364950ee9e9f6e8307f827c0f  refined-pagefault.dmp
```

`refined-vm-superfetch-original.txt` ist eine zwischenzeitliche
Winapi-Arbeitskopie, kein bestätigter Stand. `refined-call-runtime.py` ist
unvollständiges Runtimefragment und wird nicht eigenständig ausgeführt.

## Prüfstatus dieses Commits

Es werden Syntaxcheck der neuen Pythonmodule, `git diff --check` und der
committe Diff verwendet, aber kein künstlicher Windows-Kerneltest. `ruff`
meldet den vorhandenen DSE-/Cleanup-Stilbestand sowie die neuen WIP-Stellen;
das ist kein bestandener Loader-/Lifecycle-Test. Für den aktuellen
Ring-0-Nachweis gilt weiterhin: **fehlend**.
