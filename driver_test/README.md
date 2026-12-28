# Eigener Kernel-Testtreiber

`build.ps1` baut `build\probe.sys` ausschließlich lokal für x64 mit den
WDK-Headern und -Bibliotheken 10.0.26100.0. Der Build erzeugt kein
Zertifikat und verändert weder das Bootverhalten noch die Hostsicherheit.
Das erzeugte `.sys` ist unsigned und **nicht geladen oder live validiert**.

Der Treiber erstellt `\Device\TurboKernelProbe` mit eingeschränkter SDDL
und die Administrator-Verknüpfung `\DosDevices\TurboKernelProbe`. Ein
`DriverUnload` entfernt beide Objekte wieder.

`DriverEntry` fragt ausschließlich auf `PASSIVE_LEVEL` über
`AuxKlibQueryModuleInformation` die tatsächlich geladene `ntoskrnl`-Basis
ab. Die einzige Health-Operation `IOCTL_PROBE_HEALTH = 0x222200` erwartet
keine Eingabe und liefert die exakt 60 Byte große Struktur:

```text
offset  size  field
0       4     protocol version, 0x00010000
4       4     disposable-test-driver flag
8       8     ntoskrnl base as returned by AuxKlib
16      8     own DriverObject.DriverStart
24      8     own DriverObject.DriverSize
32      4     cached AuxKlib query NTSTATUS
36      4     zero padding
40      16    fixed protocol marker
```

Die Operation wird nur mit exakt 60 Ausgabebytes beantwortet. Andere
IOCTLs liefern `STATUS_INVALID_DEVICE_REQUEST`; eine falsche Größe einen
Buffer-Size-Fehler. Es gibt keinen caller-gewählten Kernelzeiger, keinen
freien Read/Write-IOCTL und keine DSE-, EPROCESS- oder CI-Veränderung.
Das ist eine Laborprobe für den späteren Boot-Ladepfad, kein
Produktionstreiber und kein Signatur-Bypass.

Zur Prüfung gehören ausdrücklich die erfolgreiche Ausführung von
DriverEntry, Gerätezugriff, Health-IOCTL sowie ein kontrollierter
Service-Stop/Unload. Erst wenn diese Schritte in einer ausgewiesenen
Lab-Umgebung mit einem dafür freigegebenen Ladeverfahren gelingen, darf
die Probe als bootfähig weitergeführt werden.
