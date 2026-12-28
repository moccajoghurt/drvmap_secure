from pathlib import Path
import hashlib
from byovd.pe_image import ExecutableImage

p = Path(r'C:\Windows\System32\ntoskrnl.exe')
expected = 'd90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2'
actual = hashlib.sha256(p.read_bytes()).hexdigest()
print('KERNEL_HASH', actual, flush=True)
assert actual == expected
image = ExecutableImage(str(p))
print('PE_PARSED', flush=True)
e = {name: image.export_offset(name) for name in (
    'NtAddAtom', 'PsGetCurrentThread', 'KeGetCurrentThread',
    'ExAllocatePool2', 'ExFreePoolWithTag')}
for name, value in e.items():
    print('EXPORT', name, hex(value), image.read_rva(value, 16).hex(), flush=True)
for path in (r'C:\Windows\Temp\refined-readonly-package\DBUtilDrv2.sys', r'C:\Windows\Temp\refined-minimal-package\DBUtilDrv2.sys'):
    print('DBUTIL_PACKAGE', path, Path(path).is_file(), flush=True)
print('DISK_VALIDATION_COMPLETE', flush=True)
