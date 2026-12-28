import capstone
import pefile
from pathlib import Path
path = Path(r'C:\Users\man\AppData\Local\Temp\opencode\win26300\DBUtilDrv2.sys')
data = path.read_bytes()
pe = pefile.PE(data=data)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
text = next(section for section in pe.sections if section.Name.startswith(b'.text'))
lines = list(md.disasm(text.get_data(), text.VirtualAddress))
for item in lines:
    if '9b0c' in item.op_str:
        print(f'{item.address:08x}: {item.bytes.hex():24s} {item.mnemonic:8s} {item.op_str}')
for start, stop in [(0x1070, 0x10d0), (0x2000, 0x2078), (0x1b60, 0x1bdf)]:
    for item in lines:
        if start <= item.address < stop:
            print(f'{item.address:08x}: {item.bytes.hex():24s} {item.mnemonic:8s} {item.op_str}')
