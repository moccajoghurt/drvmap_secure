import capstone
import pefile
from pathlib import Path
path = Path(r'C:\Users\man\AppData\Local\Temp\opencode\win26300\DBUtilDrv2.sys')
pe = pefile.PE(str(path))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
text = next(section for section in pe.sections if section.Name.startswith(b'.text'))
lines = list(md.disasm(text.get_data(), text.VirtualAddress))
for start, stop in [(0x2700, 0x2c80), (0x1ec0, 0x2340)]:
    for item in lines:
        if start <= item.address < stop:
            print(f'{item.address:08x}: {item.bytes.hex():24s} {item.mnemonic:8s} {item.op_str}')
