import capstone
import pefile
from pathlib import Path
p = Path(r'C:\Users\man\AppData\Local\Temp\opencode\win26300\DBUtilDrv2.sys')
data = p.read_bytes()
e = pefile.PE(data=data)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
lines = []
for section in e.sections:
    if section.Name.startswith(b'.text'):
        lines = list(md.disasm(section.get_data(), section.VirtualAddress))
for index, instruction in enumerate(lines):
    if instruction.address == 0x2980:
        for item in lines[max(0, index - 3):index + 90]:
            print(f'{item.address:08x}: {item.bytes.hex():24s} {item.mnemonic:8s} {item.op_str}')
        print('--------------')
