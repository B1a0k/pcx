#!/bin/sh
# Build pcx statically.  Needs: as, objcopy, python3, gcc with -static.
set -e
cd "$(dirname "$0")"
as --64 -o hook.o hook.S
objcopy -O binary -j .text hook.o hook.bin
as --64 -o revshell.o revshell.S
objcopy -O binary -j .text revshell.o revshell.bin
python3 - <<'PY'
def gen(binname, hdrname, arrayname):
    data = open(binname, 'rb').read()
    with open(hdrname, 'w') as f:
        f.write('/* auto-generated from %s -- do not edit */\n' % binname)
        f.write('static const unsigned char %s[] = {\n' % arrayname)
        for i in range(0, len(data), 12):
            f.write('    ' + ', '.join('0x%02x' % b for b in data[i:i+12]) + ',\n')
        f.write('};\n')
        f.write('static const size_t %s_len = %d;\n' % (arrayname, len(data)))
    print(binname, 'size:', len(data))
gen('hook.bin', 'hook_blob.h', 'hook_blob')
gen('revshell.bin', 'revshell_blob.h', 'revshell_blob')
PY
gcc -O2 -static -Wall -Wextra -Wno-unused-result -o pcx pcx.c dirtyfrag_write4.c
ls -l pcx hook.bin
