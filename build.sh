#!/bin/sh
# Build pcx statically.  Needs: as, objcopy, python3, gcc with -static.
set -e
cd "$(dirname "$0")"
as --64 -o hook.o hook.S
objcopy -O binary -j .text hook.o hook.bin
python3 - <<'PY'
data = open('hook.bin', 'rb').read()
with open('hook_blob.h', 'w') as f:
    f.write('/* auto-generated from hook.bin -- do not edit */\n')
    f.write('static const unsigned char hook_blob[] = {\n')
    for i in range(0, len(data), 12):
        f.write('    ' + ', '.join('0x%02x' % b for b in data[i:i+12]) + ',\n')
    f.write('};\n')
    f.write('static const size_t hook_blob_len = %d;\n' % len(data))
print('hook blob size:', len(data))
PY
gcc -O2 -static -Wall -Wextra -Wno-unused-result -o pcx pcx.c dirtyfrag_write4.c
ls -l pcx hook.bin
