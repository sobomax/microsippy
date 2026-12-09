"""Write the ESP32 SIP footprint job summary; exit nonzero on a difference."""
import json
import sys
from pathlib import Path


def load(path):
    sizes = json.loads(Path(path).read_text())
    if not ({'flash_total', 'ram_st_total'} <= sizes.keys()
            and all(type(n) is int and n >= 0 for n in sizes.values())):
        raise ValueError(f'Invalid SIP footprint: {path}')
    return sizes


a, b = map(load, sys.argv[1:])
print('### ESP32 SIP footprint — registrar ports 5060 and 5061\n')
print('Linked `libmicrosippy.a` only; excludes the application, ESP-IDF, heap and stack.\n')
labels = {'flash_total': 'Total flash', 'ram_st_total': 'Static RAM'}
if a == b:
    print('| Section or total | Bytes (both builds) |\n|---|---:|')
    for key in sorted(a):
        print(f'| {labels.get(key, key)} | {a[key]:,} |')
else:
    print('**Footprints differ.**\n\n| Changed metric | 5060 bytes | 5061 bytes |\n|---|---:|---:|')
    for key in sorted(a.keys() | b.keys()):
        if a.get(key) != b.get(key):
            print(f'| {labels.get(key, key)} | {a.get(key, "absent")} | {b.get(key, "absent")} |')
    sys.exit(1)
