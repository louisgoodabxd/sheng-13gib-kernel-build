import re
from pathlib import Path

board_log = Path('device/package/BootLog.c')
source = board_log.read_text()
anchor = 'static const char boot_log_dc_fmt_01[]'
if source.count(anchor) != 1:
    raise SystemExit('Expected original BootLog format declarations')
# Keep single-literal snprintf formats byte-for-byte identical. The project
# already places other BootLog format arrays in the read-only data segment.
pattern = re.compile(r'(\bsnprintf\([^\n"]*?,\s*)("(?:[^"\\]|\\.){90,}")(?=\s*,)')
candidates = sorted(pattern.finditer(source), key=lambda match: len(match[2]), reverse=True)
selected = {match.start() for match in candidates[:24]}
declarations = []
def place_format(match):
    if match.start() not in selected:
        return match[0]
    name = f'boot_log_extra_dc_fmt_{len(declarations):02}'
    declarations.append(f'static const char {name}[] __attribute__((section("__DATA_CONST,__const"))) = {match[2]};')
    return match[1] + name

source = pattern.sub(place_format, source)
if len(declarations) != 24:
    raise SystemExit('Expected the original long diagnostic formats')
board_log.write_text(source.replace(anchor, '\n'.join(declarations) + '\n' + anchor))
print(f'Moved {len(declarations)} BootLog format strings into read-only data')
