"""One line per sample: pid, comm, time and the frames, outermost first, each symbol by its number."""
import re, sys
ids = {}
head = None
frames = []
def flush():
    if head and frames:
        print(head, ' '.join(str(ids[f]) for f in reversed(frames)))
def number(s):
    if s not in ids:
        ids[s] = len(ids); print(f'@{ids[s]} {s}')
for line in sys.stdin:
    line = line.rstrip()
    if not line:
        flush(); head = None; frames = []; continue
    if not line[0].isspace() or head is None:
        m = re.match(r'\s*(.*?)\s+(\d+)/(\d+)\s+([\d.]+):', line)
        if m:
            head = f'{m[2]}|{m[3]}|{m[4]}|{m[1].replace(" ", "_")}|'; frames = []
            continue
    m = re.match(r'\s+[0-9a-f]+ (.*)', line)
    if m:
        s = re.sub(r'(\+0x[0-9a-f]+)?( \(.*\))?$', '', m[1]); number(s); frames.append(s)
flush()
