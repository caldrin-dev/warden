"""Inclusive and own share of each function, and of each child of the large ones."""
import collections, re, sys
inc, own, edge, total = collections.Counter(), collections.Counter(), collections.Counter(), 0
frames = []
def flush():
    global total
    if not frames:
        return
    total += 1
    own[frames[0]] += 1
    inc.update(set(frames))
    edge.update({(a, b) for b, a in zip(frames, frames[1:])})
    frames.clear()
for line in sys.stdin:
    m = re.match(r'\s+[0-9a-f]+ (.*)', line)
    if m:
        s = re.sub(r'(\+0x[0-9a-f]+)?( \(.*\))?$', '', m[1])
        frames.append(re.sub(r'\[[0-9a-f]{16}\]', '', re.sub(r'::h[0-9a-f]{16}$', '', s))[:150])
    elif not line.strip():
        flush()
flush()
print('samples', total)
for title, count, least in (('OWN', own, .6), ('INCLUSIVE', inc, 1)):
    print(title)
    for name, n in count.most_common(90):
        if 100 * n / total >= least:
            print(f'{100*n/total:5.1f} {name}')
print('CHILDREN')
for name, n in inc.most_common(60):
    if 'warden' in name:
        print(f'{100*n/total:5.1f} {name}')
        kids = sorted(((m, b) for (a, b), m in edge.items() if a == name), reverse=True)
        for m, b in kids[:14]:
            if 100 * m / total >= .7:
                print(f'      {100*m/total:5.1f} {b}')
