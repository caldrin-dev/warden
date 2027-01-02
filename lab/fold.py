"""Folds `perf script` output into one line per stack with its count. Lab only."""
import collections
import sys

stacks = collections.Counter()
frames, comm = [], None
for line in sys.stdin:
    line = line.rstrip("\n")
    if not line.strip():
        if comm:
            stacks[";".join([comm, *reversed(frames)])] += 1
        frames, comm = [], None
    elif line[0].isspace() and comm:
        frames.append(line.split(None, 1)[1].replace(";", ",") if len(line.split(None, 1)) > 1 else "?")
    else:
        comm = line.split()[0]
for stack, count in stacks.most_common():
    print(count, stack)
