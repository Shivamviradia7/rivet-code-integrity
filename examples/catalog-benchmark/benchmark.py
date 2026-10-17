"""Explicit local benchmark: print one JSON metric, never install dependencies."""
import json
import statistics
import time
from catalog import count_collisions

values = [i % 200 for i in range(600)]
count_collisions(values)  # Warm the interpreter before taking observations.
observations = []
for _ in range(7):
    start = time.perf_counter_ns()
    for _ in range(20):
        result = count_collisions(values)
    elapsed = (time.perf_counter_ns() - start) / 20 / 1_000_000
    assert result == 1800
    observations.append(elapsed)
print(json.dumps({"metric":"collision-count/600-integers","unit":"ms","value":statistics.median(observations)}))
