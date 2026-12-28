"""Compare two release CLIs without enabling their inspectors."""

import argparse
import hashlib
import json
import math
import platform
import random
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


def measure(binary, source):
    start = time.perf_counter_ns()
    subprocess.run(
        [str(binary), "--no-config", str(source)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    return (time.perf_counter_ns() - start) / 1_000_000


def compare(baseline, candidate, directory, samples):
    fixtures = {
        "startup": "",
        "promises": "for (let index = 0; index < 10000; index++) {\n"
        "    await Promise.resolve(index);\n}\n",
        "stdio": "for (let index = 0; index < 1000; index++) {\n"
        "    process.stdout.write('message\\n');\n}\n",
        "computation": "let sum = 0;\n"
        "for (let index = 0; index < 1000000; index++) {\n"
        "    sum += index;\n}\n"
        "if (sum !== 499999500000) {\n"
        "    throw new Error('Incorrect result');\n}\n",
    }
    randomizer = random.Random(42)
    results = {}
    for name, content in fixtures.items():
        source = directory / f"{name}.mjs"
        source.write_text(content)
        for _ in range(5):
            measure(baseline, source)
            measure(candidate, source)

        pairs = []
        for _ in range(samples):
            order = [baseline, candidate]
            randomizer.shuffle(order)
            timings = {binary: measure(binary, source) for binary in order}
            pairs.append([timings[baseline], timings[candidate]])

        ratios = [math.log(new / old) for old, new in pairs]
        bootstrap = sorted(
            statistics.median(randomizer.choices(ratios, k=samples))
            for _ in range(2000)
        )
        results[name] = {
            "baseline_median_ms": statistics.median(old for old, _ in pairs),
            "candidate_median_ms": statistics.median(new for _, new in pairs),
            "paired_median_change_percent": 100 * math.expm1(statistics.median(ratios)),
            "bootstrap_95_percent": [
                100 * math.expm1(bootstrap[50]),
                100 * math.expm1(bootstrap[1949]),
            ],
            "pairs_ms": pairs,
        }
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--samples", type=int, default=51)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    if arguments.samples < 10:
        parser.error("Use at least ten paired samples")

    baseline = arguments.baseline.resolve(strict=True)
    candidate = arguments.candidate.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="tuki-inspector-bench-") as directory:
        results = compare(baseline, candidate, Path(directory), arguments.samples)

    report = {
        "platform": platform.platform(),
        "samples": arguments.samples,
        "binary_sha256": {
            "baseline": hashlib.sha256(baseline.read_bytes()).hexdigest(),
            "candidate": hashlib.sha256(candidate.read_bytes()).hexdigest(),
        },
        "results": results,
    }
    arguments.output.write_text(json.dumps(report, indent=2) + "\n")
    for name, result in results.items():
        print(name, json.dumps({key: value for key, value in result.items() if key != "pairs_ms"}))


if __name__ == "__main__":
    main()
