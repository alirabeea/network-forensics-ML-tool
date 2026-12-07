"""Non-identifying summaries computed solely from observable capture traffic."""

from collections import Counter, defaultdict, deque
from math import log2

import pandas as pd

from .schema import CONTEXT_FEATURES

PAYLOAD_SAMPLE_BYTES = 256
WINDOW_US = 60_000_000


def payload_statistics(payload):
    sample = payload[:PAYLOAD_SAMPLE_BYTES]
    if not sample:
        return 0.0, 0.0, 0.0
    counts = Counter(sample)
    size = len(sample)
    entropy = -sum((count / size) * log2(count / size) for count in counts.values())
    printable = sum(counts[value] for value in counts if 32 <= value <= 126)
    return max(entropy, 0.0), printable / size, counts[0] / size


def with_context(frame):
    """Count earlier initiator activity in a capture-local trailing window."""
    histories = defaultdict(deque)
    peers, ports = defaultdict(Counter), defaultdict(Counter)
    values = {}
    for row in frame.sort_values(["start_us", "first_packet"]).itertuples():
        host = row.source_ip
        history, destinations, services = histories[host], peers[host], ports[host]
        while history and history[0][0] < row.start_us - WINDOW_US:
            _, peer, port = history.popleft()
            for counts, key in ((destinations, peer), (services, port)):
                counts[key] -= 1
                if counts[key] == 0:
                    del counts[key]
        values[row.Index] = len(history), len(destinations), len(services)
        history.append((row.start_us, row.destination_ip, row.destination_port))
        destinations[row.destination_ip] += 1
        services[row.destination_port] += 1
    context = pd.DataFrame.from_dict(values, orient="index", columns=CONTEXT_FEATURES)
    return frame.join(context)
