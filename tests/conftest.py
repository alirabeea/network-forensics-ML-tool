import io
import socket
from pathlib import Path

import dpkt
import numpy as np
import pandas as pd
import pytest
from sklearn.linear_model import LogisticRegression

from network_forensics.extraction.schema import FEATURES
from network_forensics.models.artifacts import save_model
from network_forensics.models.training import make_pipeline


def packet(src, dst, sport, dport, payload=b"", *, udp=False, flags=dpkt.tcp.TH_ACK, pad=False):
    if udp:
        transport = dpkt.udp.UDP(sport=sport, dport=dport, ulen=8 + len(payload), data=payload)
    else:
        transport = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, data=payload)
    network = dpkt.ip.IP(
        p=17 if udp else 6, src=socket.inet_aton(src), dst=socket.inet_aton(dst),
        len=20 + len(transport), ttl=64, data=transport,
    )
    frame = bytes(dpkt.ethernet.Ethernet(type=0x0800, src=b"a" * 6, dst=b"b" * 6, data=network))
    return frame.ljust(60, b"\0") if pad else frame


def capture(records, *, ng=False):
    stream = io.BytesIO()
    writer = (dpkt.pcapng if ng else dpkt.pcap).Writer(stream)
    for timestamp, frame in records:
        writer.writepkt(frame, ts=timestamp)
    return io.BytesIO(stream.getvalue())


@pytest.fixture
def traffic():
    a, b = "192.0.2.1", "198.51.100.2"
    return [
        (10.0, packet(a, b, 51000, 80, b"hello", flags=dpkt.tcp.TH_SYN)),
        (10.1, packet(b, a, 80, 51000, b"ok")),
        (10.2, packet(a, b, 51000, 80, flags=dpkt.tcp.TH_FIN)),
        (10.3, packet(a, b, 51001, 53, b"abc", udp=True)),
        (10.4, packet(b, a, 53, 51001, b"abcd", udp=True)),
    ]


@pytest.fixture
def artificial_features():
    rng = np.random.default_rng(565)
    y = np.tile([0, 1], 42)
    features = pd.DataFrame(rng.uniform(1, 10, (len(y), len(FEATURES))) + 5 * y[:, None], columns=FEATURES)
    return features, y


@pytest.fixture
def trusted_model(tmp_path, artificial_features):
    x, y = artificial_features
    model = make_pipeline(LogisticRegression(max_iter=250), "logistic_regression").fit(x, y)
    path = tmp_path / "logistic_regression.joblib"
    save_model(path, model, model=path.stem, threshold=0.5, provenance={"dataset": "synthetic unit test"},
               protocol="standard", seed=565, validation={}, verified=True)
    return path


@pytest.fixture
def capture_file(tmp_path, traffic):
    path = Path(tmp_path) / "fixture.pcap"
    path.write_bytes(capture(traffic).getvalue())
    return path
