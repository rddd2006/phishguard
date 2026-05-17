"""Tests for PhishGuard ML dataset loading."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent.parent))

from ml.train import balance_dataset, read_url_dataset


def test_read_verified_online_format(tmp_path):
    dataset = tmp_path / "verified_online.csv"
    dataset.write_text("url\nhttp://evil.com/login\nhttps://bad.test/verify\n")

    df = read_url_dataset(dataset, default_label=1)

    assert list(df.columns) == ["url", "label"]
    assert len(df) == 2
    assert set(df["label"]) == {1}


def test_read_tranco_without_header(tmp_path):
    dataset = tmp_path / "top-1m.csv"
    dataset.write_text("1,google.com\n2,github.com\n")

    df = read_url_dataset(dataset, default_label=0)

    assert len(df) == 2
    assert set(df["label"]) == {0}
    assert df.iloc[0]["url"].startswith(("http://", "https://"))
    assert "/" in df.iloc[0]["url"][len("http://"):] or "/" in df.iloc[0]["url"][len("https://"):]


def test_balance_dataset_downsamples_majority():
    import pandas as pd

    df = pd.DataFrame(
        {
            "url": [
                "https://safe1.com",
                "https://safe2.com",
                "https://safe3.com",
                "http://phish1.test/login",
            ],
            "label": [0, 0, 0, 1],
        }
    )

    balanced = balance_dataset(df)

    counts = balanced["label"].value_counts().to_dict()
    assert counts == {0: 1, 1: 1}
