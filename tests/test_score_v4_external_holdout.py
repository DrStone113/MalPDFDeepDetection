from datetime import datetime, timezone

import pytest
from scripts.lab.score_v4_external_holdout import build_manifest, rates


def record(n, label, *, source="intake", day=5):
    return {
        "sha256": f"{n:064x}",
        "label": label,
        "source": source,
        "week": datetime(2026, 1, day, tzinfo=timezone.utc).date().isoformat(),
        "first_seen_utc": f"2026-01-{day:02d}T00:00:00Z",
    }


def test_reference_match_excludes_entire_cluster_and_label_mix():
    rows = [record(1, 0), record(2, 0), record(3, 1), record(4, 0), record(5, 1), record(6, 0)]
    manifest = build_manifest(rows, [15, 100, 100, 100, 100, 100], [0, 0, 2, 3, 4, 4], set())
    assert [r["disposition"] for r in manifest] == [
        "study_overlap",
        "study_overlap",
        "selected",
        "selected",
        "mixed_labels",
        "mixed_labels",
    ]


def test_source_and_week_must_admit_both_labels():
    rows = [record(1, 0), record(2, 1, day=12), record(3, 1, source="other")]
    with pytest.raises(ValueError, match="no common source-week"):
        build_manifest(rows, [100, 100, 100], [0, 1, 2], set())


def test_missing_scores_are_visible_in_both_label_bounds():
    rows = [record(1, 0), record(2, 0), record(3, 1), record(4, 1)]
    m = rates(rows, [0.8, None, 0.9, None], threshold=0.5)
    assert m["false_positives"]["observed_events"] == m["true_positives"]["observed_events"] == 1
    assert m["false_positives"]["rate_bounds_all"] == [0.5, 1]
    assert m["true_positives"]["rate_bounds_all"] == [0.5, 1]
    assert m["false_positives"]["one_sided_95_upper_all_worst_case"] == 1
    assert m["true_positives"]["unscored"] == 1


def test_nearest_reference_search_reaches_second_native_batch(monkeypatch):
    from scripts.lab import score_v4_external_holdout as scorer

    def distances(_engine, references, queries):
        assert len(references) <= 50_000
        return [11 if "late_match" in references else 83 for _ in queries]

    monkeypatch.setattr(scorer, "nearest_distances", distances)
    references = [f"reference-{i}" for i in range(50_000)] + ["late_match"]
    assert scorer.nearest_across_references(None, references, ["sample"]) == [11]
