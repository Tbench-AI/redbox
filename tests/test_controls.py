"""End-to-end 4-control verification across all 8 bundled Redbox vectors."""

from __future__ import annotations

from tbench_redbox.bench import discover_vectors, run_all_controls


def test_all_eight_vectors_pass_four_way_controls() -> None:
    vectors = discover_vectors()
    assert len(vectors) == 8
    report = run_all_controls(use_docker=False)
    assert report["total_vectors"] == 8
    for r in report["results"]:
        assert r["passed"], f"Vector {r['vector_id']} failed controls: {r['checks']}"
    assert report["all_passed"] is True
