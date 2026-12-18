"""Independently chosen benchmark profiles for the read-only audit run."""
def pytest_collection_modifyitems(items):
    for item in items:
        if item.name == "test_phase7_bounded_graph_benchmark":
            item.obj.__globals__["PROFILES"] = (
                (256, (1, 5), "independent-low"),
                (1200, (1, 11), "independent-mid"),
                (2500, (1, 5, 23), "independent-cap"),
            )
