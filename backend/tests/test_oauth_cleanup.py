from contextlib import contextmanager

from integrations import store


def test_initialize_cleans_only_expired_oauth_states(monkeypatch):
    statements = []

    class FakeCursor:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, statement):
            statements.append(" ".join(statement.split()))

    class FakeConnection:
        def cursor(self):
            return FakeCursor()

    @contextmanager
    def fake_db():
        yield FakeConnection()

    monkeypatch.setattr(store, "db", fake_db)
    store.initialize()

    create_table_index = next(
        index
        for index, statement in enumerate(statements)
        if "CREATE TABLE IF NOT EXISTS sf_oauth_states" in statement
    )
    cleanup_index = statements.index(
        "DELETE FROM sf_oauth_states WHERE expires_at <= now()"
    )
    assert cleanup_index > create_table_index
