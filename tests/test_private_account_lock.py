from unittest.mock import Mock

from sqlalchemy.dialects import postgresql, sqlite

from functions.hashing import hash_value
from functions.private_account_lock import (
    lock_import_operation,
    lock_private_account_writes,
)


def _lock_parameters(connection):
    locks = []
    for call in connection.execute.call_args_list:
        compiled = call.args[0].compile(dialect=connection.dialect)
        assert "SELECT pg_advisory_xact_lock(" in str(compiled)
        locks.append(tuple(compiled.params.values()))
    return locks


def test_private_account_locks_are_ordered_and_deduplicated():
    first = Mock(dialect=postgresql.dialect())
    second = Mock(dialect=postgresql.dialect())
    alice = "alice@example.invalid"
    bob = "bob@example.invalid"
    lock_private_account_writes(first, "person-b", "person-a", "person-b", emails=(bob, alice, bob))
    lock_private_account_writes(second, "person-a", "person-b", emails=(alice, bob))

    locks = _lock_parameters(first)
    assert locks == _lock_parameters(second)
    assert len(locks) == 4
    [(person_namespace, person_a), (other_person_namespace, person_b)] = locks[:2]
    [(email_namespace, email_a), (other_email_namespace, email_b)] = locks[2:]
    assert person_namespace == other_person_namespace
    assert email_namespace == other_email_namespace
    assert person_namespace != email_namespace
    assert person_a < person_b
    assert email_a < email_b


def test_normalized_and_legacy_email_references_share_a_lock():
    normalized = Mock(dialect=postgresql.dialect())
    legacy = Mock(dialect=postgresql.dialect())
    address = "alice@example.invalid"
    lock_private_account_writes(normalized, emails=(f" {address.upper()} ",))
    lock_private_account_writes(legacy, emails=(hash_value(address), address))

    locks = _lock_parameters(normalized)
    assert len(locks) == 1
    assert locks == _lock_parameters(legacy)


def test_unrelated_accounts_have_no_shared_lock():
    alice = Mock(dialect=postgresql.dialect())
    bob = Mock(dialect=postgresql.dialect())
    lock_private_account_writes(alice, "person-a", emails=("alice@example.invalid",))
    lock_private_account_writes(bob, "person-b", emails=("bob@example.invalid",))

    assert set(_lock_parameters(alice)).isdisjoint(_lock_parameters(bob))


def test_import_operation_has_a_separate_lock_namespace():
    connection = Mock(dialect=postgresql.dialect())
    value = hash_value("testreferens")
    lock_private_account_writes(connection, value, emails=(value,))
    lock_import_operation(connection, value)

    locks = _lock_parameters(connection)
    assert len(locks) == 3
    assert len({namespace for namespace, _ in locks}) == 3


def test_account_and_import_locks_do_not_issue_advisory_sql_on_sqlite():
    connection = Mock(dialect=sqlite.dialect())
    lock_private_account_writes(connection, "person-a", emails=("alice@example.invalid",))
    lock_import_operation(connection, "testimport")

    connection.execute.assert_not_called()


# Copyright (c) Liam Suorsa and Mika Suorsa
