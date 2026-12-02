from __future__ import annotations

import secrets
from dataclasses import dataclass, field

from sqlalchemy import Connection, func, select
from sqlalchemy.exc import MultipleResultsFound

from functions.database import (
    companies_table,
    company_users_table,
    pending_supervisors_table,
    supervisors_table,
)
from functions.hashing import _is_valid_hash, email_lookup_values, hash_value, validate_orgnr
from functions.private_account_lock import _lock_values


_ORGANIZATION_LOCK = 891_124_004
_SUPERVISOR_EMAIL_LOCK = 891_124_005
_DUPLICATE_COMPANY_ACCOUNT = "Företagskontot finns redan eller väntar på aktivering."


@dataclass(frozen=True)
class CompanyAccountRegistration:
    account_id: int
    email_reference: str
    pending_created: bool
    activation_token: str | None = field(repr=False)

    @property
    def activation_required(self) -> bool:
        return self.activation_token is not None


def lock_company_writes(conn: Connection, *organizations: str) -> None:
    _lock_values(conn, _ORGANIZATION_LOCK, organizations)


def lock_supervisor_account_writes(conn: Connection, *emails: str) -> None:
    references = (email.strip().lower() for email in emails)
    _lock_values(
        conn,
        _SUPERVISOR_EMAIL_LOCK,
        (value if _is_valid_hash(value) else hash_value(value) for value in references),
    )


def ensure_company(
    conn: Connection,
    orgnr: str,
    company_name: str | None,
    invoice_address: str | None = None,
    invoice_contact: str | None = None,
    invoice_reference: str | None = None,
) -> tuple[int, bool, str]:
    normalized_orgnr = validate_orgnr(orgnr)
    values = {
        "name": (company_name or "").strip(),
        "invoice_address": (invoice_address or "").strip() or None,
        "invoice_contact": (invoice_contact or "").strip() or None,
        "invoice_reference": (invoice_reference or "").strip() or None,
    }
    lock_company_writes(conn, normalized_orgnr)
    existing = conn.execute(
        select(companies_table).where(companies_table.c.orgnr == normalized_orgnr).with_for_update()
    ).first()
    name = values["name"]
    if existing is not None:
        fields = {
            key: value for key, value in values.items() if value and existing._mapping[key] != value
        }
        if fields:
            conn.execute(
                companies_table.update().where(companies_table.c.id == existing.id).values(**fields)
            )
        return int(existing.id), False, name or existing.name
    if not name:
        raise ValueError("Företagsnamn saknas för detta organisationsnummer.")
    result = conn.execute(
        companies_table.insert().values(
            orgnr=normalized_orgnr, created_at=func.now(), updated_at=func.now(), **values
        )
    )
    return int(result.inserted_primary_key[0]), True, name


def _ensure_supervisor_identity(
    conn: Connection, emails: tuple[str, str], name: str, *, reuse_existing: bool
) -> tuple[str, str | None, bool]:
    try:
        active = conn.execute(
            select(supervisors_table.c.email).where(supervisors_table.c.email.in_(emails))
        ).one_or_none()
        pending = conn.execute(
            select(
                pending_supervisors_table.c.id,
                pending_supervisors_table.c.email,
                pending_supervisors_table.c.name,
                pending_supervisors_table.c.activation_token,
            ).where(pending_supervisors_table.c.email.in_(emails))
        ).one_or_none()
    except MultipleResultsFound as exc:
        raise ValueError("E-postadressen matchar flera företagskonton.") from exc
    if active is not None:
        if not reuse_existing:
            raise ValueError(_DUPLICATE_COMPANY_ACCOUNT)
        return active.email, None, False

    if pending is not None:
        if not reuse_existing:
            raise ValueError(_DUPLICATE_COMPANY_ACCOUNT)
        token = pending.activation_token or secrets.token_urlsafe(32)
        if pending.activation_token != token or pending.name != name:
            conn.execute(
                pending_supervisors_table.update()
                .where(pending_supervisors_table.c.id == pending.id)
                .values(activation_token=token, name=name)
            )
        return pending.email, token, False

    email = emails[0]
    token = secrets.token_urlsafe(32)
    conn.execute(
        pending_supervisors_table.insert().values(
            email=email, name=name, activation_token=token, created_at=func.now()
        )
    )
    return email, token, True


def create_unlinked_pending_supervisor(conn: Connection, email: str, name: str) -> None:
    # Stöd för äldre anrop som saknar ett bekräftat organisationsnummer.
    emails = email_lookup_values(email)
    lock_supervisor_account_writes(conn, emails[0])
    _ensure_supervisor_identity(conn, emails, name, reuse_existing=False)


def ensure_company_account(
    conn: Connection,
    *,
    company_id: int,
    email: str,
    name: str,
    application_id: int | None = None,
    reuse_existing: bool = False,
) -> CompanyAccountRegistration:
    name = name.strip()
    if not name:
        raise ValueError("Ange ett namn för företagskontot.")
    emails = email_lookup_values(email)
    company = conn.scalar(
        select(companies_table.c.id).where(companies_table.c.id == company_id).with_for_update()
    )
    if company is None:
        raise ValueError("Företaget finns inte.")

    # Företagets rad låses alltid före kontots e-postreferenser.
    lock_supervisor_account_writes(conn, emails[0])
    existing_membership = conn.scalar(
        select(company_users_table.c.id).where(
            company_users_table.c.role == "foretagskonto", company_users_table.c.email.in_(emails)
        )
    )
    if existing_membership is not None:
        raise ValueError("E-postadressen är redan registrerad.")

    reference, token, pending_created = _ensure_supervisor_identity(
        conn, emails, name, reuse_existing=reuse_existing
    )
    primary_account = conn.scalar(
        select(company_users_table.c.id).where(
            company_users_table.c.role == "foretagskonto",
            company_users_table.c.company_id == company_id,
            company_users_table.c.requires_login_email.is_(False),
        )
    )
    result = conn.execute(
        company_users_table.insert().values(
            company_id=company_id,
            name=name,
            email=emails[0],
            role="foretagskonto",
            requires_login_email=primary_account is not None,
            created_via_application_id=application_id,
            created_at=func.now(),
            updated_at=func.now(),
        )
    )
    return CompanyAccountRegistration(
        int(result.inserted_primary_key[0]), reference, pending_created, token
    )


# Copyright (c) Liam Suorsa and Mika Suorsa
