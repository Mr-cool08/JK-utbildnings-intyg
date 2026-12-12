from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone, tzinfo

from sqlalchemy import String, case, false, func, literal, or_, select, union_all
from sqlalchemy.engine import Connection, Row, RowMapping
from sqlalchemy.sql import ColumnElement, Select

from course_categories import labels_for_slugs, normalize_category_slugs
from functions.database import (
    admin_audit_log_table,
    certificate_imports_table,
    companies_table,
    company_users_table,
    organization_link_requests_table,
    pending_users_table,
    supervisor_connections_table,
    supervisors_table,
    user_pdfs_table,
    users_table,
)
from functions.hashing import _is_valid_hash, normalize_email_reference
from functions.logging import _resolve_timezone, mask_email
from functions.pdf.service import extract_editable_pdf_name
from functions.pdf_storage import _deserialize_categories
from functions.supervisors import _email_reference_values

PAGE_SIZE = 25
MAX_SELECTION = 100
MAX_DATABASE_ID = 2_147_483_647
_MAX_COMPANY_ADDRESS_HASHES = 16
_SORTS = {"newest", "oldest", "name", "expiry"}
_EXPIRY_STATES = {"expired", "upcoming", "missing"}
_RECIPIENTS = {"active": users_table, "pending": pending_users_table}
_SENSITIVE_SEARCH = re.compile(
    r"(?<!\d)(?:\d{2}[\s.\-]*)?\d{2}[\s.\-]*\d{2}[\s.\-]*\d{2}[\s+.\-]*\d{4}(?!\d)"
    r"|[0-9a-f]{64}",
    re.IGNORECASE,
)
RevisionFields = tuple[int, str, str, bool, str, str, date | None, datetime, str | None, int | None]


def certificate_import_version() -> ColumnElement[int]:
    imports = certificate_imports_table.c
    certificates = user_pdfs_table.c
    return (
        select(imports.version)
        .where(
            imports.id == certificates.internal_import_id,
            imports.pdf_id == certificates.id,
        )
        .correlate(user_pdfs_table)
        .scalar_subquery()
        .label("import_version")
    )


def clean_search(value: str) -> str:
    value = value.strip()
    if len(value) > 120:
        raise ValueError("Sökningen får innehålla högst 120 tecken.")
    if any(ord(char) < 32 for char in value):
        raise ValueError("Sökningen innehåller ett ogiltigt tecken.")
    if _SENSITIVE_SEARCH.search(value):
        raise ValueError("Sök på namn eller filnamn. Använd kontots detaljvy för personuppslag.")
    return value


def _int_filter(value: str) -> int | None:
    if not value:
        return None
    if not re.fullmatch(r"[0-9]{1,10}", value) or not 1 <= int(value) <= MAX_DATABASE_ID:
        raise ValueError("Välj ett giltigt konto, företag eller sidnummer.")
    return int(value)


def _date_filter(value: str) -> date | None:
    if not value:
        return None
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        try:
            return date.fromisoformat(value)
        except ValueError:
            pass
    raise ValueError("Ange datum i formatet ÅÅÅÅ-MM-DD.")


@dataclass(frozen=True)
class CertificateFilters:
    q: str = ""
    person_id: int | None = None
    person_kind: str = ""
    company_id: int | None = None
    category: str = ""
    uploaded_from: date | None = None
    uploaded_to: date | None = None
    expires_from: date | None = None
    expires_to: date | None = None
    expiry: str = ""
    sort: str = "newest"
    page: int = 1

    @classmethod
    def from_query(cls, args: Mapping[str, str]) -> CertificateFilters:
        q = clean_search(args.get("q", ""))
        person_id = _int_filter(args.get("person_id", ""))
        person_kind = args.get("person_kind", "")
        if (person_id and person_kind not in _RECIPIENTS) or (person_kind and not person_id):
            raise ValueError("Välj ett giltigt privatkonto.")
        category = args.get("category", "")
        if category and normalize_category_slugs([category]) != [category]:
            raise ValueError("Välj en kategori i listan.")
        expiry = args.get("expiry", "")
        if expiry and expiry not in _EXPIRY_STATES:
            raise ValueError("Välj en giltig status för utgångsdatum.")
        sort = args.get("sort", "") or "newest"
        if sort not in _SORTS:
            raise ValueError("Välj en sortering i listan.")
        uploaded_from = _date_filter(args.get("uploaded_from", ""))
        uploaded_to = _date_filter(args.get("uploaded_to", ""))
        expires_from = _date_filter(args.get("expires_from", ""))
        expires_to = _date_filter(args.get("expires_to", ""))
        if (uploaded_from and uploaded_to and uploaded_from > uploaded_to) or (
            expires_from and expires_to and expires_from > expires_to
        ):
            raise ValueError("Slutdatumet måste vara samma som eller senare än startdatumet.")
        return cls(
            q=q,
            person_id=person_id,
            person_kind=person_kind,
            company_id=_int_filter(args.get("company_id", "")),
            category=category,
            uploaded_from=uploaded_from,
            uploaded_to=uploaded_to,
            expires_from=expires_from,
            expires_to=expires_to,
            expiry=expiry,
            sort=sort,
            page=_int_filter(args.get("page", "")) or 1,
        )

    def url_values(self) -> dict[str, int | str]:
        values = {
            "q": self.q,
            "person_id": self.person_id,
            "person_kind": self.person_kind,
            "company_id": self.company_id,
            "category": self.category,
            "uploaded_from": self.uploaded_from,
            "uploaded_to": self.uploaded_to,
            "expires_from": self.expires_from,
            "expires_to": self.expires_to,
            "expiry": self.expiry,
            "sort": self.sort if self.sort != "newest" else "",
            "page": self.page if self.page > 1 else None,
        }
        return {
            key: value.isoformat() if isinstance(value, date) else value
            for key, value in values.items()
            if value is not None and value != ""
        }


@dataclass(frozen=True)
class CertificateRow:
    id: int
    filename: str
    editable_name: str
    original_filename: bool
    categories: list[str]
    category_labels: list[str]
    uploaded_at: datetime
    uploaded_label: str
    expires_on: date | None
    expiry_label: str
    owner_id: int | None
    owner_kind: str | None
    owner_name: str | None
    note: str = field(default="", repr=False)
    revision_fields: RevisionFields | None = field(default=None, repr=False)


@dataclass(frozen=True)
class CertificatePage:
    rows: list[CertificateRow]
    total: int
    page: int
    pages: int
    per_page: int = PAGE_SIZE


@dataclass(frozen=True)
class Recipient:
    id: int
    kind: str
    username: str
    email: str
    personnummer: str = field(repr=False)
    generation: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class CertificateCompany:
    id: int
    name: str


@dataclass(frozen=True)
class CertificateCompanyLookup:
    companies: list[CertificateCompany]
    complete: bool


_ownership = user_pdfs_table.outerjoin(
    users_table, user_pdfs_table.c.personnummer == users_table.c.personnummer
).outerjoin(
    pending_users_table, user_pdfs_table.c.personnummer == pending_users_table.c.personnummer
)
_owner_id = func.coalesce(users_table.c.id, pending_users_table.c.id)
_owner_name = func.coalesce(users_table.c.username, pending_users_table.c.username)
_owner_kind = case(
    (users_table.c.id.is_not(None), "active"),
    (pending_users_table.c.id.is_not(None), "pending"),
)
_certificate_metadata = select(
    user_pdfs_table.c.id,
    user_pdfs_table.c.filename,
    user_pdfs_table.c.original_filename,
    user_pdfs_table.c.categories,
    user_pdfs_table.c.uploaded_at,
    user_pdfs_table.c.expires_on,
    _owner_id.label("owner_id"),
    _owner_kind.label("owner_kind"),
    _owner_name.label("owner_name"),
).select_from(_ownership)
_certificate_revision = _certificate_metadata.add_columns(
    user_pdfs_table.c.personnummer,
    user_pdfs_table.c.note,
    user_pdfs_table.c.internal_import_id,
    certificate_import_version(),
)


def _app_timezone() -> tzinfo:
    name = os.getenv("APP_TIMEZONE", "Europe/Stockholm").strip() or "Europe/Stockholm"
    return _resolve_timezone(name)


def _local_midnight_utc(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=_app_timezone()).astimezone(timezone.utc)


def _expiry_label(expires_on: date | None, today: date) -> str:
    if expires_on is None:
        return "Inget registrerat utgångsdatum"
    return "Passerat datum" if expires_on < today else "Kommande datum"


def _certificate_row(row: RowMapping, today: date) -> CertificateRow:
    uploaded_at = row.uploaded_at
    if uploaded_at.tzinfo is None:
        uploaded_at = uploaded_at.replace(tzinfo=timezone.utc)
    uploaded_at = uploaded_at.astimezone(_app_timezone())
    categories = _deserialize_categories(row.categories)
    revision_fields = None
    if "personnummer" in row:
        revision_fields = (
            row.id,
            row.personnummer,
            row.filename,
            row.original_filename,
            row.categories,
            row.note,
            row.expires_on,
            row.uploaded_at,
            row.internal_import_id,
            row.import_version,
        )
    return CertificateRow(
        id=row.id,
        filename=row.filename,
        editable_name=extract_editable_pdf_name(row.filename, legacy=not row.original_filename)
        or "intyg",
        original_filename=row.original_filename,
        categories=categories,
        category_labels=[next(iter(labels_for_slugs([slug])), slug) for slug in categories],
        uploaded_at=uploaded_at,
        uploaded_label=uploaded_at.strftime("%Y-%m-%d %H:%M"),
        expires_on=row.expires_on,
        expiry_label=_expiry_label(row.expires_on, today),
        owner_id=row.owner_id,
        owner_kind=row.owner_kind,
        owner_name=row.owner_name,
        note=row.get("note") or "",
        revision_fields=revision_fields,
    )


def _email_references(stored: Sequence[str]) -> set[str]:
    references: set[str] = set()
    for email in stored:
        try:
            references.update(_email_reference_values(email))
        except ValueError:
            continue
    return references


def _company_contact_references(conn: Connection, company_id: int) -> set[str]:
    contacts = conn.scalars(
        select(company_users_table.c.email)
        .join(companies_table, company_users_table.c.company_id == companies_table.c.id)
        .where(companies_table.c.id == company_id, company_users_table.c.role == "foretagskonto")
    ).all()
    return _email_references(contacts)


def _contains(conn: Connection, column: ColumnElement[str], term: str) -> ColumnElement[bool]:
    # SQLite's default case-insensitive comparison covers ASCII only.
    if conn.dialect.name == "sqlite":
        for letter in "åäö":
            if letter in term.lower():
                column = func.replace(column, letter.upper(), letter)
    return column.icontains(term.lower(), autoescape=True)


def _filter_conditions(
    conn: Connection, filters: CertificateFilters, today: date
) -> list[ColumnElement[bool]]:
    conditions: list[ColumnElement[bool]] = []
    if filters.q:
        conditions.append(
            or_(
                _contains(conn, user_pdfs_table.c.filename, filters.q),
                _contains(conn, _owner_name, filters.q),
            )
        )
    if filters.person_id:
        table = _RECIPIENTS[filters.person_kind]
        owner_hash = (
            select(table.c.personnummer).where(table.c.id == filters.person_id).correlate(None)
        )
        conditions.append(user_pdfs_table.c.personnummer == owner_hash.scalar_subquery())
        if filters.person_kind == "pending":
            conditions.append(users_table.c.id.is_(None))
    if filters.company_id:
        references = _company_contact_references(conn, filters.company_id)
        conditions.append(
            user_pdfs_table.c.personnummer.in_(
                select(supervisor_connections_table.c.user_personnummer).where(
                    supervisor_connections_table.c.supervisor_email.in_(references)
                )
            )
            if references
            else false()
        )
    if filters.category:
        category_list = literal(",") + user_pdfs_table.c.categories + literal(",")
        conditions.append(category_list.contains(f",{filters.category},", autoescape=True))
    if filters.uploaded_from and filters.uploaded_from > date.min:
        conditions.append(
            user_pdfs_table.c.uploaded_at >= _local_midnight_utc(filters.uploaded_from)
        )
    if filters.uploaded_to and filters.uploaded_to < date.max:
        next_day = filters.uploaded_to + timedelta(days=1)
        conditions.append(user_pdfs_table.c.uploaded_at < _local_midnight_utc(next_day))
    if filters.expires_from:
        conditions.append(user_pdfs_table.c.expires_on >= filters.expires_from)
    if filters.expires_to:
        conditions.append(user_pdfs_table.c.expires_on <= filters.expires_to)
    if filters.expiry == "expired":
        conditions.append(user_pdfs_table.c.expires_on < today)
    if filters.expiry == "upcoming":
        conditions.append(user_pdfs_table.c.expires_on >= today)
    if filters.expiry == "missing":
        conditions.append(user_pdfs_table.c.expires_on.is_(None))
    return conditions


def list_certificates(conn: Connection, filters: CertificateFilters) -> CertificatePage:
    today = datetime.now(_app_timezone()).date()
    conditions = _filter_conditions(conn, filters, today)
    total = conn.scalar(select(func.count()).select_from(_ownership).where(*conditions)) or 0
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    page = min(filters.page, pages)
    sort = {
        "newest": user_pdfs_table.c.uploaded_at.desc(),
        "oldest": user_pdfs_table.c.uploaded_at.asc(),
        "name": func.lower(user_pdfs_table.c.filename).asc(),
        "expiry": user_pdfs_table.c.expires_on.asc().nulls_last(),
    }[filters.sort]
    result = conn.execute(
        _certificate_metadata.where(*conditions)
        .order_by(sort, user_pdfs_table.c.id.desc())
        .offset((page - 1) * PAGE_SIZE)
        .limit(PAGE_SIZE)
    ).mappings()
    return CertificatePage([_certificate_row(row, today) for row in result], total, page, pages)


def get_certificate(conn: Connection, certificate_id: int) -> CertificateRow | None:
    if not 1 <= certificate_id <= MAX_DATABASE_ID:
        return None
    row = (
        conn.execute(_certificate_revision.where(user_pdfs_table.c.id == certificate_id))
        .mappings()
        .one_or_none()
    )
    return _certificate_row(row, datetime.now(_app_timezone()).date()) if row else None


def get_certificate_content(conn: Connection, certificate_id: int) -> tuple[str, bytes] | None:
    if not 1 <= certificate_id <= MAX_DATABASE_ID:
        return None
    row = conn.execute(
        select(user_pdfs_table.c.filename, user_pdfs_table.c.content).where(
            user_pdfs_table.c.id == certificate_id
        )
    ).one_or_none()
    return (row.filename, row.content) if row else None


def get_selected_certificates(conn: Connection, ids: Sequence[int]) -> dict[int, CertificateRow]:
    selected = tuple(dict.fromkeys(ids))
    if len(selected) > MAX_SELECTION or any(not 1 <= item <= MAX_DATABASE_ID for item in selected):
        raise ValueError(f"Välj högst {MAX_SELECTION} giltiga intyg.")
    if not selected:
        return {}
    today = datetime.now(_app_timezone()).date()
    matches = conn.execute(
        _certificate_revision.where(user_pdfs_table.c.id.in_(selected))
    ).mappings()
    return {row.id: _certificate_row(row, today) for row in matches}


def get_certificate_history(conn: Connection, certificate_id: int) -> list[RowMapping]:
    if not 1 <= certificate_id <= MAX_DATABASE_ID:
        return []
    log = admin_audit_log_table.c
    object_id = str(certificate_id) if isinstance(log.object_id.type, String) else certificate_id
    return list(
        conn.execute(
            select(log.admin, log.action, log.details, log.result, log.created_at)
            .where(log.object_type == "intyg", log.object_id == object_id)
            .order_by(log.created_at.desc(), log.id.desc())
            .limit(30)
        ).mappings()
    )


def _legacy_company_candidates(
    conn: Connection,
    contacts: Select,
    certificate_id: int,
    company_id: int | None,
    references: set[str],
    hashed_addresses: list[str],
) -> tuple[list[Row], bool]:
    budget = _MAX_COMPANY_ADDRESS_HASHES - len(hashed_addresses)
    plaintext_contacts = contacts.where(
        company_users_table.c.email.contains("@", autoescape=True),
        company_users_table.c.email.not_in(hashed_addresses),
    )
    if not budget:
        return [], conn.execute(plaintext_contacts.limit(1)).first() is None

    owner_hash = (
        select(user_pdfs_table.c.personnummer)
        .where(user_pdfs_table.c.id == certificate_id)
        .scalar_subquery()
    )
    requests = organization_link_requests_table.c
    related_orgs = union_all(
        select(users_table.c.orgnr_normalized).where(users_table.c.personnummer == owner_hash),
        select(pending_users_table.c.orgnr_normalized).where(
            pending_users_table.c.personnummer == owner_hash
        ),
        select(requests.orgnr_normalized).where(
            requests.user_personnummer == owner_hash, requests.status == "approved"
        ),
    )
    supervisor_names = select(func.lower(func.trim(supervisors_table.c.name))).where(
        supervisors_table.c.email.in_(references)
    )
    selected_company = (
        companies_table.c.id == company_id
        if company_id is not None and 1 <= company_id <= MAX_DATABASE_ID
        else false()
    )
    related_company = companies_table.c.orgnr.in_(related_orgs)
    candidate = or_(
        selected_company,
        related_company,
        func.lower(func.trim(company_users_table.c.name)).in_(supervisor_names),
        func.lower(func.trim(companies_table.c.name)).in_(supervisor_names),
    )
    candidates = list(
        conn.execute(
            plaintext_contacts.where(candidate)
            .order_by(
                case((selected_company, 0), (related_company, 1), else_=2),
                company_users_table.c.id,
            )
            .limit(budget)
        )
    )
    remaining = budget - len(candidates)
    # Läs en extra rad för att upptäcka avgränsningen även om budgeten är slut.
    other_contacts = list(
        conn.execute(
            plaintext_contacts.where(
                company_users_table.c.email.not_in([row.email for row in candidates])
            )
            .order_by(company_users_table.c.id)
            .limit(remaining + 1)
        )
    )
    complete = len(other_contacts) <= remaining
    if complete:
        candidates.extend(other_contacts)
    return candidates, complete


def get_certificate_companies(
    conn: Connection, certificate_id: int, *, company_id: int | None = None
) -> CertificateCompanyLookup:
    if not 1 <= certificate_id <= MAX_DATABASE_ID:
        return CertificateCompanyLookup([], True)
    emails = conn.scalars(
        select(supervisor_connections_table.c.supervisor_email)
        .join(
            user_pdfs_table,
            supervisor_connections_table.c.user_personnummer == user_pdfs_table.c.personnummer,
        )
        .where(user_pdfs_table.c.id == certificate_id)
    ).all()
    references = set()
    complete = True
    for email in emails:
        try:
            references.add(normalize_email_reference(email))
        except ValueError:
            complete = False
    if not references:
        return CertificateCompanyLookup([], complete)
    contacts = (
        select(companies_table.c.id, companies_table.c.name, company_users_table.c.email)
        .join(company_users_table, company_users_table.c.company_id == companies_table.c.id)
        .where(company_users_table.c.role == "foretagskonto")
    )
    matches = conn.execute(contacts.where(company_users_table.c.email.in_(references))).all()
    companies = {row.id: CertificateCompany(row.id, row.name) for row in matches}
    matched_references = {row.email for row in matches}
    unmatched = references - matched_references
    legacy_references = {value for value in references if _is_valid_hash(value)}
    confirmed_legacy = legacy_references & matched_references
    plaintext_references = {value for value in references if not _is_valid_hash(value)}
    hashed_addresses: list[str] = []
    has_legacy_contacts = contacts.where(
        func.length(company_users_table.c.email) == 64,
        ~company_users_table.c.email.contains("@", autoescape=True),
    ).exists()
    if plaintext_references and conn.scalar(select(has_legacy_contacts)):
        address_budget = _MAX_COMPANY_ADDRESS_HASHES
        if legacy_references:
            address_budget //= 2
        hashed_addresses = sorted(
            plaintext_references, key=lambda value: (value not in unmatched, value)
        )[:address_budget]
        complete = complete and len(hashed_addresses) == len(plaintext_references)
        aliases = set()
        for address in hashed_addresses:
            address_aliases = _email_references([address]) - {address}
            aliases.update(address_aliases)
            if address in matched_references:
                confirmed_legacy.update(legacy_references & address_aliases)
        for row in conn.execute(contacts.where(company_users_table.c.email.in_(aliases))):
            companies[row.id] = CertificateCompany(row.id, row.name)

    if legacy_references:
        candidates, legacy_complete = _legacy_company_candidates(
            conn, contacts, certificate_id, company_id, legacy_references, hashed_addresses
        )
        complete = complete and legacy_complete
        for row in candidates:
            # Namn och organisation avgränsar bara sökningen. Matcha den sparade kopplingen exakt.
            verified = legacy_references.intersection(_email_references([row.email]))
            if verified:
                confirmed_legacy.update(verified)
                companies[row.id] = CertificateCompany(row.id, row.name)
        complete = complete and confirmed_legacy == legacy_references
    ordered = sorted(companies.values(), key=lambda company: (company.name.casefold(), company.id))
    return CertificateCompanyLookup(ordered, complete)


def get_company(conn: Connection, company_id: int) -> RowMapping | None:
    if not 1 <= company_id <= MAX_DATABASE_ID:
        return None
    return (
        conn.execute(
            select(companies_table.c.id, companies_table.c.name).where(
                companies_table.c.id == company_id
            )
        )
        .mappings()
        .one_or_none()
    )


def find_companies(conn: Connection, q: str, *, limit: int = 20) -> list[RowMapping]:
    q = clean_search(q)
    if not q:
        return []
    return list(
        conn.execute(
            select(companies_table.c.id, companies_table.c.name)
            .where(_contains(conn, companies_table.c.name, q))
            .order_by(companies_table.c.name, companies_table.c.id)
            .limit(min(max(1, limit), 50))
        ).mappings()
    )


def _recipient(row: RowMapping) -> Recipient:
    return Recipient(
        row.id, row.kind, row.username, mask_email(row.email), row.personnummer,
        row.get("generation"),
    )


def _recipient_query(kind: str) -> Select:
    table = _RECIPIENTS[kind]
    return select(
        table.c.id,
        literal(kind).label("kind"),
        table.c.username,
        table.c.email,
        table.c.personnummer,
    )


def get_recipient(conn: Connection, kind: str, recipient_id: int) -> Recipient | None:
    table = _RECIPIENTS.get(kind)
    if table is None or not 1 <= recipient_id <= MAX_DATABASE_ID:
        return None
    generation = table.c.password if kind == "active" else table.c.activation_generation
    row = (
        conn.execute(
            _recipient_query(kind).add_columns(generation.label("generation"))
            .where(table.c.id == recipient_id)
        )
        .mappings()
        .one_or_none()
    )
    return _recipient(row) if row else None


def get_recipient_by_personnummer(conn: Connection, personnummer: str) -> Recipient | None:
    matches = union_all(
        *(
            _recipient_query(kind).where(table.c.personnummer == personnummer)
            for kind, table in _RECIPIENTS.items()
        )
    ).subquery()
    row = conn.execute(select(matches).order_by(matches.c.kind).limit(1)).mappings().one_or_none()
    return _recipient(row) if row else None


def find_recipients(conn: Connection, q: str, *, limit: int = 20) -> list[Recipient]:
    q = q.strip()
    if not q:
        return []
    if len(q) > 120 or not q.isprintable() or _SENSITIVE_SEARCH.search(q):
        raise ValueError("Sök efter namn, e-post eller internt ID.")
    account_id = int(q) if re.fullmatch(r"[1-9][0-9]{0,8}", q) else None
    statements = []
    for kind, table in _RECIPIENTS.items():
        filters = [_contains(conn, table.c.username, q)]
        if "@" in q:
            filters.append(_contains(conn, table.c.email, q))
        if account_id is not None:
            filters.append(table.c.id == account_id)
        statements.append(_recipient_query(kind).where(or_(*filters)))
    matches = union_all(*statements).subquery()
    return [
        _recipient(row)
        for row in conn.execute(
            select(matches)
            .order_by(func.lower(matches.c.username), matches.c.kind, matches.c.id)
            .limit(min(max(1, limit), 50))
        ).mappings()
    ]


# Copyright (c) Liam Suorsa and Mika Suorsa
