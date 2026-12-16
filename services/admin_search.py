from sqlalchemy import func
from sqlalchemy.sql import ColumnElement


def contains_text(column: ColumnElement[str], term: str) -> ColumnElement[bool]:
    # SQLite gör bara om ASCII till gemener. Vik svenska versaler även
    # när databasen använder en sorteringsordning utan svenskt språkstöd.
    term = term.lower()
    for letter in "åäö":
        if letter in term:
            column = func.replace(column, letter.upper(), letter)
    return column.icontains(term, autoescape=True)


# Copyright (c) Liam Suorsa and Mika Suorsa
