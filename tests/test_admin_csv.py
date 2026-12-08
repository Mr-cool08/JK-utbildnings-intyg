import csv
import io

from functions.admin_csv import csv_line


def test_admin_export_encodes_delimiters_and_neutralizes_formulas():
    fields = [
        "Namn; med semikolon", 'Med "citat"', "text\r\nmed ny rad", "",
        "\u200b＝1+1", "   @SUM(A1)", "\ttext", -3, 0,
    ]
    source = io.StringIO(csv_line(fields), newline="")
    rows = list(csv.reader(source, delimiter=";"))
    assert rows == [[
        *fields[:4], "'\u200b＝1+1", "'   @SUM(A1)", "'\ttext", "-3", "0",
    ]]


# Copyright (c) Liam Suorsa and Mika Suorsa
