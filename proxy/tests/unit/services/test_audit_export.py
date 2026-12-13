import copy
import unittest

from app.services.audit_export import project_page


class TestAuditExport(unittest.TestCase):
    def setUp(self) -> None:
        self.row = {"client_id": "c7", "event_id": 'Ж"\n東京', "outcome": "allow"}

    def test_empty(self) -> None:
        self.assertEqual(project_page([], "c7"), [])

    def test_only_public_fields_in_order(self) -> None:
        row = self.row | {"anomaly_score": 0.0, "notices": ["private"], "sha256_hash": "extra"}
        rows = [
            row,
            self.row | {"outcome": "deny"},
            self.row | {"outcome": "error", "anomaly_score": None},
            row,
        ]
        before = copy.deepcopy(rows)
        result = project_page(rows, "c7")
        self.assertEqual(rows, before)
        self.assertEqual(
            result,
            [
                {
                    "event_id": self.row["event_id"],
                    "outcome": outcome,
                    "anomaly_score": score,
                    "notice_count": n,
                }
                for outcome, score, n in [
                    ("allow", 0.0, 1),
                    ("deny", None, 0),
                    ("error", None, 0),
                    ("allow", 0.0, 1),
                ]
            ],
        )

    def test_integer_score_needs_no_float_conversion(self) -> None:
        score = 10**400
        self.assertEqual(
            project_page([self.row | {"anomaly_score": score}], "c7")[0]["anomaly_score"], score
        )

    def test_bad_owner_or_page(self) -> None:
        for owner in (None, "", " ", 0):
            with self.subTest(owner=owner), self.assertRaises(ValueError):
                project_page([], owner)
        for rows in ({}, (), None, [None], [self.row, {}]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                project_page(rows, "c7")

    def test_reject_whole_page(self) -> None:
        for name, values in {
            "client_id": ["foreign", None],
            "event_id": ["", " ", None, 42],
            "outcome": [[], "skip", None],
            "anomaly_score": [True, "0", float("nan"), float("inf"), {}],
            "notices": [None, "[]", {}],
        }.items():
            for value in values:
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    project_page([self.row, self.row | {name: value}], "c7")

    def test_missing_required_fields(self) -> None:
        for field in self.row:
            bad = self.row.copy()
            del bad[field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                project_page([bad], "c7")
