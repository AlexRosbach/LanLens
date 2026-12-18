import unittest
from datetime import date

from backend.services.idoit_certificates import date_candidates, matching_certificates, same_date

DATA = {"common_name": "srv.example.test", "expire_date": "2026-07-01"}
MARK = "Subject: CN=srv.example.test\nDiscovered by LanLens"


def row(entry_id, expire, name="srv.example.test", description=MARK):
    return {"id": str(entry_id), "common_name": name, "expire_date": expire, "description": description}


class CertificateMatchingTests(unittest.TestCase):
    def ids(self, rows, data=DATA):
        return [item["id"] for item in matching_certificates(rows, data)]

    def test_date_notations_returned_by_idoit(self):
        for value in ("2026-07-01", "2026-07-01 00:00:00", "2026-07-01T12:00:00Z", "01.07.2026", "1.7.2026",
                      "01.07.2026 - 00:00", "07/01/2026", "01/07/2026", "1782864000",
                      {"title": "01.07.2026", "prop_type": "date"}, {"value": "2026-07-01", "title": "01.07.2026"}):
            with self.subTest(value=value):
                self.assertIn(date(2026, 7, 1), date_candidates(value))
                self.assertEqual(self.ids([row(5, value)]), ["5"])

    def test_unset_or_unreadable_dates(self):
        for value in (None, "", {}, "0000-00-00", "1970-01-01", "31.02.2026", "1. Juli 2026"):
            with self.subTest(value=value):
                self.assertEqual(date_candidates(value), set())
                self.assertFalse(same_date(value, "2026-07-01"))
                self.assertEqual(self.ids([row(5, value)]), ["5"])
                self.assertEqual(self.ids([row(5, value, description="Kept by hand")]), [])

    def test_renewal_and_other_names_stay_separate(self):
        self.assertEqual(self.ids([row(5, "01.10.2026")]), [])
        self.assertEqual(self.ids([row(5, "01.07.2026", name="other.example.test")]), [])
        self.assertEqual(self.ids([row(5, None), row(6, "01.07.2026")]), ["6"])

    def test_markup_around_name_and_description(self):
        self.assertEqual(self.ids([row(5, None, "<p>srv.example.test</p>", "<p>Discovered by&nbsp;LanLens</p>")]), ["5"])

    def test_copies_from_earlier_syncs_use_the_oldest_row(self):
        self.assertEqual(self.ids([row(12, "01.07.2026"), row(9, "01.07.2026"), row(10, "01.07.2026")]), ["9"])
        mixed = [row(12, "01.07.2026"), row(9, "01.07.2026", description="Kept by hand")]
        self.assertEqual(self.ids(mixed), ["12", "9"])


if __name__ == "__main__":
    unittest.main()
