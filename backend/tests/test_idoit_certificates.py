import unittest
from datetime import date

from backend.services.idoit_certificates import date_candidates, matching_certificates, same_date, superfluous_copies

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


class SuperfluousCopiesTests(unittest.TestCase):
    def copies(self, rows):
        return [(group["keep_entry_id"], group["copy_entry_ids"]) for group in superfluous_copies(rows)["groups"]]

    def test_oldest_entry_stays(self):
        rows = [row(12, "01.07.2026"), row(9, "2026-07-01"), row(10, "01.07.2026")]
        self.assertEqual(self.copies(rows), [(9, [10, 12])])
        self.assertEqual(superfluous_copies(rows)["groups"][0]["expire_date"], "2026-07-01")
        self.assertEqual(matching_certificates(rows, DATA)[0]["id"], "9")

    def test_only_identical_certificates_written_by_lanlens(self):
        first = row(1, "01.07.2026")
        for other in (
            row(2, "01.10.2026"),
            row(2, "01.07.2026", name="other.example.test"),
            row(2, "01.07.2026", description="Kept by hand"),
            row(2, "01.07.2026", description=MARK + "\nOwner: web team"),
            row(2, "01.07.2026", description="Subject: CN=srv.example.test\nIssuer: CN=Other CA\nDiscovered by LanLens"),
        ):
            with self.subTest(other=other):
                self.assertEqual(self.copies([first, other]), [])

    def test_entry_with_a_note_is_kept_as_oldest_entry(self):
        noted = row(1, "01.07.2026", description=MARK + "\nOwner: web team")
        self.assertEqual(self.copies([noted, row(2, "01.07.2026"), row(3, "01.07.2026")]), [(1, [2, 3])])

    def test_endpoint_and_status_may_differ(self):
        second = row(2, "01.07.2026", description="Subject: CN=srv.example.test<br />Endpoint: https://srv:8443<br />"
                                                   "Status: expiring_soon<br />Discovered by LanLens")
        self.assertEqual(self.copies([row(1, "01.07.2026"), second]), [(1, [2])])

    def test_entries_without_a_date_are_counted_but_never_copies(self):
        for value in (None, "", "0000-00-00", "01.01.1970", "30.11.-0001"):
            with self.subTest(value=value):
                self.assertEqual(superfluous_copies([row(1, value), row(2, value)]), {"groups": [], "unclear": 2})

    def test_ambiguous_notation_is_compared_as_text(self):
        self.assertEqual(self.copies([row(1, "07/01/2026"), row(2, "01/07/2026")]), [])
        self.assertEqual(self.copies([row(1, "07/01/2026"), row(2, "07/01/2026")]), [(1, [2])])


if __name__ == "__main__":
    unittest.main()
