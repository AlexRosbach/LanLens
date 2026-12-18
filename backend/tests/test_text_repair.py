import unittest

from backend.services.text_repair import repair_text, repair_value


def as_old_agent(text):
    """CP850 bytes read as Windows-1252, as .NET does it."""
    return "".join(bytes([byte]).decode("cp1252") if byte not in (0x81, 0x8D, 0x8F, 0x90, 0x9D) else chr(byte)
                   for byte in text.encode("cp850"))


class TextRepairTests(unittest.TestCase):
    def test_typical_update_titles_are_restored(self):
        for title in ("Kumulatives Update für Windows Server 2022 (KB5031364)",
                      "2026-12 Qualitätsupdate für x64-basierte Systeme",
                      "Update zur Entfernung bösartiger Software für Windows",
                      "Größe und Übersicht für Öffentliche Geräte, Änderungen außerhalb",
                      "Windows-Überwachungsdienst läuft", "Outil de sécurité"):
            with self.subTest(title=title):
                self.assertNotEqual(as_old_agent(title), title)
                self.assertEqual(repair_text(as_old_agent(title)), title)

    def test_correct_text_is_never_changed(self):
        for text in ("Kumulatives Update für Windows", "Das „Quality“-Update", "a ”quoted” word", "Intel™ Core™ i7",
                     "Škoda Plzeň, Žďár", "Málaga, está, más", "libfoo 1.0 → 1.1", "plain ascii", "", "Größe: 5 µm",
                     "He said “yes”, then left", "Adobe® Reader – Deutsch"):
            with self.subTest(text=text):
                self.assertEqual(repair_text(text), text)

    def test_repair_is_idempotent_and_keeps_structure(self):
        value = {"entries": [{"title": as_old_agent("Update für Geräte"), "count": 3, "ok": None}]}
        repaired = repair_value(value)
        self.assertEqual(repaired, {"entries": [{"title": "Update für Geräte", "count": 3, "ok": None}]})
        self.assertEqual(repair_value(repaired), repaired)


if __name__ == "__main__":
    unittest.main()
