import shutil
import subprocess
import unittest

from app.services.reports import to_csv, to_pdf, to_txt

SECTIONS = [("Records", ["line", "raw"], [[1, '=HYPERLINK("x")'], [2, "<b>a & b</b>\x01"]]),
            ("Empty", ["id"], [])]


class ReportTests(unittest.TestCase):
    def test_csv_neutralizes_formulas(self):
        self.assertIn("\"'=HYPERLINK", to_csv(SECTIONS).decode("utf-8-sig"))

    def test_txt(self):
        text = to_txt(SECTIONS).decode()
        self.assertIn("2 | <b>a & b</b> ", text)
        self.assertIn("(none)", text)

    def test_pdf_keeps_markup_as_text(self):
        data = to_pdf(SECTIONS)
        self.assertTrue(data.startswith(b"%PDF"))
        if shutil.which("pdftotext"):
            out = subprocess.run(["pdftotext", "-", "-"], input=data, capture_output=True, check=True)
            self.assertIn(b"<b>a & b</b>", out.stdout)


if __name__ == "__main__":
    unittest.main()
