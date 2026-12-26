import pytest
import io
import contextlib
from socdesk.cli import main


def test_jarvis_explain_prints(capsys):
    # Testing main() with specific arguments
    with contextlib.redirect_stdout(io.StringIO()) as out:
        try:
            main(["jarvis", "explain", "From:", "test@bad.com", "Subject:", "Urgent"])
        except SystemExit as e:
            assert e.code == 0

    output = out.getvalue()
    assert output.strip(), "CLI printed nothing — expected non-empty output"
    assert "Jarvis received command" in output
    assert "Plan:" in output
    assert "Step:" in output
    assert "Findings" in output
    assert "Phishing Analysis" in output
    assert "Explanation" in output
