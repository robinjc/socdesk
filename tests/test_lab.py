import pytest
from socdesk.lab import run_lab_checks
def test_lab_rejects_external():
    with pytest.raises(ValueError):
        run_lab_checks("http://8.8.8.8", ["reachability"])
