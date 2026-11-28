# SPDX-License-Identifier: AGPL-3.0-only
"""The CI refusal-coverage report finds every refusal shape the routers use."""
import importlib.util
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "report_refusal_coverage.py"
spec = importlib.util.spec_from_file_location("report_refusal_coverage", SCRIPT)
report = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = report  # dataclasses resolve their module by name
spec.loader.exec_module(report)


def write(root: Path, rel: str, source: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


def test_refusal_sites_include_fail_helper_calls_in_api_and_core(tmp_path):
    write(tmp_path, "app/main.py", "")
    write(tmp_path, "app/api/routes.py", (
        "def literal():\n"
        "    raise HTTPException(404)\n"
        "def helper():\n"
        "    core.fail('token_invalid', 403)\n"
        "async def nested():\n"
        "    async def fail(reason):\n"
        "        raise HTTPException(401)\n"
        "    await fail('challenge_not_found')\n"
        "def unrelated():\n"
        "    limiter.record_failure(key)\n"
    ))
    write(tmp_path, "app/core/rules.py", (
        "def fail(code):\n"
        "    raise HTTPException(400)\n"
        "def bounded(text):\n"
        "    fail('subject_too_large')\n"
    ))
    sites = {(site.path, site.line, site.function) for site in report.raise_sites(tmp_path)}
    assert sites == {
        ("app/api/routes.py", 2, "literal"),
        ("app/api/routes.py", 4, "helper"),
        ("app/api/routes.py", 7, "fail"),
        ("app/api/routes.py", 8, "nested"),
        # Core counts its refusal-helper calls; the helper's own raise does not
        # stand in for them, since it runs whenever any one of them does.
        ("app/core/rules.py", 4, "bounded"),
    }


def test_uncovered_reports_sites_whose_line_never_ran():
    sites = [report.RaiseSite("app/core/rules.py", 4, "bounded"), report.RaiseSite("app/api/routes.py", 2, "literal")]
    executed = {"C:/repo/server/app/api/routes.py": {2}}
    assert report.uncovered(sites, executed) == [sites[0]]
