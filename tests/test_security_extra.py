"""Additional security-scanner tests — accuracy, filtering and inventory path."""
import pathlib
import tempfile

import pytest

from sabine_codescope import security
from sabine_codescope.context import ScanCancelledError, ScanContext, ScanTimeoutError
from sabine_codescope.inventory import SourceFile


def _project(files: dict) -> pathlib.Path:
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_sec_"))
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
    return root


def _sf(root: pathlib.Path, name: str, content: str = "", size: int | None = None):
    p = root / name
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return SourceFile(
        path=p,
        relative=name,
        ext=p.suffix.lower(),
        language="test",
        size_bytes=size if size is not None else p.stat().st_size,
    )


def test_every_secret_rule_detected():
    code = "\n".join([
        'a = "AKIA' + 'ABCDEFGHIJKLMNOP"',
        'aws_secret = "abcd1234efgh5678ijkl9012"',
        'key = "-----BEGIN RSA ' + 'PRIVATE KEY-----"',
        'g = "AIza' + 'A' * 35 + '"',
        'gh = "ghp_' + 'A' * 36 + '"',
        'sl = "xoxb-1234567890abcd"',
        'st = "sk_live_' + 'A' * 24 + '"',
        'np = "npm_' + 'A' * 36 + '"',
        'pp = "pypi-' + 'A' * 50 + '"',
        'jw = "eyJ' + 'A' * 10 + '.' + 'B' * 10 + '.' + 'C' * 10 + '"',
        'api_key = "s3cr3tValue99"',
        'db = "postgresql://user:pass1234@db.local/app"',
    ])
    root = _project({"config.py": code})
    r = security.scan(str(root))
    rules = {s["rule_id"] for s in r["secrets"]}
    assert rules == {
        "aws_key", "aws_secret", "private_key", "google_api", "github_token",
        "slack_token", "stripe_key", "npm_token", "pypi_token", "jwt_token",
        "generic_secret", "connection_string",
    }
    assert r["risk"] == "CRITICAL"
    # No raw secret value may leak into any finding.
    blob = str(r)
    assert "ABCDEFGHIJKLMNOP" not in blob
    assert "s3cr3tValue99" not in blob
    assert all(s["value_hash"].startswith("sha256:") for s in r["secrets"])
    assert all(s["redacted_hint"].startswith("[REDACTED:") for s in r["secrets"])
    assert all(s["requires_verification"] is True for s in r["secrets"])


def test_placeholder_and_env_ref_filtering():
    code = "\n".join([
        'api_key = "your_api_key_here"',
        'api_key = "aaaaaaaa"',
        'api_key = "${API_KEY_VALUE}"',
        'api_key = "TODO_placeholder"',
        'password = "hunter2"',
    ])
    root = _project({"cfg.py": code})
    r = security.scan(str(root))
    # generic_secret skips placeholders, low entropy and env references.
    assert not any(s["rule_id"] == "generic_secret" for s in r["secrets"])
    assert r["placeholders_skipped"] >= 3
    # password assignments belong to the dedicated unsafe rule, not generic_secret.
    assert any(u["rule_id"] == "hardcoded_password" for u in r["unsafe_patterns"])


def test_all_unsafe_patterns_and_comment_filtering():
    code = "\n".join([
        "eval(x)",
        "exec(y)",
        'cursor.execute(f"SELECT {user}")',
        "password = 'secret123'",
        "debug = true",
        'allow_origins = ["*"]',
        "verify = False",
        "os.system('ls ' + arg)",
        "subprocess.run(cmd, shell=True)",
        "pickle.loads(data)",
        "yaml.load(text)",
    ])
    root = _project({"app.py": code})
    r = security.scan(str(root))
    rules = {u["rule_id"] for u in r["unsafe_patterns"]}
    assert {
        "eval_usage", "exec_usage", "sql_injection", "hardcoded_password",
        "debug_enabled", "allow_all_origins", "insecure_ssl", "shell_injection",
        "shell_true", "pickle_load", "yaml_unsafe_load",
    } <= rules
    assert r["risk"] == "HIGH"  # more than 5 unsafe findings

    commented = _project({"c.py": "\n".join([
        "# eval(x)",
        "// eval(x)",
        "/* eval(x)",
        "* eval(x)",
        "-- eval(x)",
    ])})
    rc = security.scan(str(commented))
    assert rc["total"] == 0
    assert rc["risk"] == "LOW"


def test_dedup_same_line_and_distinct_lines():
    root = _project({"a.py": "eval(x); eval(x)\neval(y)\n"})
    r = security.scan(str(root))
    assert r["total"] == 2
    assert len(r["unsafe_patterns"]) == 2
    assert all("context" in u and len(u["context"]) <= 100 for u in r["unsafe_patterns"])
    assert all(u["severity"] in ("high", "medium") for u in r["unsafe_patterns"])
    assert all("fingerprint" in u for u in r["unsafe_patterns"])


def test_redaction_helper_masks_credentials():
    text = "password = 'hunter2' and api_key = \"abcdef123456\" and token: 'xyz'"
    red = security._redact_secrets_from_text(text)
    assert "hunter2" not in red
    assert "abcdef123456" not in red
    assert "[REDACTED:" in red
    # Existing patterns initialized path is idempotent.
    security._init_redact_patterns()
    assert security._init_redact_patterns() is None


def test_redaction_covers_unsafe_context():
    root = _project({"a.py": "password = 'hunter2'; eval(x)\n"})
    r = security.scan(str(root))
    blob = str(r)
    assert "hunter2" not in blob


def test_helper_functions():
    assert security._allowed_hidden(".env") is True
    assert security._allowed_hidden(".env.local") is True
    assert security._allowed_hidden(".git") is False
    assert security._inside_comment("# eval(x)", 2) is True
    assert security._inside_comment("    // eval(x)", 7) is True
    assert security._inside_comment("eval(x)", 0) is False
    assert security._line_of([5, 10], 7) == 2
    assert security._build_line_index("a\nb\n") == [1, 3]


def test_walk_mode_scans_dotenv_skips_hidden_and_binary():
    root = _project({
        ".env": 'API_KEY = "AKIA' + 'ABCDEFGHIJKLMNOP"\n',
        ".hidden.txt": 'x = "AKIA' + 'ABCDEFGHIJKLMNOP"\n',
        "node_modules/pkg.js": "eval(x)\n",
        "img.png": "eval(x)",
        "ok.py": "print('hi')\n",
    })
    r = security.scan(str(root))
    files = {s["file"] for s in r["secrets"]}
    assert len(files) == 1
    assert files.pop().endswith(".env")
    assert r["files_processed"] == 2  # .env + ok.py
    assert r["bytes_processed"] > 0


def test_files_mode_filters_and_warnings():
    root = _project({"a.py": "eval(x)\n", ".env": 'k="AKIA' + 'ABCDEFGHIJKLMNOP"\n'})
    files = [
        _sf(root, "a.py"),
        _sf(root, ".env"),
        _sf(root, ".hidden.py", "eval(x)"),
        _sf(root, "node_modules/x.py", "eval(x)"),
        SourceFile(path=root / "bundle.min.js", relative="bundle.min.js",
                   ext=".min.js", language="js", size_bytes=10),
        _sf(root, "big.py", "eval(x)", size=2_000_000),
        SourceFile(path=root / "missing.py", relative="missing.py",
                   ext=".py", language="python", size_bytes=5),
    ]
    r = security.scan(str(root), files=files)
    assert r["files_processed"] == 2
    assert len(r["secrets"]) == 1
    assert any(u["file"] == "a.py" for u in r["unsafe_patterns"])
    assert len(r["warnings"]) == 1
    assert "Cannot read file" in r["warnings"][0]["error"]
    assert r["warnings"][0]["module"] == "security"


def test_scan_context_cancel_and_timeout():
    root = _project({"a.py": "print(1)\n"})
    files = [_sf(root, "a.py")]
    ctx = ScanContext(request_id="sec", deadline=None)
    ctx.cancel()
    with pytest.raises(ScanCancelledError):
        security.scan(str(root), files=files, context=ctx)

    expired = ScanContext(request_id="sec-t", deadline=0.0)
    with pytest.raises(ScanTimeoutError):
        security.scan(str(root), files=files, context=expired)


def test_generic_secret_low_entropy_three_chars():
    # Values of length < 8 never match generic_secret; connection strings
    # need credentials so plain DSNs are not flagged.
    root = _project({"a.py": 'api_key = "abababab"\ndb = "sqlite:///local.db"\n'})
    r = security.scan(str(root))
    assert not any(s["rule_id"] == "connection_string" for s in r["secrets"])
    assert not any(s["rule_id"] == "generic_secret" for s in r["secrets"])
    assert r["placeholders_skipped"] >= 1
    assert r["risk"] == "LOW"
