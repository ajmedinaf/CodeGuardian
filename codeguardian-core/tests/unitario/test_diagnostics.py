from codeguardian.diagnostics import REQUIRED_SETTINGS, print_diagnostics


def test_doctor_reports_missing_settings_without_printing_secrets(monkeypatch, capsys):
    for _, name in REQUIRED_SETTINGS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("codeguardian.diagnostics.shutil.which", lambda _: None)

    assert print_diagnostics() is False
    output = capsys.readouterr().out
    assert "MISSING" in output
    assert "OPENAI_API_KEY" in output


def test_doctor_reports_ready_environment_without_leaking_credentials(monkeypatch, capsys):
    for _, name in REQUIRED_SETTINGS:
        monkeypatch.setenv(name, f"secret-value-{name}")
    monkeypatch.setattr("codeguardian.diagnostics.shutil.which", lambda _: "docker")

    assert print_diagnostics() is True
    output = capsys.readouterr().out
    assert "MISSING" not in output
    assert "secret-value" not in output
