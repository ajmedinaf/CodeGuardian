from codeguardian.text import read_file_lines


def test_read_file_lines_cannot_mix_two_checkouts_or_revisions(monkeypatch, tmp_path):
    first_checkout = tmp_path / "first"
    second_checkout = tmp_path / "second"
    first_checkout.mkdir()
    second_checkout.mkdir()
    (first_checkout / "service.py").write_text("value = 1\n", encoding="utf-8")
    source = second_checkout / "service.py"
    source.write_text("value = 2\n", encoding="utf-8")

    monkeypatch.chdir(first_checkout)
    assert read_file_lines("service.py") == ["value = 1\n"]
    monkeypatch.chdir(second_checkout)
    assert read_file_lines("service.py") == ["value = 2\n"]

    source.write_text("value = 2000\n", encoding="utf-8")
    assert read_file_lines("service.py") == ["value = 2000\n"]
