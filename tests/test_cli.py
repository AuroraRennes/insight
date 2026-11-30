import pytest

from insight.cli import main


@pytest.mark.parametrize(("name", "code"), [("good", 0), ("bad", 1), ("old", 1), ("words", 0)])
def test_command_exit_code(name, code, capsys, annotation_elfs):
    assert main(["check", str(annotation_elfs / f"{name}.elf")]) == code
    assert f"{name}.elf: " in capsys.readouterr().out


def test_command_limits_the_printed_issues(capsys, annotation_elfs):
    main(["check", "--max-issues", "2", str(annotation_elfs / "bad.elf")])
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 4
    assert out[2] == "... 3 more"
    assert out[3].endswith("5 blocks, 8 instructions in 8 groups, 2 sends, 5 issues")


def test_command_counts_the_sends_whose_page_is_not_followed(capsys, annotation_elfs):
    main(["check", str(annotation_elfs / "good.elf")])
    assert "sends whose page is not followed in the block: 1 from entry" in capsys.readouterr().out
