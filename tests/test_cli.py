from collections import Counter

import pytest

from insight.cli import main, words_line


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


def test_compare(capsys, annotation_elfs):
    # The fixtures differ in one block's store-exclusive (test_annotations_compare).
    assert main(["compare", str(annotation_elfs / "good.elf"), str(annotation_elfs / "words.elf")]) == 1
    assert "3 blocks, 13 spans compared (0 composed" in capsys.readouterr().out


def test_words_line():
    line = words_line(Counter(register=3, load=1), Counter(LO12=1), 4)
    assert (
        line == "5 words run (1.25 per instruction): 3 register, 1 load; 1 of them extension words (1 LO12)"
    )
