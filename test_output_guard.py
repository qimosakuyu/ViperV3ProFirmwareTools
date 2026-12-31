"""Pure-stdlib regression for Viper V3 Pro output preservation."""
from pathlib import Path
import tempfile

from output_guard import ensure_new_output


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        output = Path(td) / "existing.exe"
        sentinel = b"preserve-existing-output"
        output.write_bytes(sentinel)
        try:
            ensure_new_output(output)
        except FileExistsError:
            pass
        else:
            raise AssertionError("output guard must refuse an existing path")
        assert output.read_bytes() == sentinel
        ensure_new_output(Path(td) / "new.exe")

    for name in ("build_v11600.py", "build_v3p_rollback_r3.py"):
        source = Path(__file__).with_name(name).read_text(encoding="utf-8")
        assert "if not force:\n        ensure_new_output(output_path)" in source
        assert "os.link(tmp_path, output_path)" in source
        assert "if force:\n            os.replace(tmp_path, output_path)" in source
    print("PASS Viper V3 Pro no-overwrite default and explicit --force paths")


if __name__ == "__main__":
    main()
