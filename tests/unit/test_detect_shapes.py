from pathlib import Path

from devsecops_toolkit.detect import detect_components

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def test_simple_python_app():
    components = detect_components(FIXTURES / "python_app")
    assert any(c.technology == "python" for c in components)


def test_unknown_folder_has_no_stack_components(tmp_path: Path):
    (tmp_path / "notes.txt").write_text("hello", encoding="utf-8")
    components = detect_components(tmp_path)
    assert components == []


def test_library_style_csproj_only(tmp_path: Path):
    (tmp_path / "Lib.csproj").write_text(
        "\n".join(
            [
                '<Project Sdk="Microsoft.NET.Sdk">',
                "<PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>",
                "</Project>",
            ]
        ),
        encoding="utf-8",
    )
    components = detect_components(tmp_path)
    assert any(c.technology == "dotnet" for c in components)
