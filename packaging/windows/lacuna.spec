from pathlib import Path

project_root = Path(SPECPATH).resolve().parents[1]
source_root = project_root / "src"

datas = [
    (str(source_root / "lacuna" / "catalog" / "expectations.yaml"), "lacuna/catalog"),
    (
        str(source_root / "lacuna" / "report" / "templates" / "report.html.j2"),
        "lacuna/report/templates",
    ),
    (
        str(project_root / "collector" / "LacunaCollect.ps1"),
        "lacuna/collector",
    ),
]

a = Analysis(
    [str(project_root / "Lacuna" / "__main__.py")],
    pathex=[str(project_root), str(source_root)],
    binaries=[],
    datas=datas,
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="Lacuna",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    version=str(Path(SPECPATH).resolve() / "version_info.txt"),
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="Lacuna",
)
