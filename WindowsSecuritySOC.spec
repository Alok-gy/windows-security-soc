# -*- mode: python ; coding: utf-8 -*-

# Lean PyInstaller spec for WindowsSecuritySOC.exe.
# Excludes unused heavy data-science/GUI/dev libraries commonly installed in
# global Python environments (cuts build time from ~12 min down to ~1-2 min).
EXCLUDED_MODULES = [
    "IPython",
    "ipykernel",
    "jupyter",
    "jupyter_client",
    "jupyter_core",
    "notebook",
    "nbformat",
    "nbconvert",
    "matplotlib",
    "PIL",
    "botocore",
    "boto3",
    "s3transfer",
    "sqlalchemy",
    "tkinter",
    "pytest",
    "_pytest",
    "py",
    "zmq",
    "lxml",
    "jedi",
    "parso",
    "pygments",
    "lark",
    "jsonschema",
    "jsonschema_specifications",
    "wcwidth",
    "tzdata",
    "torch",
    "cupy",
    "dask",
]

a = Analysis(
    ["launch_soc.py"],
    pathex=[],
    binaries=[],
    datas=[("frontend", "frontend"), ("seed.sqlite", ".")],
    hiddenimports=[
        "backend.nids.api",
        "backend.collector.sysmon_collector",
        "backend.evidence.forwarder",
        "backend.soar.firewall",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDED_MODULES,
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="WindowsSecuritySOC",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
