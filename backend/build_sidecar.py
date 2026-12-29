"""Build the Tauri desktop standalone backend sidecar using PyInstaller (--onedir).

Compiles backend/schemas/ahs.ksy and ahsbb.ksy with `ksc` (unless --generated-dir is passed)
and bundles `desktop_entry.py` directly into `<outdir>/ahs-backend(.exe)` (with `_internal/`
beside it).
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HIDDEN_IMPORTS = [
    # Compiled Kaitai parsers
    "ahs_kaitai",
    "ahs_kaitai.ahs",
    "ahs_kaitai.ahsbb",
    # pysnmp v3arch, ASN.1, and crypto backends
    "pysnmp",
    "pysnmp.hlapi.v3arch.asyncio",
    "pysnmp.smi",
    "pysnmp.proto",
    "pysnmp.proto.rfc1905",
    "pysnmp.proto.secmod",
    "pysnmp.proto.secmod.rfc3414",
    "pysnmp.proto.secmod.rfc3826",
    "pysnmp.proto.secmod.rfc7860",
    "pysnmp.carrier.asyncio.dgram.udp",
    "pysnmp.carrier.asyncio.dgram.udp6",
    "pyasn1",
    "pyasn1.type",
    "pyasn1.codec.ber",
    # FastAPI / Uvicorn / Pydantic runtime
    "uvicorn",
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "fastapi",
    "pydantic",
    "pydantic_settings",
    "multipart",
]


def _compile_kaitai_schemas(schemas_dir: Path, generated_dir: Path) -> None:
    """Compile ahs.ksy and ahsbb.ksy into generated_dir/ahs_kaitai using ksc."""
    ksc = shutil.which("ksc") or shutil.which("kaitai-struct-compiler")
    if not ksc:
        raise RuntimeError(
            "Kaitai Struct compiler ('ksc') not found in PATH. "
            "Install ksc or pass --generated-dir pointing to pre-generated ahs_kaitai/."
        )
    pkg_dir = generated_dir / "ahs_kaitai"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "__init__.py").touch()

    cmd = [
        ksc,
        "-t",
        "python",
        "--python-package",
        "ahs_kaitai",
        "--outdir",
        str(pkg_dir),
        str(schemas_dir / "ahs.ksy"),
        str(schemas_dir / "ahsbb.ksy"),
    ]
    print(f"Running: {' '.join(cmd)}")
    subprocess.run(cmd, check=True)


def _sync_bundle_to_outdir(bundle_dir: Path, outdir: Path) -> None:
    """Copy contents of PyInstaller onedir bundle directly into outdir, preserving .gitkeep."""
    outdir.mkdir(parents=True, exist_ok=True)
    resolved = outdir.resolve()
    repo_root = Path(__file__).resolve().parent.parent
    if (
        len(resolved.parts) < 3
        or resolved == repo_root
        or resolved == Path.home().resolve()
        or (resolved / ".git").exists()
    ):
        raise ValueError(f"Refusing to clear unsafe sidecar output directory: {resolved}")

    for existing in list(resolved.iterdir()):
        if existing.name == ".gitkeep":
            continue
        if existing.is_dir() and not existing.is_symlink():
            shutil.rmtree(existing)
        else:
            existing.unlink()

    for item in bundle_dir.iterdir():
        dest = outdir / item.name
        if item.is_dir() and not item.is_symlink():
            shutil.copytree(item, dest, symlinks=True)
        else:
            shutil.copy2(item, dest, follow_symlinks=False)


def _run_pyinstaller(
    *,
    backend_dir: Path,
    generated_dir: Path,
    outdir: Path,
    name: str,
) -> None:
    entry = backend_dir / "desktop_entry.py"
    if not entry.is_file():
        raise FileNotFoundError(f"Missing entrypoint: {entry}")

    with tempfile.TemporaryDirectory(prefix="ahs_pyinstaller_dist_") as tmp_dist:
        cmd = [
            sys.executable,
            "-m",
            "PyInstaller",
            "--onedir",
            "--noconfirm",
            "--clean",
            "--name",
            name,
            "--distpath",
            tmp_dist,
            "--paths",
            str(backend_dir),
            "--paths",
            str(generated_dir),
            "--collect-submodules",
            "pysnmp",
        ]
        for mod in HIDDEN_IMPORTS:
            cmd.extend(["--hidden-import", mod])
        cmd.append(str(entry))

        print(f"Running: {' '.join(cmd)}")
        subprocess.run(cmd, check=True, cwd=str(backend_dir))

        bundle_dir = Path(tmp_dist) / name
        if not bundle_dir.is_dir():
            raise FileNotFoundError(f"Expected PyInstaller bundle directory at {bundle_dir}")
        _sync_bundle_to_outdir(bundle_dir, outdir)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build AHS Inspector Python sidecar with PyInstaller.")
    parser.add_argument(
        "--generated-dir",
        type=Path,
        default=None,
        help="Directory containing pre-generated ahs_kaitai/ package. If omitted, runs ksc.",
    )
    parser.add_argument(
        "--outdir",
        "--out",
        dest="outdir",
        type=Path,
        default=Path("dist"),
        help="PyInstaller --distpath output directory (default: dist).",
    )
    parser.add_argument(
        "--name",
        default="ahs-backend",
        help="Output bundle/executable name (default: ahs-backend).",
    )
    args = parser.parse_args()

    backend_dir = Path(__file__).resolve().parent
    outdir = args.outdir.resolve()

    if args.generated_dir is not None:
        generated_dir = args.generated_dir.resolve()
        if not (generated_dir / "ahs_kaitai").is_dir():
            raise FileNotFoundError(f"Expected ahs_kaitai/ inside {generated_dir}")
        _run_pyinstaller(
            backend_dir=backend_dir,
            generated_dir=generated_dir,
            outdir=outdir,
            name=args.name,
        )
    else:
        with tempfile.TemporaryDirectory(prefix="ahs_kaitai_gen_") as tmp:
            generated_dir = Path(tmp)
            _compile_kaitai_schemas(backend_dir / "schemas", generated_dir)
            _run_pyinstaller(
                backend_dir=backend_dir,
                generated_dir=generated_dir,
                outdir=outdir,
                name=args.name,
            )

    exe_suffix = ".exe" if sys.platform == "win32" else ""
    built_exe = outdir / f"{args.name}{exe_suffix}"
    print(f"Sidecar built: {built_exe}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
