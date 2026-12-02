#!/usr/bin/env python3
"""Sync and optimize HPE/HP front & rear elevation images from netbox-community/devicetype-library.

Generates:
  - frontend/public/server-images/<slug>.front.<webp|svg>
  - frontend/public/server-images/<slug>.rear.<webp|svg>
  - frontend/src/data/serverImageCatalog.json

Usage:
  uv run --with pyyaml --with pillow python3 scripts/sync_netbox_images.py
  # Or reuse an existing sparse checkout:
  uv run --with pyyaml --with pillow python3 scripts/sync_netbox_images.py --source /tmp/netbox-dtl
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from PIL import Image

REPO_URL = "https://github.com/netbox-community/devicetype-library.git"
VENDORS = ("HPE", "HP")
RASTER_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif"}
VECTOR_EXTS = {".svg"}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sync HPE/HP front & rear rack elevation images from NetBox devicetype-library."
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=None,
        help="Optional path to an existing devicetype-library checkout.",
    )
    parser.add_argument(
        "--max-width",
        type=int,
        default=800,
        help="Maximum width in pixels for raster WebP conversions (default: 800).",
    )
    parser.add_argument(
        "--quality",
        type=int,
        default=85,
        help="WebP encoding quality 1-100 (default: 85).",
    )
    return parser.parse_args()


def clone_sparse(target_dir: Path) -> None:
    subprocess.run(
        [
            "git",
            "clone",
            "--depth=1",
            "--filter=blob:none",
            "--sparse",
            REPO_URL,
            str(target_dir),
        ],
        check=True,
    )
    sparse_paths = [
        f"{prefix}/{vendor}"
        for vendor in VENDORS
        for prefix in ("device-types", "elevation-images")
    ]
    subprocess.run(
        ["git", "-C", str(target_dir), "sparse-checkout", "set", *sparse_paths],
        check=True,
    )


def get_commit_sha(repo_dir: Path) -> str | None:
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        )
        return res.stdout.strip()
    except subprocess.SubprocessError:
        return None


def find_elevation_images(repo_dir: Path, side: str) -> dict[str, Path]:
    """Index all *.<side>.<ext> files under elevation-images/{HPE,HP} by lowercase slug."""
    suffix_marker = f".{side}"
    image_map: dict[str, Path] = {}
    for vendor in VENDORS:
        img_dir = repo_dir / "elevation-images" / vendor
        if not img_dir.is_dir():
            continue
        for path in sorted(img_dir.iterdir()):
            if not path.is_file():
                continue
            ext = path.suffix.lower()
            if ext not in RASTER_EXTS and ext not in VECTOR_EXTS:
                continue
            stem = path.stem  # expected "<slug>.front" or "<slug>.rear"
            if not stem.lower().endswith(suffix_marker):
                continue
            slug = stem[: -len(suffix_marker)].lower()
            existing = image_map.get(slug)
            if existing is None or (ext == ".svg" and existing.suffix.lower() != ".svg"):
                image_map[slug] = path
    return image_map


def convert_image(
    src: Path, dst_dir: Path, slug: str, side: str, max_width: int, quality: int
) -> Path:
    """Convert raster image to resized WebP or copy SVG as-is."""
    ext = src.suffix.lower()
    if ext in VECTOR_EXTS:
        out_path = dst_dir / f"{slug}.{side}.svg"
        shutil.copy2(src, out_path)
        return out_path

    out_path = dst_dir / f"{slug}.{side}.webp"
    with Image.open(src) as img:
        has_alpha = img.mode in ("RGBA", "LA") or (
            img.mode == "P" and "transparency" in img.info
        )
        if has_alpha:
            converted = img.convert("RGBA")
        elif img.mode != "RGB":
            converted = img.convert("RGB")
        else:
            converted = img

        if converted.width > max_width:
            ratio = max_width / float(converted.width)
            new_height = max(1, round(converted.height * ratio))
            converted = converted.resize((max_width, new_height), Image.Resampling.LANCZOS)

        converted.save(out_path, format="WEBP", quality=quality, method=6)
    return out_path


def load_device_types(repo_dir: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for vendor in VENDORS:
        dt_dir = repo_dir / "device-types" / vendor
        if not dt_dir.is_dir():
            continue
        for yaml_path in sorted(dt_dir.iterdir()):
            if yaml_path.suffix.lower() not in (".yaml", ".yml"):
                continue
            data = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            slug = str(data.get("slug") or "").strip().lower()
            model = str(data.get("model") or "").strip()
            if not slug or not model:
                continue
            records.append(
                {
                    "slug": slug,
                    "model": model,
                    "manufacturer": str(data.get("manufacturer") or vendor).strip(),
                    "part_number": str(data["part_number"]).strip()
                    if data.get("part_number") is not None
                    else None,
                    "u_height": data.get("u_height"),
                }
            )
    return records


def sync(repo_dir: Path, project_root: Path, max_width: int, quality: int) -> None:
    out_images_dir = project_root / "frontend" / "public" / "server-images"
    out_catalog_path = project_root / "frontend" / "src" / "data" / "serverImageCatalog.json"

    if out_images_dir.exists():
        shutil.rmtree(out_images_dir)
    out_images_dir.mkdir(parents=True, exist_ok=True)
    out_catalog_path.parent.mkdir(parents=True, exist_ok=True)

    front_images = find_elevation_images(repo_dir, "front")
    rear_images = find_elevation_images(repo_dir, "rear")
    device_types = load_device_types(repo_dir)

    items: list[dict[str, Any]] = []
    seen_slugs: set[str] = set()
    total_bytes = 0
    front_exported = 0
    rear_exported = 0

    for dt in device_types:
        slug = dt["slug"]
        src_front = front_images.get(slug)
        src_rear = rear_images.get(slug)
        if (src_front is None and src_rear is None) or slug in seen_slugs:
            continue
        seen_slugs.add(slug)

        front_url: str | None = None
        rear_url: str | None = None

        if src_front is not None:
            out_front = convert_image(
                src_front, out_images_dir, slug, "front", max_width=max_width, quality=quality
            )
            total_bytes += out_front.stat().st_size
            front_url = f"/server-images/{out_front.name}"
            front_exported += 1

        if src_rear is not None:
            out_rear = convert_image(
                src_rear, out_images_dir, slug, "rear", max_width=max_width, quality=quality
            )
            total_bytes += out_rear.stat().st_size
            rear_url = f"/server-images/{out_rear.name}"
            rear_exported += 1

        u_height = dt["u_height"]
        u_height_val: int | float | None = u_height if isinstance(u_height, (int, float)) else None

        items.append(
            {
                "slug": slug,
                "model": dt["model"],
                "manufacturer": dt["manufacturer"],
                "part_number": dt["part_number"],
                "u_height": u_height_val,
                "front_image": front_url,
                "rear_image": rear_url,
            }
        )

    items.sort(key=lambda item: item["slug"])

    catalog = {
        "source_repo": "netbox-community/devicetype-library",
        "source_commit": get_commit_sha(repo_dir),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "items": items,
    }
    out_catalog_path.write_text(
        json.dumps(catalog, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(f"YAML device definitions scanned : {len(device_types)}")
    print(f"Front elevation images exported : {front_exported}")
    print(f"Rear elevation images exported  : {rear_exported}")
    print(f"Catalog device entries          : {len(items)}")
    print(f"Total static image bundle size  : {total_bytes / (1024 * 1024):.2f} MB")
    print(f"Catalog written to              : {out_catalog_path}")


def main() -> None:
    args = parse_args()
    project_root = Path(__file__).resolve().parent.parent

    if args.source is not None:
        sync(args.source.resolve(), project_root, max_width=args.max_width, quality=args.quality)
        return

    with tempfile.TemporaryDirectory(prefix="netbox-dtl-") as tmp_dir:
        clone_dir = Path(tmp_dir) / "devicetype-library"
        clone_sparse(clone_dir)
        sync(clone_dir, project_root, max_width=args.max_width, quality=args.quality)


if __name__ == "__main__":
    main()
