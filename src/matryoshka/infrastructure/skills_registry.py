"""3-level Progressive Disclosure Skills Registry with symlink-escape protection."""
from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SkillMetadata:
    name: str
    description: str
    procedure_path: Path
    resource_dir: Path | None = None


class SkillsRegistry:
    """Manages Level 1 (index), Level 2 (procedure text), and Level 3 (sandbox mount)."""

    def __init__(self, skills_dir: Path | str = "skills") -> None:
        self.skills_dir = Path(skills_dir).resolve()
        self._index: dict[str, SkillMetadata] = {}
        self._load_index()

    def _load_index(self) -> None:
        if not self.skills_dir.exists():
            return
        for md in sorted(self.skills_dir.glob("*.md")):
            if md.is_symlink() and not md.resolve().is_relative_to(self.skills_dir):
                continue
            name = md.stem
            first_line = ""
            for line in md.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    first_line = stripped
                    break
            res_dir = md.parent / name
            self._index[name] = SkillMetadata(
                name=name,
                description=first_line or f"Skill '{name}'",
                procedure_path=md.resolve(),
                resource_dir=res_dir.resolve() if res_dir.is_dir() else None,
            )

    def list_level1(self) -> list[SkillMetadata]:
        return list(self._index.values())

    def load_level2(self, name: str) -> str | None:
        skill = self._index.get(name)
        if skill is None:
            return None
        return skill.procedure_path.read_text(encoding="utf-8")

    def mount_level3(self, name: str, target_dir: Path | str) -> Path | None:
        """Copy skill assets into target_dir while blocking symlink and traversal escapes."""
        skill = self._index.get(name)
        if skill is None:
            return None

        dest_root = Path(target_dir).resolve()
        dest_root.mkdir(parents=True, exist_ok=True)

        if skill.resource_dir is None or not skill.resource_dir.exists():
            dest_file = (dest_root / skill.procedure_path.name).resolve()
            if not dest_file.is_relative_to(dest_root):
                raise PermissionError("target escape blocked")
            shutil.copy2(skill.procedure_path, dest_file)
            return dest_file

        dest_skill_dir = (dest_root / skill.resource_dir.name).resolve()
        if not dest_skill_dir.is_relative_to(dest_root):
            raise PermissionError("target escape blocked")
        dest_skill_dir.mkdir(parents=True, exist_ok=True)

        for item in skill.resource_dir.rglob("*"):
            if item.is_symlink():
                real_target = item.resolve()
                if not real_target.is_relative_to(self.skills_dir):
                    # Silently refuse symlinks pointing outside skills_dir
                    continue
            rel_path = item.relative_to(skill.resource_dir)
            dest_item = (dest_skill_dir / rel_path).resolve()
            if not dest_item.is_relative_to(dest_skill_dir):
                continue
            if item.is_dir():
                dest_item.mkdir(parents=True, exist_ok=True)
            else:
                dest_item.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, dest_item)

        return dest_skill_dir
