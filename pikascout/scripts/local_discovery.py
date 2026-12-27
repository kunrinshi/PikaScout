"""S2 本地静态发现。previous_index 仅接受本模块生成的可信私有索引。"""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import tomllib

SOURCE = set(".py .pyi .js .jsx .ts .tsx .mjs .cjs .go .rs .java .kt .swift .c .h .cpp .hpp .cs .rb .php .scala .sh .ps1 .sql .vue .dart .lua .r".split())
MANIFEST = {"pyproject.toml", "package.json", "package-lock.json", "cargo.toml",
            "cargo.lock", "go.mod", "uv.lock", "poetry.lock"}
IGNORE = {"node_modules", "__pycache__", "venv", "dist", "build", "target",
          "vendor", "coverage", "env", "id_ed25519", "id_dsa"}
WARNING = "已安装/已声明不等于已验证可用"


def _digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _hash_json(value):
    return _digest(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def _ignored(name):
    n = name.casefold()
    return (n in IGNORE or n.startswith((".", "id_rsa", "id_ecdsa"))
            or "secret" in n or "credential" in n
            or n.endswith((".pem", ".key", ".pfx", ".p12")))


def _linked(path, info):
    return (os.path.islink(path) or stat.S_ISLNK(info.st_mode)
            or bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
            or (hasattr(os.path, "isjunction") and os.path.isjunction(path)))


def _boundary(path):
    # 逐级检查，禁止先 resolve 跨过链接。允许显式选择主目录下的项目。
    if ".." in path.parts or str(path).startswith(("//", "\\\\")):
        return "unsafe_path"
    if os.name == "nt":
        import ctypes
        if ctypes.windll.kernel32.GetDriveTypeW(path.anchor) not in (2, 3, 6):
            return "nonlocal_drive"
    for part in [*reversed(path.parents), path]:
        if _linked(part, part.lstat()):
            return "link"
    return None


def _kind(path):
    n = path.name.lower()
    if n == "skill.md":
        return "skill"
    if n.startswith(("license", "copying", "notice")):
        return "license"
    if n in MANIFEST or (n.startswith("requirements") and n.endswith(".txt")):
        return "manifest"
    if path.suffix.lower() in SOURCE:
        test_dir = any(part.casefold() in {"test", "tests", "__tests__", "spec", "specs"}
                       for part in path.parts[:-1])
        test_name = re.search(r"(^|[_.-])(tests?|spec)([_.-]|$)", n)
        return "test" if test_dir or test_name else "source"
    return None


def _skill(text, folder):
    lines = text.splitlines()
    fields = {}
    pending = True
    if lines[:1] == ["---"] and "---" in lines[1:]:
        pending = False
        for line in lines[1:lines.index("---", 1)]:
            if not line.strip() or line.startswith("#"):
                continue
            match = re.fullmatch(r"(name|description):[ \t]+(.+)", line)
            if not match:
                pending = True
                continue
            key, value = match.groups()
            value = value.strip()
            if not value or value[0] in "|>&*!{[#$%@-" or ": " in value or " #" in value:
                pending = True
            elif value[0] in "\"'" and (len(value) < 3 or value[-1] != value[0]):
                pending = True
            else:
                fields[key] = value.strip("\"' ").strip()
    return dict(name=fields.get("name") or folder, description=fields.get("description", ""),
                aliases=[folder], pending=pending or not all(fields.get(k) for k in ("name", "description")))


def _requirements(lines):
    for line in lines:
        m = re.match(r"^\s*([\w.-]+)(?:\[[^]]+\])?\s*([<>=!~][\w.*<>=!~, +\-]*)?", line)
        if m and not line.lstrip().startswith("-") and "://" not in line:
            yield m[1], m[2]


def _dependencies(n, text):
    if n.startswith("requirements"):
        yield from _requirements(text.splitlines())
    elif n == "go.mod":
        block = False
        for line in text.splitlines():
            parts = line.partition("//")[0].split()
            if parts == ["require", "("]:
                block = True
            elif parts == [")"]:
                block = False
            elif parts[:1] == ["require"] or block:
                if parts[:1] == ["require"]:
                    parts = parts[1:]
                if len(parts) == 2:
                    yield tuple(parts)
    elif n.endswith(".json"):
        obj = json.loads(text)
        for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            yield from obj.get(section, {}).items()
        for path, item in obj.get("packages", {}).items():
            if path:
                yield item.get("name") or path.split("node_modules/")[-1], item.get("version")
    else:
        obj = tomllib.loads(text)
        if n == "pyproject.toml":
            project = obj.get("project", {})
            yield from _requirements(project.get("dependencies", []))
            for group in project.get("optional-dependencies", {}).values():
                yield from _requirements(group)
            obj = obj.get("tool", {}).get("poetry", {})
        if n.endswith(".lock"):
            for package in obj.get("package", []):
                yield package["name"], package.get("version")
        else:
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                yield from obj.get(section, {}).items()


def _parse(path, kind, data):
    text = data.decode("utf-8-sig", errors="strict" if kind == "manifest" else "replace")
    if kind == "skill":
        yield dict(kind=kind, **_skill(text, path.parent.name or "skill"))
        return
    if kind == "manifest":
        seen = set()
        for name, version in _dependencies(path.name.lower(), text):
            if isinstance(version, dict):
                version = version.get("version")
            if not re.fullmatch(r"@?[\w./+-]+", name):
                continue
            if not isinstance(version, str) or not re.fullmatch(r"[\w.*<>=!~^|,+ -]+", version):
                version = None
            version = (version or "").strip() or None
            if (name, version) not in seen:
                seen.add((name, version))
                yield dict(kind="library", name=name, version=version,
                           aliases=[name.split("/")[-1]], note=WARNING)
        if not seen:
            yield dict(kind=kind, name=path.name, pending=True)
        return
    ids = set(re.findall(r"(?m)^\s*(?:#|//|/\*|\*)?\s*SPDX-License-Identifier:\s*([\w.-]+)\s*(?:\*/)?$", text))
    if kind == "license":
        header = text.strip().splitlines()[:2]
        if header[:1] in (["MIT"], ["MIT License"]):
            ids.add("MIT")
        if header and header[0].strip() == "Apache License" and "Version 2.0" in " ".join(header):
            ids.add("Apache-2.0")
    yield dict(kind=kind, name=path.stem, aliases=[path.name], license_ids=sorted(ids),
               unresolved_spdx=text.count("SPDX-License-Identifier:") > len(ids))


def _scan(root, home, cache, skipped, errors, budget, limit):
    def skip(path, reason):
        skipped.append(dict(path=str(path), reason=reason))

    stack = [root]
    while stack:
        path = stack.pop()
        try:
            if path == home:
                skip(path, "home")
                continue
            if path == cache or _ignored(path.name):
                skip(path, "excluded")
                continue
            if path == root:
                if any(p.name.lower() in {".git", ".ssh", ".venv", ".aws", ".gnupg", "node_modules"}
                       for p in path.parents):
                    skip(path, "excluded_parent")
                    continue
                reason = _boundary(path)
                if reason:
                    skip(path, reason)
                    continue
            info = path.lstat()
            if _linked(path, info):
                skip(path, "link")
                continue
            resolved = path.resolve(strict=True)
            if path == root:
                resolved_root = resolved
            if resolved == home or not resolved.is_relative_to(resolved_root):
                skip(path, "home_or_escape")
                continue
            if stat.S_ISDIR(info.st_mode):
                def priority(child):
                    metadata = _kind(child) in {"skill", "manifest", "license"}
                    return (not metadata, child.name)
                stack.extend(sorted(path.iterdir(), key=priority, reverse=True))
                continue
            if path == root:
                raise NotADirectoryError
            kind = _kind(path.relative_to(root))
            if not kind or not stat.S_ISREG(info.st_mode):
                skip(path, "unsupported")
            elif info.st_size > limit:
                skip(path, "too_large")
            elif not budget[0]:
                skip(path, "max_files")
            else:
                budget[0] -= 1
                with path.open("rb") as stream:
                    data = stream.read(limit + 1)
                if len(data) > limit:
                    skip(path, "too_large")
                else:
                    yield path, kind, data
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append(dict(path=str(path), reason=type(exc).__name__))


def _save(cache, index):
    if _boundary(cache.parent) or cache.suffix.lower() != ".json":
        raise ValueError("需要安全的本地 JSON 索引路径")
    if os.path.lexists(cache):
        info = cache.lstat()
        if _linked(cache, info) or not stat.S_ISREG(info.st_mode):
            raise ValueError("禁止写入链接或特殊文件")
        existing = json.loads(cache.read_bytes())
        if not isinstance(existing, dict) or existing.get("format") != "pikascout-s2-v1":
            raise ValueError("拒绝覆盖非索引文件")
    stream = tempfile.NamedTemporaryFile(dir=cache.parent, delete=False)
    temp = Path(stream.name)
    try:
        with stream:
            stream.write(json.dumps(index, sort_keys=True).encode())
        os.replace(temp, cache)
    finally:
        temp.unlink(missing_ok=True)


def build_or_update_index(local_roots, previous_index=None, *, cache_path=None,
                          write_authorized=False, max_file_bytes=262144, max_files=2000):
    """重新核对字节摘要，仅重新解析新增或内容变化的文件。"""
    if any(type(v) is not int or v < 0 for v in (max_files, max_file_bytes)):
        raise ValueError("预算必须是非负整数")
    previous = previous_index or {}
    old = defaultdict(list)
    for item in previous.get("entries", []):
        old[item["root"], item["subpath"], item["digest"]].append(item)
    entries, skipped, errors = [], [], []
    groups = defaultdict(list)
    budget = [max_files]
    home = Path.home().absolute()
    cache = Path(cache_path).absolute() if cache_path is not None else None
    roots = set()
    if not isinstance(local_roots, (list, tuple)):
        raise TypeError("local_roots 必须是路径列表")
    for value in local_roots:
        if not str(value).strip():
            raise ValueError("空根目录")
        roots.add(Path(value).absolute())
    for root in sorted(roots):
        for path, kind, data in _scan(root, home, cache, skipped, errors, budget, max_file_bytes):
            subpath = path.relative_to(root).as_posix()
            digest = _digest(data)
            key = str(root), subpath, digest
            if key in old and (kind not in ("source", "test", "license") or (
                    old[key][0]["kind"] == kind and "unresolved_spdx" in old[key][0])):
                entries.extend(old[key])
                continue
            try:
                records = list(_parse(path, kind, data))
            except (ValueError, TypeError, AttributeError, KeyError, RecursionError) as exc:
                errors.append(dict(path=str(path), reason=type(exc).__name__))
                continue
            for record in records:
                identity = (*key, record["kind"], record["name"], record.get("version"))
                entries.append(dict(record, root=str(root), path=str(path), subpath=subpath,
                                    digest=digest, canonical_id="local:" + _hash_json(identity),
                                    tags=[kind, *Path(subpath).parts[:-1], path.suffix[1:]]))
    for entry in entries:
        if (entry["kind"] not in ("license", "manifest", "test")
                and entry["name"].casefold() not in BOILERPLATE):
            groups[entry["name"].casefold()].append(entry["canonical_id"])
    conflicts = [dict(name=name, canonical_ids=ids) for name, ids in groups.items() if len(ids) > 1]
    digest = _hash_json(entries) if entries and not errors else None
    index = dict(entries=entries, index_digest=digest, conflicts=conflicts)
    if cache and write_authorized is True and digest:
        _save(cache, dict(index, format="pikascout-s2-v1"))
    return dict(index, skipped=skipped, read_errors=errors,
                index_updated=digest != previous.get("index_digest"))


def _words(value):
    value = re.sub(r"(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", value)
    words = set(re.findall(r"[a-z0-9]+|[\u3400-\u9fff]+", value.casefold()))
    for word in list(words):
        if not word.isascii():
            words.update(word[i:i+2] for i in range(len(word)-1))
    return words


BOILERPLATE = {
    "__init__", "__main__", "conftest", "setup",
    "index", "types", "route", "page", "layout", "loading", "mod",
}
LOCAL_KINDS = ("local", "skill")
INTERNAL_LICENSES = {"internal", "private", "proprietary", "project_owned", "内部", "私有", "项目自用"}


def is_internal_license(required):
    if not isinstance(required, str):
        return False
    allowed = {x.strip().casefold() for x in re.split(r"(?i)\bor\b|[,，]", required)}
    return bool(allowed & INTERNAL_LICENSES)


def license_matches(required, actual):
    allowed = {x.strip().casefold() for x in re.split(r"(?i)\bor\b|[,，]", required)}
    if allowed & {"any", "无限制", "不限", "*"}:
        return True
    if allowed & {"permissive", "宽松"}:
        allowed.update({"mit", "apache-2.0", "bsd-2-clause", "bsd-3-clause", "isc", "0bsd"})
    if actual and actual.casefold().strip() == "internal" and (allowed & INTERNAL_LICENSES):
        return True
    return bool(actual) and actual.casefold().strip() in allowed


def runtime_conflict(runtime, subpath):
    python = bool(re.search(r"\bpython", runtime, re.I))
    js = bool(re.search(r"\b(?:node|javascript|typescript|js\b|ts\b)", runtime, re.I))
    suffix = Path(subpath or "").suffix.lower()
    if python and not js:
        return suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".go",
                          ".rs", ".java", ".kt", ".rb", ".php", ".cs", ".swift", ".dart"}
    return js and not python and suffix in {".py", ".pyi"}


def covers(requirement, evidence):
    words = _words(requirement)
    return bool(words) and any(words <= _words(item) for item in evidence)


def _test_key(entry):
    path = Path(entry["subpath"])
    stem = re.sub(r"^(?:tests?|spec)[_.-]|[_.-](?:tests?|spec)$", "", path.stem, flags=re.I)
    # 镜像目录 tests/pkg 与 src/pkg 可配对，不能跨根或跨无关子包。
    folders = tuple(x for x in path.parts[:-1] if x.lower() not in
                    ("src", "test", "tests", "__tests__", "spec", "specs"))
    return entry["root"], folders, stem.casefold(), path.suffix.lower()


def _candidate(entry, licenses, now, request, tests):
    kind = entry["kind"]
    checks = ["静态读取 " + entry["subpath"]]
    unknowns = ["运行可用性与集成成本未测"]
    if kind == "source":
        if not tests:
            unknowns.append("缺少关键测试证据")
        checks.extend("测试覆盖: " + test["path"] for test in tests)
        if runtime_conflict(request.get("stack_runtime", ""), entry["subpath"]):
            unknowns.append("运行时不匹配: " + entry["subpath"])
    for must in request.get("must", []):
        if covers(must, [entry["name"], entry.get("description", "")]):
            checks.append("必需能力静态匹配: " + must)
        else:
            unknowns.append("必需能力未证实: " + must)
    if kind == "library":
        checks.append(WARNING)
        licenses = []
    if entry.get("pending"):
        unknowns.append("元数据待解析")
    own = set(entry.get("license_ids", []))
    found = set(own)
    for file in licenses:
        found.update(file["license_ids"])
    required_license = (request.get("constraints") or {}).get("license", "")
    status = "unknown"
    resolved_license = next(iter(found)) if len(found) == 1 else None
    if len(found) > 1:
        status = "conflict"
    elif not entry.get("unresolved_spdx") and found in ({"MIT"}, {"Apache-2.0"}) and licenses and all(
            not f.get("unresolved_spdx") and found == set(f["license_ids"]) for f in licenses):
        status = "verified"
        checks.append("文件 SPDX 与同目录许可标识一致，具体用途另核" if own
                      else "依据同目录许可文件识别，具体用途另核")
    elif kind == "source" and not found and not licenses and not entry.get(
            "unresolved_spdx") and is_internal_license(required_license):
        status = "verified"
        resolved_license = "internal"
        checks.append("项目自有源码，按请求内部许可策略核认")
    if status != "verified":
        unknowns.append("须复核目标文件许可与用途")
    evidence = [dict(source="local", locator=f["path"], observed_at=now,
                     scope_read=f["kind"] + " " + f["digest"]) for f in [entry, *licenses, *tests]]
    return dict(canonical_id=entry["canonical_id"], kind="local" if kind == "source" else kind,
                revision=entry["digest"], subpath=entry["subpath"], package_version=entry.get("version"),
                evidence=evidence, license=resolved_license,
                license_status=status, checks=checks, unknowns=unknowns,
                integration_steps=["复核授权、调用点与目标环境测试"], estimated_cost_range=None)


def discover_local(request: dict, *, previous_index=None, cache_path=None,
                   max_file_bytes=262144, max_files=2000) -> dict:
    index = build_or_update_index(request["local_roots"], previous_index, cache_path=cache_path,
                                  write_authorized=request.get("write_authorized", False),
                                  max_file_bytes=max_file_bytes, max_files=max_files)
    queries = {q.strip().casefold() for q in [request["capability"], *request.get("must", [])] if q.strip()}
    words = _words(" ".join(queries))
    licenses = defaultdict(list)
    tests = defaultdict(list)
    matches = []
    for entry in index["entries"]:
        if entry["kind"] == "license":
            licenses[Path(entry["path"]).parent].append(entry)
        elif entry["kind"] == "test":
            tests[_test_key(entry)].append(entry)
        elif entry["kind"] != "manifest":
            names = [entry["name"], *entry.get("aliases", [])]
            exact = any(name.casefold() in queries for name in names)
            terms = _words(" ".join([*names, *entry["tags"], entry.get("description", "")]))
            score = len(words & terms)
            if exact or score:
                matches.append((exact, score, entry))
    matches.sort(key=lambda row: row[:2], reverse=True)
    now = datetime.now(timezone.utc).isoformat()
    index["hits"] = [_candidate(e, licenses[Path(e["path"]).parent], now, request,
                                tests[_test_key(e)] if e["kind"] == "source" else [])
                     for _, _, e in matches]
    return index


def main(argv=None):
    parser = argparse.ArgumentParser(description="离线只读发现")
    parser.add_argument("request", type=Path)
    args = parser.parse_args(argv)
    try:
        path = args.request.absolute()
        if _boundary(path):
            parser.error("请求必须为本地普通文件")
        request = json.loads(path.read_text(encoding="utf-8-sig"))
        print(json.dumps(discover_local(request), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        parser.error(type(exc).__name__)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
