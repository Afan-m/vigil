"""Fail-closed, static FastAPI and Flask route mapping."""

import ast
from collections import defaultdict, deque
from dataclasses import dataclass, field
import hashlib
import importlib.util
import os
from pathlib import Path
import sys
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlsplit


MAX_SOURCE_FILES = 5000
MAX_SOURCE_FILE_BYTES = 2 * 1024 * 1024
MAX_SOURCE_BYTES = 100 * 1024 * 1024
EXCLUDED_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "env",
    "ENV",
    "__pycache__",
    ".pytest_cache",
    "node_modules",
    "build",
    "dist",
}

ObjectKey = Tuple[str, str]
FunctionKey = Tuple[str, str]


class RouteMappingError(RuntimeError):
    """Raised when a source tree cannot be safely and completely inspected."""


@dataclass(frozen=True)
class FunctionInfo:
    key: FunctionKey
    name: str
    source_path: str
    start_line: int
    end_line: int
    calls: Tuple[FunctionKey, ...]


@dataclass(frozen=True)
class MappedRoute:
    framework: str
    source_path: str
    handler_name: str
    handler_start_line: int
    handler_end_line: int
    method: str
    route_template: str
    source_snapshot_digest: str
    parser_version: str
    handler_key: FunctionKey = field(repr=False)
    reachable_functions: Dict[
        FunctionKey, Tuple[FunctionInfo, Tuple[str, ...]]
    ] = field(repr=False, compare=False)


@dataclass
class _Object:
    framework: str
    kind: str
    prefix: str = ""
    valid: bool = True


@dataclass
class _Function:
    key: FunctionKey
    name: str
    source_path: str
    start_line: int
    end_line: int
    node: ast.FunctionDef | ast.AsyncFunctionDef
    class_name: Optional[str]


@dataclass
class _RouteDeclaration:
    object_ref: ast.expr
    method: str
    path: str
    function: _Function


@dataclass
class _Mount:
    parent_ref: ast.expr
    child_ref: ast.expr
    prefix: str
    valid: bool
    blueprint_prefix_override: bool = False


@dataclass
class _Module:
    name: str
    relative_path: str
    tree: ast.Module
    source: str
    constants: Dict[str, str] = field(default_factory=dict)
    fastapi_constructors: Dict[str, str] = field(default_factory=dict)
    flask_constructors: Dict[str, str] = field(default_factory=dict)
    module_aliases: Dict[str, str] = field(default_factory=dict)
    symbol_aliases: Dict[str, ObjectKey] = field(default_factory=dict)
    objects: Dict[str, _Object] = field(default_factory=dict)
    routes: List[_RouteDeclaration] = field(default_factory=list)
    mounts: List[_Mount] = field(default_factory=list)
    functions: Dict[FunctionKey, _Function] = field(default_factory=dict)
    issues: List[str] = field(default_factory=list)


def _module_name(relative_path: str) -> str:
    path = Path(relative_path)
    parts = list(path.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _join_paths(*parts: str) -> str:
    joined = "/".join(part.strip("/") for part in parts if part.strip("/"))
    if not joined:
        return "/"
    if parts and parts[-1].endswith("/"):
        return "/" + joined + "/"
    return "/" + joined


def _path_segments(path: str) -> List[str]:
    if path in ("", "/"):
        return []
    return path.lstrip("/").split("/")


def _literal_string(node: ast.expr, module: _Module) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return module.constants.get(node.id)
    return None


def _valid_route_path(value: Optional[str]) -> bool:
    if value is None or not value.startswith("/"):
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return (
        not parsed.scheme
        and not parsed.netloc
        and not parsed.query
        and not parsed.fragment
        and "\\" not in value
        and ".." not in value.split("/")
    )


def _valid_prefix(value: Optional[str]) -> bool:
    return value == "" or _valid_route_path(value)


def _call_name(node: ast.expr) -> Tuple[Optional[str], Optional[str]]:
    if isinstance(node, ast.Name):
        return None, node.id
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name):
            return node.value.id, node.attr
        return None, node.attr
    return None, None


def _resolve_relative_module(
    current_module: str,
    current_path: str,
    package_level: int,
    imported_module: Optional[str],
) -> Optional[str]:
    package = (
        current_module
        if Path(current_path).name == "__init__.py"
        else current_module.rpartition(".")[0]
    )
    relative_name = "." * package_level + (imported_module or "")
    try:
        return importlib.util.resolve_name(relative_name, package)
    except (ImportError, ValueError):
        return None


def _constructor_kind(module: _Module, call: ast.Call) -> Optional[Tuple[str, str]]:
    module_name, name = _call_name(call.func)
    if name is None:
        return None
    if name in module.fastapi_constructors or (
        module_name in module.module_aliases
        and module.module_aliases[module_name] == "fastapi"
        and name in ("FastAPI", "APIRouter")
    ):
        constructor = module.fastapi_constructors.get(name, name)
        if constructor == "FastAPI":
            return "fastapi", "application"
        if constructor == "APIRouter":
            return "fastapi", "router"
    if name in module.flask_constructors or (
        module_name in module.module_aliases
        and module.module_aliases[module_name] == "flask"
        and name in ("Flask", "Blueprint")
    ):
        constructor = module.flask_constructors.get(name, name)
        if constructor == "Flask":
            return "flask", "application"
        if constructor == "Blueprint":
            return "flask", "blueprint"
    return None


def _resolve_object_ref(
    module: _Module, reference: ast.expr, modules: Dict[str, _Module]
) -> Optional[ObjectKey]:
    if isinstance(reference, ast.Name):
        local_key = (module.name, reference.id)
        if reference.id in module.objects:
            return local_key
        imported_key = module.symbol_aliases.get(reference.id)
        if imported_key is not None:
            target_module = modules.get(imported_key[0])
            if target_module is not None and imported_key[1] in target_module.objects:
                return imported_key
    if isinstance(reference, ast.Attribute):
        target_module_name = _resolve_module_ref(module, reference.value, modules)
        if target_module_name is not None:
            target_module = modules.get(target_module_name)
            if target_module is not None and reference.attr in target_module.objects:
                return target_module_name, reference.attr
            imported_object = target_module.symbol_aliases.get(reference.attr) if target_module else None
            if imported_object is not None:
                imported_module = modules.get(imported_object[0])
                if (
                    imported_module is not None
                    and imported_object[1] in imported_module.objects
                ):
                    return imported_object
    return None


def _resolve_module_ref(
    module: _Module, reference: ast.expr, modules: Dict[str, _Module]
) -> Optional[str]:
    if isinstance(reference, ast.Name):
        target = module.module_aliases.get(reference.id)
        return target if target in modules else None
    if isinstance(reference, ast.Attribute):
        parent = _resolve_module_ref(module, reference.value, modules)
        if parent is None:
            return None
        candidate = f"{parent}.{reference.attr}"
        return candidate if candidate in modules else None
    return None


def _collect_imports_and_constants(module: _Module) -> None:
    for node in module.tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".", 1)[0]
                module_name = alias.name if alias.asname else alias.name.split(".", 1)[0]
                if alias.name == "fastapi" or alias.name.startswith("fastapi."):
                    module.module_aliases[local_name] = "fastapi"
                elif alias.name == "flask" or alias.name.startswith("flask."):
                    module.module_aliases[local_name] = "flask"
                elif module_name:
                    module.module_aliases[local_name] = module_name
        elif isinstance(node, ast.ImportFrom):
            if node.module in ("fastapi", "flask"):
                for alias in node.names:
                    local_name = alias.asname or alias.name
                    if node.module == "fastapi" and alias.name in (
                        "FastAPI",
                        "APIRouter",
                    ):
                        module.fastapi_constructors[local_name] = alias.name
                    if node.module == "flask" and alias.name in (
                        "Flask",
                        "Blueprint",
                    ):
                        module.flask_constructors[local_name] = alias.name
            else:
                imported_module = _resolve_relative_module(
                    module.name,
                    module.relative_path,
                    node.level,
                    node.module,
                )
                if imported_module is None:
                    continue
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local_name = alias.asname or alias.name
                    module.symbol_aliases[local_name] = (
                        imported_module,
                        alias.name,
                    )
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value = node.value
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                for target in targets:
                    if isinstance(target, ast.Name):
                        module.constants[target.id] = value.value


def _constructor_prefix(
    module: _Module, kind: str, call: ast.Call
) -> Tuple[str, bool]:
    keyword_name = "url_prefix" if kind == "blueprint" else "prefix"
    argument: Optional[ast.expr] = None
    for keyword in call.keywords:
        if keyword.arg == keyword_name:
            argument = keyword.value
            break
    if argument is None:
        if kind == "blueprint" and len(call.args) > 2:
            return "", False
        return "", True
    value = _literal_string(argument, module)
    if not _valid_prefix(value):
        return "", False
    return value or "", True


def _function_line_range(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> Tuple[int, int]:
    start = min(
        [node.lineno] + [decorator.lineno for decorator in node.decorator_list]
    )
    return start, getattr(node, "end_lineno", node.lineno)


def _function_scope_nodes(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> Iterable[ast.AST]:
    pending = list(reversed(function.body))
    while pending:
        node = pending.pop()
        if isinstance(
            node,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.Lambda,
                ast.ClassDef,
            ),
        ):
            continue
        yield node
        pending.extend(reversed(list(ast.iter_child_nodes(node))))


def _route_methods(
    framework: str,
    method_name: str,
    decorator: ast.Call,
) -> Optional[Set[str]]:
    if framework == "fastapi" and method_name in {
        "get",
        "post",
        "put",
        "delete",
        "options",
        "head",
        "patch",
        "trace",
    }:
        return {method_name.upper()}
    if framework == "fastapi" and method_name == "api_route":
        methods_node = next(
            (kw.value for kw in decorator.keywords if kw.arg == "methods"),
            None,
        )
        if methods_node is None:
            return {"GET"}
    elif framework == "flask" and method_name in {
        "get",
        "post",
        "put",
        "delete",
        "patch",
    }:
        methods_node = None
        methods = {method_name.upper()}
        if method_name == "get":
            methods.add("HEAD")
        return methods
    elif framework == "flask" and method_name == "route":
        methods_node = next(
            (kw.value for kw in decorator.keywords if kw.arg == "methods"),
            None,
        )
        if methods_node is None:
            return {"GET", "HEAD"}
    else:
        return None

    if isinstance(methods_node, (ast.List, ast.Tuple, ast.Set)):
        values = set()
        for item in methods_node.elts:
            if not isinstance(item, ast.Constant) or not isinstance(item.value, str):
                return None
            values.add(item.value.upper())
        if framework == "flask" and "GET" in values:
            values.add("HEAD")
        return values
    return None


def _collect_module_imports_and_objects(module: _Module) -> None:
    _collect_imports_and_constants(module)

    for node in module.tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        value = node.value
        if not isinstance(value, ast.Call):
            continue
        constructor = _constructor_kind(module, value)
        if constructor is None:
            continue
        framework, kind = constructor
        prefix, valid = _constructor_prefix(module, kind, value)
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if isinstance(target, ast.Name):
                module.objects[target.id] = _Object(framework, kind, prefix, valid)


def _collect_module_functions_and_routes(
    module: _Module, modules: Dict[str, _Module]
) -> None:
    function_nodes: List[
        Tuple[ast.FunctionDef | ast.AsyncFunctionDef, Optional[str]]
    ] = []

    def visit_functions(
        body: Iterable[ast.stmt], class_name: Optional[str] = None
    ) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                function_nodes.append((node, class_name))
                visit_functions(node.body, class_name)
            elif isinstance(node, ast.ClassDef):
                visit_functions(node.body, node.name)

    visit_functions(module.tree.body)
    for node, class_name in function_nodes:
        start, end = _function_line_range(node)
        qualified_name = f"{class_name}.{node.name}" if class_name else node.name
        key = (module.name, qualified_name)
        module.functions[key] = _Function(
            key=key,
            name=qualified_name,
            source_path=module.relative_path,
            start_line=start,
            end_line=end,
            node=node,
            class_name=class_name,
        )

    names_to_keys: Dict[str, List[FunctionKey]] = defaultdict(list)
    for key, function in module.functions.items():
        names_to_keys[function.node.name].append(key)

    calls_by_function: Dict[FunctionKey, Set[FunctionKey]] = {
        key: set() for key in module.functions
    }
    for key, function in module.functions.items():
        assigned_names = {
            child.id
            for child in _function_scope_nodes(function.node)
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store)
        }
        for child in _function_scope_nodes(function.node):
            if not isinstance(child, ast.Call):
                continue
            if isinstance(child.func, ast.Name):
                candidates = names_to_keys.get(child.func.id, [])
                if (
                    len(candidates) == 1
                    and child.func.id not in assigned_names
                ):
                    calls_by_function[key].add(candidates[0])

    for key, function in module.functions.items():
        module.functions[key] = FunctionInfo(
            key=key,
            name=function.name,
            source_path=function.source_path,
            start_line=function.start_line,
            end_line=function.end_line,
            calls=tuple(sorted(calls_by_function[key])),
        )

    for function_node, class_name in function_nodes:
        function_key = (
            module.name,
            f"{class_name}.{function_node.name}" if class_name else function_node.name,
        )
        function = module.functions[function_key]
        for decorator_node in function_node.decorator_list:
            if not isinstance(decorator_node, ast.Call) or not isinstance(
                decorator_node.func, ast.Attribute
            ):
                continue
            method_name = decorator_node.func.attr
            object_key = _resolve_object_ref(
                module, decorator_node.func.value, modules
            )
            if object_key is None:
                continue
            target_module = modules.get(object_key[0])
            target_object = (
                target_module.objects.get(object_key[1])
                if target_module is not None
                else None
            )
            if target_object is None or not target_object.valid:
                continue
            methods = _route_methods(
                target_object.framework, method_name, decorator_node
            )
            path_node = (
                decorator_node.args[0]
                if decorator_node.args
                else next(
                    (
                        keyword.value
                        for keyword in decorator_node.keywords
                        if keyword.arg in ("path", "rule")
                    ),
                    None,
                )
            )
            path = (
                _literal_string(path_node, module)
                if path_node is not None
                else None
            )
            if not methods or not _valid_route_path(path):
                module.issues.append(
                    f"unresolved route in {module.relative_path}:{function.start_line}"
                )
                continue
            for method in methods:
                module.routes.append(
                    _RouteDeclaration(
                        object_ref=decorator_node.func.value,
                        method=method,
                        path=path,
                        function=function,
                    )
                )

    for node in module.tree.body:
        if not isinstance(node, (ast.Expr, ast.Assign, ast.AnnAssign)):
            continue
        expression = node.value if not isinstance(node, ast.Expr) else node.value
        if not isinstance(expression, ast.Call) or not isinstance(
            expression.func, ast.Attribute
        ):
            continue
        method_name = expression.func.attr
        if method_name not in ("include_router", "register_blueprint"):
            continue
        parent_ref = expression.func.value
        if not expression.args:
            module.issues.append(
                f"unresolved mount in {module.relative_path}:{expression.lineno}"
            )
            continue
        child_ref = expression.args[0]
        parent_key = _resolve_object_ref(module, parent_ref, modules)
        child_key = _resolve_object_ref(module, child_ref, modules)
        if parent_key is None or child_key is None:
            module.issues.append(
                f"unresolved mount in {module.relative_path}:{expression.lineno}"
            )
            continue
        child_object = modules[child_key[0]].objects[child_key[1]]
        prefix_keyword = "url_prefix" if method_name == "register_blueprint" else "prefix"
        prefix_node = next(
            (kw.value for kw in expression.keywords if kw.arg == prefix_keyword),
            None,
        )
        if method_name == "register_blueprint":
            if prefix_node is not None:
                prefix = _literal_string(prefix_node, module)
                valid = _valid_prefix(prefix)
            else:
                prefix, valid = child_object.prefix, child_object.valid
            module.mounts.append(
                _Mount(parent_ref, child_ref, prefix or "", bool(valid), True)
            )
        else:
            prefix = "" if prefix_node is None else _literal_string(prefix_node, module)
            valid = _valid_prefix(prefix)
            if prefix_node is None:
                valid = True
            module.mounts.append(
                _Mount(parent_ref, child_ref, prefix or "", bool(valid), False)
            )


def _source_files(root: Path) -> List[Path]:
    paths: List[Path] = []
    total_bytes = 0
    def raise_walk_error(error: OSError) -> None:
        raise RouteMappingError(
            "Source tree could not be completely inspected."
        ) from error

    for current, directories, filenames in os.walk(
        root, followlinks=False, onerror=raise_walk_error
    ):
        directories[:] = [
            name
            for name in directories
            if name not in EXCLUDED_DIRECTORIES
            and not (Path(current) / name).is_symlink()
        ]
        for filename in filenames:
            if not filename.endswith(".py"):
                continue
            path = Path(current) / filename
            if path.is_symlink():
                continue
            try:
                resolved = path.resolve(strict=True)
                resolved.relative_to(root)
                size = resolved.stat().st_size
            except (OSError, ValueError):
                continue
            if size > MAX_SOURCE_FILE_BYTES:
                raise RouteMappingError(
                    "Source tree contains a Python file above the route-mapping size limit."
                )
            total_bytes += size
            if total_bytes > MAX_SOURCE_BYTES:
                raise RouteMappingError(
                    "Source tree exceeds the route-mapping total size limit."
                )
            paths.append(resolved)
            if len(paths) > MAX_SOURCE_FILES:
                raise RouteMappingError(
                    "Source tree exceeds the route-mapping file-count limit."
                )
    return sorted(paths)


def _build_modules(root: Path, paths: List[Path]) -> Tuple[Dict[str, _Module], str, List[str]]:
    modules: Dict[str, _Module] = {}
    digest = hashlib.sha256()
    issues: List[str] = []
    for path in paths:
        relative = path.relative_to(root).as_posix()
        try:
            content = path.read_bytes()
        except OSError:
            issues.append(f"unreadable source file: {relative}")
            continue
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(content)
        digest.update(b"\0")
        try:
            source = content.decode("utf-8")
        except UnicodeDecodeError:
            issues.append(f"non-UTF-8 source file: {relative}")
            continue
        try:
            tree = ast.parse(source, filename=relative)
        except SyntaxError:
            issues.append(f"unparseable source file: {relative}")
            continue
        module_name = _module_name(relative)
        modules[module_name] = _Module(
            name=module_name,
            relative_path=relative,
            tree=tree,
            source=source,
        )
    return modules, digest.hexdigest(), issues


def _resolve_prefixes(
    key: ObjectKey,
    modules: Dict[str, _Module],
    mounts: Dict[ObjectKey, List[Tuple[ObjectKey, _Mount]]],
    roots: Set[ObjectKey],
    visiting: Optional[Set[ObjectKey]] = None,
) -> List[Tuple[str, str]]:
    visiting = set() if visiting is None else visiting
    if key in visiting:
        return []
    module = modules.get(key[0])
    target = module.objects.get(key[1]) if module is not None else None
    if target is None or not target.valid:
        return []
    if key in roots:
        return [(target.framework, "")]

    visiting.add(key)
    results: List[Tuple[str, str]] = []
    for parent_key, mount in mounts.get(key, []):
        if not mount.valid:
            continue
        for framework, parent_prefix in _resolve_prefixes(
            parent_key, modules, mounts, roots, visiting
        ):
            if framework != target.framework:
                continue
            prefix = _join_paths(parent_prefix, mount.prefix)
            if not mount.blueprint_prefix_override:
                prefix = _join_paths(prefix, target.prefix)
            results.append((framework, prefix))
    visiting.remove(key)
    return list(dict.fromkeys(results))


def _reachable_functions(
    handler_key: FunctionKey, functions: Dict[FunctionKey, FunctionInfo]
) -> Dict[FunctionKey, Tuple[str, ...]]:
    reachable: Dict[FunctionKey, Tuple[str, ...]] = {handler_key: ()}
    pending = deque([handler_key])
    while pending:
        current = pending.popleft()
        path = reachable[current]
        function = functions.get(current)
        if function is None:
            continue
        for called in function.calls:
            if called in reachable or called not in functions:
                continue
            reachable[called] = path + (functions[called].name,)
            pending.append(called)
    return reachable


def map_source_routes(source_root: str) -> Tuple[List[MappedRoute], str, List[str]]:
    """Parse supported routes without executing code and return bounded provenance."""
    try:
        root = Path(source_root).resolve(strict=True)
    except OSError as exc:
        raise RouteMappingError("Registered source directory is unavailable.") from exc
    if not root.is_dir():
        raise RouteMappingError("Registered source path is not a directory.")

    paths = _source_files(root)
    modules, snapshot_digest, issues = _build_modules(root, paths)
    for module in modules.values():
        _collect_module_imports_and_objects(module)
    for module in modules.values():
        _collect_module_functions_and_routes(module, modules)
        issues.extend(module.issues)

    mounts: Dict[ObjectKey, List[Tuple[ObjectKey, _Mount]]] = defaultdict(list)
    roots: Set[ObjectKey] = set()
    for module in modules.values():
        for name, obj in module.objects.items():
            if obj.kind == "application" and obj.valid:
                roots.add((module.name, name))
        for mount in module.mounts:
            parent_key = _resolve_object_ref(module, mount.parent_ref, modules)
            child_key = _resolve_object_ref(module, mount.child_ref, modules)
            if parent_key is not None and child_key is not None:
                mounts[child_key].append((parent_key, mount))

    all_functions = {
        key: function
        for module in modules.values()
        for key, function in module.functions.items()
    }
    routes: List[MappedRoute] = []
    parser_version = f"python-ast-{sys.version_info.major}.{sys.version_info.minor}"
    for module in modules.values():
        for declaration in module.routes:
            object_key = _resolve_object_ref(
                module, declaration.object_ref, modules
            )
            if object_key is None:
                continue
            target_object = modules[object_key[0]].objects[object_key[1]]
            prefixes = _resolve_prefixes(object_key, modules, mounts, roots)
            for framework, prefix in prefixes:
                if framework != target_object.framework:
                    continue
                full_path = _join_paths(prefix, declaration.path)
                routes.append(
                    MappedRoute(
                        framework=framework,
                        source_path=declaration.function.source_path,
                        handler_name=declaration.function.name,
                        handler_start_line=declaration.function.start_line,
                        handler_end_line=declaration.function.end_line,
                        method=declaration.method,
                        route_template=full_path,
                        source_snapshot_digest=snapshot_digest,
                        parser_version=parser_version,
                        handler_key=declaration.function.key,
                        reachable_functions={
                            key: (all_functions[key], path)
                            for key, path in _reachable_functions(
                                declaration.function.key, all_functions
                            ).items()
                            if key in all_functions
                        },
                    )
                )

    by_endpoint: Dict[Tuple[str, str], List[MappedRoute]] = defaultdict(list)
    for route in routes:
        by_endpoint[(route.method, route.route_template)].append(route)
    unambiguous: List[MappedRoute] = []
    for (method, route_template), candidates in by_endpoint.items():
        handlers = {candidate.handler_key for candidate in candidates}
        if len(handlers) > 1:
            issues.append(
                f"ambiguous route registration: {method} {route_template}"
            )
            continue
        unambiguous.append(candidates[0])

    return unambiguous, snapshot_digest, sorted(set(issues))


def finding_route_relationship(
    route: MappedRoute,
    source_path: str,
    line_start: Optional[int],
    line_end: Optional[int],
) -> Optional[Tuple[str, List[str]]]:
    """Return handler-span or statically proven call-path evidence."""
    if line_start is None or line_end is None or line_start < 1 or line_end < line_start:
        return None
    normalized = source_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if normalized != route.source_path:
        return None
    if (
        line_start >= route.handler_start_line
        and line_end <= route.handler_end_line
    ):
        return "handler_span", []

    for function_key, (function, call_path) in route.reachable_functions.items():
        if function_key == route.handler_key:
            continue
        if (
            function.source_path == normalized
            and line_start >= function.start_line
            and line_end <= function.end_line
        ):
            return "call_path", list(call_path)
    return None


def normalize_finding_path(source_root: str, raw_path: str) -> Optional[str]:
    """Resolve scanner paths only when they remain inside the registered source tree."""
    try:
        root = Path(source_root).resolve(strict=True)
        candidate = Path(raw_path)
        if not candidate.is_absolute():
            if ".." in candidate.parts:
                return None
            candidate = root / candidate
        resolved = candidate.resolve(strict=True)
        if not resolved.is_file():
            return None
        return resolved.relative_to(root).as_posix()
    except (OSError, ValueError):
        return None


def route_matches_endpoint(
    route: MappedRoute,
    endpoint_url: str,
    method: str,
    allowed_origin: str,
) -> bool:
    """Require exact method and origin plus a route-template path match."""
    if route.method != method.upper():
        return False
    try:
        endpoint = urlsplit(endpoint_url)
        allowed = urlsplit(allowed_origin)
    except ValueError:
        return False
    if not endpoint.hostname or not allowed.hostname:
        return False
    endpoint_port = endpoint.port or (443 if endpoint.scheme.lower() == "https" else 80)
    allowed_port = allowed.port or (443 if allowed.scheme.lower() == "https" else 80)
    if (
        endpoint.scheme.lower() != allowed.scheme.lower()
        or endpoint.hostname.casefold() != allowed.hostname.casefold()
        or endpoint_port != allowed_port
    ):
        return False
    route_parts = _path_segments(route.route_template)
    endpoint_parts = _path_segments(endpoint.path)
    endpoint_index = 0
    for template_index, template_part in enumerate(route_parts):
        if template_index >= len(endpoint_parts):
            return False
        endpoint_part = endpoint_parts[template_index]
        if template_part.startswith("{") and template_part.endswith("}"):
            parameter = template_part[1:-1]
            if parameter.endswith(":path"):
                return template_index == len(route_parts) - 1
            if not endpoint_part:
                return False
            endpoint_index += 1
            continue
        if template_part.startswith("<") and template_part.endswith(">"):
            parameter = template_part[1:-1]
            converter = parameter.split(":", 1)[0] if ":" in parameter else "string"
            if converter == "path":
                return template_index == len(route_parts) - 1
            if not endpoint_part:
                return False
            if converter == "int" and not endpoint_part.isdecimal():
                return False
            if converter == "float":
                try:
                    float(endpoint_part)
                except ValueError:
                    return False
            if converter == "uuid":
                import uuid

                try:
                    uuid.UUID(endpoint_part)
                except ValueError:
                    return False
            endpoint_index += 1
            continue
        if template_part != endpoint_part:
            return False
        endpoint_index += 1
    return endpoint_index == len(endpoint_parts)
