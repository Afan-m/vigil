from pathlib import Path

from app.correlation.route_mapper import (
    finding_route_relationship,
    map_source_routes,
    normalize_finding_path,
    route_matches_endpoint,
)


def _write_source(root: Path, relative_path: str, source: str) -> Path:
    path = root / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    return path


def test_fastapi_router_prefix_handler_and_proven_call_path(tmp_path: Path):
    source = _write_source(
        tmp_path,
        "routes.py",
        """from fastapi import APIRouter, FastAPI

router = APIRouter(prefix="/v2")

def vulnerable_helper():
    return "sink"

@router.get("/users/{user_id}")
def get_user(user_id: str):
    return vulnerable_helper()

app = FastAPI()
app.include_router(router, prefix="/api")
""",
    )

    routes, digest, issues = map_source_routes(str(tmp_path))

    assert len(routes) == 1
    route = routes[0]
    assert route.framework == "fastapi"
    assert route.method == "GET"
    assert route.route_template == "/api/v2/users/{user_id}"
    assert route.source_snapshot_digest == digest
    assert route.parser_version.startswith("python-ast-")
    assert not issues
    assert normalize_finding_path(str(tmp_path), str(source)) == "routes.py"
    assert finding_route_relationship(
        route, "routes.py", 6, 6
    ) == ("call_path", ["vulnerable_helper"])
    assert route_matches_endpoint(
        route,
        "https://app.example.test/api/v2/users/42?token=redacted",
        "GET",
        "https://app.example.test",
    )
    assert not route_matches_endpoint(
        route,
        "https://other.example.test/api/v2/users/42",
        "GET",
        "https://app.example.test",
    )
    assert not route_matches_endpoint(
        route,
        "https://app.example.test/api/v2/users/42",
        "POST",
        "https://app.example.test",
    )


def test_flask_blueprint_prefix_and_typed_path_matching(tmp_path: Path):
    _write_source(
        tmp_path,
        "app.py",
        """from flask import Blueprint, Flask

api = Blueprint("api", __name__, url_prefix="/declared")

@api.route("/items/<int:item_id>", methods=["GET"])
def item(item_id):
    return str(item_id)

app = Flask(__name__)
app.register_blueprint(api, url_prefix="/v1")
""",
    )

    routes, _, issues = map_source_routes(str(tmp_path))

    assert not issues
    assert {(route.method, route.route_template) for route in routes} == {
        ("GET", "/v1/items/<int:item_id>"),
        ("HEAD", "/v1/items/<int:item_id>"),
    }
    route = next(route for route in routes if route.method == "GET")
    assert route_matches_endpoint(
        route,
        "https://app.example.test/v1/items/123",
        "GET",
        "https://app.example.test",
    )
    assert not route_matches_endpoint(
        route,
        "https://app.example.test/v1/items/not-a-number",
        "GET",
        "https://app.example.test",
    )


def test_cross_module_fastapi_router_import_and_prefix(tmp_path: Path):
    _write_source(
        tmp_path,
        "api/routes.py",
        """from fastapi import APIRouter

router = APIRouter(prefix="/items")

@router.get("/{item_id}")
def get_item(item_id: str):
    return item_id
""",
    )
    _write_source(
        tmp_path,
        "main.py",
        """from fastapi import FastAPI
from api.routes import router as item_router

app = FastAPI()
app.include_router(item_router, prefix="/v1")
""",
    )

    routes, _, issues = map_source_routes(str(tmp_path))

    assert not issues
    assert [(route.method, route.route_template) for route in routes] == [
        ("GET", "/v1/items/{item_id}")
    ]


def test_dynamic_and_unsupported_routes_fail_closed(tmp_path: Path):
    _write_source(
        tmp_path,
        "dynamic.py",
        """from fastapi import FastAPI

app = FastAPI()
prefix = load_prefix()

@app.get(prefix + "/users")
def users():
    return []
""",
    )
    _write_source(
        tmp_path,
        "unsupported.py",
        """from django.urls import path

urlpatterns = [path("items/", handler)]
""",
    )

    routes, _, issues = map_source_routes(str(tmp_path))

    assert routes == []
    assert any("unresolved route" in issue for issue in issues)


def test_ambiguous_route_registrations_are_rejected(tmp_path: Path):
    _write_source(
        tmp_path,
        "app.py",
        """from fastapi import FastAPI

app = FastAPI()

@app.get("/same")
def first():
    return 1

@app.get("/same")
def second():
    return 2
""",
    )

    routes, _, issues = map_source_routes(str(tmp_path))

    assert routes == []
    assert any("ambiguous route registration" in issue for issue in issues)


def test_unrelated_source_location_does_not_match_route(tmp_path: Path):
    _write_source(
        tmp_path,
        "app.py",
        """from flask import Flask

app = Flask(__name__)

@app.get("/items")
def items():
    return []
""",
    )

    routes, _, _ = map_source_routes(str(tmp_path))

    assert len(routes) == 2
    assert all(
        finding_route_relationship(route, "app.py", 1, 1) is None
        for route in routes
    )
    assert normalize_finding_path(
        str(tmp_path), str(tmp_path.parent / "outside.py")
    ) is None

