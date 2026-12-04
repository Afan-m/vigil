from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from source_fixture.routes import router

app = FastAPI()
app.state.request_records = []
app.include_router(router)


@app.middleware("http")
async def identify_fixture_server(request: Request, call_next):
    app.state.request_records.append(
        {"method": request.method, "path": request.url.path}
    )
    response = await call_next(request)
    response.headers["server"] = "Apache/2.4.54"
    response.headers["x-powered-by"] = "Vigil acceptance fixture"
    return response


@app.get("/__test/stats")
async def fixture_request_stats() -> JSONResponse:
    return JSONResponse(
        {
            "request_count": len(app.state.request_records),
            "requests": app.state.request_records,
        }
    )
