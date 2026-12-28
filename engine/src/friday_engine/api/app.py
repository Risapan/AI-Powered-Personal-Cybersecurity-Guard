"""The routes. Each one opens its own database connection and closes it again."""

import json
import webbrowser
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, JsonValue, StrictBool
from pydantic import ValidationError as PydanticValidationError
from starlette.exceptions import HTTPException

from .. import __version__
from ..ai import AiDisabledError, ExplanationError, Model, Ollama, explain
from ..contracts import (
    ActionKind,
    ActionRequest,
    Finding,
    InvalidTransitionError,
    Settings,
    UserFeedback,
    Verdict,
)
from ..device import checklist, listeners
from ..files import FileFacts, check_file
from ..intel import Provider
from ..pipeline import Checker
from ..policy import GUIDES, Policy, guides_for
from ..report import markdown_report
from ..storage import (
    AuditLog,
    Database,
    ExplanationStore,
    FindingStore,
    NotFoundError,
    SettingsStore,
    StorageError,
    SuppressionStore,
    delete_all,
    export_all,
)
from .security import Guard

WEBUI = Path(__file__).resolve().parent.parent / "webui"
Json = dict[str, Any]


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class UrlBody(Body):
    url: str = Field(min_length=1, max_length=20_000)


class FeedbackBody(Body):
    # "benign" isn't here: it also silences alerts, so it goes through the approval step.
    feedback: Literal["none", "incorrect"]


class ActionBody(Body):
    finding_id: UUID
    action: ActionKind
    params: dict[str, str] = Field(default_factory=dict, max_length=8)


class DecisionBody(Body):
    approve: StrictBool


class HostBody(Body):
    host: str = Field(min_length=1, max_length=253)


class DeleteAllBody(Body):
    confirm: Literal["delete everything"]


class SettingsBody(Body):
    changes: dict[str, JsonValue] = Field(min_length=1, max_length=20)


def _ollama(settings: Settings) -> Model:
    return Ollama(settings.llm_endpoint, settings.llm_model)


def create_app(
    database: Path,
    token: str,
    port: int,
    *,
    provider: Provider | None = None,
    model_for: Callable[[Settings], Model] = _ollama,
    open_page: Callable[[str], bool] = webbrowser.open,
) -> FastAPI:
    app = FastAPI(title="Friday", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(Guard, token=token, port=port)

    @contextmanager
    def opened() -> Iterator[Database]:
        with Database.open(database) as db:
            yield db

    # ---------- errors: short and generic, never echoing the input (T8, T9) ----------

    def _error(status: int, text: str) -> JSONResponse:
        return JSONResponse({"error": text}, status)

    @app.exception_handler(RequestValidationError)
    @app.exception_handler(PydanticValidationError)
    def _invalid(_: Request, __: Exception) -> JSONResponse:
        return _error(422, "the request isn't valid")

    @app.exception_handler(HTTPException)
    def _http(_: Request, exc: HTTPException) -> JSONResponse:
        return _error(exc.status_code, str(exc.detail))

    @app.exception_handler(NotFoundError)
    def _missing(_: Request, __: Exception) -> JSONResponse:
        return _error(404, "not found")

    @app.exception_handler(InvalidTransitionError)
    def _decided(_: Request, __: Exception) -> JSONResponse:
        return _error(409, "that request has already been decided")

    @app.exception_handler(StorageError)
    def _storage(_: Request, __: Exception) -> JSONResponse:
        return _error(500, "the local database couldn't be read or written")

    # ---------- status and findings ----------

    @app.get("/api/status")
    def status() -> Json:
        with opened() as db:
            Checker(db, provider).tidy()
            settings = SettingsStore(db).load()
            total = FindingStore(db).count()
        return {
            "version": __version__,
            "ai": model_for(settings).status().value if settings.ai_enabled else "off",
            "intel": "on" if settings.intel_enabled else "off",
            "findings": total,
        }

    @app.get("/api/findings")
    def findings(
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
        before: AwareDatetime | None = None,
        verdict: Verdict | None = None,
    ) -> list[Json]:
        with opened() as db:
            found = FindingStore(db).recent(limit=limit, before=before, verdict=verdict)
        return [f.model_dump(mode="json") for f in found]

    def _detail(db: Database, finding: Finding) -> Json:
        explanation = ExplanationStore(db).get(finding.id)
        return {
            "finding": finding.model_dump(mode="json"),
            "explanation": explanation.model_dump(mode="json") if explanation else None,
            "guides": [{"id": g, "title": GUIDES[g].title} for g in guides_for(finding)],
        }

    @app.get("/api/findings/{finding_id}")
    def finding(finding_id: UUID) -> Json:
        with opened() as db:
            return _detail(db, FindingStore(db).get(finding_id))

    @app.post("/api/check/url")
    def check_url(body: UrlBody) -> Json:
        with opened() as db:
            return _detail(db, Checker(db, provider).check(body.url).finding)

    @app.post("/api/check/file")
    def check_a_file(body: dict[str, JsonValue]) -> Json:
        result = check_file(FileFacts.model_validate(body))
        with opened() as db:
            FindingStore(db).save(result)
            return _detail(db, result)

    @app.post("/api/findings/{finding_id}/explanation")
    def explanation(finding_id: UUID) -> JSONResponse:
        # The connection isn't held open while the model thinks, which can take a minute.
        with opened() as db:
            settings = SettingsStore(db).load()
            target = FindingStore(db).get(finding_id)
        try:
            if not settings.ai_enabled:
                raise AiDisabledError("AI explanations are turned off")
            written = explain(target, model_for(settings), settings.llm_model)
        except ExplanationError as exc:
            return _error(503, f"AI explanations unavailable: {exc}")
        with opened() as db:
            FindingStore(db).get(finding_id)  # it may have been deleted meanwhile
            ExplanationStore(db).save(written)
        return JSONResponse(written.model_dump(mode="json"))

    @app.get("/api/findings/{finding_id}/report")
    def report(finding_id: UUID) -> PlainTextResponse:
        with opened() as db:
            text = markdown_report(
                FindingStore(db).get(finding_id), ExplanationStore(db).get(finding_id)
            )
        return PlainTextResponse(text, media_type="text/markdown")

    @app.put("/api/findings/{finding_id}/feedback")
    def feedback(finding_id: UUID, body: FeedbackBody) -> Json:
        with opened() as db:
            updated = FindingStore(db).set_feedback(finding_id, UserFeedback(body.feedback))
        return updated.model_dump(mode="json")

    # ---------- actions: propose, then decide ----------

    @app.post("/api/actions")
    def propose(body: ActionBody) -> JSONResponse:
        with opened() as db:
            try:
                request = Policy(db).propose(body.finding_id, body.action, body.params)
            except ValueError:
                return _error(422, "the request isn't valid")
        return JSONResponse(_action(request), 201)

    @app.post("/api/actions/{action_id}/decision")
    def decide(action_id: UUID, body: DecisionBody) -> Json:
        with opened() as db:
            return _action(Policy(db, open_page).decide(action_id, approve=body.approve))

    # ---------- settings and data ----------

    @app.get("/api/settings")
    def get_settings() -> Json:
        with opened() as db:
            return SettingsStore(db).load().model_dump(mode="json")

    @app.patch("/api/settings")
    def patch_settings(body: SettingsBody) -> Json:
        with opened() as db:
            return SettingsStore(db).update(body.changes).model_dump(mode="json")

    @app.get("/api/suppressions")
    def suppressions() -> list[Json]:
        with opened() as db:
            entries = SuppressionStore(db).entries()
        return [{"host": s.host, "since": _iso(s.created_at)} for s in entries]

    @app.delete("/api/suppressions")
    def remove_suppression(body: HostBody) -> Json:
        with opened() as db:
            SuppressionStore(db).remove(body.host)
        return {"removed": True}

    @app.get("/api/audit")
    def audit() -> list[Json]:
        with opened() as db:
            return [e.model_dump(mode="json") for e in AuditLog(db).entries(limit=100)]

    @app.get("/api/export")
    def export() -> PlainTextResponse:
        with opened() as db:
            text = json.dumps(export_all(db), indent=2, ensure_ascii=False)
        return PlainTextResponse(text, media_type="application/json")

    @app.post("/api/delete-all")
    def remove_everything(_: DeleteAllBody) -> Json:
        with opened() as db:
            return dict(delete_all(db))

    # ---------- this computer (read-only, never stored) ----------

    @app.get("/api/device")
    def device() -> Json:
        programs = listeners()
        return {
            "checks": [c.model_dump(mode="json") for c in checklist()],
            "listeners": None if programs is None else [p.model_dump() for p in programs],
        }

    app.mount("/", StaticFiles(directory=WEBUI, html=True))
    return app


def _action(request: ActionRequest) -> Json:
    return request.model_dump(mode="json")


def _iso(at: datetime) -> str:
    return at.isoformat()
