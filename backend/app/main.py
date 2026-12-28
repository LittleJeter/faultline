import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Body, Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import Base, EnvironmentRecord, RuleToggle, SessionLocal, engine, get_db
from app.detections.engine import load_rules
from app.security import AppSecHardeningMiddleware, read_upload_bounded
from app.service import (
    analyze_active_environment,
    build_audit_report,
    build_overview,
    clear_environment_reviews,
    get_principal_dossier_payload,
    import_custom_snapshot,
    list_account_review,
    list_rules_payload,
    record_replay_run,
    seed_defaults,
    simulate_principal_access,
    update_principal_review_state,
    verify_or_apply_patch,
    verify_or_apply_principal_trim,
)


def bootstrap() -> None:
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_defaults(db)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    bootstrap()
    yield


_is_prod = settings.env.lower() == "production"
app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Faultline — Cloud IAM Attack-Path & Detection Coverage Lab",
    lifespan=lifespan,
    docs_url=None if _is_prod else "/docs",
    redoc_url=None if _is_prod else "/redoc",
    openapi_url=None if _is_prod else "/openapi.json",
)

app.add_middleware(AppSecHardeningMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class RuleToggleBody(BaseModel):
    enabled: bool


class PatchVerifyBody(BaseModel):
    apply: bool = False


class JsonImportBody(BaseModel):
    name: str = Field(default="Imported Cloud Snapshot", min_length=1, max_length=160)
    description: str = Field(default="", max_length=2_000)
    document: dict[str, Any]


class PrincipalReviewBody(BaseModel):
    arn: str = Field(min_length=8, max_length=300)
    decision: str | None = Field(default=None, max_length=48)
    archetype_override: str | None = Field(default="__unset__", max_length=64)
    notes: str | None = Field(default=None, max_length=4_000)


class PrincipalTrimBody(BaseModel):
    arn: str = Field(min_length=8, max_length=300)
    apply: bool = False


class PrincipalSimulateBody(BaseModel):
    arn: str = Field(min_length=8, max_length=300)
    action: str = Field(min_length=3, max_length=128)
    resource: str = Field(default="*", min_length=1, max_length=512)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": settings.app_name}


@app.get("/api/v1/overview")
def api_overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    return build_overview(db)


@app.get("/api/v1/environments")
def api_list_environments(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    envs = db.scalars(select(EnvironmentRecord).order_by(EnvironmentRecord.is_builtin.desc())).all()
    return [
        {
            "slug": e.slug,
            "name": e.name,
            "source_kind": e.source_kind,
            "description": e.description,
            "is_active": e.is_active,
            "is_builtin": e.is_builtin,
            "patches_applied_count": len(e.patches_applied or []),
        }
        for e in envs
    ]


@app.post("/api/v1/environments/{slug}/activate")
def api_activate_environment(slug: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    target = db.get(EnvironmentRecord, slug)
    if not target:
        raise HTTPException(status_code=404, detail=f"Environment '{slug}' not found")
    for e in db.scalars(select(EnvironmentRecord)).all():
        e.is_active = e.slug == slug
    db.commit()
    return build_overview(db)


@app.post("/api/v1/environments/{slug}/reset")
def api_reset_environment(slug: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    target = db.get(EnvironmentRecord, slug)
    if not target:
        raise HTTPException(status_code=404, detail=f"Environment '{slug}' not found")
    target.snapshot_data = target.original_snapshot_data
    target.patches_applied = []
    clear_environment_reviews(db, slug)
    # Also reset detection rule toggles back to defaults when resetting a built-in lab
    by_id = {r.id: r.enabled_by_default for r in load_rules()}
    for t in db.scalars(select(RuleToggle)).all():
        if t.rule_id in by_id:
            t.enabled = by_id[t.rule_id]
    db.commit()
    return build_overview(db)


@app.post("/api/v1/environments/upload")
async def api_upload_snapshot(
    name: str = Query(default="Uploaded Snapshot", max_length=160),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    raw_bytes = await read_upload_bounded(file, settings.max_upload_mb * 1024 * 1024)
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
        import_custom_snapshot(db, name=name or (file.filename or "Snapshot"), raw_data=parsed)
        return build_overview(db)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/environments/import-json")
def api_import_json(
    payload: JsonImportBody = Body(...), db: Session = Depends(get_db)
) -> dict[str, Any]:
    try:
        import_custom_snapshot(
            db, name=payload.name, raw_data=payload.document, description=payload.description
        )
        return build_overview(db)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/v1/paths")
def api_list_paths(
    coverage_state: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    _, _, paths, _ = analyze_active_environment(db, include_remediation=False)
    if coverage_state:
        paths = [p for p in paths if p["coverage_state"] == coverage_state]
    return paths


@app.get("/api/v1/paths/{target_pid}")
def api_get_path(target_pid: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    _, _, paths, _ = analyze_active_environment(db, include_remediation=True)
    found = next((p for p in paths if p["id"] == target_pid), None)
    if not found:
        raise HTTPException(status_code=404, detail=f"Path '{target_pid}' not found")
    return found


@app.post("/api/v1/paths/{target_pid}/replay")
def api_replay_path(target_pid: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        return record_replay_run(db, target_pid)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/v1/paths/{target_pid}/verify-patch")
def api_verify_patch(
    target_pid: str,
    payload: PatchVerifyBody = Body(default=PatchVerifyBody()),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        return verify_or_apply_patch(db, target_pid, apply=payload.apply)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/v1/rules")
def api_list_rules(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    return list_rules_payload(db)


@app.patch("/api/v1/rules/{rule_id}/toggle")
def api_toggle_rule(
    rule_id: str, payload: RuleToggleBody, db: Session = Depends(get_db)
) -> dict[str, Any]:
    valid_ids = {r.id for r in load_rules()}
    if rule_id not in valid_ids:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found")
    toggle = db.get(RuleToggle, rule_id)
    if toggle is None:
        toggle = RuleToggle(rule_id=rule_id, enabled=payload.enabled)
        db.add(toggle)
    else:
        toggle.enabled = payload.enabled
    db.commit()
    return {"rule_id": rule_id, "enabled": payload.enabled, "overview": build_overview(db)}


@app.get("/api/v1/principals")
def api_list_principals(db: Session = Depends(get_db)) -> dict[str, Any]:
    return list_account_review(db)


@app.get("/api/v1/principals/dossier")
def api_get_principal_dossier(
    arn: str = Query(..., description="Full IAM principal ARN"),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        return get_principal_dossier_payload(db, arn)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.patch("/api/v1/principals/review")
def api_update_principal_review(
    payload: PrincipalReviewBody, db: Session = Depends(get_db)
) -> dict[str, Any]:
    try:
        return update_principal_review_state(
            db,
            principal_arn=payload.arn,
            decision=payload.decision,
            archetype_override=payload.archetype_override,
            notes=payload.notes,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/principals/trim")
def api_trim_principal(
    payload: PrincipalTrimBody, db: Session = Depends(get_db)
) -> dict[str, Any]:
    try:
        return verify_or_apply_principal_trim(db, principal_arn=payload.arn, apply=payload.apply)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/principals/simulate")
def api_simulate_principal(
    payload: PrincipalSimulateBody, db: Session = Depends(get_db)
) -> dict[str, Any]:
    try:
        return simulate_principal_access(
            db,
            principal_arn=payload.arn,
            action=payload.action,
            resource=payload.resource,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/v1/export/report")
def api_export_report(db: Session = Depends(get_db)) -> dict[str, Any]:
    return build_audit_report(db)


FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if FRONTEND_DIST.is_dir():
    resolved_dist = FRONTEND_DIST.resolve()
    assets_dir = resolved_dist / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str) -> FileResponse:
        if full_path:
            candidate = (resolved_dist / full_path).resolve()
            if (
                candidate.is_relative_to(resolved_dist)
                and candidate.is_file()
                and not any(p.startswith(".") for p in candidate.relative_to(resolved_dist).parts)
            ):
                return FileResponse(candidate)
        return FileResponse(resolved_dist / "index.html")
