import os
import re
import uuid
import json
import httpx
from pathlib import Path
from typing import List, Optional

import strawberry
from strawberry.fastapi import GraphQLRouter
from strawberry.file_uploads import Upload
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.middleware.cors import CORSMiddleware

from database.db import get_conn, init_db, compute_risk_rating

init_db()

# Defaulting to 7b for fast LAN workshop responsiveness; swap to "qwen2.5:32b" for heavy final drafts
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:7b")
OLLAMA_URL = "http://127.0.0.1:11434/api/generate"

UPLOAD_DIR = Path(__file__).parent / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
MAX_FILE_SIZE = 25 * 1024 * 1024  # 25 MB

ALLOWED_EXTS = {".pdf", ".docx", ".doc", ".xlsx", ".xls", ".csv", ".png", ".jpg", ".jpeg", ".txt", ".md"}

# Phase 6 Key Glossary Terms for Inline Tooltips
GLOSSARY = [
    {"term": "Vulnerability / Enabling Condition", "definition": "A feature, weakness, circumstance, or operating condition that could make a corruption event easier to carry out, harder to prevent, or harder to detect. It is not the corruption event itself."},
    {"term": "Possible Corruption Event", "definition": "The specific prospective corrupt act or misuse that could happen. Not a finding that misconduct has occurred."},
    {"term": "Inherent Risk", "definition": "The risk before giving credit to existing controls. Existing controls do not lower the initial inherent likelihood, consequence, or risk."},
    {"term": "Residual Risk", "definition": "The risk that remains for the same possible corruption event after considering credible effects of existing controls. Never calculated by subtracting a control score."},
    {"term": "Control Design Judgment", "definition": "Assesses whether a control is appropriately directed at the identified risk (Adequate, Partially Adequate, or Inadequate)."},
    {"term": "Control Actual Operation", "definition": "Assesses whether evidence shows the control operates in practice (Effective, Partially Effective, Ineffective, or Not Yet Assessable)."},
    {"term": "Not Yet Assessable", "definition": "An assessment status used when available evidence is insufficient to judge actual control operation. It does not mean the control is ineffective."},
    {"term": "Verification Status", "definition": "Shows how fully material evidence supporting a judgment has been checked (Verified, Partly Verified, or Not Yet Verified)."},
]

# ---------- GraphQL Types ----------

@strawberry.type
class GlossaryTerm:
    term: str
    definition: str

@strawberry.type
class Assessment:
    assessment_id: str
    psi_name: str
    title: str
    purpose: str
    scope: str
    period_date: str
    units_covered: str
    team: str
    authority_basis: str
    scope_limitations: str

@strawberry.type
class ProcessItem:
    process_id: str
    assessment_id: str
    name: str
    why_it_matters: str
    risk_factors: str
    evidence_basis: str
    selection_decision: str
    decision_reason: str
    info_gap: str

@strawberry.type
class ProcessPoint:
    process_point_id: str
    process_id: str
    step_activity: str
    actual_practice: str
    responsible_actor: str
    inputs_info: str
    output_decision: str
    exposure_points: str

@strawberry.type
class Vulnerability:
    vulnerability_id: str
    process_id: str
    process_point_id: Optional[str]
    condition_text: str
    why_it_matters: str
    root_cause: str
    evidence_basis: str
    source_ref: str
    verification_status: str

@strawberry.type
class RiskItem:
    risk_id: str
    process_id: str
    process_point_id: Optional[str]
    vulnerability_id: Optional[str]
    corruption_event: str
    scheme_typology: str
    consequence_areas_json: str
    inherent_likelihood: str
    inherent_consequence: str
    inherent_risk: str
    inherent_rationale: str
    evidence_source: str
    verification_status: str

@strawberry.type
class ControlItem:
    control_id: str
    risk_id: str
    existing_control: str
    intended_effect: str
    responsible_unit: str
    design_judgment: str
    actual_operation: str
    evidence_basis: str
    source_ref: str
    verification_status: str
    control_deficiency: str

@strawberry.type
class ResidualAssessment:
    risk_id: str
    overall_controls_conclusion: str
    residual_likelihood: str
    likelihood_rationale: str
    residual_consequence: str
    consequence_rationale: str
    residual_risk: str
    important_uncertainty: str

@strawberry.type
class TreatmentItem:
    treatment_id: str
    risk_id: str
    control_deficiency: str
    proposed_action: str
    responsible_unit: str
    target_date: str
    expected_result: str
    monitoring_evidence: str
    management_status: str

@strawberry.type
class EvidenceFile:
    id: int
    assessment_id: str
    risk_id: Optional[str]
    control_id: Optional[str]
    original_filename: str
    stored_filename: str
    mime_type: Optional[str]
    file_size: Optional[int]
    uploaded_by: str
    uploaded_at: str

@strawberry.type
class ReportDraft:
    id: int
    assessment_id: str
    model_used: str
    draft_content: str
    created_at: str

# ---------- Queries ----------

@strawberry.type
class Query:
    @strawberry.field
    def glossary_terms(self) -> List[GlossaryTerm]:
        return [GlossaryTerm(**g) for g in GLOSSARY]

    @strawberry.field
    def assessments(self) -> List[Assessment]:
        with get_conn() as conn:
            rows = conn.execute("SELECT * FROM assessments ORDER BY created_at DESC").fetchall()
            return [Assessment(**{k: r[k] for k in Assessment.__annotations__}) for r in rows]

    @strawberry.field
    def processes(self, assessment_id: str) -> List[ProcessItem]:
        with get_conn() as conn:
            rows = conn.execute("SELECT * FROM processes WHERE assessment_id = ?", (assessment_id,)).fetchall()
            return [ProcessItem(**dict(r)) for r in rows]

    @strawberry.field
    def process_points(self, process_id: str) -> List[ProcessPoint]:
        with get_conn() as conn:
            rows = conn.execute("SELECT * FROM process_points WHERE process_id = ?", (process_id,)).fetchall()
            return [ProcessPoint(**dict(r)) for r in rows]

    @strawberry.field
    def vulnerabilities(self, process_id: str) -> List[Vulnerability]:
        with get_conn() as conn:
            rows = conn.execute("SELECT * FROM vulnerabilities WHERE process_id = ?", (process_id,)).fetchall()
            return [Vulnerability(**dict(r)) for r in rows]

    @strawberry.field
    def risks(self, process_id: str) -> List[RiskItem]:
        with get_conn() as conn:
            rows = conn.execute("SELECT * FROM risks WHERE process_id = ?", (process_id,)).fetchall()
            return [RiskItem(**dict(r)) for r in rows]

    @strawberry.field
    def controls(self, risk_id: str) -> List[ControlItem]:
        with get_conn() as conn:
            rows = conn.execute("SELECT * FROM controls WHERE risk_id = ?", (risk_id,)).fetchall()
            return [ControlItem(**dict(r)) for r in rows]

    @strawberry.field
    def residual_assessment(self, risk_id: str) -> Optional[ResidualAssessment]:
        with get_conn() as conn:
            row = conn.execute("SELECT * FROM residual_assessments WHERE risk_id = ?", (risk_id,)).fetchone()
            return ResidualAssessment(**dict(row)) if row else None

    @strawberry.field
    def treatments(self, risk_id: str) -> List[TreatmentItem]:
        with get_conn() as conn:
            rows = conn.execute("SELECT * FROM treatments WHERE risk_id = ?", (risk_id,)).fetchall()
            return [TreatmentItem(**dict(r)) for r in rows]

    @strawberry.field
    def evidence_files(self, assessment_id: str) -> List[EvidenceFile]:
        with get_conn() as conn:
            rows = conn.execute("SELECT * FROM evidence_files WHERE assessment_id = ? ORDER BY uploaded_at DESC", (assessment_id,)).fetchall()
            return [EvidenceFile(**dict(r)) for r in rows]

    @strawberry.field
    def reports(self, assessment_id: str) -> List[ReportDraft]:
        with get_conn() as conn:
            rows = conn.execute("SELECT * FROM reports WHERE assessment_id = ? ORDER BY created_at DESC", (assessment_id,)).fetchall()
            return [ReportDraft(**dict(r)) for r in rows]

# ---------- Mutations ----------

@strawberry.type
class Mutation:
    @strawberry.mutation
    def save_assessment(
        self,
        assessment_id: str,
        psi_name: str,
        title: str,
        purpose: str,
        scope: str,
        period_date: str,
        units_covered: str,
        team: str,
        authority_basis: str = "",
        scope_limitations: str = "",
    ) -> Assessment:
        with get_conn() as conn:
            conn.execute("""
                INSERT INTO assessments (assessment_id, psi_name, title, purpose, scope, period_date, units_covered, team, authority_basis, scope_limitations)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(assessment_id) DO UPDATE SET
                    psi_name=excluded.psi_name, title=excluded.title, purpose=excluded.purpose,
                    scope=excluded.scope, period_date=excluded.period_date, units_covered=excluded.units_covered,
                    team=excluded.team, authority_basis=excluded.authority_basis, scope_limitations=excluded.scope_limitations
            """, (assessment_id, psi_name, title, purpose, scope, period_date, units_covered, team, authority_basis, scope_limitations))
        return Assessment(assessment_id, psi_name, title, purpose, scope, period_date, units_covered, team, authority_basis, scope_limitations)

    @strawberry.mutation
    def save_process(
        self,
        process_id: str,
        assessment_id: str,
        name: str,
        why_it_matters: str,
        risk_factors: str,
        evidence_basis: str,
        selection_decision: str,
        decision_reason: str,
        info_gap: str = "",
    ) -> ProcessItem:
        with get_conn() as conn:
            conn.execute("""
                INSERT INTO processes (process_id, assessment_id, name, why_it_matters, risk_factors, evidence_basis, selection_decision, decision_reason, info_gap)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(process_id) DO UPDATE SET
                    name=excluded.name, why_it_matters=excluded.why_it_matters, risk_factors=excluded.risk_factors,
                    evidence_basis=excluded.evidence_basis, selection_decision=excluded.selection_decision,
                    decision_reason=excluded.decision_reason, info_gap=excluded.info_gap
            """, (process_id, assessment_id, name, why_it_matters, risk_factors, evidence_basis, selection_decision, decision_reason, info_gap))
        return ProcessItem(process_id, assessment_id, name, why_it_matters, risk_factors, evidence_basis, selection_decision, decision_reason, info_gap)

    @strawberry.mutation
    def save_risk(
        self,
        risk_id: str,
        process_id: str,
        corruption_event: str,
        inherent_likelihood: str = "",
        inherent_consequence: str = "",
        inherent_rationale: str = "",
        consequence_areas_json: str = "{}",
        scheme_typology: str = "",
        process_point_id: Optional[str] = None,
        vulnerability_id: Optional[str] = None,
        evidence_source: str = "",
        verification_status: str = "Not Yet Verified",
    ) -> RiskItem:
        inherent_risk = compute_risk_rating(inherent_likelihood, inherent_consequence)
        with get_conn() as conn:
            conn.execute("""
                INSERT INTO risks (risk_id, process_id, process_point_id, vulnerability_id, corruption_event, scheme_typology, consequence_areas_json, inherent_likelihood, inherent_consequence, inherent_risk, inherent_rationale, evidence_source, verification_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(risk_id) DO UPDATE SET
                    process_point_id=excluded.process_point_id, vulnerability_id=excluded.vulnerability_id,
                    corruption_event=excluded.corruption_event, scheme_typology=excluded.scheme_typology,
                    consequence_areas_json=excluded.consequence_areas_json,
                    inherent_likelihood=excluded.inherent_likelihood, inherent_consequence=excluded.inherent_consequence,
                    inherent_risk=excluded.inherent_risk, inherent_rationale=excluded.inherent_rationale,
                    evidence_source=excluded.evidence_source, verification_status=excluded.verification_status
            """, (risk_id, process_id, process_point_id, vulnerability_id, corruption_event, scheme_typology, consequence_areas_json, inherent_likelihood, inherent_consequence, inherent_risk, inherent_rationale, evidence_source, verification_status))
        return RiskItem(risk_id, process_id, process_point_id, vulnerability_id, corruption_event, scheme_typology, consequence_areas_json, inherent_likelihood, inherent_consequence, inherent_risk, inherent_rationale, evidence_source, verification_status)

    @strawberry.mutation
    def save_control(
        self,
        control_id: str,
        risk_id: str,
        existing_control: str,
        intended_effect: str,
        evidence_basis: str,
        source_ref: str,
        responsible_unit: str = "",
        design_judgment: str = "Pending",
        actual_operation: str = "Not Yet Assessable",
        verification_status: str = "Not Yet Verified",
        control_deficiency: str = "",
    ) -> ControlItem:
        with get_conn() as conn:
            conn.execute("""
                INSERT INTO controls (control_id, risk_id, existing_control, intended_effect, responsible_unit, design_judgment, actual_operation, evidence_basis, source_ref, verification_status, control_deficiency)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(control_id) DO UPDATE SET
                    existing_control=excluded.existing_control, intended_effect=excluded.intended_effect,
                    responsible_unit=excluded.responsible_unit, design_judgment=excluded.design_judgment,
                    actual_operation=excluded.actual_operation, evidence_basis=excluded.evidence_basis,
                    source_ref=excluded.source_ref, verification_status=excluded.verification_status,
                    control_deficiency=excluded.control_deficiency
            """, (control_id, risk_id, existing_control, intended_effect, responsible_unit, design_judgment, actual_operation, evidence_basis, source_ref, verification_status, control_deficiency))
        return ControlItem(control_id, risk_id, existing_control, intended_effect, responsible_unit, design_judgment, actual_operation, evidence_basis, source_ref, verification_status, control_deficiency)

    @strawberry.mutation
    def save_residual_assessment(
        self,
        risk_id: str,
        overall_controls_conclusion: str,
        residual_likelihood: str,
        likelihood_rationale: str,
        residual_consequence: str,
        consequence_rationale: str,
        important_uncertainty: str = "",
    ) -> ResidualAssessment:
        residual_risk = compute_risk_rating(residual_likelihood, residual_consequence)
        with get_conn() as conn:
            conn.execute("""
                INSERT INTO residual_assessments (risk_id, overall_controls_conclusion, residual_likelihood, likelihood_rationale, residual_consequence, consequence_rationale, residual_risk, important_uncertainty)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(risk_id) DO UPDATE SET
                    overall_controls_conclusion=excluded.overall_controls_conclusion,
                    residual_likelihood=excluded.residual_likelihood, likelihood_rationale=excluded.likelihood_rationale,
                    residual_consequence=excluded.residual_consequence, consequence_rationale=excluded.consequence_rationale,
                    residual_risk=excluded.residual_risk, important_uncertainty=excluded.important_uncertainty
            """, (risk_id, overall_controls_conclusion, residual_likelihood, likelihood_rationale, residual_consequence, consequence_rationale, residual_risk, important_uncertainty))
        return ResidualAssessment(risk_id, overall_controls_conclusion, residual_likelihood, likelihood_rationale, residual_consequence, consequence_rationale, residual_risk, important_uncertainty)

    @strawberry.mutation
    async def upload_evidence(
        self,
        assessment_id: str,
        file: Upload,
        risk_id: Optional[str] = None,
        control_id: Optional[str] = None,
        uploaded_by: str = "Assessor",
    ) -> EvidenceFile:
        raw_name = file.filename or "evidence"
        ext = Path(raw_name).suffix.lower()
        if ext not in ALLOWED_EXTS:
            raise ValueError(f"Unsupported file extension: {ext}")

        content = await file.read()
        if len(content) > MAX_FILE_SIZE:
            raise ValueError("File exceeds 25 MB limit.")

        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", Path(raw_name).name)
        stored_filename = f"{uuid.uuid4().hex}_{safe_name}"

        session_dir = UPLOAD_DIR / re.sub(r"[^a-zA-Z0-9_-]", "_", assessment_id)
        session_dir.mkdir(parents=True, exist_ok=True)
        file_path = (session_dir / stored_filename).resolve()
        if not str(file_path).startswith(str(UPLOAD_DIR.resolve())):
            raise ValueError("Invalid file path.")

        file_path.write_bytes(content)

        with get_conn() as conn:
            cur = conn.execute("""
                INSERT INTO evidence_files (assessment_id, risk_id, control_id, original_filename, stored_filename, mime_type, file_size, uploaded_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (assessment_id, risk_id, control_id, raw_name, stored_filename, file.content_type, len(content), uploaded_by))
            row = conn.execute("SELECT * FROM evidence_files WHERE id = ?", (cur.lastrowid,)).fetchone()
            return EvidenceFile(**dict(row))

    @strawberry.mutation
    async def draft_cra_report(self, assessment_id: str) -> ReportDraft:
        with get_conn() as conn:
            assessment = conn.execute("SELECT * FROM assessments WHERE assessment_id = ?", (assessment_id,)).fetchone()
            if not assessment:
                raise ValueError(f"Assessment {assessment_id} not found.")
            processes = [dict(r) for r in conn.execute("SELECT * FROM processes WHERE assessment_id = ?", (assessment_id,)).fetchall()]
            risks = []
            for p in processes:
                for r in conn.execute("SELECT * FROM risks WHERE process_id = ?", (p["process_id"],)).fetchall():
                    r_dict = dict(r)
                    r_dict["controls"] = [dict(c) for c in conn.execute("SELECT * FROM controls WHERE risk_id = ?", (r["risk_id"],)).fetchall()]
                    res = conn.execute("SELECT * FROM residual_assessments WHERE risk_id = ?", (r["risk_id"],)).fetchone()
                    r_dict["residual"] = dict(res) if res else None
                    r_dict["treatments"] = [dict(t) for t in conn.execute("SELECT * FROM treatments WHERE risk_id = ?", (r["risk_id"],)).fetchall()]
                    risks.append(r_dict)
            files = [dict(f)["original_filename"] for f in conn.execute("SELECT original_filename FROM evidence_files WHERE assessment_id = ?", (assessment_id,)).fetchall()]

        payload = {
            "assessment": dict(assessment),
            "processes": processes,
            "risks_and_controls": risks,
            "attached_evidence": files,
        }

        prompt = f"""You are drafting an IMP Component 2 Corruption Risk Assessment (CRA) Summary and Management Report strictly based on the Phase 6 Revised Draft methodology.
Separate clearly: (1) what the assessment found, (2) what action is being proposed, and (3) what management has actually approved.
Do NOT claim misconduct occurred. Do NOT average consequence areas or subtract control scores.

Structure the Markdown report with these exact 7 sections:
1. Assessment Profile
2. Processes Considered and Selected
3. Principal Vulnerabilities and Corruption Risks
4. Controls and Residual Risk
5. Treatment and Management Action
6. Monitoring and Reassessment
7. Evidence Limitations and Matters Requiring Follow-up

Assessment Data (JSON):
{json.dumps(payload, indent=2)}
"""
        async with httpx.AsyncClient(timeout=180.0) as client:
            resp = await client.post(OLLAMA_URL, json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False})
            resp.raise_for_status()
            draft_text = resp.json().get("response", "")

        with get_conn() as conn:
            cur = conn.execute(
                "INSERT INTO reports (assessment_id, model_used, draft_content) VALUES (?, ?, ?)",
                (assessment_id, OLLAMA_MODEL, draft_text),
            )
            row = conn.execute("SELECT * FROM reports WHERE id = ?", (cur.lastrowid,)).fetchone()
            return ReportDraft(**dict(row))

schema = strawberry.Schema(query=Query, mutation=Mutation)
graphql_app = GraphQLRouter(schema, multipart_uploads_enabled=True)

app = FastAPI(title="IMP CRA Prototype (Phase 6)")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
app.include_router(graphql_app, prefix="/graphql")

@app.get("/files/{assessment_id}/{stored_filename}")
def download_file(assessment_id: str, stored_filename: str):
    safe_dir = re.sub(r"[^a-zA-Z0-9_-]", "_", assessment_id)
    file_path = (UPLOAD_DIR / safe_dir / stored_filename).resolve()
    if not file_path.exists() or not str(file_path).startswith(str(UPLOAD_DIR.resolve())):
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(file_path)

@app.get("/", response_class=HTMLResponse)
def serve_frontend():
    index_path = Path(__file__).parent.parent / "frontend" / "index.html"
    return index_path.read_text(encoding="utf-8") if index_path.exists() else "<h1>Frontend not found</h1>"