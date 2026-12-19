import sqlite3
import json
from pathlib import Path
from typing import Optional

DB_PATH = Path(__file__).parent / "cra.db"

# Exact Phase 6 Section 4.6 4x4 Risk Matrix (No averaging, no score subtraction)
RISK_MATRIX = {
    ("Unlikely", "Limited"): "Low",
    ("Unlikely", "Moderate"): "Low",
    ("Unlikely", "Major"): "Moderate",
    ("Unlikely", "Severe"): "High",

    ("Possible", "Limited"): "Low",
    ("Possible", "Moderate"): "Moderate",
    ("Possible", "Major"): "High",
    ("Possible", "Severe"): "High",

    ("Likely", "Limited"): "Moderate",
    ("Likely", "Moderate"): "High",
    ("Likely", "Major"): "High",
    ("Likely", "Severe"): "Very High",

    ("Very Likely", "Limited"): "High",
    ("Very Likely", "Moderate"): "High",
    ("Very Likely", "Major"): "Very High",
    ("Very Likely", "Severe"): "Very High",
}

def compute_risk_rating(likelihood: Optional[str], consequence: Optional[str]) -> str:
    """Applies the Phase 6 4x4 matrix. Returns 'Pending' if evidence is insufficient."""
    if not likelihood or not consequence:
        return "Pending"
    return RISK_MATRIX.get((likelihood.strip(), consequence.strip()), "Pending")

def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def init_db():
    with get_conn() as conn:
        conn.executescript("""
        -- MODULE 1: Assessment Context & Process Prioritization
        CREATE TABLE IF NOT EXISTS assessments (
            assessment_id TEXT PRIMARY KEY,
            psi_name TEXT NOT NULL,
            title TEXT NOT NULL,
            purpose TEXT NOT NULL,
            scope TEXT NOT NULL,
            period_date TEXT NOT NULL,
            units_covered TEXT NOT NULL,
            team TEXT NOT NULL,
            authority_basis TEXT DEFAULT '',
            scope_limitations TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS processes (
            process_id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL,
            name TEXT NOT NULL,
            why_it_matters TEXT NOT NULL,
            risk_factors TEXT NOT NULL,
            evidence_basis TEXT NOT NULL,
            selection_decision TEXT NOT NULL, -- Select for detailed CRA | Not selected for this assessment cycle | Further information needed
            decision_reason TEXT NOT NULL,
            info_gap TEXT DEFAULT '',
            FOREIGN KEY (assessment_id) REFERENCES assessments(assessment_id) ON DELETE CASCADE
        );

        -- MODULE 2: Process & Vulnerability Analysis
        CREATE TABLE IF NOT EXISTS process_points (
            process_point_id TEXT PRIMARY KEY,
            process_id TEXT NOT NULL,
            step_activity TEXT NOT NULL,
            actual_practice TEXT NOT NULL,
            responsible_actor TEXT NOT NULL,
            inputs_info TEXT DEFAULT '',
            output_decision TEXT DEFAULT '',
            exposure_points TEXT DEFAULT '',
            FOREIGN KEY (process_id) REFERENCES processes(process_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS vulnerabilities (
            vulnerability_id TEXT PRIMARY KEY,
            process_id TEXT NOT NULL,
            process_point_id TEXT,
            condition_text TEXT NOT NULL,
            why_it_matters TEXT NOT NULL,
            root_cause TEXT DEFAULT '',
            evidence_basis TEXT NOT NULL,
            source_ref TEXT NOT NULL,
            verification_status TEXT DEFAULT 'Not Yet Verified', -- Verified | Partly Verified | Not Yet Verified
            FOREIGN KEY (process_id) REFERENCES processes(process_id) ON DELETE CASCADE
        );

        -- MODULE 3: Corruption Risk Identification & Inherent Risk Assessment
        CREATE TABLE IF NOT EXISTS risks (
            risk_id TEXT PRIMARY KEY,
            process_id TEXT NOT NULL,
            process_point_id TEXT,
            vulnerability_id TEXT,
            corruption_event TEXT NOT NULL,
            scheme_typology TEXT DEFAULT '',
            consequence_areas_json TEXT DEFAULT '{}', -- 5 areas (Yes/No + plausible harm)
            inherent_likelihood TEXT DEFAULT '',     -- Unlikely | Possible | Likely | Very Likely
            inherent_consequence TEXT DEFAULT '',    -- Limited | Moderate | Major | Severe
            inherent_risk TEXT DEFAULT 'Pending',    -- Low | Moderate | High | Very High | Pending
            inherent_rationale TEXT DEFAULT '',
            evidence_source TEXT DEFAULT '',
            verification_status TEXT DEFAULT 'Not Yet Verified',
            FOREIGN KEY (process_id) REFERENCES processes(process_id) ON DELETE CASCADE
        );

        -- MODULE 4: Controls & Residual Risk Assessment
        CREATE TABLE IF NOT EXISTS controls (
            control_id TEXT PRIMARY KEY,
            risk_id TEXT NOT NULL,
            existing_control TEXT NOT NULL,
            intended_effect TEXT NOT NULL,
            responsible_unit TEXT DEFAULT '',
            design_judgment TEXT DEFAULT 'Pending',          -- Adequate | Partially Adequate | Inadequate | Pending
            actual_operation TEXT DEFAULT 'Not Yet Assessable', -- Effective | Partially Effective | Ineffective | Not Yet Assessable
            evidence_basis TEXT NOT NULL,
            source_ref TEXT NOT NULL,
            verification_status TEXT DEFAULT 'Not Yet Verified',
            control_deficiency TEXT DEFAULT '',
            FOREIGN KEY (risk_id) REFERENCES risks(risk_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS residual_assessments (
            risk_id TEXT PRIMARY KEY,
            overall_controls_conclusion TEXT NOT NULL,
            residual_likelihood TEXT DEFAULT '',
            likelihood_rationale TEXT NOT NULL,
            residual_consequence TEXT DEFAULT '',
            consequence_rationale TEXT NOT NULL,
            residual_risk TEXT DEFAULT 'Pending',
            important_uncertainty TEXT DEFAULT '',
            FOREIGN KEY (risk_id) REFERENCES risks(risk_id) ON DELETE CASCADE
        );

        -- MODULE 5: Risk Response, Treatment, Monitoring & Reassessment
        CREATE TABLE IF NOT EXISTS treatments (
            treatment_id TEXT PRIMARY KEY,
            risk_id TEXT NOT NULL,
            control_deficiency TEXT DEFAULT '',
            proposed_action TEXT NOT NULL,
            responsible_unit TEXT DEFAULT '',
            target_date TEXT DEFAULT '',
            expected_result TEXT NOT NULL,
            monitoring_evidence TEXT NOT NULL,
            management_status TEXT DEFAULT 'Proposed',
            FOREIGN KEY (risk_id) REFERENCES risks(risk_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS monitoring_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            risk_id TEXT NOT NULL,
            treatment_id TEXT,
            implementation_status TEXT DEFAULT 'Not started', -- Not started | In progress | Completed | Deferred | Discontinued
            evidence_of_impl TEXT DEFAULT '',
            monitoring_result TEXT DEFAULT '',
            reassessment_trigger TEXT DEFAULT '',
            reassessment_date TEXT DEFAULT '',
            updated_likelihood TEXT DEFAULT '',
            updated_consequence TEXT DEFAULT '',
            updated_risk TEXT DEFAULT 'Pending',
            reason_for_change TEXT DEFAULT '',
            new_evidence TEXT DEFAULT '',
            further_action TEXT DEFAULT '',
            FOREIGN KEY (risk_id) REFERENCES risks(risk_id) ON DELETE CASCADE
        );

        -- SUPPORTING: Evidence Files & AI Reports
        CREATE TABLE IF NOT EXISTS evidence_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            assessment_id TEXT NOT NULL,
            risk_id TEXT,
            control_id TEXT,
            original_filename TEXT NOT NULL,
            stored_filename TEXT NOT NULL,
            mime_type TEXT,
            file_size INTEGER,
            uploaded_by TEXT DEFAULT 'Assessor',
            uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (assessment_id) REFERENCES assessments(assessment_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            assessment_id TEXT NOT NULL,
            model_used TEXT NOT NULL,
            draft_content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (assessment_id) REFERENCES assessments(assessment_id) ON DELETE CASCADE
        );
        """)
    conn.close()

if __name__ == "__main__":
    init_db()
    print(f"Database initialized at {DB_PATH}")