"""
Innovix GovSafe Scrubber - LITE Edition
A streamlined local-only tool for detecting and anonymizing PII in datasets.
Version 1.0.0 LITE

FREE VERSION - Core Features Only
Upgrade to Enterprise Edition for:
- All 14+ PII entity types
- Batch file processing
- Multiple masking strategies
- Excel & JSON export
- Encryption support
- Custom regex patterns
- Compliance mode presets
- And more!
"""

import re
import io
import sys
import os
from datetime import datetime
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass, field
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError

# Configure spaCy model path for PyInstaller frozen environment
def _configure_spacy_for_frozen():
    """Configure spaCy to find models in PyInstaller bundle."""
    if getattr(sys, 'frozen', False):
        bundle_dir = sys._MEIPASS
        if bundle_dir not in sys.path:
            sys.path.insert(0, bundle_dir)
        os.environ['SPACY_DATA'] = bundle_dir

_configure_spacy_for_frozen()

import streamlit as st
import pandas as pd
from faker import Faker
from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
from presidio_anonymizer import AnonymizerEngine

# ============================================================================
# CONFIGURATION & CONSTANTS
# ============================================================================

APP_VERSION = "1.0.0"
APP_NAME = "GovSafe Scrubber LITE"
APP_EDITION = "FREE"

# Lite version: Only 4 core PII entity types
PII_ENTITIES_LITE = {
    "PERSON": {"label": "Person Names", "icon": "👤"},
    "EMAIL_ADDRESS": {"label": "Email Addresses", "icon": "📧"},
    "PHONE_NUMBER": {"label": "Phone Numbers", "icon": "📞"},
    "US_SSN": {"label": "Social Security Numbers", "icon": "🔢"},
}

# Enterprise features (shown but disabled)
ENTERPRISE_FEATURES = [
    "10+ additional PII types (Credit Cards, Passports, IPs, etc.)",
    "Batch file processing",
    "Multiple masking strategies (Partial, Redact, Hash)",
    "Excel & JSON export formats",
    "Encrypted output files",
    "Custom regex patterns",
    "Compliance presets (HIPAA, GDPR, FISMA, etc.)",
    "Configuration profiles",
    "Detailed audit reports",
    "Data dictionary export",
    "Referential integrity options",
]

# ============================================================================
# DATA CLASSES
# ============================================================================

@dataclass
class DetectionResult:
    """Represents a single PII detection."""
    row_idx: int
    column: str
    entity_type: str
    original_value: str
    start: int
    end: int
    score: float
    anonymized_value: Optional[str] = None
    selected: bool = True

@dataclass
class ProcessingStats:
    """Statistics from processing."""
    total_cells: int = 0
    cells_with_pii: int = 0
    detections_by_type: Dict[str, int] = field(default_factory=dict)
    processing_time_seconds: float = 0.0

# ============================================================================
# UTILITY CLASSES
# ============================================================================

class SimpleFakerReplacer:
    """Simple faker-based replacement for PII."""

    def __init__(self):
        self._fake = Faker()
        self._mapping: Dict[str, str] = {}

    def get_replacement(self, entity_type: str, original_value: str) -> str:
        """Get consistent replacement for a value."""
        key = f"{entity_type}:{original_value}"

        if key not in self._mapping:
            self._mapping[key] = self._generate(entity_type)

        return self._mapping[key]

    def _generate(self, entity_type: str) -> str:
        """Generate fake data based on entity type."""
        generators = {
            "PERSON": self._fake.name,
            "EMAIL_ADDRESS": self._fake.email,
            "PHONE_NUMBER": self._fake.phone_number,
            "US_SSN": self._fake.ssn,
        }
        generator = generators.get(entity_type, lambda: f"[{entity_type}]")
        return generator()

    def clear(self):
        """Clear mappings."""
        self._mapping.clear()

# ============================================================================
# CORE PROCESSING FUNCTIONS
# ============================================================================

def _create_analyzer_with_timeout(timeout_seconds: int = 60) -> AnalyzerEngine:
    """Create analyzer engine with timeout."""
    def _create():
        import spacy
        try:
            nlp = spacy.load("en_core_web_lg")
        except OSError as e:
            try:
                import en_core_web_lg
                nlp = en_core_web_lg.load()
            except Exception as inner_e:
                raise RuntimeError(
                    f"Could not load spaCy model. Error: {e}. Import error: {inner_e}"
                )

        from presidio_analyzer.nlp_engine import NlpEngineProvider
        nlp_configuration = {
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_lg"}],
        }
        nlp_engine = NlpEngineProvider(nlp_configuration=nlp_configuration).create_engine()
        return AnalyzerEngine(nlp_engine=nlp_engine)

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(_create)
        try:
            return future.result(timeout=timeout_seconds)
        except FuturesTimeoutError:
            raise RuntimeError(f"Analyzer initialization timed out after {timeout_seconds}s")

def get_analyzer() -> AnalyzerEngine:
    """Get or create the analyzer engine."""
    if 'cached_analyzer' in st.session_state and st.session_state.cached_analyzer is not None:
        return st.session_state.cached_analyzer

    analyzer = _create_analyzer_with_timeout(timeout_seconds=120)
    st.session_state.cached_analyzer = analyzer
    return analyzer

def analyze_dataframe(
    df: pd.DataFrame,
    analyzer: AnalyzerEngine,
    selected_entities: List[str],
    progress_callback=None
) -> List[DetectionResult]:
    """Analyze dataframe for PII."""
    detections = []
    total_cells = len(df.columns) * len(df)
    processed = 0

    for col in df.columns:
        for idx in df.index:
            value = df.at[idx, col]

            if pd.notna(value) and str(value).strip():
                text = str(value)

                try:
                    results = analyzer.analyze(
                        text=text,
                        entities=selected_entities,
                        language="en"
                    )

                    for result in results:
                        detections.append(DetectionResult(
                            row_idx=idx,
                            column=col,
                            entity_type=result.entity_type,
                            original_value=text[result.start:result.end],
                            start=result.start,
                            end=result.end,
                            score=result.score
                        ))
                except Exception:
                    pass

            processed += 1
            if progress_callback and total_cells > 0:
                progress_callback(processed / total_cells)

    return detections

def anonymize_dataframe(
    df: pd.DataFrame,
    detections: List[DetectionResult],
    replacer: SimpleFakerReplacer
) -> Tuple[pd.DataFrame, List[DetectionResult]]:
    """Apply anonymization to dataframe."""
    df_clean = df.copy()

    cell_detections = defaultdict(list)
    for det in detections:
        if det.selected:
            cell_detections[(det.row_idx, det.column)].append(det)

    for (row_idx, col), dets in cell_detections.items():
        if col not in df_clean.columns:
            continue

        text = str(df_clean.at[row_idx, col])
        sorted_dets = sorted(dets, key=lambda x: x.start, reverse=True)

        for det in sorted_dets:
            replacement = replacer.get_replacement(det.entity_type, det.original_value)
            det.anonymized_value = replacement
            text = text[:det.start] + replacement + text[det.end:]

        df_clean.at[row_idx, col] = text

    return df_clean, detections

def generate_simple_report(
    filename: str,
    stats: ProcessingStats,
    detections: List[DetectionResult]
) -> str:
    """Generate a simple report."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    report = f"""
================================================================================
              GOVSAFE SCRUBBER LITE - PROCESSING REPORT
================================================================================

Report Generated: {timestamp}
Original File: {filename}
Edition: FREE (Lite)

SUMMARY
-------
Total PII Instances Found: {sum(stats.detections_by_type.values())}
Processing Time: {stats.processing_time_seconds:.2f} seconds

PII BREAKDOWN
-------------
"""
    for entity_type, count in sorted(stats.detections_by_type.items(), key=lambda x: -x[1]):
        label = PII_ENTITIES_LITE.get(entity_type, {}).get('label', entity_type)
        report += f"  {label}: {count}\n"

    report += f"""
--------------------------------------------------------------------------------
                         LITE VERSION LIMITATIONS
--------------------------------------------------------------------------------
This report was generated with GovSafe Scrubber LITE (Free Edition).

Upgrade to ENTERPRISE for:
  - Comprehensive audit reports with full details
  - Executive summaries for compliance documentation
  - Data dictionary export for referential integrity
  - And many more features!

================================================================================
           Processed locally - No data transmitted externally
================================================================================
"""
    return report

# ============================================================================
# SESSION STATE
# ============================================================================

def init_session_state():
    """Initialize session state."""
    defaults = {
        'processed_df': None,
        'original_df': None,
        'detections': [],
        'stats': None,
        'replacer': SimpleFakerReplacer(),
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value

# ============================================================================
# UI COMPONENTS
# ============================================================================

def render_header():
    """Render the application header."""
    st.markdown("""
        <style>
        .main-header { text-align: center; padding: 1rem 0; border-bottom: 2px solid #4a5568; margin-bottom: 1.5rem; }
        .main-title { font-size: 2.2rem; font-weight: 700; color: #e2e8f0; margin-bottom: 0.25rem; }
        .lite-badge { background: linear-gradient(135deg, #2d3748 0%, #4a5568 100%); border: 1px solid #718096; border-radius: 4px; padding: 0.25rem 0.75rem; display: inline-block; font-size: 0.8rem; color: #a0aec0; margin-bottom: 0.5rem; }
        .subtitle { font-size: 0.95rem; color: #a0aec0; }
        .security-badge { background: linear-gradient(135deg, #1a472a 0%, #2d5a3d 100%); border: 1px solid #48bb78; border-radius: 8px; padding: 0.5rem 1rem; display: inline-flex; align-items: center; gap: 0.5rem; margin: 0.75rem auto; font-weight: 600; color: #9ae6b4; font-size: 0.85rem; }
        .upgrade-banner { background: linear-gradient(135deg, #553c9a 0%, #6b46c1 100%); border: 1px solid #9f7aea; border-radius: 8px; padding: 1rem; margin: 1rem 0; text-align: center; }
        .upgrade-title { font-size: 1.1rem; font-weight: 700; color: #faf5ff; margin-bottom: 0.5rem; }
        .upgrade-text { color: #e9d8fd; font-size: 0.85rem; }
        .success-box { background: #1a472a; border: 1px solid #48bb78; border-radius: 8px; padding: 1rem; margin: 1rem 0; text-align: center; }
        .footer { text-align: center; padding: 1.5rem 0; color: #718096; font-size: 0.75rem; border-top: 1px solid #4a5568; margin-top: 2rem; }
        </style>
    """, unsafe_allow_html=True)

    st.markdown(f"""
        <div class="main-header">
            <div class="lite-badge">FREE EDITION</div>
            <div class="main-title">🛡️ {APP_NAME}</div>
            <div class="subtitle">Simple PII Detection & Anonymization</div>
        </div>
    """, unsafe_allow_html=True)

    st.markdown("""
        <div style="text-align: center;">
            <div class="security-badge">
                🔒 100% Local Processing - Your Data Never Leaves This Machine
            </div>
        </div>
    """, unsafe_allow_html=True)

def render_upgrade_banner():
    """Render upgrade promotion banner."""
    st.markdown("""
        <div class="upgrade-banner">
            <div class="upgrade-title">⭐ Upgrade to Enterprise Edition</div>
            <div class="upgrade-text">
                Get batch processing, 14+ PII types, multiple export formats, encryption, and more!
            </div>
        </div>
    """, unsafe_allow_html=True)

def render_sidebar():
    """Render simplified sidebar."""
    with st.sidebar:
        st.markdown("## ⚙️ Settings")

        # Entity selection (limited)
        st.markdown("### 🎯 PII Types to Detect")
        st.caption("Lite Edition: 4 core types included")

        selected = []
        for entity, info in PII_ENTITIES_LITE.items():
            if st.checkbox(f"{info['icon']} {info['label']}", value=True, key=f"entity_{entity}"):
                selected.append(entity)

        st.session_state.selected_entities = selected

        # Show locked features
        st.markdown("### 🔒 Enterprise Features")
        st.caption("Upgrade to unlock:")

        locked_entities = [
            "💳 Credit Card Numbers",
            "📘 Passport Numbers",
            "🪪 Driver's License",
            "🏦 Bank Account Numbers",
            "🌐 IP Addresses",
            "🔗 URLs",
            "📍 Locations/Addresses",
            "📅 Dates/Times",
        ]

        for item in locked_entities:
            st.markdown(f"<span style='color: #718096; font-size: 0.85rem;'>🔒 {item}</span>", unsafe_allow_html=True)

        st.markdown("---")

        # More locked features
        st.markdown("### 🔒 More Enterprise Features")
        locked_features = [
            "📦 Batch Processing",
            "🎭 Multiple Masking Modes",
            "📊 Excel/JSON Export",
            "🔐 Encrypted Output",
            "📋 Compliance Presets",
        ]
        for item in locked_features:
            st.markdown(f"<span style='color: #718096; font-size: 0.85rem;'>🔒 {item}</span>", unsafe_allow_html=True)

        st.markdown("---")

        if st.button("🗑️ Clear Session"):
            st.session_state.replacer.clear()
            st.session_state.processed_df = None
            st.session_state.detections = []
            st.rerun()

def render_detection_summary(detections: List[DetectionResult]):
    """Render detection summary."""
    if not detections:
        st.info("No PII detected in the uploaded file.")
        return

    type_counts = defaultdict(int)
    for det in detections:
        type_counts[det.entity_type] += 1

    st.markdown("### 📊 Detection Summary")

    cols = st.columns(len(type_counts))
    for i, (entity_type, count) in enumerate(sorted(type_counts.items(), key=lambda x: -x[1])):
        info = PII_ENTITIES_LITE.get(entity_type, {"icon": "📌", "label": entity_type})
        with cols[i]:
            st.metric(f"{info['icon']} {info['label']}", count)

# ============================================================================
# MAIN APPLICATION
# ============================================================================

def main():
    """Main application."""
    st.set_page_config(
        page_title=APP_NAME,
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded"
    )

    # Hide Deploy button with maximum CSS specificity
    st.markdown("""
<style>
    /* Direct class match - exact from DOM inspection */
    .stAppDeployButton {
        display: none !important;
        visibility: hidden !important;
        pointer-events: none !important;
        opacity: 0 !important;
        width: 0 !important;
        height: 0 !important;
        overflow: hidden !important;
    }

    /* Data-testid match */
    [data-testid="stAppDeployButton"] {
        display: none !important;
    }

    /* Target the button directly */
    button[data-testid="stBaseButton-header"] {
        display: none !important;
    }

    /* Target by kind attribute */
    button[kind="header"] {
        display: none !important;
    }

    /* Nuclear: hide via parent toolbar's last child */
    [data-testid="stToolbar"] .stAppDeployButton,
    .stAppToolbar .stAppDeployButton,
    header .stAppDeployButton {
        display: none !important;
    }
</style>
""", unsafe_allow_html=True)

    init_session_state()

    # Initialize analyzer
    if 'analyzer_ready' not in st.session_state:
        status = st.empty()
        status.info("🔄 Loading PII detection engine (first time only)...")

        try:
            get_analyzer()
            st.session_state.analyzer_ready = True
            status.success("✅ Ready!")
            import time
            time.sleep(0.5)
            status.empty()
        except Exception as e:
            st.session_state.analyzer_ready = False
            st.session_state.analyzer_error = str(e)
            status.empty()

    if st.session_state.get('analyzer_error'):
        st.error(f"Failed to load PII engine: {st.session_state.analyzer_error}")
        st.stop()

    render_sidebar()
    render_header()
    render_upgrade_banner()

    # File upload
    st.markdown("### 📁 Upload Your Data")
    st.caption("Supported format: CSV (Lite Edition)")

    uploaded_file = st.file_uploader(
        "Select a CSV file",
        type=['csv'],
        key="file_upload"
    )

    if uploaded_file is not None:
        try:
            df = pd.read_csv(uploaded_file)
            st.session_state.original_df = df

            # Data preview
            st.markdown("### 📋 Data Preview")
            st.caption(f"{len(df)} rows × {len(df.columns)} columns")
            st.dataframe(df.head(10), use_container_width=True)

            # Scan button
            st.markdown("### 🔍 Scan for PII")

            selected_entities = st.session_state.get('selected_entities', list(PII_ENTITIES_LITE.keys()))

            if not selected_entities:
                st.warning("Please select at least one PII type to detect.")
            elif st.button("🔎 Scan File", type="primary"):
                analyzer = get_analyzer()

                progress = st.progress(0, text="Scanning...")

                detections = analyze_dataframe(
                    df,
                    analyzer,
                    selected_entities,
                    lambda p: progress.progress(p, text=f"Scanning... {int(p*100)}%")
                )

                st.session_state.detections = detections
                progress.progress(1.0, text="Complete!")

                st.success(f"Found {len(detections)} PII instances")
                st.rerun()

            # Show results if we have detections
            if st.session_state.detections:
                render_detection_summary(st.session_state.detections)

                # Detection details
                st.markdown("### 📝 Detections Found")

                det_data = []
                for det in st.session_state.detections[:50]:
                    det_data.append({
                        "Row": det.row_idx + 1,
                        "Column": det.column,
                        "Type": PII_ENTITIES_LITE.get(det.entity_type, {}).get('label', det.entity_type),
                        "Value": det.original_value[:30] + "..." if len(det.original_value) > 30 else det.original_value,
                        "Confidence": f"{det.score:.0%}"
                    })

                if det_data:
                    st.dataframe(pd.DataFrame(det_data), use_container_width=True, hide_index=True)

                    if len(st.session_state.detections) > 50:
                        st.caption(f"Showing first 50 of {len(st.session_state.detections)} detections")

                # Anonymize button
                st.markdown("### 🚀 Anonymize Data")
                st.caption("Replace detected PII with realistic fake data")

                if st.button(f"Anonymize {len(st.session_state.detections)} Detections", type="primary"):
                    import time
                    start = time.time()

                    with st.spinner("Anonymizing..."):
                        df_clean, detections = anonymize_dataframe(
                            df,
                            st.session_state.detections,
                            st.session_state.replacer
                        )
                        st.session_state.processed_df = df_clean
                        st.session_state.detections = detections

                    elapsed = time.time() - start

                    stats = ProcessingStats(
                        total_cells=len(df) * len(df.columns),
                        cells_with_pii=len(set((d.row_idx, d.column) for d in detections)),
                        processing_time_seconds=elapsed
                    )
                    for det in detections:
                        stats.detections_by_type[det.entity_type] = stats.detections_by_type.get(det.entity_type, 0) + 1

                    st.session_state.stats = stats

                    st.markdown("""
                        <div class="success-box">
                            ✅ <strong>Anonymization Complete!</strong>
                        </div>
                    """, unsafe_allow_html=True)

                    st.rerun()

            # Results section
            if st.session_state.processed_df is not None:
                st.markdown("---")
                st.markdown("### 📊 Results")

                # Before/After comparison
                col1, col2 = st.columns(2)
                with col1:
                    st.markdown("**Original Data**")
                    st.dataframe(df.head(10), use_container_width=True)
                with col2:
                    st.markdown("**Anonymized Data**")
                    st.dataframe(st.session_state.processed_df.head(10), use_container_width=True)

                # Download section
                st.markdown("### 💾 Download")

                col1, col2 = st.columns(2)

                with col1:
                    csv_data = st.session_state.processed_df.to_csv(index=False).encode('utf-8')
                    original_name = uploaded_file.name.rsplit('.', 1)[0]

                    st.download_button(
                        "📥 Download Cleaned CSV",
                        csv_data,
                        file_name=f"{original_name}_CLEANED.csv",
                        mime="text/csv",
                        use_container_width=True
                    )

                with col2:
                    report = generate_simple_report(
                        uploaded_file.name,
                        st.session_state.stats,
                        st.session_state.detections
                    )
                    st.download_button(
                        "📄 Download Report",
                        report.encode(),
                        file_name=f"{original_name}_REPORT.txt",
                        mime="text/plain",
                        use_container_width=True
                    )

                # Locked features reminder
                st.markdown("---")
                st.markdown("### 🔒 Want More?")

                col1, col2, col3 = st.columns(3)
                with col1:
                    st.markdown("""
                    **Export Formats**
                    - 🔒 Excel (.xlsx)
                    - 🔒 JSON
                    - 🔒 Encrypted files
                    """)
                with col2:
                    st.markdown("""
                    **Reports**
                    - 🔒 Full Audit Report
                    - 🔒 Executive Summary
                    - 🔒 Data Dictionary
                    """)
                with col3:
                    st.markdown("""
                    **Processing**
                    - 🔒 Batch Processing
                    - 🔒 Custom Patterns
                    - 🔒 Compliance Presets
                    """)

        except Exception as e:
            st.error(f"Error processing file: {str(e)}")

    else:
        st.markdown("""
            <div style="text-align: center; padding: 3rem; color: #718096;">
                <div style="font-size: 3rem; margin-bottom: 1rem;">📤</div>
                <div style="font-size: 1.1rem;">Upload a CSV file to get started</div>
                <div style="font-size: 0.85rem; margin-top: 0.5rem; color: #4a5568;">
                    Lite Edition supports CSV files up to 10,000 rows
                </div>
            </div>
        """, unsafe_allow_html=True)

    # Footer
    st.markdown(f"""
        <div class="footer">
            <strong>{APP_NAME}</strong> | Version {APP_VERSION} | Free Edition<br>
            All processing occurs locally. No data is transmitted externally.<br>
            <span style="color: #9f7aea;">Upgrade to Enterprise for full features</span>
        </div>
    """, unsafe_allow_html=True)

if __name__ == "__main__":
    main()
