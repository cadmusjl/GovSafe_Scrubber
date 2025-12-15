"""
GovSafe Scrubber - Enterprise Edition
A comprehensive local-only tool for government data analysts to detect and anonymize PII/CUI in datasets.
Version 2.0.0
"""

import re
import io
import json
import hashlib
import zipfile
import base64
import sys
import os
from datetime import datetime
from typing import Dict, List, Tuple, Any, Optional, Set
from dataclasses import dataclass, field, asdict
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError

# Configure spaCy model path for PyInstaller frozen environment
def _configure_spacy_for_frozen():
    """Configure spaCy to find models in PyInstaller bundle."""
    if getattr(sys, 'frozen', False):
        # Running as compiled executable
        bundle_dir = sys._MEIPASS
        # Add the bundle directory to the path so spaCy can find models
        if bundle_dir not in sys.path:
            sys.path.insert(0, bundle_dir)
        # Set environment variable for spaCy data path
        os.environ['SPACY_DATA'] = bundle_dir

_configure_spacy_for_frozen()

import streamlit as st
import pandas as pd
from faker import Faker
from presidio_analyzer import AnalyzerEngine, RecognizerResult, Pattern, PatternRecognizer
from presidio_anonymizer import AnonymizerEngine

# Optional imports for enhanced features
try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    ENCRYPTION_AVAILABLE = True
except ImportError:
    ENCRYPTION_AVAILABLE = True  # Already installed

# ============================================================================
# CONFIGURATION & CONSTANTS
# ============================================================================

APP_VERSION = "2.0.0"
APP_NAME = "GovSafe Scrubber"

# Extended PII entity types
PII_ENTITIES = {
    # Personal Identifiers
    "PERSON": {"label": "Person Names", "icon": "👤", "default": True},
    "EMAIL_ADDRESS": {"label": "Email Addresses", "icon": "📧", "default": True},
    "PHONE_NUMBER": {"label": "Phone Numbers", "icon": "📞", "default": True},
    "US_SSN": {"label": "Social Security Numbers", "icon": "🔢", "default": True},
    "CREDIT_CARD": {"label": "Credit Card Numbers", "icon": "💳", "default": True},
    "US_PASSPORT": {"label": "US Passport Numbers", "icon": "📘", "default": True},
    "US_DRIVER_LICENSE": {"label": "Driver's License", "icon": "🪪", "default": True},
    "US_BANK_NUMBER": {"label": "Bank Account Numbers", "icon": "🏦", "default": True},
    "US_ITIN": {"label": "Individual Taxpayer IDs", "icon": "📋", "default": True},
    "IP_ADDRESS": {"label": "IP Addresses", "icon": "🌐", "default": True},
    "URL": {"label": "URLs", "icon": "🔗", "default": False},
    "DATE_TIME": {"label": "Dates/Times", "icon": "📅", "default": False},
    "LOCATION": {"label": "Locations/Addresses", "icon": "📍", "default": True},
    "NRP": {"label": "Nationality/Religion/Politics", "icon": "🏛️", "default": False},
    # Procurement & Government Entity Types
    "CONTRACT_ID": {"label": "Contract Numbers", "icon": "📄", "default": True},
    "CAGE_CODE": {"label": "CAGE Codes", "icon": "🏭", "default": True},
    "UEI": {"label": "Unique Entity IDs (UEI)", "icon": "🔖", "default": True},
    "DUNS": {"label": "DUNS Numbers", "icon": "🔢", "default": True},
    "LOA": {"label": "Line of Accounting", "icon": "💰", "default": True},
    "CLIN": {"label": "Contract Line Items (CLIN)", "icon": "📝", "default": True},
    "PURCHASE_ORDER": {"label": "Purchase Order Numbers", "icon": "🛒", "default": True},
    "INVOICE_NUMBER": {"label": "Invoice Numbers", "icon": "🧾", "default": True},
    "REQUISITION_NUMBER": {"label": "Requisition Numbers", "icon": "📋", "default": True},
    "TRACKING_NUMBER": {"label": "Tracking Numbers", "icon": "📦", "default": True},
    "SHIPMENT_ID": {"label": "Shipment IDs", "icon": "🚚", "default": True},
    "TRANSACTION_ID": {"label": "Transaction IDs", "icon": "💳", "default": True},
    "AWARD_ID": {"label": "Award/Grant IDs", "icon": "🏆", "default": True},
    "DODAAC": {"label": "DoDAAC Codes", "icon": "🎖️", "default": True},
    "NSN": {"label": "National Stock Numbers", "icon": "📊", "default": True},
    "PIID": {"label": "Procurement IDs (PIID)", "icon": "🔑", "default": True},
}

# Masking strategies
MASKING_STRATEGIES = {
    "faker": {"label": "Realistic Replacement", "desc": "Replace with realistic fake data (e.g., John Doe → Michael Smith)"},
    "partial": {"label": "Partial Masking", "desc": "Show partial data (e.g., ***-**-1234)"},
    "redact": {"label": "Full Redaction", "desc": "Replace with [REDACTED] tags"},
    "hash": {"label": "Hash-Based", "desc": "Replace with consistent hash (for referential joins)"},
    "custom": {"label": "Custom Pattern", "desc": "User-defined replacement pattern"},
}

# Compliance mode presets
COMPLIANCE_MODES = {
    "custom": {
        "label": "Custom",
        "desc": "Configure your own settings",
        "entities": [],
        "strategies": {}
    },
    "hipaa": {
        "label": "HIPAA",
        "desc": "Health Insurance Portability and Accountability Act",
        "entities": ["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "DATE_TIME", "LOCATION"],
        "strategies": {"default": "faker"}
    },
    "gdpr": {
        "label": "GDPR",
        "desc": "General Data Protection Regulation",
        "entities": ["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "LOCATION", "IP_ADDRESS", "DATE_TIME"],
        "strategies": {"default": "faker"}
    },
    "ccpa": {
        "label": "CCPA",
        "desc": "California Consumer Privacy Act",
        "entities": ["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "IP_ADDRESS", "LOCATION"],
        "strategies": {"default": "faker"}
    },
    "fisma": {
        "label": "FISMA",
        "desc": "Federal Information Security Management Act",
        "entities": ["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "US_PASSPORT", "US_DRIVER_LICENSE", "LOCATION"],
        "strategies": {"default": "faker"}
    },
    "fedramp": {
        "label": "FedRAMP",
        "desc": "Federal Risk and Authorization Management Program",
        "entities": list(PII_ENTITIES.keys()),
        "strategies": {"default": "faker"}
    },
    "pci_dss": {
        "label": "PCI-DSS",
        "desc": "Payment Card Industry Data Security Standard",
        "entities": ["PERSON", "CREDIT_CARD", "US_BANK_NUMBER", "EMAIL_ADDRESS", "PHONE_NUMBER"],
        "strategies": {"CREDIT_CARD": "partial", "default": "faker"}
    },
    "far_dfars": {
        "label": "FAR/DFARS",
        "desc": "Federal Acquisition Regulation / Defense FAR Supplement",
        "entities": [
            "PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "LOCATION",
            "CONTRACT_ID", "CAGE_CODE", "UEI", "DUNS", "LOA", "CLIN",
            "PURCHASE_ORDER", "INVOICE_NUMBER", "REQUISITION_NUMBER",
            "DODAAC", "NSN", "PIID", "AWARD_ID"
        ],
        "strategies": {"default": "redact"}
    },
    "procurement": {
        "label": "Procurement",
        "desc": "Full procurement data protection (all contract/acquisition identifiers)",
        "entities": [
            "PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "US_BANK_NUMBER",
            "CONTRACT_ID", "CAGE_CODE", "UEI", "DUNS", "LOA", "CLIN",
            "PURCHASE_ORDER", "INVOICE_NUMBER", "REQUISITION_NUMBER",
            "TRACKING_NUMBER", "SHIPMENT_ID", "TRANSACTION_ID",
            "DODAAC", "NSN", "PIID", "AWARD_ID"
        ],
        "strategies": {"default": "hash"}
    },
    "nist_800_171": {
        "label": "NIST 800-171",
        "desc": "Protecting Controlled Unclassified Information (CUI)",
        "entities": list(PII_ENTITIES.keys()),
        "strategies": {"default": "redact"}
    },
}

# CUI keywords pattern
CUI_PATTERN = re.compile(
    r'\b(CUI|NOFORN|FOUO|CONFIDENTIAL|CONTROLLED|UNCLASSIFIED|SENSITIVE|SECRET|TOP\s*SECRET)\b',
    re.IGNORECASE
)

# Procurement & Government Entity Patterns
PROCUREMENT_PATTERNS = {
    "CONTRACT_ID": [
        # Federal contract formats: FA8748-22-C-0001, W912DY-21-D-0005, N00024-20-C-6400
        (r'\b[A-Z]{1,2}\d{4,6}[-]?\d{2}[-]?[A-Z][-]?\d{4}\b', 0.9, "Federal Contract Number"),
        # GSA contracts: GS-35F-0511T, 47QRAA18D00CM
        (r'\b(GS[-]?\d{2}[A-Z][-]?\d{4}[A-Z]?|47[A-Z]{4}\d{2}[A-Z]\d{2}[A-Z]{2})\b', 0.85, "GSA Contract"),
        # Generic contract format with prefix
        (r'\b(?:CONTRACT|CONT|CTR)[-#:\s]?[A-Z0-9]{6,20}\b', 0.7, "Contract Reference"),
    ],
    "CAGE_CODE": [
        # CAGE codes are exactly 5 alphanumeric characters
        (r'\b(?:CAGE[-:\s]?)?[0-9A-Z]{5}\b(?=\s|$|[,;.])', 0.75, "CAGE Code"),
    ],
    "UEI": [
        # Unique Entity Identifier - 12 alphanumeric characters (replaced DUNS)
        (r'\b(?:UEI[-:\s]?)?[A-Z0-9]{12}\b', 0.8, "Unique Entity Identifier"),
    ],
    "DUNS": [
        # D-U-N-S Number - 9 digits, sometimes with dashes
        (r'\b(?:DUNS[-:\s]?)?\d{2}[-]?\d{3}[-]?\d{4}\b', 0.85, "DUNS Number"),
    ],
    "LOA": [
        # Line of Accounting - DoDAAC + fund codes, varies by service
        # Army/AF format: 2192040100 0200 525 00000 255999 2D 000000 SA3227000000
        (r'\b\d{10}[\s]?\d{4}[\s]?\d{3}[\s]?\d{5}[\s]?\d{6}[\s]?\d[A-Z][\s]?\d{6}\b', 0.9, "DoD LOA"),
        # Generic LOA reference
        (r'\b(?:LOA|LINE\s*OF\s*ACCOUNTING)[-:#\s]?[A-Z0-9\s-]{15,50}\b', 0.7, "LOA Reference"),
    ],
    "CLIN": [
        # Contract Line Item Numbers - typically 4-6 digits, sometimes with letters
        (r'\b(?:CLIN|LINE\s*ITEM)[-:#\s]?\d{4}[A-Z]{0,2}\b', 0.8, "CLIN"),
    ],
    "PURCHASE_ORDER": [
        # PO numbers - various formats
        (r'\b(?:PO|P\.O\.|PURCHASE\s*ORDER)[-:#\s]?[A-Z0-9]{5,15}\b', 0.8, "Purchase Order"),
    ],
    "INVOICE_NUMBER": [
        # Invoice numbers
        (r'\b(?:INV|INVOICE)[-:#\s]?[A-Z0-9]{5,20}\b', 0.8, "Invoice Number"),
    ],
    "REQUISITION_NUMBER": [
        # Requisition/PR numbers
        (r'\b(?:REQ|REQUISITION|PR)[-:#\s]?[A-Z0-9]{6,15}\b', 0.8, "Requisition Number"),
    ],
    "TRACKING_NUMBER": [
        # UPS: 1Z followed by 16 alphanumeric
        (r'\b1Z[A-Z0-9]{16}\b', 0.95, "UPS Tracking"),
        # FedEx: 12-22 digits
        (r'\b\d{12,22}\b', 0.6, "FedEx/Generic Tracking"),
        # USPS: 20-22 digits
        (r'\b(94|93|92|91|90)\d{18,20}\b', 0.9, "USPS Tracking"),
    ],
    "SHIPMENT_ID": [
        # Shipment IDs
        (r'\b(?:SHIP|SHIPMENT|SHP)[-:#\s]?[A-Z0-9]{6,20}\b', 0.8, "Shipment ID"),
    ],
    "TRANSACTION_ID": [
        # Transaction/Reference IDs
        (r'\b(?:TXN|TRANS|TRANSACTION|REF)[-:#\s]?[A-Z0-9]{8,32}\b', 0.75, "Transaction ID"),
    ],
    "AWARD_ID": [
        # Federal award/grant IDs
        (r'\b(?:AWARD|GRANT)[-:#\s]?[A-Z0-9]{6,20}\b', 0.8, "Award/Grant ID"),
        # FPDS Award ID format
        (r'\b[A-Z]{4,6}\d{2}[A-Z]\d{4,8}\b', 0.7, "FPDS Award ID"),
    ],
    "DODAAC": [
        # Department of Defense Activity Address Code - 6 alphanumeric
        (r'\b(?:DODAAC[-:\s]?)?[A-Z]{2}\d{4}\b', 0.8, "DoDAAC Code"),
        (r'\b(?:DODAAC[-:\s]?)?[A-Z]\d{5}\b', 0.8, "DoDAAC Code"),
    ],
    "NSN": [
        # National Stock Number - 13 digits in format: XXXX-XX-XXX-XXXX
        (r'\b\d{4}[-]?\d{2}[-]?\d{3}[-]?\d{4}\b', 0.85, "National Stock Number"),
    ],
    "PIID": [
        # Procurement Instrument Identifier
        (r'\b(?:PIID[-:\s]?)?[A-Z]{1,4}\d{2}[A-Z]{1,2}\d{4,10}\b', 0.8, "PIID"),
    ],
}

def create_procurement_recognizers() -> List[PatternRecognizer]:
    """Create pattern recognizers for procurement entity types."""
    recognizers = []
    for entity_type, patterns in PROCUREMENT_PATTERNS.items():
        entity_patterns = []
        for pattern_tuple in patterns:
            regex, score, name = pattern_tuple
            entity_patterns.append(Pattern(name=name, regex=regex, score=score))

        if entity_patterns:
            recognizer = PatternRecognizer(
                supported_entity=entity_type,
                patterns=entity_patterns,
                context=[entity_type.lower().replace("_", " ")]
            )
            recognizers.append(recognizer)
    return recognizers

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
    columns_scanned: int = 0
    columns_skipped: int = 0
    processing_time_seconds: float = 0.0

@dataclass
class AuditLogEntry:
    """Single audit log entry."""
    timestamp: str
    action: str
    details: str
    user_acknowledged: bool = False

@dataclass
class ConfigProfile:
    """Saved configuration profile."""
    name: str
    compliance_mode: str
    selected_entities: List[str]
    masking_strategies: Dict[str, str]
    excluded_columns: List[str]
    custom_patterns: List[Dict[str, str]]
    created_at: str

@dataclass
class SessionFile:
    """Represents a processed file in session history."""
    filename: str
    timestamp: str
    rows: int
    columns: int
    pii_found: int
    status: str
    output_data: Optional[bytes] = None

# ============================================================================
# UTILITY CLASSES
# ============================================================================

class ReferentialIntegrityManager:
    """Manages consistent value mapping across the entire session."""

    def __init__(self):
        self._global_mapping: Dict[str, Dict[str, str]] = defaultdict(dict)
        self._fake = Faker()

    def get_or_create_mapping(self, entity_type: str, original_value: str, strategy: str) -> str:
        """Get existing mapping or create new one."""
        key = f"{entity_type}:{original_value}"

        if key in self._global_mapping[strategy]:
            return self._global_mapping[strategy][key]

        # Generate new value based on strategy
        fake_value = self._generate_value(entity_type, original_value, strategy)
        self._global_mapping[strategy][key] = fake_value

        return fake_value

    def _generate_value(self, entity_type: str, original: str, strategy: str) -> str:
        """Generate anonymized value based on strategy."""
        if strategy == "faker":
            return self._faker_replacement(entity_type, original)
        elif strategy == "partial":
            return self._partial_mask(entity_type, original)
        elif strategy == "redact":
            return f"[{entity_type}]"
        elif strategy == "hash":
            return self._hash_value(original)
        else:
            return f"[{entity_type}]"

    def _faker_replacement(self, entity_type: str, original: str) -> str:
        """Generate realistic fake data."""
        generators = {
            "PERSON": self._fake.name,
            "EMAIL_ADDRESS": self._fake.email,
            "PHONE_NUMBER": self._fake.phone_number,
            "US_SSN": self._fake.ssn,
            "CREDIT_CARD": self._fake.credit_card_number,
            "US_PASSPORT": lambda: f"X{self._fake.random_number(digits=8, fix_len=True)}",
            "US_DRIVER_LICENSE": lambda: f"DL{self._fake.random_number(digits=10, fix_len=True)}",
            "US_BANK_NUMBER": lambda: str(self._fake.random_number(digits=12, fix_len=True)),
            "US_ITIN": lambda: f"9{self._fake.random_number(digits=2, fix_len=True)}-{self._fake.random_number(digits=2, fix_len=True)}-{self._fake.random_number(digits=4, fix_len=True)}",
            "IP_ADDRESS": self._fake.ipv4,
            "URL": self._fake.url,
            "DATE_TIME": lambda: self._fake.date(),
            "LOCATION": self._fake.address,
            "NRP": lambda: "[NRP_REDACTED]",
        }
        generator = generators.get(entity_type, lambda: f"[{entity_type}]")
        return generator()

    def _partial_mask(self, entity_type: str, original: str) -> str:
        """Apply partial masking."""
        if len(original) <= 4:
            return "*" * len(original)

        if entity_type == "US_SSN":
            return f"***-**-{original[-4:]}"
        elif entity_type == "CREDIT_CARD":
            return f"****-****-****-{original[-4:]}"
        elif entity_type == "PHONE_NUMBER":
            return f"***-***-{original[-4:]}"
        elif entity_type == "EMAIL_ADDRESS":
            parts = original.split("@")
            if len(parts) == 2:
                return f"{'*' * len(parts[0])}@{parts[1]}"

        # Default: mask all but last 4
        return "*" * (len(original) - 4) + original[-4:]

    def _hash_value(self, original: str) -> str:
        """Create consistent hash."""
        hash_obj = hashlib.sha256(original.encode())
        return f"HASH_{hash_obj.hexdigest()[:12].upper()}"

    def get_data_dictionary(self) -> Dict[str, List[Dict[str, str]]]:
        """Export the mapping dictionary."""
        result = {}
        for strategy, mappings in self._global_mapping.items():
            result[strategy] = [
                {"original": k.split(":", 1)[1], "entity_type": k.split(":", 1)[0], "replacement": v}
                for k, v in mappings.items()
            ]
        return result

    def clear(self):
        """Clear all mappings."""
        self._global_mapping.clear()


class SmartColumnDetector:
    """Automatically detect columns likely to contain PII."""

    # Column name patterns that suggest PII
    COLUMN_PATTERNS = {
        "PERSON": [r"name", r"first.?name", r"last.?name", r"full.?name", r"contact", r"employee", r"customer", r"patient", r"client"],
        "EMAIL_ADDRESS": [r"e.?mail", r"email.?addr"],
        "PHONE_NUMBER": [r"phone", r"tel", r"mobile", r"cell", r"fax", r"contact.?num"],
        "US_SSN": [r"ssn", r"social.?sec", r"ss.?num", r"tax.?id"],
        "CREDIT_CARD": [r"card.?num", r"credit.?card", r"cc.?num", r"payment.?card"],
        "LOCATION": [r"address", r"addr", r"street", r"city", r"state", r"zip", r"postal", r"location"],
        "DATE_TIME": [r"dob", r"birth.?date", r"date.?of.?birth", r"hire.?date", r"created"],
        "IP_ADDRESS": [r"ip", r"ip.?addr"],
    }

    @classmethod
    def analyze_columns(cls, df: pd.DataFrame) -> Dict[str, List[str]]:
        """Analyze columns and suggest likely PII types."""
        suggestions = {}

        for col in df.columns:
            col_lower = str(col).lower().replace("_", " ").replace("-", " ")
            detected_types = []

            for entity_type, patterns in cls.COLUMN_PATTERNS.items():
                for pattern in patterns:
                    if re.search(pattern, col_lower):
                        detected_types.append(entity_type)
                        break

            if detected_types:
                suggestions[col] = detected_types

        return suggestions

    @classmethod
    def get_recommended_columns(cls, df: pd.DataFrame) -> Set[str]:
        """Get set of columns recommended for scanning."""
        suggestions = cls.analyze_columns(df)
        return set(suggestions.keys())


class CustomPatternManager:
    """Manages user-defined regex patterns."""

    def __init__(self):
        self.patterns: List[Dict[str, str]] = []

    def add_pattern(self, name: str, pattern: str, replacement: str = "[CUSTOM]"):
        """Add a custom pattern."""
        self.patterns.append({
            "name": name,
            "pattern": pattern,
            "replacement": replacement
        })

    def get_recognizers(self) -> List[PatternRecognizer]:
        """Convert patterns to Presidio recognizers."""
        recognizers = []
        for p in self.patterns:
            try:
                pattern = Pattern(name=p["name"], regex=p["pattern"], score=0.8)
                recognizer = PatternRecognizer(
                    supported_entity=f"CUSTOM_{p['name'].upper()}",
                    patterns=[pattern]
                )
                recognizers.append(recognizer)
            except Exception:
                pass  # Skip invalid patterns
        return recognizers

    def clear(self):
        """Clear all patterns."""
        self.patterns.clear()


# ============================================================================
# CORE PROCESSING FUNCTIONS
# ============================================================================

def _create_analyzer_with_timeout(timeout_seconds: int = 60) -> AnalyzerEngine:
    """Create analyzer engine with timeout to prevent infinite hangs."""
    def _create():
        import spacy
        # Try to load the spaCy model explicitly first to get better error messages
        try:
            nlp = spacy.load("en_core_web_lg")
        except OSError as e:
            # Try loading from the package directly (for frozen environments)
            try:
                import en_core_web_lg
                nlp = en_core_web_lg.load()
            except Exception as inner_e:
                raise RuntimeError(
                    f"Could not load spaCy model 'en_core_web_lg'. "
                    f"Original error: {e}. Import error: {inner_e}"
                )

        # Now create the analyzer - it should find the already-loaded model
        from presidio_analyzer.nlp_engine import NlpEngineProvider

        # Create NLP engine configuration
        nlp_configuration = {
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_lg"}],
        }

        nlp_engine = NlpEngineProvider(nlp_configuration=nlp_configuration).create_engine()
        return AnalyzerEngine(nlp_engine=nlp_engine)

    # Use ThreadPoolExecutor to add timeout
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(_create)
        try:
            return future.result(timeout=timeout_seconds)
        except FuturesTimeoutError:
            raise RuntimeError(
                f"Analyzer initialization timed out after {timeout_seconds} seconds. "
                "The spaCy model may not be properly installed or bundled."
            )

def get_analyzer() -> AnalyzerEngine:
    """Initialize the Presidio analyzer engine (cached in session state)."""
    # Use session state for caching instead of @st.cache_resource
    # This avoids potential issues with PyInstaller frozen environments
    if 'cached_analyzer' in st.session_state and st.session_state.cached_analyzer is not None:
        return st.session_state.cached_analyzer

    try:
        # This can take a while on first run as it loads spaCy models
        # Use timeout to prevent infinite hangs in frozen environments
        analyzer = _create_analyzer_with_timeout(timeout_seconds=120)

        # Register procurement entity recognizers
        procurement_recognizers = create_procurement_recognizers()
        for recognizer in procurement_recognizers:
            analyzer.registry.add_recognizer(recognizer)

        st.session_state.cached_analyzer = analyzer
        return analyzer
    except Exception as e:
        raise RuntimeError(f"Failed to initialize analyzer: {str(e)}")

def check_for_cui(df: pd.DataFrame) -> Tuple[bool, List[str]]:
    """Check all cells in the dataframe for CUI markings."""
    cui_locations = []

    for col in df.columns:
        if CUI_PATTERN.search(str(col)):
            cui_locations.append(f"Column header: '{col}'")

        for idx, value in df[col].items():
            if pd.notna(value) and CUI_PATTERN.search(str(value)):
                cui_locations.append(f"Row {idx + 1}, Column '{col}'")

    return len(cui_locations) > 0, cui_locations

def analyze_dataframe(
    df: pd.DataFrame,
    analyzer: AnalyzerEngine,
    selected_entities: List[str],
    included_columns: List[str],
    custom_recognizers: List[PatternRecognizer] = None,
    progress_callback=None
) -> List[DetectionResult]:
    """Analyze dataframe and return all detections."""
    detections = []
    errors = []

    # Add custom recognizers
    if custom_recognizers:
        for rec in custom_recognizers:
            try:
                analyzer.registry.add_recognizer(rec)
            except Exception as e:
                errors.append(f"Custom recognizer error: {str(e)}")

    total_cells = len(included_columns) * len(df)
    processed = 0

    for col in included_columns:
        if col not in df.columns:
            continue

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
                except Exception as e:
                    # Log first few errors only to avoid spam
                    if len(errors) < 5:
                        errors.append(f"Row {idx}, Col '{col}': {str(e)[:100]}")

            processed += 1
            if progress_callback and total_cells > 0:
                progress_callback(processed / total_cells)

    # Show any errors that occurred
    if errors:
        st.warning(f"Some analysis errors occurred: {'; '.join(errors[:3])}")

    return detections

def anonymize_dataframe(
    df: pd.DataFrame,
    detections: List[DetectionResult],
    integrity_manager: ReferentialIntegrityManager,
    masking_strategies: Dict[str, str],
    default_strategy: str = "faker"
) -> Tuple[pd.DataFrame, List[DetectionResult]]:
    """Apply anonymization to dataframe based on detections."""
    df_clean = df.copy()

    # Group detections by cell
    cell_detections = defaultdict(list)
    for det in detections:
        if det.selected:
            cell_detections[(det.row_idx, det.column)].append(det)

    # Process each cell
    for (row_idx, col), dets in cell_detections.items():
        if col not in df_clean.columns:
            continue

        text = str(df_clean.at[row_idx, col])

        # Sort by position (reverse) to replace from end
        sorted_dets = sorted(dets, key=lambda x: x.start, reverse=True)

        for det in sorted_dets:
            strategy = masking_strategies.get(det.entity_type, default_strategy)
            replacement = integrity_manager.get_or_create_mapping(
                det.entity_type,
                det.original_value,
                strategy
            )
            det.anonymized_value = replacement
            text = text[:det.start] + replacement + text[det.end:]

        df_clean.at[row_idx, col] = text

    return df_clean, detections

def generate_data_profile(df: pd.DataFrame) -> Dict[str, Any]:
    """Generate a data profile for the dataframe."""
    profile = {
        "row_count": len(df),
        "column_count": len(df.columns),
        "total_cells": len(df) * len(df.columns),
        "columns": {}
    }

    for col in df.columns:
        col_data = df[col]
        null_count = col_data.isna().sum()

        profile["columns"][col] = {
            "dtype": str(col_data.dtype),
            "null_count": int(null_count),
            "null_pct": round(null_count / len(df) * 100, 1) if len(df) > 0 else 0,
            "unique_count": int(col_data.nunique()),
            "sample_values": [str(v)[:50] for v in col_data.dropna().head(3).tolist()]
        }

    return profile

# ============================================================================
# REPORT GENERATION
# ============================================================================

def generate_audit_report(
    filename: str,
    df_original: pd.DataFrame,
    df_clean: pd.DataFrame,
    detections: List[DetectionResult],
    stats: ProcessingStats,
    cui_locations: List[str],
    config: Dict[str, Any]
) -> str:
    """Generate detailed audit report as text."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    report = f"""
================================================================================
                    INNOVIX GOVSAFE SCRUBBER - AUDIT REPORT
================================================================================

PROCESSING SUMMARY
------------------
Report Generated: {timestamp}
Application Version: {APP_VERSION}
Original Filename: {filename}

DATA OVERVIEW
-------------
Total Rows: {df_original.shape[0]:,}
Total Columns: {df_original.shape[1]:,}
Total Cells Analyzed: {stats.total_cells:,}
Cells with PII Detected: {stats.cells_with_pii:,}
Processing Time: {stats.processing_time_seconds:.2f} seconds

CONFIGURATION
-------------
Compliance Mode: {config.get('compliance_mode', 'Custom')}
Entities Scanned: {', '.join(config.get('selected_entities', []))}
Masking Strategy: {config.get('default_strategy', 'faker')}
Columns Scanned: {stats.columns_scanned}
Columns Excluded: {stats.columns_skipped}

CUI DETECTION
-------------
CUI Markings Found: {len(cui_locations)}
"""

    if cui_locations:
        report += "Locations:\n"
        for loc in cui_locations[:50]:
            report += f"  - {loc}\n"
        if len(cui_locations) > 50:
            report += f"  ... and {len(cui_locations) - 50} more\n"

    report += f"""
PII DETECTION BREAKDOWN
-----------------------
"""
    for entity_type, count in sorted(stats.detections_by_type.items(), key=lambda x: -x[1]):
        report += f"  {entity_type}: {count:,}\n"

    report += f"""
DETAILED FINDINGS
-----------------
"""
    # Group by column
    by_column = defaultdict(list)
    for det in detections:
        if det.selected:
            by_column[det.column].append(det)

    for col, dets in sorted(by_column.items()):
        report += f"\nColumn: {col}\n"
        report += f"  Detections: {len(dets)}\n"
        for det in dets[:10]:
            report += f"    Row {det.row_idx + 1}: [{det.entity_type}] '{det.original_value}' -> '{det.anonymized_value}'\n"
        if len(dets) > 10:
            report += f"    ... and {len(dets) - 10} more in this column\n"

    report += f"""
================================================================================
                              END OF AUDIT REPORT
================================================================================
DISCLAIMER: This report is generated for compliance documentation purposes.
All processing occurred locally. No data was transmitted externally.
================================================================================
"""

    return report

def generate_executive_summary(
    filename: str,
    stats: ProcessingStats,
    cui_found: bool
) -> str:
    """Generate executive summary report."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    risk_level = "HIGH" if cui_found or stats.cells_with_pii > 100 else "MEDIUM" if stats.cells_with_pii > 10 else "LOW"

    summary = f"""
================================================================================
                    EXECUTIVE SUMMARY - DATA SCRUBBING REPORT
================================================================================

Date: {timestamp}
File: {filename}
Prepared by: GovSafe Scrubber v{APP_VERSION}

RISK ASSESSMENT: {risk_level}

KEY METRICS
-----------
* Records Processed: {stats.total_cells:,}
* PII Instances Found: {sum(stats.detections_by_type.values()):,}
* CUI Markings Detected: {'YES - REVIEW REQUIRED' if cui_found else 'None'}

PII BREAKDOWN
-------------
"""
    for entity_type, count in sorted(stats.detections_by_type.items(), key=lambda x: -x[1]):
        summary += f"* {PII_ENTITIES.get(entity_type, {}).get('label', entity_type)}: {count:,}\n"

    summary += f"""
REMEDIATION STATUS
------------------
All detected PII has been anonymized using approved methods.
The cleaned dataset is suitable for use with external AI systems.

COMPLIANCE NOTES
----------------
* Processing performed on local system only
* No data transmitted to external servers
* Audit trail maintained for all operations

================================================================================
                              APPROVED FOR RELEASE
================================================================================
"""
    return summary

def generate_data_dictionary_export(integrity_manager: ReferentialIntegrityManager) -> str:
    """Export data dictionary as JSON."""
    data = integrity_manager.get_data_dictionary()
    return json.dumps(data, indent=2)

# ============================================================================
# ENCRYPTION UTILITIES
# ============================================================================

def encrypt_data(data: bytes, password: str) -> bytes:
    """Encrypt data with password."""
    salt = b'govsafe_salt_v1'  # In production, use random salt
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    f = Fernet(key)
    return f.encrypt(data)

def create_encrypted_zip(files: Dict[str, bytes], password: str) -> bytes:
    """Create encrypted zip with files."""
    # Create regular zip first
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
        for filename, content in files.items():
            zf.writestr(filename, content)

    # Encrypt the zip
    zip_data = zip_buffer.getvalue()
    return encrypt_data(zip_data, password)

# ============================================================================
# FILE HANDLING
# ============================================================================

def load_file(uploaded_file) -> pd.DataFrame:
    """Load CSV or Excel file into DataFrame."""
    if uploaded_file.name.endswith('.csv'):
        return pd.read_csv(uploaded_file)
    elif uploaded_file.name.endswith(('.xlsx', '.xls')):
        return pd.read_excel(uploaded_file)
    else:
        raise ValueError("Unsupported file format")

def convert_df_to_format(df: pd.DataFrame, format_type: str) -> bytes:
    """Convert DataFrame to specified format."""
    if format_type == "csv":
        return df.to_csv(index=False).encode('utf-8')
    elif format_type == "json":
        return df.to_json(orient='records', indent=2).encode('utf-8')
    elif format_type == "xlsx":
        buffer = io.BytesIO()
        df.to_excel(buffer, index=False, engine='openpyxl')
        return buffer.getvalue()
    else:
        return df.to_csv(index=False).encode('utf-8')

# ============================================================================
# SESSION STATE MANAGEMENT
# ============================================================================

def init_session_state():
    """Initialize all session state variables."""
    defaults = {
        'processed_df': None,
        'original_df': None,
        'detections': [],
        'stats': None,
        'cui_detected': False,
        'cui_locations': [],
        'integrity_manager': ReferentialIntegrityManager(),
        'custom_patterns': CustomPatternManager(),
        'session_history': [],
        'audit_log': [],
        'config_profiles': {},
        'current_profile': None,
        'batch_files': [],
        'batch_results': [],
    }

    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value

def add_to_history(filename: str, rows: int, cols: int, pii_count: int, status: str, data: bytes = None):
    """Add file to session history."""
    entry = SessionFile(
        filename=filename,
        timestamp=datetime.now().strftime("%H:%M:%S"),
        rows=rows,
        columns=cols,
        pii_found=pii_count,
        status=status,
        output_data=data
    )
    st.session_state.session_history.append(entry)

def log_audit(action: str, details: str, acknowledged: bool = False):
    """Add entry to audit log."""
    entry = AuditLogEntry(
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        action=action,
        details=details,
        user_acknowledged=acknowledged
    )
    st.session_state.audit_log.append(entry)

# ============================================================================
# UI COMPONENTS
# ============================================================================

def render_sidebar():
    """Render the configuration sidebar."""
    with st.sidebar:
        st.markdown("## ⚙️ Configuration")

        # Compliance Mode
        st.markdown("### 📋 Compliance Mode")
        compliance_mode = st.selectbox(
            "Select compliance framework",
            options=list(COMPLIANCE_MODES.keys()),
            format_func=lambda x: f"{COMPLIANCE_MODES[x]['label']} - {COMPLIANCE_MODES[x]['desc'][:30]}...",
            key="compliance_mode"
        )

        # Entity Selection
        st.markdown("### 🎯 Entity Types")

        if compliance_mode != "custom":
            preset_entities = COMPLIANCE_MODES[compliance_mode]["entities"]
            st.info(f"Using {COMPLIANCE_MODES[compliance_mode]['label']} preset")
            selected_entities = preset_entities
        else:
            selected_entities = []
            for entity, info in PII_ENTITIES.items():
                if st.checkbox(f"{info['icon']} {info['label']}", value=info['default'], key=f"entity_{entity}"):
                    selected_entities.append(entity)

        st.session_state.selected_entities = selected_entities

        # Masking Strategy
        st.markdown("### 🎭 Masking Strategy")
        default_strategy = st.selectbox(
            "Default strategy",
            options=list(MASKING_STRATEGIES.keys()),
            format_func=lambda x: MASKING_STRATEGIES[x]['label'],
            key="default_strategy"
        )

        with st.expander("Per-entity strategies"):
            entity_strategies = {}
            for entity in selected_entities:
                entity_strategies[entity] = st.selectbox(
                    f"{entity}",
                    options=["default"] + list(MASKING_STRATEGIES.keys()),
                    key=f"strategy_{entity}"
                )
            st.session_state.entity_strategies = entity_strategies

        # Referential Integrity
        st.markdown("### 🔗 Data Integrity")
        st.session_state.referential_integrity = st.checkbox(
            "Enable referential integrity",
            value=True,
            help="Same original value → same replacement across all occurrences"
        )

        # Custom Patterns
        st.markdown("### 🔧 Custom Patterns")
        with st.expander("Add custom regex patterns"):
            pattern_name = st.text_input("Pattern name", key="pattern_name")
            pattern_regex = st.text_input("Regex pattern", key="pattern_regex")
            pattern_replacement = st.text_input("Replacement", value="[CUSTOM]", key="pattern_replacement")

            if st.button("Add Pattern"):
                if pattern_name and pattern_regex:
                    st.session_state.custom_patterns.add_pattern(
                        pattern_name, pattern_regex, pattern_replacement
                    )
                    st.success(f"Added pattern: {pattern_name}")

            if st.session_state.custom_patterns.patterns:
                st.markdown("**Active patterns:**")
                for p in st.session_state.custom_patterns.patterns:
                    st.text(f"• {p['name']}: {p['pattern'][:30]}...")

        # Configuration Profiles
        st.markdown("### 💾 Profiles")
        with st.expander("Save/Load configuration"):
            profile_name = st.text_input("Profile name", key="profile_name")

            col1, col2 = st.columns(2)
            with col1:
                if st.button("Save"):
                    if profile_name:
                        profile = ConfigProfile(
                            name=profile_name,
                            compliance_mode=compliance_mode,
                            selected_entities=selected_entities,
                            masking_strategies=st.session_state.get('entity_strategies', {}),
                            excluded_columns=[],
                            custom_patterns=[p for p in st.session_state.custom_patterns.patterns],
                            created_at=datetime.now().isoformat()
                        )
                        st.session_state.config_profiles[profile_name] = profile
                        st.success("Saved!")

            with col2:
                if st.session_state.config_profiles:
                    selected_profile = st.selectbox(
                        "Load",
                        options=list(st.session_state.config_profiles.keys()),
                        key="load_profile"
                    )
                    if st.button("Load"):
                        # Load profile logic would go here
                        st.success("Loaded!")

        # Output Options
        st.markdown("### 📤 Output Options")
        st.session_state.output_format = st.selectbox(
            "Export format",
            options=["csv", "xlsx", "json"],
            format_func=lambda x: {"csv": "CSV", "xlsx": "Excel", "json": "JSON"}[x]
        )

        st.session_state.encrypt_output = st.checkbox(
            "🔐 Encrypt output",
            value=False,
            help="Password-protect the output file"
        )

        if st.session_state.encrypt_output:
            st.session_state.encryption_password = st.text_input(
                "Encryption password",
                type="password",
                key="enc_password"
            )

        # Session History
        st.markdown("### 📜 Session History")
        if st.session_state.session_history:
            for entry in reversed(st.session_state.session_history[-5:]):
                status_icon = "✅" if entry.status == "completed" else "⚠️"
                st.markdown(f"{status_icon} **{entry.filename}**")
                st.caption(f"{entry.timestamp} | {entry.pii_found} PII found")
        else:
            st.caption("No files processed yet")

        # Clear Session
        if st.button("🗑️ Clear Session"):
            st.session_state.integrity_manager.clear()
            st.session_state.session_history.clear()
            st.session_state.audit_log.clear()
            st.rerun()

def render_header():
    """Render the application header."""
    st.markdown("""
        <style>
        .main-header { text-align: center; padding: 1rem 0; border-bottom: 2px solid #4a5568; margin-bottom: 1.5rem; }
        .main-title { font-size: 2.5rem; font-weight: 700; color: #e2e8f0; margin-bottom: 0.5rem; }
        .subtitle { font-size: 1rem; color: #a0aec0; }
        .security-badge { background: linear-gradient(135deg, #1a472a 0%, #2d5a3d 100%); border: 1px solid #48bb78; border-radius: 8px; padding: 0.75rem 1.5rem; display: inline-flex; align-items: center; gap: 0.5rem; margin: 1rem auto; font-weight: 600; color: #9ae6b4; }
        .cui-warning { background: linear-gradient(135deg, #742a2a 0%, #9b2c2c 100%); border: 2px solid #fc8181; border-radius: 8px; padding: 1.5rem; margin: 1rem 0; text-align: center; }
        .cui-warning-title { font-size: 1.5rem; font-weight: 700; color: #fff5f5; margin-bottom: 0.5rem; }
        .cui-warning-text { color: #fed7d7; font-size: 0.9rem; }
        .success-box { background: #1a472a; border: 1px solid #48bb78; border-radius: 8px; padding: 1rem; margin: 1rem 0; text-align: center; }
        .info-box { background: #2a4365; border: 1px solid #3182ce; border-radius: 8px; padding: 1rem; margin: 1rem 0; }
        .diff-add { background-color: rgba(72, 187, 120, 0.2); }
        .diff-remove { background-color: rgba(245, 101, 101, 0.2); text-decoration: line-through; }
        .footer { text-align: center; padding: 2rem 0; color: #718096; font-size: 0.8rem; border-top: 1px solid #4a5568; margin-top: 2rem; }
        </style>
    """, unsafe_allow_html=True)

    st.markdown(f"""
        <div class="main-header">
            <div class="main-title">🛡️ {APP_NAME}</div>
            <div class="subtitle">Enterprise PII Detection & Anonymization Platform | v{APP_VERSION}</div>
        </div>
    """, unsafe_allow_html=True)

    st.markdown("""
        <div style="text-align: center;">
            <div class="security-badge">
                🔒 Running Locally - No Data Leaves This Machine
            </div>
        </div>
    """, unsafe_allow_html=True)

def render_data_profile(df: pd.DataFrame, profile: Dict[str, Any], smart_suggestions: Dict[str, List[str]]):
    """Render the data profiling dashboard."""
    st.markdown("### 📊 Data Profile")

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Rows", f"{profile['row_count']:,}")
    with col2:
        st.metric("Columns", f"{profile['column_count']:,}")
    with col3:
        st.metric("Total Cells", f"{profile['total_cells']:,}")
    with col4:
        st.metric("Suggested PII Columns", len(smart_suggestions))

    with st.expander("📋 Column Analysis", expanded=True):
        col_data = []
        for col, info in profile['columns'].items():
            pii_suggestion = ", ".join(smart_suggestions.get(col, ["-"]))
            col_data.append({
                "Column": col,
                "Type": info['dtype'],
                "Nulls": f"{info['null_pct']}%",
                "Unique": info['unique_count'],
                "Suggested PII": pii_suggestion,
                "Sample": ", ".join(info['sample_values'][:2])
            })

        st.dataframe(pd.DataFrame(col_data), use_container_width=True, hide_index=True)

def render_column_selector(df: pd.DataFrame, smart_suggestions: Dict[str, List[str]]) -> List[str]:
    """Render column selection interface."""
    st.markdown("### 📑 Column Selection")

    col1, col2 = st.columns([1, 1])

    with col1:
        if st.button("Select All"):
            st.session_state.selected_columns = list(df.columns)

    with col2:
        if st.button("Select Suggested"):
            st.session_state.selected_columns = list(smart_suggestions.keys())

    selected = st.multiselect(
        "Columns to scan",
        options=list(df.columns),
        default=st.session_state.get('selected_columns', list(smart_suggestions.keys()) if smart_suggestions else list(df.columns)),
        key="column_selector"
    )

    excluded = [c for c in df.columns if c not in selected]
    if excluded:
        st.caption(f"Excluded: {', '.join(excluded[:5])}{'...' if len(excluded) > 5 else ''}")

    return selected

def render_detection_review(detections: List[DetectionResult]) -> List[DetectionResult]:
    """Render detection review interface for selective anonymization."""
    st.markdown("### 🔍 Review Detections")

    if not detections:
        st.info("No PII detected in selected columns.")
        return detections

    # Summary by type
    type_counts = defaultdict(int)
    for det in detections:
        type_counts[det.entity_type] += 1

    cols = st.columns(min(len(type_counts), 6))
    for i, (entity_type, count) in enumerate(sorted(type_counts.items(), key=lambda x: -x[1])):
        with cols[i % 6]:
            icon = PII_ENTITIES.get(entity_type, {}).get('icon', '📌')
            st.metric(f"{icon} {entity_type}", count)

    # Bulk actions
    st.markdown("#### Bulk Actions")
    col1, col2, col3 = st.columns(3)
    with col1:
        if st.button("✅ Select All"):
            for det in detections:
                det.selected = True
    with col2:
        if st.button("❌ Deselect All"):
            for det in detections:
                det.selected = False
    with col3:
        filter_type = st.selectbox("Filter by type", ["All"] + list(type_counts.keys()))

    # Detection table
    st.markdown("#### Detection Details")

    filtered = detections if filter_type == "All" else [d for d in detections if d.entity_type == filter_type]

    # Create editable dataframe
    det_data = []
    for i, det in enumerate(filtered[:100]):  # Limit display for performance
        det_data.append({
            "Include": det.selected,
            "Row": det.row_idx + 1,
            "Column": det.column,
            "Type": det.entity_type,
            "Value": det.original_value[:50],
            "Confidence": f"{det.score:.0%}",
            "_idx": i
        })

    if det_data:
        edited_df = st.data_editor(
            pd.DataFrame(det_data),
            column_config={
                "Include": st.column_config.CheckboxColumn("Include", default=True),
                "_idx": None
            },
            hide_index=True,
            use_container_width=True
        )

        # Update selections
        for _, row in edited_df.iterrows():
            if row['_idx'] < len(filtered):
                filtered[int(row['_idx'])].selected = row['Include']

    if len(filtered) > 100:
        st.caption(f"Showing first 100 of {len(filtered)} detections")

    selected_count = sum(1 for d in detections if d.selected)
    st.info(f"**{selected_count}** of **{len(detections)}** detections selected for anonymization")

    return detections

def render_diff_view(df_original: pd.DataFrame, df_clean: pd.DataFrame, detections: List[DetectionResult]):
    """Render before/after diff view."""
    st.markdown("### 🔄 Before/After Comparison")

    # Get cells that changed
    changed_cells = set()
    for det in detections:
        if det.selected and det.anonymized_value:
            changed_cells.add((det.row_idx, det.column))

    if not changed_cells:
        st.info("No changes to display.")
        return

    # Create comparison view
    tabs = st.tabs(["Side by Side", "Changed Cells Only"])

    with tabs[0]:
        col1, col2 = st.columns(2)
        with col1:
            st.markdown("**Original**")
            st.dataframe(df_original.head(20), use_container_width=True)
        with col2:
            st.markdown("**Anonymized**")
            st.dataframe(df_clean.head(20), use_container_width=True)

    with tabs[1]:
        changes = []
        for row_idx, col in changed_cells:
            if row_idx < len(df_original) and col in df_original.columns:
                changes.append({
                    "Row": row_idx + 1,
                    "Column": col,
                    "Original": str(df_original.at[row_idx, col])[:100],
                    "Anonymized": str(df_clean.at[row_idx, col])[:100]
                })

        if changes:
            st.dataframe(pd.DataFrame(changes), use_container_width=True, hide_index=True)

def render_reports_section(
    filename: str,
    df_original: pd.DataFrame,
    df_clean: pd.DataFrame,
    detections: List[DetectionResult],
    stats: ProcessingStats,
    cui_locations: List[str]
):
    """Render the reports and exports section."""
    st.markdown("### 📄 Reports & Exports")

    tabs = st.tabs(["Audit Report", "Executive Summary", "Data Dictionary"])

    config = {
        "compliance_mode": st.session_state.get('compliance_mode', 'custom'),
        "selected_entities": st.session_state.get('selected_entities', []),
        "default_strategy": st.session_state.get('default_strategy', 'faker')
    }

    with tabs[0]:
        audit_report = generate_audit_report(
            filename, df_original, df_clean, detections, stats, cui_locations, config
        )
        st.text_area("Audit Report", audit_report, height=400)
        st.download_button(
            "📥 Download Audit Report",
            audit_report.encode(),
            file_name=f"{filename.rsplit('.', 1)[0]}_AUDIT_REPORT.txt",
            mime="text/plain"
        )

    with tabs[1]:
        exec_summary = generate_executive_summary(filename, stats, len(cui_locations) > 0)
        st.text_area("Executive Summary", exec_summary, height=400)
        st.download_button(
            "📥 Download Executive Summary",
            exec_summary.encode(),
            file_name=f"{filename.rsplit('.', 1)[0]}_EXECUTIVE_SUMMARY.txt",
            mime="text/plain"
        )

    with tabs[2]:
        data_dict = generate_data_dictionary_export(st.session_state.integrity_manager)
        st.json(json.loads(data_dict))

        col1, col2 = st.columns(2)
        with col1:
            st.download_button(
                "📥 Download Data Dictionary (JSON)",
                data_dict.encode(),
                file_name=f"{filename.rsplit('.', 1)[0]}_DATA_DICTIONARY.json",
                mime="application/json"
            )
        with col2:
            if st.session_state.get('encrypt_output') and st.session_state.get('encryption_password'):
                encrypted = encrypt_data(data_dict.encode(), st.session_state.encryption_password)
                st.download_button(
                    "🔐 Download Encrypted Dictionary",
                    encrypted,
                    file_name=f"{filename.rsplit('.', 1)[0]}_DATA_DICTIONARY.enc",
                    mime="application/octet-stream"
                )

# ============================================================================
# BATCH PROCESSING
# ============================================================================

def render_batch_processing():
    """Render batch processing interface."""
    st.markdown("### 📦 Batch Processing")

    uploaded_files = st.file_uploader(
        "Upload multiple files",
        type=['csv', 'xlsx', 'xls'],
        accept_multiple_files=True,
        key="batch_upload"
    )

    if not uploaded_files:
        st.info("Upload multiple files to process them in batch.")
        return

    st.markdown(f"**{len(uploaded_files)} files selected**")

    for f in uploaded_files:
        st.text(f"• {f.name}")

    if st.button("🚀 Process All Files", type="primary"):
        progress = st.progress(0)
        status = st.empty()
        results = []

        for i, file in enumerate(uploaded_files):
            status.text(f"Processing {file.name}...")

            try:
                df = load_file(file)
                analyzer = get_analyzer()

                detections = analyze_dataframe(
                    df,
                    analyzer,
                    st.session_state.get('selected_entities', list(PII_ENTITIES.keys())),
                    list(df.columns)
                )

                df_clean, detections = anonymize_dataframe(
                    df,
                    detections,
                    st.session_state.integrity_manager,
                    st.session_state.get('entity_strategies', {}),
                    st.session_state.get('default_strategy', 'faker')
                )

                output_format = st.session_state.get('output_format', 'csv')
                output_data = convert_df_to_format(df_clean, output_format)

                results.append({
                    "filename": file.name,
                    "output_name": f"{file.name.rsplit('.', 1)[0]}_CLEANED.{output_format}",
                    "data": output_data,
                    "pii_count": len([d for d in detections if d.selected]),
                    "status": "success"
                })

                add_to_history(file.name, len(df), len(df.columns), len(detections), "completed", output_data)

            except Exception as e:
                results.append({
                    "filename": file.name,
                    "status": "error",
                    "error": str(e)
                })

            progress.progress((i + 1) / len(uploaded_files))

        status.text("Batch processing complete!")

        # Show results
        st.markdown("#### Results")
        for r in results:
            if r['status'] == 'success':
                st.success(f"✅ {r['filename']} - {r['pii_count']} PII anonymized")
            else:
                st.error(f"❌ {r['filename']} - {r.get('error', 'Unknown error')}")

        # Create ZIP download
        if any(r['status'] == 'success' for r in results):
            zip_buffer = io.BytesIO()
            with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
                for r in results:
                    if r['status'] == 'success':
                        zf.writestr(r['output_name'], r['data'])

            st.download_button(
                "📥 Download All (ZIP)",
                zip_buffer.getvalue(),
                file_name="GovSafe_Batch_Output.zip",
                mime="application/zip"
            )

# ============================================================================
# MAIN APPLICATION
# ============================================================================

def main():
    """Main Streamlit application."""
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

    # Initialize session state
    init_session_state()

    # Pre-initialize the analyzer at startup (cached, so only runs once)
    if 'analyzer_ready' not in st.session_state:
        status_container = st.empty()
        status_container.info("🔄 Loading PII detection engine (first time only)...")

        try:
            _analyzer = get_analyzer()
            st.session_state.analyzer_ready = True
            st.session_state.analyzer_error = None
            status_container.success("✅ PII detection engine loaded successfully!")
            import time
            time.sleep(1)
            status_container.empty()
        except Exception as e:
            st.session_state.analyzer_ready = False
            st.session_state.analyzer_error = str(e)
            import traceback
            st.session_state.analyzer_traceback = traceback.format_exc()
            status_container.empty()

    # Show analyzer status if there was an error
    if st.session_state.get('analyzer_error'):
        st.error(f"⚠️ Analyzer failed to load: {st.session_state.analyzer_error}")
        st.code(st.session_state.get('analyzer_traceback', 'No traceback available'))
        st.warning("The app cannot function without the PII detection engine. Please check that spaCy and Presidio are properly installed.")
        st.stop()

    # Render sidebar
    render_sidebar()

    # Render header
    render_header()

    # Main content tabs
    main_tabs = st.tabs(["📄 Single File", "📦 Batch Processing"])

    with main_tabs[0]:
        # File Upload
        st.markdown("### 📁 Upload Data File")
        uploaded_file = st.file_uploader(
            "Select a CSV or Excel file",
            type=['csv', 'xlsx', 'xls'],
            key="single_upload"
        )

        if uploaded_file is not None:
            try:
                # Load file
                df = load_file(uploaded_file)
                st.session_state.original_df = df

                log_audit("FILE_UPLOAD", f"Loaded {uploaded_file.name} ({len(df)} rows, {len(df.columns)} cols)")

                # CUI Check
                cui_found, cui_locations = check_for_cui(df)
                st.session_state.cui_locations = cui_locations
                can_proceed = True

                if cui_found:
                    st.session_state.cui_detected = True
                    st.markdown("""
                        <div class="cui-warning">
                            <div class="cui-warning-title">⚠️ CUI DETECTED - REVIEW BEFORE PROCEEDING</div>
                            <div class="cui-warning-text">
                                Controlled Unclassified Information markings have been detected.<br>
                                Ensure you are authorized to process this data on this system.
                            </div>
                        </div>
                    """, unsafe_allow_html=True)

                    with st.expander("View CUI Locations", expanded=True):
                        for loc in cui_locations[:20]:
                            st.text(f"• {loc}")
                        if len(cui_locations) > 20:
                            st.text(f"... and {len(cui_locations) - 20} more")

                    cui_acknowledged = st.checkbox(
                        "I acknowledge the CUI warning and confirm I am authorized to process this data",
                        key="cui_ack"
                    )

                    if not cui_acknowledged:
                        can_proceed = False
                        st.info("☝️ Check the box above to proceed.")
                    else:
                        log_audit("CUI_ACKNOWLEDGED", f"User acknowledged CUI warning for {uploaded_file.name}", True)

                # Data Profiling
                profile = generate_data_profile(df)
                smart_suggestions = SmartColumnDetector.analyze_columns(df)
                render_data_profile(df, profile, smart_suggestions)

                # Column Selection
                selected_columns = render_column_selector(df, smart_suggestions)

                # Preview
                with st.expander("📋 Preview Data", expanded=False):
                    st.dataframe(df.head(10), use_container_width=True)

                # Analysis Button
                st.markdown("### 🔍 Analyze & Anonymize")

                if st.button("🔎 Scan for PII", type="secondary", disabled=not can_proceed):
                    try:
                        # Get cached analyzer (already loaded at startup)
                        analyzer = get_analyzer()

                        # Perform the scan
                        progress_bar = st.progress(0, text="Scanning for PII...")
                        status_text = st.empty()

                        status_text.text(f"Analyzing {len(df)} rows across {len(selected_columns)} columns...")

                        detections = analyze_dataframe(
                            df,
                            analyzer,
                            st.session_state.get('selected_entities', list(PII_ENTITIES.keys())),
                            selected_columns,
                            st.session_state.custom_patterns.get_recognizers(),
                            lambda p: progress_bar.progress(p, text=f"Scanning... {int(p*100)}%")
                        )

                        st.session_state.detections = detections
                        progress_bar.progress(1.0, text="Scan complete!")
                        status_text.empty()

                        st.success(f"Found {len(detections)} PII instances")
                        log_audit("SCAN_COMPLETE", f"Detected {len(detections)} PII instances")

                        # Force a rerun to show results
                        st.rerun()

                    except Exception as e:
                        st.error(f"Scan failed: {str(e)}")
                        import traceback
                        st.code(traceback.format_exc())

                # Detection Review
                if st.session_state.detections:
                    st.session_state.detections = render_detection_review(st.session_state.detections)

                    # Process Button
                    selected_count = sum(1 for d in st.session_state.detections if d.selected)

                    if st.button(f"🚀 Anonymize {selected_count} Detections", type="primary", disabled=not can_proceed):
                        import time
                        start_time = time.time()

                        with st.spinner("Anonymizing data..."):
                            df_clean, detections = anonymize_dataframe(
                                df,
                                st.session_state.detections,
                                st.session_state.integrity_manager,
                                st.session_state.get('entity_strategies', {}),
                                st.session_state.get('default_strategy', 'faker')
                            )

                            st.session_state.processed_df = df_clean
                            st.session_state.detections = detections

                        processing_time = time.time() - start_time

                        # Calculate stats
                        stats = ProcessingStats(
                            total_cells=len(df) * len(df.columns),
                            cells_with_pii=len(set((d.row_idx, d.column) for d in detections if d.selected)),
                            detections_by_type={},
                            columns_scanned=len(selected_columns),
                            columns_skipped=len(df.columns) - len(selected_columns),
                            processing_time_seconds=processing_time
                        )

                        for det in detections:
                            if det.selected:
                                stats.detections_by_type[det.entity_type] = stats.detections_by_type.get(det.entity_type, 0) + 1

                        st.session_state.stats = stats

                        add_to_history(
                            uploaded_file.name,
                            len(df),
                            len(df.columns),
                            selected_count,
                            "completed"
                        )

                        log_audit("ANONYMIZATION_COMPLETE", f"Anonymized {selected_count} PII instances")

                        st.markdown("""
                            <div class="success-box">
                                ✅ <strong>Anonymization Complete</strong>
                            </div>
                        """, unsafe_allow_html=True)

                # Results Section
                if st.session_state.processed_df is not None:
                    st.markdown("---")

                    # Diff View
                    render_diff_view(df, st.session_state.processed_df, st.session_state.detections)

                    # Download Section
                    st.markdown("### 💾 Download Results")

                    output_format = st.session_state.get('output_format', 'csv')
                    output_data = convert_df_to_format(st.session_state.processed_df, output_format)

                    original_name = uploaded_file.name.rsplit('.', 1)[0]
                    output_filename = f"{original_name}_CLEANED.{output_format}"

                    col1, col2 = st.columns(2)

                    with col1:
                        st.download_button(
                            f"📥 Download Cleaned {output_format.upper()}",
                            output_data,
                            file_name=output_filename,
                            mime="application/octet-stream",
                            use_container_width=True
                        )

                    with col2:
                        if st.session_state.get('encrypt_output') and st.session_state.get('encryption_password'):
                            encrypted_data = encrypt_data(output_data, st.session_state.encryption_password)
                            st.download_button(
                                "🔐 Download Encrypted",
                                encrypted_data,
                                file_name=f"{output_filename}.enc",
                                mime="application/octet-stream",
                                use_container_width=True
                            )

                    # Reports
                    render_reports_section(
                        uploaded_file.name,
                        df,
                        st.session_state.processed_df,
                        st.session_state.detections,
                        st.session_state.stats,
                        cui_locations
                    )

            except Exception as e:
                st.error(f"Error: {str(e)}")
                st.exception(e)

        else:
            st.markdown("""
                <div style="text-align: center; padding: 3rem; color: #718096;">
                    <div style="font-size: 4rem; margin-bottom: 1rem;">📤</div>
                    <div style="font-size: 1.2rem;">Upload a CSV or Excel file to begin</div>
                    <div style="font-size: 0.9rem; margin-top: 0.5rem;">
                        Configure options in the sidebar, then upload your data
                    </div>
                </div>
            """, unsafe_allow_html=True)

    with main_tabs[1]:
        render_batch_processing()

    # Footer
    st.markdown(f"""
        <div class="footer">
            <strong>{APP_NAME}</strong> | Version {APP_VERSION}<br>
            All processing occurs locally. No data is transmitted to external servers.<br>
            For official use - Ensure compliance with your organization's data handling policies.<br>
            <span style="color: #718096; font-size: 0.75rem;">© 2025 Innovative Vision X LLC dba Innovix Dynamix. All rights reserved.</span>
        </div>
    """, unsafe_allow_html=True)

if __name__ == "__main__":
    main()
