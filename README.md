# GovSafe Scrubber

**Local-First Data Sanitization for Government Contractors & Defense Teams**

---

## Executive Summary

GovSafe Scrubber is a local-only data sanitizer for GovCon and defense teams who want to harness the power of AI and LLM capabilities without leaking PII or CUI. Built with Claude as a pair-programmer, it runs 100% on your machine—no API calls, no cloud, no logs.

Upload your CSV or Excel files and GovSafe Scrubber scans for PII (names, emails, SSNs, phone numbers, credit cards, and more), swaps them with realistic fake values, and warns you if it detects CUI markings. The cleaned file keeps the same structure, so your analysis scripts and workflows continue to work seamlessly.

---

## The Problem

For most government programs, copying and pasting internal data into any AI tool is a non-starter—especially when dealing with sensitive information like employee records, contract data, or anything that might contain PII or CUI.

**The traditional options are painful:**

- **Manual redaction** is time-consuming, error-prone, and doesn't scale
- **Cloud-based scrubbing tools** require you to send sensitive data to external servers—defeating the purpose
- **"Just don't use AI"** means your team falls behind while competitors leverage these powerful capabilities

You shouldn't have to choose between operational efficiency and data security.

---

## The Promise

I built GovSafe Scrubber to be a **local app that cleans your files before they ever touch an LLM**.

- Your data never leaves your machine
- No internet connection required after initial setup
- No telemetry, no logging, no cloud dependencies
- Process files in seconds, not hours
- Maintain referential integrity so "John Smith" becomes "Michael Johnson" consistently throughout your dataset

**Clean data in. Safe data out. AI-ready.**

---

## Key Features

### PII Detection & Anonymization
- **14+ entity types detected**: Names, emails, phone numbers, SSNs, credit cards, passport numbers, driver's licenses, bank accounts, ITINs, IP addresses, URLs, dates, locations, and more
- **Multiple masking strategies**:
  - *Realistic Replacement*: John Doe → Michael Smith (powered by Faker)
  - *Partial Masking*: 123-45-6789 → ***-**-6789
  - *Full Redaction*: [PERSON], [EMAIL_ADDRESS]
  - *Hash-Based*: Consistent hashes for referential joins
  - *Custom Patterns*: Define your own regex rules

### CUI Detection & Warnings
- Automatically scans for CUI markings (FOUO, NOFORN, CONFIDENTIAL, SECRET, etc.)
- Displays warnings with exact locations before processing
- Requires explicit acknowledgment to proceed
- Creates audit trail of user decisions

### Compliance Mode Presets
Pre-configured entity selections for common frameworks:
- **HIPAA** - Healthcare data protection
- **GDPR** - EU privacy regulation
- **CCPA** - California Consumer Privacy Act
- **FISMA** - Federal information security
- **FedRAMP** - Federal cloud authorization
- **PCI-DSS** - Payment card industry standards

### Smart Column Detection
- Analyzes column headers to suggest likely PII columns
- Recognizes patterns like "first_name", "ssn", "email_addr", "phone", etc.
- Reduces manual configuration time

### Referential Integrity
- Same original value → same replacement across all occurrences
- Critical for maintaining data relationships in multi-table exports
- "Jane Doe" in column A will match "Jane Doe" in column B

### Enterprise Features
- **Batch Processing**: Upload and process multiple files at once
- **Configuration Profiles**: Save and load your settings
- **Custom Regex Patterns**: Add organization-specific detection rules
- **Multiple Export Formats**: CSV, Excel, JSON
- **Encrypted Output**: Password-protect your cleaned files
- **Comprehensive Audit Reports**: Detailed logs for compliance documentation
- **Executive Summaries**: Management-ready risk assessments
- **Data Dictionary Export**: JSON mapping of all replacements

### Before/After Comparison
- Side-by-side diff view of changes
- Review every detection before processing
- Selectively include or exclude specific findings
- Confidence scores for each detection

---

## How It Works

1. **Upload** your CSV or Excel file
2. **Configure** which PII types to detect and how to mask them
3. **Scan** the file for sensitive data
4. **Review** detections and adjust as needed
5. **Anonymize** with one click
6. **Download** the cleaned file plus audit reports

---

## Technical Details

- **Runtime**: Standalone Windows executable (no Python installation required)
- **Engine**: Microsoft Presidio for NER-based PII detection
- **NLP Model**: spaCy English language model (en_core_web_lg)
- **Interface**: Streamlit web UI (runs locally on port 8501)
- **Fake Data**: Faker library for realistic replacements
- **Encryption**: Fernet symmetric encryption (PBKDF2 key derivation)

---

## Use Cases

- **Pre-AI Data Prep**: Clean datasets before using ChatGPT, Claude, or other LLMs for analysis
- **Demo Data Generation**: Create realistic but safe demo datasets from production data
- **Compliance Audits**: Document your data handling with built-in audit trails
- **Cross-Team Sharing**: Share sanitized data with contractors or partners
- **Training Data**: Generate anonymized datasets for ML model training
- **Report Generation**: Include real metrics without real PII

---

## Security Model

| Aspect | Implementation |
|--------|----------------|
| Data Transit | None - all processing is local |
| Data Storage | Files only exist in memory during processing |
| Network Calls | Zero - works fully offline |
| Telemetry | None collected |
| Audit Logs | Stored locally in session only |
| Source Code | Available for security review |

---

## Getting Started

### Option 1: Run the Executable
1. Download `GovSafe_Scrubber.exe` from the `dist` folder
2. Double-click to launch
3. Your browser will open automatically to the app

### Option 2: Run from Source
```bash
# Create virtual environment
python -m venv venv
venv\Scripts\activate

# Install dependencies
pip install streamlit presidio-analyzer presidio-anonymizer faker pandas spacy openpyxl cryptography

# Download spaCy model
python -m spacy download en_core_web_lg

# Run the app
streamlit run scrubber.py
```

---

## Building the Executable

```bash
# Activate virtual environment
venv\Scripts\activate

# Run the build script
python build_exe.py
```

The executable will be created at `dist/GovSafe_Scrubber.exe`.

---

## Version

**Current Version**: 2.0.0 (Enterprise Edition)

---

## About

GovSafe Scrubber was built by Innovix to solve a real problem: enabling government contractors and defense teams to leverage AI capabilities without compromising data security.

**Built with Claude as a pair-programmer. Runs 100% on your machine.**

---

## Disclaimer

This tool is provided as-is for data sanitization purposes. Users are responsible for:
- Verifying the tool meets their organization's security requirements
- Ensuring compliance with applicable data handling policies
- Reviewing output before sharing with external systems

All processing occurs locally. No data is transmitted to external servers.

---

*For official use - Ensure compliance with your organization's data handling policies.*
