# OpenAlex import (not a working connector)

This folder is a leftover, not a working connector. Its name points to an import from
OpenAlex, the open catalogue of scholarly works, but the connector itself was never written:
there is no entry point and nothing in the folder talks to OpenAlex.

- Source: none. No code calls the OpenAlex API.
- Connector type: none. `src/connector.py`, `src/config.py`, `Dockerfile` and
  `docker-compose.yml` are empty files.
- Output: nothing. It cannot be built or run.

## What is in the folder

| Path | Content |
|---|---|
| `Dockerfile`, `docker-compose.yml` | Empty |
| `requirements.txt` | Python packages (pycti, requests, python-dotenv, PyPDF2, pdf2image, pytesseract, stix2) with no code that uses most of them |
| `src/connector.py`, `src/config.py`, `src/__init__.py`, `src/formatters/__init__.py`, `src/rules/__init__.py`, `src/util/__init__.py` | Empty |
| `src/rules/pdf_suggestions.py` | Text extraction from files attached to a Report (PDF, Markdown, text; `pdftotext`, PyPDF2, then OCR) and rule-based suggestions of entity names from that text |
| `src/util/entity_kb.py` | An in-memory catalogue of existing OpenCTI entities (malware, tools, intrusion sets, threat actors and others) for matching names in text |
| `src/util/relationship_policy.py` | A table of allowed source type, relationship type and target type combinations |
| `src/util/graph.py` | Small helpers for reading relationship endpoints from OpenCTI data |

The helper modules read settings named `QA_DOC_*` and `QA_KB_*`. They are copies of helpers
from a report quality-review component, not OpenAlex code.

## Expected utility

None as it stands. The folder does nothing and imports nothing.

## Known limitations

- No entry point, no Dockerfile content and no compose service, so it cannot run.
- No OpenAlex client, mapping or configuration exists.
- The helper modules are copies; changes made to the originals do not reach them.

## Tests

There are no tests.
