# Accessibility Statement (`ACCESSIBILITY.md`)

**Rikka** (`ubenwisnu/rikka`) is committed to ensuring that all documentation, CLI tooling, schemas, and machine-readable outputs are accessible to developers, security engineers, auditors, and assistive technologies.

## Commitments & Supported Environments

- **Plain-Text & Markdown Clarity**: All 26 cognitive layer files, architecture guides (`README.md`, `README.en.md`, `MINDMAP.md`), and security policies follow structured heading hierarchies, descriptive link text, and clear Markdown tables for screen readers.
- **Portable Typography**: Output guidelines in `styles/*/STYLE.md` avoid decorative Unicode symbols in technical data tables and preserve unambiguous ASCII delimiters so reports render predictably across terminals, screen readers, PDFs, and Word documents.
- **Bilingual Access**: Core documentation is maintained in both Indonesian (`README.md`) and English (`README.en.md`).
- **Standard CLI Compatibility**: All validation, benchmark, and evaluation scripts (`scripts/validate.sh`, `tests/run-tests.py`, `evals/run_evals.py`) emit structured JSON and plain-text status messages with explicit exit codes.

## Known Limitations

- Mermaid diagrams in `MINDMAP.md` and `README.en.md` are accompanied by adjacent structured tables or prose summaries, though interactive SVG rendering depends on the host Markdown viewer.

## Reporting Accessibility Barriers

If you encounter any accessibility barrier in Rikka's documentation, schemas, or CLI output, please open an issue via [GitHub Issues](https://github.com/ubenwisnu/rikka/issues) with details of your environment and assistive technology.
