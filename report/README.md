# EvidenceDesk final report (LaTeX)

This folder holds the submitted final report. `main.pdf` is the compiled
deliverable and is committed. The Markdown report in
[`docs/final/final-report.md`](../docs/final/final-report.md) is the source
it was converted from; figures are copied from
[`docs/testing/results.md`](../docs/testing/results.md).

## Build

```bash
cd report && overleaf-pdf main.tex
```

`overleaf-pdf` runs `latexmk -pdf` (pdflatex + BibTeX) in a TeX Live 2026
container. Any TeX Live with `latexmk` works the same way:

```bash
cd report && latexmk -pdf main.tex
```

`.latexmkrc` sends auxiliary files to `report/build/` (git-ignored) and
writes `main.pdf` next to `main.tex`. No shell escape and no downloads are
needed.

## Layout

| Path | Contents |
|---|---|
| `main.tex` | Preamble, title page, chapter includes, bibliography, appendices. Roll numbers are macros at the top (`\rollMirza` and so on). |
| `chapters/*.tex` | One file per chapter and appendix. |
| `figures/*.tex` | TikZ diagrams: architecture, level-1 DFD, upload request flow. |
| `references.bib` | Standards cited in the report. |

## Checks after a build

```bash
grep -E 'undefined|Overfull' build/main.log   # expect no output
pdfinfo main.pdf | grep Pages
```
