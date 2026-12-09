# MFS-2026-017 project deliverables

Rebuilt 9 December 2026. The slides use the team's presentation template; the report uses plain Word formatting. Submission is due 9 December, presentation 10 December.

| Deliverable | File |
| --- | --- |
| Incident report | `report\Incident-Report-MFS-2026-017.docx` and `.pdf` (19 pages) |
| Annotated attack-path diagram | `diagrams\attack-path.png` and `.svg` |
| Incident timeline | `diagrams\timeline.png` and `.svg` |
| Team presentation | `presentation\MFS-2026-017-Presentation.pptx` and `.pdf` (23 slides), `speaker-notes.md` |
| Remediation runbook | `remediation\Remediation-Runbook.md` |
| Security improvement | `security-improvement\meridian_guard.py`, `demo-output-incident.txt`, `audit-before-remediation.txt` |
| Remediated network | **Not in this folder yet.** See below. |

The report and the slides use the hand-drawn Excalidraw versions of both diagrams: light in the report (pages 6 and 8), dark on slides 13 and 14 (`diagrams\attack-path-dark.png` and `timeline-dark.png`). `attack-path.png` and `timeline.png` are the same diagrams in a clean style.

`diagrams\attack-path.excalidraw` and `timeline.excalidraw` are hand-drawn style copies of the two diagrams. Open them at excalidraw.com with Open, or drag the file onto the page. Every box, arrow and label can be moved and changed. `attack-path-excalidraw.png` and `timeline-excalidraw.png` show how they look there.

## Still to do

1. Copy `Meridian_Incident.pkt` to `Meridian_Remediated.pkt` in this folder, open the copy in Packet Tracer, and paste the blocks from the runbook.
2. Run the runbook checks A1 to A11, B1 to B11 and C.
3. Fill in the highlighted fields (amber on the slides, yellow in the report), then export the two PDFs again:
   - Slide 21: the three results.
   - Report page 16: the Result column of the verification table, and the status note on page 15.
   - In Word, right-click the contents on page 2 and choose Update Field if headings move.

## Notes

- The presentation is built inside the template file, so the background, the navigation row, the arrow button and the fonts are the template's own. The four words in the top right show which part of the talk a slide belongs to.
- Speaker notes are in the notes pane under each slide, and in `speaker-notes.md`.
- Slide titles use the template's Horizon font. PowerPoint shows it only on a computer where Horizon is installed, and uses Arial Bold otherwise. The PDF always shows Horizon, so present from the PDF if the titles matter.
- The report is plain Word formatting: Calibri, black headings, no header, and a page number in the footer. The cover has no image.
- The SVG diagrams use Poppins when it is installed and the system sans-serif otherwise. The PNG files do not depend on installed fonts.
- The text of the report, the slides and the notes was edited with the unslop skill. Facts, numbers and confidence labels are unchanged, with one correction: the report and slide 17 now both say that five of the six STRIDE categories are confirmed and that denial of service was possible but not observed.
- Nothing here cracks, decodes or states a password. The passwords in the runbook are new lab values.
