# GSM dashboard

Use the full `src/gsm-logo.svg` on dark backgrounds and `docs/gsm-logo-light.svg` on light backgrounds. Keep the angled cuts of the G and S aligned with the diagonals of the M. The header uses the full wordmark at 123 × 32 px. The favicon uses the Critical mark alone in `src/gsm.svg`. Its green, yellow and orange bars rise to a red exclamation point. The mark stays the same at every alert level.

Optimize for reviewing one workspace. Use deep ink on a light neutral background, teal for selection and action, red for critical issues and amber for high severity. Keep IDs and package versions monospaced. Put the advisory, files and agent prompt beside the filterable evidence list on wide screens and below it on mobile. Show incomplete coverage before findings and use text for every severity.

## Public landing page

GitHub Pages serves `docs/` from `main`. Keep asset paths relative so the page works both under a repository path and on the custom domain. The wordmark, signal traces and severity colors connect the public page to the dashboard. The page uses locally served Geist, licensed in `docs/Geist-LICENSE.txt`.

The interactive preview is a static simulation of the two Docker workspaces. Keep all examples synthetic. Never connect it to a running workspace, embed tokens, or request repository access. Use `python3 -m http.server 8795 --bind 127.0.0.1 --directory docs` for local review. On desktop and mobile, verify filtering, workspace switching, grouped prompt copying, the empty state and both setup commands. Update the download link when publishing a new demo ZIP.
