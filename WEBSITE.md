# Forma landing page

The public website lives in `public/`. It uses static HTML, CSS and SVG assets with no package installation or build dependencies. Root `vercel.json` selects that output directory while keeping repository documentation outside the deployed output.

For local preview, run `python3 -m http.server 8000 --directory public` from the repository root and visit http://localhost:8000.

The Vercel project should use repository root as its Root Directory and Other as its framework. The checked-in configuration supplies the output directory. Git pushes create preview deployments when enabled by the existing integration. Merge the reviewed PR to publish through the production branch.

The page describes the design vision and explicitly states that a runtime has not been implemented. Keep that status aligned with README.md and docs/developer-preview.md. All documentation links lead to the actual GitHub files. No fake commands, SDK examples, login functionality, analytics or data collection are included.

The Pure symbol and outlined wordmark share the vector master prepared in the Forma brand kit. Website typography uses the system sans-serif stack with Inter where installed. Violet curves are decorative artwork. Motion respects reduced-motion preferences.
