# Forma landing page

The public website lives in `public/`. It uses static HTML, CSS and SVG assets with no package installation or build dependencies. Root `vercel.json` selects that output directory while keeping repository documentation outside the deployed output.

For local preview, run `python3 -m http.server 8000 --directory public` from the repository root and visit http://localhost:8000.

The Vercel project should use repository root as its Root Directory and Other as its framework. The checked-in configuration supplies the output directory. Git pushes create preview deployments when enabled by the existing integration. Merge the reviewed PR to publish through the production branch.

The landing page is deliberately short: headline, the real preview commands, one rule-change timing and three points. The timing is a preliminary, single-machine measurement of Forma alone and must keep its conditions next to it. It states that the preview is local, synthetic and not for production. Keep that aligned with README.md. No analytics or data collection. No comparisons with other products until reproducible measurements exist.

The Pure symbol and outlined wordmark share the vector master prepared in the Forma brand kit. Website typography uses the system sans-serif stack with Inter where installed.
