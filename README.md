# SiteHandoff

**A small, offline release-readiness gate for exported static websites.**

A website can look finished on one screen while a relative link, old placeholder, duplicated section ID, or unfinished submission form still breaks the handoff. SiteHandoff audits a local export before launch and produces a reproducible, source-bound report for a human reviewer.

[Watch the real CLI walkthrough (MP4)](docs/demo.mp4) · [Recorded transcript](docs/demo-transcript.txt) · [Test evidence](docs/verification.md)

## What it does

- Walk a supplied directory, parse UTF-8 HTML without executing scripts, and check supported local links, asset paths and fragments against the files actually present.
- Flag duplicate IDs, missing title/language/description/viewport metadata, missing image alternative text, common form-label gaps, visible launch placeholders, insecure form destinations, and password forms using GET.
- Keep external targets unverified: no HTTP requests, no form submissions, no source snippets or URL query strings in reports. Reports do include relative file paths, line numbers and rule identifiers.
- Compare two deterministic reports, show newly detected/resolved findings, and generate an explicit reviewer receipt only after blockers are resolved and every remaining warning ID is acknowledged.
- Reject symlinks rather than follow them, block traversal outside the supplied root, limit scan size, and create outputs without overwriting existing files.

## Quick start

Python 3.10+ (standard library only, no runtime installation or internet). Download/extract this repository and run from its root:

```bash
python -m sitehandoff scan examples/broken --out broken.json
python -m sitehandoff scan examples/ready --out ready.json
python -m sitehandoff compare broken.json ready.json
python -m sitehandoff receipt examples/ready ready.json --reviewer "Demo reviewer" --ack 9fa0ae19a6cdf3f8 --out receipt.json
```

Use `python3` if your platform names Python that way. Save output files outside the directory being audited. The first command intentionally exits `2` because the sample has blockers (do not chain it with `&&`). `--severity blocker` or `--severity warning` filters the console display only; reports and exit codes always include all findings. The ready example still has one *deliberately unverified* external link. Its acknowledgment in this synthetic demonstration simply records that limitation; it does not claim that a network request was made or that the deliberately invalid example URL works.

Real project example: `python -m sitehandoff scan /path/to/export --out /path/to/review.json`. Run the actual command, inspect each finding, fix blockers in your original source, rebuild your export, scan again, then acknowledge each remaining warning individually by its exact ID. Do not approve a warning you have not reviewed.

| Command | Use | Exit status |
|---|---|---|
| `scan ROOT [--out REPORT]` | Full scan, optional deterministic JSON | 0 no blockers; 2 blockers; 1 input/output error |
| `compare OLD NEW [--out REPORT]` | New/resolved/same finding IDs | 0 compared; 1 error |
| `receipt ROOT REPORT --reviewer LABEL --ack ID … --out FILE` | Re-scan, reject changed inputs/report, require exact warning acknowledgment | 0 receipt written; 1 rejected/error |

## Verified fictional sample

Two HTML exports, each two pages. The baseline has **6 blockers and 9 warnings**; the revised export has **0 blockers and 1 warning**. Comparison resolves 14 finding IDs, with one unchanged warning (external references deliberately not fetched). Source digests differ. A receipt binds the exact revised report and file bytes; changing an asset, editing the report or omitting a warning prevents receipt creation.

This is synthetic project evidence, not a real client deployment or a claim of independent user adoption.

## Why not just use a link checker?

[lychee](https://github.com/lycheeverse/lychee) and [W3C Link Checker](https://github.com/w3c/link-checker) offer much wider link checking capabilities and are appropriate tools when checking network destinations. SiteHandoff focuses on an *offline release handoff*: small static checks across HTML plus reviewable release evidence. It is not a replacement for a comprehensive accessibility scanner, browser testing, application security review, or network link checker. No claim of global novelty is made.

Rule design draws from [W3C WAI Easy Checks](https://www.w3.org/WAI/test-evaluate/preliminary/), [W3C labels and instructions](https://www.w3.org/WAI/WCAG21/Understanding/labels-or-instructions), and [MDN form submission and transport guidance](https://developer.mozilla.org/en-US/docs/Learn_web_development/Extensions/Forms/Sending_and_retrieving_form_data).

## Safety and scope

- The tool reads a user-chosen export directory only. It never follows symlinks, makes network requests, changes source files, executes HTML/JS, calls a provider, or proves actual runtime behavior. It assumes a stable non-hostile filesystem while auditing; do not use it in place of OS sandboxing or a security scanner. Hidden files/directories and common dependency folders are excluded; report source digest covers readable included files, not excluded files or their permissions/metadata. Do **not** put secrets in a static export.
- Limits: 5,000 files, 4 MiB/file, 64 MiB total, 500 findings and 10,000 references per HTML page. Exceeding a limit creates a blocker, so incomplete scans cannot produce a receipt. UTF-8 HTML only. No archives are automatically extracted.
- Supports local `href`, `src`, and `poster` on common HTML tags, directory `index.html`, root-relative paths, and ID/named anchors. No SPA/host rewrite inference, CSS URL/srcset parsing, embedded documents, JavaScript-generated DOM, dynamic routing, URL text-fragment evaluation or authenticated pages. A `<base href>` explicitly blocks receipt because local URL semantics are unsupported. External references are counted but never fetched. Paths are checked against exact case-preserved export names.
- Accessibility rules are narrow heuristics. Empty decorative `alt` is accepted; correct meaningful alt, keyboard navigation, color contrast, zoom, screen reader behavior and accessibility conformance need separate human checks. Form action and label checks are not a security audit; no claim about CSP, server validation, headers, auth, payments or privacy. Forms using JavaScript/dynamic endpoints require manual runtime verification. Placeholders are heuristic and can false-positive on legitimate copy.
- `receipt` is an unsigned local review artifact, not notarization, identity verification, security/accessibility certification, production deployment or launch authorization. It verifies exact report contents against a fresh scan and requires zero blockers and all warning IDs, but it cannot know whether a human genuinely reviewed anything. Finding IDs use rule/path/line/occurrence; moving lines can change them.

## Test

```bash
python -m unittest discover -s tests -v
```

The test matrix is configured for Python 3.10 and 3.12 on Linux, macOS and Windows; hosted runs will be visible in GitHub Actions once published. Local results are recorded in `docs/verification.md`. Some platforms restrict symlink creation; that one test explicitly skips only when the OS refuses the test fixture.

## Project provenance

Self-initiated portfolio project by Leela Sai Venkat, created with substantial AI-assisted implementation and verification. Synthetic examples and original code under MIT. No real website or customer data included. Not commissioned work.
