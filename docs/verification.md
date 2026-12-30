# Local verification — SiteHandoff v0.1.0

Test environment: Linux, Python 3.12.16, standard-library runtime. Run `python -m unittest discover -s tests -v` from repository root. **51 tests passed**, zero failures; local evidence in [local-test.log](local-test.log). CI matrix is configured, not claimed executed until remote GitHub actually runs it.

Actual CLI workflow on original fictional two-page samples:

- Scan `examples/broken`: exit 2, 6 blockers, 9 warnings, 4 supported local references checked, 1 external reference deliberately not fetched. A receipt attempt refuses blockers.
- Scan `examples/ready`: exit 0, 0 blockers, 1 warning, 3 supported local references checked, 1 external reference deliberately not fetched.
- Compare: 0 new, 14 resolved, 1 unchanged. A reviewer receipt requires the exact remaining warning ID and binds the complete current report plus content digest. The CLI rejects stale or edited reports, missing/unknown acknowledgments and existing output paths.
- Coverage includes root-relative links, percent-encoded paths and traversal, cross-page anchors, non-HTML fragment review, missing targets, duplicate IDs, base href hold, GET/password and HTTP form action, form labels, image alt, metadata, launch placeholders, no source snippets/URL query strings, source mutation, symlink guard, size and per-page finding/reference caps, deterministic reports, output confinement, and full separate subprocess CLI workflow.
- No actual websites, network requests, real user/client data, payment providers, browser execution, secret collection or certification. The demo records actual PTY typing/output from the same synthetic examples. It is captioned and silent (no narration/music).

Limits and assumptions: see README. The synthetic external example is intentionally invalid and unverified, not an actual website endorsement. User must use the real browser, actual environments and human review for runtime and production readiness.
