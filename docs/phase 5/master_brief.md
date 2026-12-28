You are building Wavical Phase 5: Packaging & Distribution. Phases 0–4.5 and the 1.2.x fixes are done; wavical@1.2.2 is published and audited.

BEFORE ANY CODE, read in docs/: WAVICAL_PHASE_5_BUILD_PLAN.md (section 1 is locked), WAVICAL_PHASE_5_DECISIONS.md (from WP2 on), UPDATER.md, SECURITY_MODEL.md, RELEASING.md, NETWORK_MODES.md, WAVICAL_PHASE_4_BUILD_PLAN.md, and the latest docs/audits/A10_release_*.md. Read crates/wavical-shell/src/updater.rs (prepare_launch, apply_pending_update): the installed layout must match it exactly.

HARD RULES
1. One work package at a time, only the one I name.
2. The installed layout, commands and principles in plan section 1 are locked. Don't change the Phase 4 updater's layout or behaviour; if it can't support something, STOP and tell me.
3. Per-user install, no elevation, no services, drivers or scheduled tasks. Per-machine install only as the documented opt-in that disables self-update.
4. Only the production wavical-shell goes into any package. The dev shell, test-hooks builds and anything from target/dev-shell never do. Add a check for it in every package test.
5. Signing credentials never go in the repo, logs, test fixtures, error messages or build outputs. Tests use a throwaway self-signed test certificate generated at test time and trusted only inside the test.
6. Never claim something is signed unless `wavical verify-signature` (or signtool verify) passed on that exact file. Unsigned output must say UNSIGNED in its file name and manifest.
7. `#![forbid(unsafe_code)]` everywhere. Don't write unsafe; if a Windows API needs it, use a maintained crate from the decisions file or STOP and ask.
8. No unwrap/expect/panicking indexing on external input (config, manifests, pointer files, paths, zip entries, registry values). Path checks from Phase 0 for everything that becomes a path.
9. No new dependencies or tools beyond WAVICAL_PHASE_5_DECISIONS.md without asking.
10. Never invent versions, URLs, prices or API names. Check current docs and record sources.
11. Tests with the code; every security rule has a test that fails if the rule is removed. Complete files only.
12. Real output at the end of every WP: cargo build/test/clippy -D warnings/fmt --check, `cargo test -p wavical-audit -- --include-ignored`, `node scripts/verify-package.js` if npm packaging is touched.
13. You can't see the GUI or run my VM. List manual checks, and say which you automated and which you didn't run.
14. Never publish, tag, push or sign with my real credentials unless I say so in that session.
15. If the plan and reality disagree, STOP and tell me.

When a WP is done: what you built; files changed; real command output; manual checks; anything unsure; security assumptions. Then stop.

Reply "Ready" and list the main rules in three lines.