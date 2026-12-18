Paste into Lovable (frontend changes that go with the backend update):

1. Findings status: add **"False Positive"** to the status dropdown/filter/badge next to Open, Triaged, Fixed,
   Accepted (PATCH /api/findings/{id} already accepts it). Style it muted grey. Findings with this status must not be
   counted in the open/severity totals on the dashboard.

2. Licensed modules: on app load call `GET /api/license` (same auth as other API calls). It returns
   `{ mode, valid, customer, expires_at, days_left, modules: ["sast","iac",...], error }`.
   - Hide or disable (with a "Not included in your license" tooltip) every scan type / sidebar item whose module is
     not in `modules`. Mapping: SAST→sast, SCA→sca, IaC→iac, Secrets→secrets, Container→container, DAST→dast, APK→apk, EXE→exe.
   - If `valid` is false, show a banner with `error`.
   - If `days_left` is not null and < 30, show a "License expires in N days" banner.
   - If a scan request returns 403 with `detail.code == "module_not_licensed"`, show `detail.message` instead of a generic error.

3. Finding detail: show `code_context` (array of `{ln, code, highlight}`) as a monospace block with line numbers and
   highlight the lines where `highlight` is true. Show the location as `file:line`.
