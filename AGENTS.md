# Agent rules

This repository is the public source for a security boundary. Keep it small,
dependency-light and customer-neutral.

## Invariants

1. GitHub is the only authority for installation repositories, Team
   repository grants and permissions.
2. Authorization uses immutable keys: the Workspace id, the GitHub Team id,
   the GitHub Organization id and the repository id GitHub returns from the
   live Team grant. Repository and Team names are resolved live on every
   request and never cached; a name never selects a different object than the
   id GitHub returns for it.
3. The App private key never leaves the broker workload.
4. A token is limited to one repository and to the exact permission set of
   one of two tiers (plus GitHub's automatic `metadata: read`), and expires on GitHub's
   installation-token schedule. The write tier is `actions: write`,
   `checks: read`, `contents: write`, `members: read` and
   `pull_requests: write`. The read tier is `actions: read`, `checks: read`,
   `contents: read`, `members: read` and `pull_requests: read`. Each tier
   adds `issues: write`, and the write tier `workflows: write`, only when the
   reviewed policy declares that the installation accepted that permission. A
   Workspace whose policy declares `permission_ceiling: "read"` mints only the
   read tier with every permission lowered to `read`, so its tokens carry no
   write permission. A Workspace whose policy declares
   `permission_ceiling: "contents"` (since `0.16.0`) mints exactly
   `contents: write` for the write tier and exactly `contents: read` for the
   read tier, never an installation opt-in, so its tokens carry no Actions,
   issue, membership, pull request or workflow permission. Its only opt-in,
   `checks_read: true` (since `0.17.0`, accepted only on a contents-ceiling
   Workspace), adds exactly `checks: read` to its read tier outside the
   policy's `conglomerate_hosts` repository; its write tier and every other
   Workspace never gain it. A mint without an explicit
   tier or a Workspace of the policy fails, and so does any set that asks for
   a permission or level the installation has not accepted. A token of a GitHub Actions OIDC purpose is
   limited to the purpose's one repository and its exact reviewed permission
   set (plus `metadata: read`), which the parser checks against the
   installation's accepted permissions; a rule that admits an event other than
   `push` or `workflow_dispatch` must be `read_only` when the set holds a write.
   **The one exception (since `0.18.0`) is a purpose with a `modules` read:**
   its token covers the purpose's root repository and the Modules its
   `modules.manifest.json` lists at the root's default branch head, but only
   those on which the named Workspace's GitHub Team holds a live `pull` or
   `triage` grant, at most 100 repositories with the root, with exactly
   `checks`, `contents` and `pull_requests`, each `read`. A slot without that
   grant or of another owner is left out and listed; a `push` grant or more, a
   moved repository, a malformed manifest or more than 100 repositories refuse
   the whole request. Such a purpose names its `callers` and admits only
   `schedule` without a GitHub Environment, on a GitHub-hosted runner even
   where the policy admits another. The Organization Owner consented
   to this exception on 2026-12-27 at 16:27:45Z, verbatim: „Souhlasím, aby
   hodinový klíč jen ke čtení dostávala naplánovaná úloha repozitáře nasazení,
   která běží na stroji GitHubu a plánuje pro server s Aplikacemi. Smí číst
   celý kořen Organizace a kód modulů, které má provoz Aplikací povolené,
   a v kořeni i v těchto modulech také výsledky kontrol a pull requesty včetně
   popisů, posudků a komentářů.“ Another holder, permission, repository or
   lifetime needs a new consent.
5. Workspace credentials, GitHub Actions OIDC tokens and installation tokens
   are never logged, committed, stored in Git configuration or persisted by
   this service. Audit lines carry decisions and verified claims, never a
   token or a request header.
6. The broker authorizes a Workspace and repository, an admitted GitHub
   Actions job for one configured purpose, or a Conglomerate Host whose key
   its own Organization's Deployment Repo lists, never a browser user. A
   caller never chooses the repository or the permissions of a purpose or host
   token.
7. No customer-specific policy, ids or credentials belong in this public repo.
   Deployment Repo ids, purpose callers, fixed purpose repositories and
   audiences live in each Organization's private deployment policy.
8. Every behavior change requires focused tests for the positive path and
   cross-Workspace, cross-repository and foreign-owner denial; for the OIDC
   route also an unlisted repository, a changed owner, another Organization's
   Deployment Repo, a listed Deployment Repo that a purpose's `callers` do not
   name, every event, ref, workflow, job workflow and Environment outside the
   rules, a replayed token and an exhausted run budget; for the host route
   also an unknown host, another host's or another Organization's key
   document, a signature by another key or over other claims, every header,
   audience, lifetime and time outside the rules, a replayed assertion and an
   exhausted read or grant budget.
9. Every Workspace is bound to exactly one immutable GitHub Team id, and every
   token issuance verifies live that the Team exists and holds a grant on the
   exact repository, failing closed with `team_grant_missing`. The grant's
   role selects the tier: `push`, `maintain` or `admin` mints the write tier,
   `pull` or `triage` the read tier; a Workspace's read ceiling turns every
   usable grant into the read tier, a contents ceiling keeps the grant's tier
   except on the policy's `conglomerate_hosts` repository, where it selects
   the read tier, and neither ceiling creates access. The live Team
   grant is the scope: the policy holds no repository list or tier and never
   narrows or widens which repositories it reaches.
   Nothing from that readback is cached; the policy, the Dashboard and any
   derived mapping are reviewed inputs, never a second ACL.
10. `POST /v1/oidc/token` admits a GitHub Actions job only from signed claims:
    this broker's origin as the token's only audience, a listed immutable
    repository id with its listed owner id, one of the purpose's `callers`
    when it names them (a list that only narrows the allowlist, never widens
    it), the purpose's workflow file on one exact branch as `workflow_ref`
    (sent on every token; admission keys on it),
    a `job_workflow_ref` that is absent or names that same file (GitHub
    documents it only for reusable workflows, so never require it), an
    admitted event, GitHub Environment and runner environment
    (`github-hosted` unless configured). Each OIDC token is used
    once and each purpose has a per-run budget, kept in a deny-only Durable
    Object that never allows anything admission refused; it is the broker's
    only state. Purposes are configuration; a new purpose is a reviewed policy
    entry, never a code path for one Organization. Only the Worker adapter
    serves the route. The route involves no Workspace credential and no Team
    grant, except that a `modules` purpose (invariant 4) reads its named
    Workspace's Team grants live to bound its Modules; the caller never
    presents a Workspace credential.
    A policy that names `callers` needs broker `0.14.0` released and deployed
    first; a `0.13.0` broker refuses that policy as a whole and fails closed
    (the Worker returns `503 configuration_unavailable` on every route; the
    Node broker does not start), and a rollback below `0.14.0` removes every
    purpose with `callers` first, never just the key.
11. jose, pinned exactly, is the only runtime dependency. Only `src/oidc.mjs`
    imports it, and only the Worker entry imports that module, so the core and
    the Node adapter in the OCI image stay dependency-free. The host route
    verifies Ed25519 with WebCrypto in `src/host.mjs`, which imports nothing. The Worker entry
    module exports only functions and classes: workerd refuses to start a
    Worker whose entry module exports a plain value.

12. `POST /v1/host/token` (since `0.15.0`, Worker only) admits a Conglomerate
    Host only by a compact JWS with exactly `alg: EdDSA` and a `kid` host id,
    whose claims are exactly `aud` (this broker's origin), `iss` (the `kid`),
    `iat`, `exp` at most 60 s later and a random `jti`. The host's public key
    is never policy: the broker reads `<directory>/<kid>.json` from the
    policy's `conglomerate_hosts` repository (one of its own Organization) at
    its ref, live on every request and never cached, with an internal
    `administration: read` + `contents: read` + `members: read` token for
    exactly that repository that
    it revokes before going on; a failed revocation fails the request, and
    that token then expires on GitHub's schedule inside the broker. The
    assertion's time is checked again by a fresh clock after the body and
    before the grant. The document
    must name that host and this broker's Organization id. After the
    signature, every account with write access to that repository must be an
    Owner of the Organization or one of the policy's `approved_writers` (by
    immutable id), read live, or the request is refused
    (`deployment_repository_writer_not_approved`), and no deploy key may
    write it (`deployment_repository_write_key`; the policy needs the
    installation's `administration: read`). With `key_ref_protection:
    "ruleset"` two active rulesets must also apply to the ref: one with
    `update` that only this App and the Organization's Owners bypass, and one
    with `deletion` and `non_fast_forward` that nobody bypasses, since a
    bypass covers every rule of its ruleset (`key_ref_unprotected`); that is
    what keeps any other GitHub App with `contents: write` off the key and
    every key change in history. With `"none"`, for a
    plan without rulesets on private repositories, such Apps remain an
    accepted, stated precondition, never described as checked. This App's
    own tokens that can write that repository must already carry
    `members: read`: the Workspace write tier always does, a contents-ceiling
    Workspace gets only the read tier there (its Team gate selects it and its
    mint refuses the write set), and the parser
    refuses a policy whose OIDC purpose could mint `contents: write` on it
    without `members: read`. Such a writer can still leave a key document
    that outlives its own token or grant; the product owner accepted that on
    2026-11-03 with its boundary: the broker never asks who wrote a document,
    so a document mints until it is removed or replaced (the Organization's
    next lane apply rewrites it with the host's own key), and Git history
    keeps every change of it. Commit metadata is the writer's own and every
    App-mediated write appears as this App, so history proves what changed and
    when, not who pushed it. Never describe the route as checking provenance
    or history as attributing a writer. The token is that
    repository with exactly `contents: read` and `members: read`. Before any
    GitHub request a deny-only hourly read budget per broker applies; after
    the signature, the `jti` is accepted once and a host has an hourly grant
    budget, both in the run guard's Durable Object under their own names.

`actions: write` is GitHub's smallest installation-token permission that can
rerun a workflow. GitHub does not provide a rerun-only token capability, so
this permission also authorizes other Actions mutations inside the same exact
repository. Keep that provider limitation explicit in architecture and
operator documentation; never describe the token as rerun-only.

`issues: write` is likewise the installation-token permission GitHub documents
for opening an issue. It also authorizes editing, labelling, closing, reopening
and commenting on existing issues of the same repository. Never describe a
read-tier token with `issues: write` as read-only or as able only to create
issues. For an installation that accepted the Issues permission, GitHub also
let every token tested, whatever its permissions and repository, open issues in
public repositories ([#23](https://github.com/Lazurio/github-app/issues/23)): never describe a token of such an installation,
including a read-ceiling token, as unable to open issues or as writing nothing
on GitHub. The read tier's `actions: read` likewise reads more than
check status: it also reads the repository's workflow run logs and artifacts.

`contents: write` is likewise GitHub's whole contents permission, also under
the contents ceiling: it pushes, force-pushes and deletes every branch no
ruleset or branch protection protects, creates and deletes tags and releases,
and creates `repository_dispatch` events, and a push or such an event runs
the repository's workflows. Never describe a contents-ceiling token as
limited to one branch or to fast-forward pushes, or as unable to start
workflows.

Describe an OIDC purpose's permissions exactly as GitHub defines them, and say
which of them a live probe has not proven yet. `contents: write` on a
Deployment Repo pushes any ref there, not only the Permit consumption, and
`administration: read` reads every repository setting GitHub ties to it.

Use an isolated worktree and pull request for every change. Code, comments,
commits and pull-request descriptions are English. Run `npm test` and
`npm run check` before handoff.
