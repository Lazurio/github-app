# Lazurio for GitHub broker

Open-source, publicly auditable source for the small credential boundary used
by Lazurio Team Workspaces. The broker exchanges an authenticated Workspace
request for a short-lived GitHub App installation token restricted to one
immutable repository id. The Workspace's live GitHub Team grant on that
repository selects one of two exact permission sets:

- write tier (`push`, `maintain` or `admin` grant): `actions: write`,
  `checks: read`, `contents: write`, `members: read` plus
  `pull_requests: write`, and
  `workflows: write` and `issues: write` where the Organization's policy
  declares them;
- read tier (`pull` or `triage` grant): `actions: read`, `checks: read`,
  `contents: read`, `members: read` plus `pull_requests: read`, and
  `issues: write` where the Organization's policy declares it.

A Workspace whose policy entry declares `permission_ceiling: "read"` mints only
the read tier, for every grant, with each permission lowered to `read` (an
accepted `issues: write` becomes `issues: read`): its tokens carry no write
permission. See [Read-only Workspaces](#read-only-workspaces-permission_ceiling).

Since `0.16.0` a Workspace whose policy entry declares
`permission_ceiling: "contents"` keeps the tier of each grant but asks for
repository contents only: `contents: write` for a `push`, `maintain` or
`admin` grant, `contents: read` for a `pull` or `triage` grant, and only
`contents: read` on the policy's `conglomerate_hosts` repository. Its tokens
never carry an Actions, issue, membership, pull request or workflow
permission, and no Checks permission unless it opts in: since `0.17.0` such a
Workspace can declare `checks_read: true`, and then its `pull` and `triage`
grants also ask for `checks: read`, so an application host can verify a
commit's check runs before it deploys it. See
[Contents-only Workspaces](#contents-only-workspaces-permission_ceiling-contents)
and [Reading check runs](#reading-check-runs-checks_read).

Since `0.13.0` the Cloudflare Worker adapter also serves short-lived GitHub
Actions runners: a job of an allowlisted Deployment Repo exchanges its GitHub
Actions OIDC token for one installation token of a configured purpose, limited
to one repository and to that purpose's exact permission set, with no secret
stored in GitHub. Since `0.14.0` a purpose can also name its `callers`, the
only allowlisted Deployment Repos that may ask for it. Since `0.18.0` the one
exception is a purpose with a `modules` read: one read-only token for an
Organization root and its Modules that a named Workspace's Team may read, see
[Reading the root and its Modules](#reading-the-root-and-its-modules-modules-since-0180). See
[CI runners: GitHub Actions OIDC purposes](#ci-runners-github-actions-oidc-purposes).

Since `0.15.0` the Worker adapter also serves Conglomerate Hosts: a host proves
itself with an Ed25519 key it generated, whose public part the broker reads
live from its own Organization's Deployment Repo, and receives one token with
exactly `contents: read` and `members: read` on that repository. See
[Conglomerate Hosts](#conglomerate-hosts).

**Provider limitation.** For an installation that accepted the Issues
permission, GitHub let every installation token tested open an issue in a
public repository, whatever permissions it asked for and whatever repository it
was limited to, including a public repository outside the installation. No
tier, ceiling or permission set the broker can request refused it there; see
[Opening issues in public repositories](#opening-issues-in-public-repositories).

GitHub adds `metadata: read` to every token. Both tiers read Organization
membership (`members: read`, which the installation already holds for the Team
gate) so an Environment can find the Organization Owners to mention in an
issue; without it GitHub answers the Owner and collaborator lists with an empty
list instead of an error. A contents-ceiling token does not read it.

Lazurio for GitHub is an independent project. It is not affiliated with,
sponsored by, or endorsed by GitHub, Inc. GitHub and GitHub CLI are trademarks
of GitHub, Inc.; their names are used only to identify compatibility and
provenance.

The source is public so customers can review what handles the App private key.
Public source alone is not deployment proof: an operator must also record the
exact source commit, immutable runtime image and deployment attestation.

The same immutable image also carries the small `brokered-gh` adapter used by
Hosted Team Workspaces. The adapter keeps the official GitHub CLI as the only
GitHub API implementation while replacing persistent human CLI credentials
with a fresh, one-repository installation token for each operation.

## Trust boundary

The broker makes one machine authorization decision:

```text
Workspace id + Workspace credential + repository (name or id)
    -> exact deployment policy (Organization, App, installation, Workspace -> Team)
    -> repository owner is the policy's Organization
    -> live GitHub App installation identity and permissions
    -> live grant of the Workspace's immutable GitHub Team on that repository
       (push/maintain/admin -> write tier, pull/triage -> read tier, none -> refused)
    -> the Workspace's optional permission ceiling (read: every grant -> read-only set;
       contents: the grant's tier -> repository contents only)
    -> one-repository installation token of that tier for the repository id GitHub returned
```

- It never asks which human last used the Workspace.
- It never receives a browser session or OAuth token.
- The GitHub App private key exists only in the broker workload.
- Every Workspace is bound to exactly one immutable GitHub Team id. The live
  GitHub Team grant is the scope: a Workspace can obtain a token for exactly
  the repositories of the policy's Organization on which its Team holds any
  repository grant at the moment of the request, and the grant decides the
  tier. A `push`, `maintain` or `admin` grant mints the write tier; a `pull` or
  `triage` grant mints the read tier. The policy holds no repository list and
  no tier, so it never grants anything GitHub has not granted and never
  widens what GitHub has granted. Its only narrowing is the optional
  per-Workspace permission ceiling (`read` or `contents`), which lowers
  permissions and never changes which repositories a Workspace reaches. An
  Organization Admin who grants
  a Team access to a new repository, or raises or lowers a grant, changes what
  that Team's Environment can do on the next request, without a broker policy
  change or redeploy.
- A write-tier token can read checks, rerun workflows, change repository
  contents and create or update pull requests only for that one repository,
  and, with `issues: write` declared, open and manage issues there. GitHub has
  no rerun-only installation permission, so `actions: write` also permits
  other Actions mutations in that repository; the token still receives no
  Checks write, administration, membership change or cross-repository
  authority. Its `members: read` reads the Organization's members and Teams,
  as any member of the Organization can.
- A read-tier token can clone, fetch and read the contents of that one
  repository and list and view its pull requests, check runs and GitHub
  Actions workflow runs. `actions: read` also lets it read that repository's
  workflow run logs and artifacts, as a person with read access can. It
  receives no contents, pull request, Checks, Actions or workflow write. With
  `issues: write` declared it can also open issues, which is how an Agent
  without write access proposes a change. GitHub has no create-only
  issue permission: `issues: write` also lets the token edit, label, close,
  reopen and comment on existing issues in that repository, which is closer to
  the `triage` role for issues than to a person with read access.
- A token of a Workspace with `permission_ceiling: "read"` is the read tier
  with every permission at `read`, whatever the Team's grant: it reads the
  repository, its pull requests, check runs, workflow runs and, where the
  Organization accepted Issues, its issues. It carries no write permission.
  In the live check GitHub refused its attempts to edit, comment on, close and
  reopen issues, to create refs and pull requests and to push, but let it
  open an issue in a public repository (see
  [Opening issues in public repositories](#opening-issues-in-public-repositories)).
- A token of a Workspace with `permission_ceiling: "contents"` carries
  repository contents only, at the level of the Team's grant:
  `contents: write` for `push`, `maintain` or `admin`, `contents: read` for
  `pull` or `triage`, and only `contents: read` on the policy's
  `conglomerate_hosts` repository. It carries no permission for pull
  requests, issues, check runs, GitHub Actions, workflow files or
  Organization membership, except that a Workspace with `checks_read: true`
  (since `0.17.0`) adds `checks: read` to its `pull` and `triage` grants
  outside that repository (see
  [Reading check runs](#reading-check-runs-checks_read)). In the live check of
  `0.16.0` GitHub refused a contents-ceiling token opening and
  listing pull requests, opening an issue in a private repository, rerunning
  and dispatching workflows, creating a check run and pushing a change to
  `.github/workflows/`.
  `contents: write` is still GitHub's whole contents permission, not a branch
  or fast-forward permission: it pushes, force-pushes and deletes every branch
  that no rule protects (GitHub refuses only the deletion of the default
  branch), creates and deletes tags and releases, and creates
  `repository_dispatch` events; a push or such an event runs the repository's
  workflows that listen for it. Known limitation: a production applications
  host runs all of its applications under one account with one Workspace
  credential, so any application of that host can push, through the host's
  data service, to the data repository of any other writing application of
  the same host that the Team may write (see
  [Contents-only Workspaces](#contents-only-workspaces-permission_ceiling-contents)).
- Immutable ids are the authorization keys: the Workspace id, the Team id, the
  Organization id and the repository id GitHub returns from the live Team
  grant. Repository names are resolved live on every request and never cached.
- Installation tokens are neither logged nor written to disk by this service.
- The client credential helper must also avoid disk persistence.

A GitHub Actions job takes the second decision the broker makes, through the
Worker adapter only:

```text
GitHub Actions OIDC token + {"purpose": name}
    -> GitHub's signature, issuer, this broker's exact audience and expiry
    -> listed Deployment Repo (immutable repository id and owner id)
    -> configured purpose, and one of its callers when it names them
    -> the purpose's repository, workflow file on one exact branch, event,
       GitHub Environment and runner environment
    -> each OIDC token once, at most N tokens of the purpose per workflow run attempt
    -> live GitHub App installation identity and permissions
    -> one-repository installation token with exactly the purpose's permission set
       (a `modules` purpose: the root and its Modules with a Team read grant)
```

It never involves a Workspace credential or a browser user, and a caller
never chooses the repository or the permissions: the purpose does. Only a
`modules` purpose (since `0.18.0`) reads a Team's grants, those of the
Workspace it names, to bound the Modules in its one token; see
[Reading the root and its Modules](#reading-the-root-and-its-modules-modules-since-0180).

Human entry to T3 Code, Launchpad and module applications is a separate
GitHub-backed gateway decision. See [ARCHITECTURE.md](./ARCHITECTURE.md).

## Runtime

One platform-neutral authorization and GitHub policy core is exposed through
two runtime adapters:

- `src/broker.mjs` is the Node.js/OCI adapter for a custody-mounted service;
- `src/worker.mjs` is the Cloudflare Workers adapter for a separately deployed
  remote broker.

The adapters do not own different policy schemas or authorization rules. A
deployment chooses one adapter and supplies the same customer-neutral source
with deployment-owned policy and secrets. Only the Worker adapter serves the
GitHub Actions OIDC route: a GitHub-hosted runner reaches a broker only over
the public internet, which is where the Worker runs. The Node adapter parses
the same policy, prints its OIDC purposes in `policy check` and answers
`404` on that route.

### Node.js / OCI

Requirements: Node.js 24 or newer.

```sh
npm test
npm run check
```

Run with custody-mounted files:

```sh
GITHUB_APP_ID=1234 \
GITHUB_APP_PRIVATE_KEY_FILE=/run/secrets/github-app.pem \
BROKER_POLICY_FILE=/run/config/policy.json \
node src/broker.mjs
```

The policy schema is demonstrated in
[`examples/policy.example.json`](./examples/policy.example.json). Secret files
contain one high-entropy value and are referenced by path; their values never
belong in the policy or Git.

### Policy schema `lazurio.github_app_broker.policy.v3`

Schema v3 binds each Workspace to its GitHub Team and names no repositories:

- `github_app {id, slug}`, `github_owner {id, login}`, `installation_id` and
  `installation_repository_selection` (`selected` or `all`; omitted means
  `selected`) assert the exact App installation.
- `installation_permissions` is the exact accepted permission set. It must
  include `actions: write`, `checks: read`, `contents: write`,
  `members: read` and `pull_requests: write`; the App reads Teams and Team
  repository grants through `members: read`.
- `installation_permissions.workflows: write` is optional. When the
  Organization accepted it and the policy declares it, every write-tier token
  also asks for `workflows: write`, so a Workspace can push commits that add
  or change `.github/workflows/` files in its repository, exactly like a Team
  member with a write grant. Without it the token keeps the base set. Because
  the installation gate compares permissions exactly, accept the permission
  and deploy the policy that declares it in one short window.
- `installation_permissions.issues: write` is optional in the same way. When
  the Organization accepted it and the policy declares it, every token of
  both tiers also asks for `issues: write`, so a Team Environment can open
  issues whatever its grant: a read-only Environment proposes a change, a
  write-capable one files an escalation. Without it neither tier asks for
  `issues`, and the write tier keeps exactly its previous set. See
  [Read-only Team grants](#read-only-team-grants) for the App permission this
  needs.
- `workspaces[]` has `id`, `github_team_id`, optional `github_team_slug`,
  `credential_file` and optional `permission_ceiling`. Workspace ids, Team ids
  and credential files must each be unique, so exactly one broker Workspace
  exists per Team. The optional slug is a human-readback assertion: when
  present, the live Team slug must match; a renamed Team fails closed until
  the policy is reviewed, and the slug never selects a different Team.
- `workspaces[].permission_ceiling` is optional; its values are `"read"`
  (since `0.12.0`) and `"contents"` (since `0.16.0`). Absent, the Workspace
  mints exactly what its live grant selects, as before `0.12.0`. With
  `"read"` every token of that Workspace is read-only; see
  [Read-only Workspaces](#read-only-workspaces-permission_ceiling). With
  `"contents"` every token carries repository contents only; see
  [Contents-only Workspaces](#contents-only-workspaces-permission_ceiling-contents).
  Any other value, including `null`, is rejected.
- `workspaces[].checks_read` is optional (since `0.17.0`). Its only value is
  `true`, and only a Workspace with `permission_ceiling: "contents"` may
  declare it; any other value or Workspace is rejected. See
  [Reading check runs](#reading-check-runs-checks_read).
- `oidc` is optional (since `0.13.0`). It declares the purposes for which
  GitHub Actions jobs of listed Deployment Repos may obtain a token; see
  [The `oidc` purpose table](#the-oidc-purpose-table). Absent, the broker has
  no OIDC route. A policy that declares `oidc` may list no Workspace
  (`"workspaces": []`), for a broker that serves only CI runners; every other
  policy still needs at least one Workspace. Since `0.14.0` a purpose may name
  its callers; see
  [Naming the callers of a purpose](#naming-the-callers-of-a-purpose-callers).

`repositories` and `workspaces[].repository_ids` no longer exist. A v3 policy
that still contains either key is rejected, so a half-migrated policy fails
closed instead of silently ignoring a list someone believes is enforced.

#### Migration from v2

Schema v2 (and the already retired v1) is rejected with a migration message.
Migrate by setting `schema_version` to `lazurio.github_app_broker.policy.v3`
and deleting `repositories` and every `workspaces[].repository_ids`; the live
Team grant is the scope. Run `policy check --live` against the converted
policy and compare the listed repositories of each Team with what that Team's
Environment should reach. A Team that holds more write grants
than its v2 allowlist gains those repositories; narrow such a Team on GitHub
before switching. Only then deploy broker `0.10.0` with the v3 policy.

Roll out the broker before the client adapter: broker `0.10.0` accepts both
the new `{"repository": ...}` body and the `{"repository_id": ...}` body that
already deployed `0.9.0` adapters send. The `0.10.0` adapter sends only the
name form and therefore needs a `0.10.0` broker.

#### Read-only Team grants

Since `0.11.0` a Team's `pull` or `triage` grant mints the read tier instead
of being refused as `403 team_grant_missing`. An Organization can therefore
give a Team only read access to some repositories (for example a knowledge
base, planning data or the Organization root): the Team's Environment can
still clone, pull and read them and propose changes as issues, while the
people who hold write access change them from their own Environments under
their own GitHub accounts. Before `0.11.0` lowering such a grant to read cut
the Team's Environment off the repository completely.

The read tier reads contents, pull requests, check runs and GitHub Actions
workflow runs, so people in a read-only Environment see pull requests and CI
results, but it carries no write permission except, where declared,
`issues: write`. Where the installation accepted the Issues permission, it could
also open issues in public repositories without `issues: write` (see
[Opening issues in public repositories](#opening-issues-in-public-repositories)).

`triage` maps to the same read tier as `pull`. The installation permission
that would add pull request triage is `pull_requests: write`, which also lets a
token open and edit pull requests; an Environment without write access
proposes through issues, so the read tier stays minimal. Issue triage comes
with `issues: write` anyway, because GitHub has no create-only issue
permission.

The policy stays schema v3 and names no tier: the tier comes from the live
grant on every request.

**App permission prerequisite for issues.** For the broker to ask for
`issues: write`, the App must request the repository permission
`Issues: Read and write`. The public Lazurio for GitHub App requested no
`issues` permission when `0.11.0` was prepared, so a token with
`issues: write`, from either tier, needs, per Organization:

1. once, an owner of the App adds `Issues: Read and write` in the App's
   permission settings. GitHub then asks every installation to accept; an
   installation that has not accepted keeps its previous permissions, so
   nothing changes for that Organization yet;
2. an Organization owner reviews and accepts the request in the Organization's
   GitHub App settings. Accepting also accepts any other permission the App
   requests at that moment, so read the whole request; and
3. because the installation gate compares permissions exactly, the policy
   then declares the whole newly accepted set, including
   `installation_permissions.issues: write`, in the same short window.
   Between acceptance and the policy deploy the Worker refuses every token
   request of that Organization with `502 token_unavailable`, and the Node
   adapter refuses to start and fails `--verify-only`, exactly as with
   `workflows: write`.

Without these steps the read tier still clones, fetches and reads, the write
tier mints exactly what it minted before, and no token carries
`issues: write`. What GitHub then allows for opening issues, in public
repositories in particular, was not tested ([#23](https://github.com/Lazurio/github-app/issues/23)). Once the policy declares
`issues: write`, write-tier tokens of that Organization also carry it.

**Rollout order.** The order matters, because a grant lowered before step 2
cuts the Environment off the repository:

1. Release `0.11.0`.
2. Deploy broker `0.11.0` for each Organization. No policy change is needed
   and write grants mint exactly what they minted before.
3. Optionally pin the `0.11.0` adapter in the Workspaces, which explains a
   refused write instead of leaving only GitHub's error. The `0.10.0` adapter
   already works with read-tier tokens because it ignores `access`.
4. Where the Organization wants its Environments to open issues (proposals
   from read-only ones, escalations from write-capable ones), follow the App
   permission prerequisite above.
5. Run `policy check --live` to see every Team's current grants and tiers, then
   lower the Team grants on GitHub. A lowered repository mints the read tier on
   the next request; a write-tier token minted earlier stays valid until it
   expires on GitHub's installation-token schedule (at most one hour).

Rolling the broker back to `0.10.0` refuses read-only Teams again with
`team_grant_missing`; it never widens access.

#### Read-only Workspaces (`permission_ceiling`)

Since `0.12.0` a Workspace's tokens can carry no write permission while the
Organization keeps `issues: write` and the write tier for its other
Workspaces. The installation's accepted Issues permission is
Organization-wide and the installation gate compares permissions exactly, so
the policy cannot leave `issues` out for one Workspace; instead that Workspace
declares a ceiling:

```json
{
  "id": "example-visitors",
  "github_team_id": 4003,
  "github_team_slug": "visitors",
  "credential_file": "/run/secrets/workspace-example-visitors",
  "permission_ceiling": "read"
}
```

For such a Workspace:

- every usable grant (`pull`, `triage`, `push`, `maintain` or `admin`) mints
  the read tier, so a Team that is later given more than read still gets
  only read permissions; `policy check --live` shows the live `ROLE` next to
  the capped `ACCESS`;
- the read tier's permissions are each lowered to `read`. With the Organization
  having accepted Issues the token asks for `actions: read`, `checks: read`,
  `contents: read`, `issues: read`, `members: read` and `pull_requests: read`
  (plus GitHub's automatic `metadata: read`); without it, the plain read tier.
  In the live check GitHub answered `403` to editing, commenting on, closing
  and reopening issues and to ref and pull request creation, and refused a
  push. Opening a new issue in a public repository is the exception below;
- no grant, a missing or drifted Team and a foreign owner are refused exactly
  as without a ceiling. The ceiling never creates access and never changes
  which repositories the Workspace reaches; the live Team grant still decides.

The ceiling fails closed on every path: a mint of the write tier for such a
Workspace is refused before GitHub is asked, a mint without a Workspace of the
policy is refused, and any token permission set (with or without a ceiling)
that asks for a permission or level the installation has not accepted is
refused before the request instead of relying on GitHub to narrow it. The
installation gate itself is unchanged.

#### Opening issues in public repositories

For an installation that accepted the Issues permission, GitHub authorized
opening an issue in a public repository for every installation token tested,
whatever permissions the token asked for and whatever repository it was limited
to ([#23](https://github.com/Lazurio/github-app/issues/23)). Observed on 2026-10-17 with tokens limited to one public repository
of that installation:

- tokens with only `metadata: read`, only `contents: read`, the read tier
  without `issues` and the read tier with `issues: read` (the read ceiling)
  each passed authorization for `POST /repos/{owner}/{repo}/issues` with an
  empty body (`422`, nothing created). The `metadata: read` token did so in its
  repository, in another public repository of the installation and in a public
  repository of an unrelated owner;
- a read-ceiling token minted by the broker opened an issue with a title
  (`201`) in its repository;
- GitHub sent `X-Accepted-GitHub-Permissions: issues=write` on these responses
  but did not enforce it;
- commenting was refused (`403`) for every one of these tokens, and editing,
  closing and reopening were refused (`403`) for the read-ceiling token.

An installation that has not accepted the Issues permission was not tested.

A read ceiling therefore removes every write permission, not this capability.
Where the installation accepted the Issues permission, a Workspace used by
untrusted people cannot be made unable to open issues through the broker's
tokens; decide that at the Workspace (for example, do not give a Workspace that
only reads public repositories any token, since public repositories need none),
not by policy.

Offline `policy check` adds the ceiling's set and a `CEILING` column only when
a Workspace declares one, so the output of every other policy is unchanged:

```text
lazurio.github_app_broker.policy.v3 owner=example-org installation=2001
write tier (push/maintain/admin grant) asks for: actions=write checks=read contents=write issues=write members=read pull_requests=write
read tier (pull/triage grant) asks for: actions=read checks=read contents=read issues=write members=read pull_requests=read
read ceiling (any grant of a CEILING read Workspace) asks for: actions=read checks=read contents=read issues=read members=read pull_requests=read
WORKSPACE         TEAM_ID  TEAM_SLUG   CEILING
alpha-team        4001     alpha-team  -
example-visitors  4003     visitors    read
```

**Rollout.** Deploy broker `0.12.0` with the unchanged policy first: without a
`permission_ceiling` every Workspace mints exactly what it minted under
`0.11.0`. Then add the ceiling to the Workspaces that must be read-only, run
`policy check` and deploy the policy. A broker before `0.12.0` does not know
the key: it accepts such a policy and mints the uncapped tiers. Never deploy a
policy with a ceiling to an older broker, and never roll a read-only
Workspace's broker back below `0.12.0` while its credential is in use; rotate
that Workspace's credential first. A read-only Workspace's adapter needs no
change.

#### Contents-only Workspaces (`permission_ceiling: "contents"`)

Since `0.16.0` a Workspace can be limited to repository contents. The ceiling
is meant for a Workspace that reads and writes nothing but repository
contents, for example a production applications host that clones its
applications' data repositories and pushes their changes. Its policy entry
declares:

```json
{
  "id": "example-apps-host",
  "github_team_id": 4005,
  "github_team_slug": "apps-host",
  "credential_file": "/run/secrets/workspace-example-apps-host",
  "permission_ceiling": "contents"
}
```

For such a Workspace:

- every grant keeps its tier, except on the policy's `conglomerate_hosts`
  repository (last item): `push`, `maintain` or `admin` mints exactly
  `contents: write`, `pull` or `triage` exactly `contents: read`, and GitHub
  adds `metadata: read`. The token response says `access: "write"` or
  `"read"` as for any Workspace. No opt-in reaches it: whatever the
  installation accepted and the policy declares, it never asks for
  `actions`, `checks`, `issues`, `members`, `pull_requests` or `workflows`;
- no grant, a missing or drifted Team and a foreign owner are refused exactly
  as without a ceiling. The ceiling never creates access and never changes
  which repositories the Workspace reaches;
- the mint still revokes and refuses a token whose repository or permissions
  GitHub returns other than requested (`502 token_unavailable`);
- on the policy's `conglomerate_hosts` repository every grant mints only
  `contents: read`. A key document written there obtains a host token with
  `members: read`, so every token that can write that repository must carry
  `members: read` (see
  [Precondition: who writes the Deployment Repo](#precondition-who-writes-the-deployment-repo)),
  and this ceiling never asks for it. The Team gate selects the read tier
  there, and the mint refuses the write set for that repository before
  GitHub is asked, should a gate ever select it.

#### Reading check runs (`checks_read`)

Since `0.17.0` a contents-ceiling Workspace can opt in to reading check runs.
An application host needs it to deploy a Module's commit only once that
commit's checks have passed: it reads
`GET /repos/{owner}/{repo}/commits/{sha}/check-runs` for the Module
repository, which a `contents: read` token cannot. The policy entry adds:

```json
{
  "id": "example-apps-host",
  "github_team_id": 4005,
  "github_team_slug": "apps-host",
  "credential_file": "/run/secrets/workspace-example-apps-host",
  "permission_ceiling": "contents",
  "checks_read": true
}
```

For such a Workspace:

- a `pull` or `triage` grant mints exactly `contents: read` and
  `checks: read` (plus `metadata: read`);
- a `push`, `maintain` or `admin` grant still mints exactly
  `contents: write`, so the repositories the host writes, such as its
  applications' data repositories, gain nothing;
- on the policy's `conglomerate_hosts` repository every grant still mints
  exactly `contents: read`, so a `push` grant lowered to the read tier there
  gains nothing either;
- no write permission is added anywhere, and other Workspaces of the policy
  mint exactly as before.

`checks: read` reveals check runs (names, status, conclusions and output
summaries) of repositories the Workspace can already read. It cannot create,
rerun or change a check run. The installation already holds `checks: read`
(the policy requires it), so an Organization accepts no new installation
permission; what it accepts is this wider read for that one Workspace, by
merging the opt-in into its reviewed policy.

`checks_read` is only `true` and only on a contents-ceiling Workspace; any
other value, or the key on another Workspace, is rejected and the broker
fails closed. A broker before `0.17.0` ignores the key, keeps minting
`contents: read` and the host's read of check runs is refused, so nothing is
deployed. Deploy `0.17.0` before relying on the opt-in.

`contents: write` is GitHub's whole permission for repository contents, and
the ceiling cannot narrow it further: GitHub has no installation permission
for one branch or for fast-forward pushes only. Such a token pushes,
force-pushes and deletes every branch that no ruleset or branch protection
protects (GitHub refuses only the deletion of the default branch), creates and
deletes tags and releases, and creates `repository_dispatch` events. A push or
such an event runs the repository's workflows that listen for it, although
the token cannot change a workflow file. Keeping writes to one branch and to
fast-forward pushes is the caller's part, for example a host service that
composes every refspec itself, or a ruleset's. GitHub offers rulesets and
branch protection for private repositories only on paid plans; on GitHub Free
a private repository has neither, and nothing on GitHub stops any of its
writers from force-pushing or deleting a branch.

**Known limitation: one account for every application of a host.** A
production applications host runs all of its applications under one account
and keeps one Workspace credential for them. The service that fetches and
pushes their data cannot tell the applications apart, so any application of
that host can push, through that service, to the data repository of any other
application of the same host that writes data, as far as the Team's grants
allow. The ceiling bounds what each token can do, not which application of
the host asks for it. Nothing reaches a repository the Team holds no grant on,
and a `pull` or `triage` grant never pushes.

In the live check on 2026-11-14 the broker built from this source served one
contents-ceiling Workspace through `POST /v1/token` for a one-off private
repository of a test Organization on GitHub Free, whose installation had also
accepted Actions, Issues, Pull requests and Workflows write. GitHub answered
each mint with exactly the requested set plus `metadata: read`, and:

- with a `push` grant (`contents: write`) the token cloned, pushed a
  fast-forward to the default branch, created, force-pushed and deleted
  another branch, force-pushed the default branch back to an earlier commit
  and forward again, created a `repository_dispatch` event (`204`), and
  created a release with its tag (`201`) and deleted both. Its pushes to the
  default branch started the repository's push workflow. GitHub refused the
  deletion of the default branch and a push that changed a file in
  `.github/workflows/` (no `workflows` permission), and answered `403` to
  opening and to listing pull requests, opening an issue, rerunning a
  workflow run, dispatching a workflow and creating a check run;
- with a `pull` grant (`contents: read`) the token cloned; GitHub refused its
  push (`403`) and answered `403` to opening an issue and to a
  `repository_dispatch` event;
- with no grant the broker refused with `403 team_grant_missing` after its
  revoked probe and minted nothing.

Every token was revoked after its probes, and GitHub then answered `401`. In a
public repository the provider limitation in
[Opening issues in public repositories](#opening-issues-in-public-repositories)
applies to these tokens too; it was observed for every permission set tested,
`contents: read` among them, and was not tested again for this ceiling.

Offline `policy check` prints both sets and a `CEILING` column:

```text
lazurio.github_app_broker.policy.v3 owner=example-org installation=2001
write tier (push/maintain/admin grant) asks for: actions=write checks=read contents=write issues=write members=read pull_requests=write
read tier (pull/triage grant) asks for: actions=read checks=read contents=read issues=write members=read pull_requests=read
contents ceiling (push/maintain/admin grant of a CEILING contents Workspace) asks for: contents=write
contents ceiling (pull/triage grant of a CEILING contents Workspace) asks for: contents=read
WORKSPACE          TEAM_ID  TEAM_SLUG   CEILING
alpha-team         4001     alpha-team  -
example-apps-host  4005     apps-host   contents
```

With `--live` the rows of such a Workspace keep the tier of each grant, so
there `ACCESS` `write` means `contents: write` and `read` means
`contents: read`; on the `conglomerate_hosts` repository the row shows the
live `ROLE` next to `read`.

**Rollout.** Brokers `0.12.0` to `0.15.x` refuse a policy with
`permission_ceiling: "contents"` as a whole (the Worker answers every request
with `503 configuration_unavailable`; the Node broker does not start), and a
broker before `0.12.0` ignores the key and mints the uncapped tiers. Deploy
such a policy only with broker `0.16.0` or later; one Worker upload can carry
both. A Workspace that moves from `"read"` to `"contents"` keeps reading every
repository its Team may read and starts writing contents wherever its Team
holds `push`, `maintain` or `admin`, so review its live grants with
`policy check --live` before the deploy. Never roll such a Workspace's broker
back below `0.16.0` while its credential is in use: change its ceiling to
`"read"` or remove the Workspace first. Deleting only the key gives its Team's
write grants the whole write tier.

### API

`POST /v1/token` accepts exactly one of two bodies:

```http
Authorization: Bearer <workspace credential>
X-Lazurio-Workspace-ID: customer-team
Content-Type: application/json

{"repository": "example-organization/example-repository"}
```

```http
{"repository_id": 2345}
```

The name form is what the adapter sends by default. The id form keeps already
deployed `0.9.0` adapters working during rollout and costs one extra GitHub read. A
body with both keys, neither, any other key, a non-positive or non-integer id,
or a name that is not exactly `Owner/name` is refused with `400`.

Since `0.19.0` a caller can read a repository it knows by id, its current name
included. With `LAZURIO_GITHUB_REPOSITORY_ID` in its environment the brokered `gh`
sends the id form, requires exactly that id in the answer and runs only
`gh api` with `GET` on `repositories/<that id>` or a path below it, which
GitHub answers by the id whatever the name is. Every other command is refused
before a token is asked for: it would say which repository it means by a name,
and after a rename that name may belong to another repository. A refused id is
never asked again by name. Without the variable, and for every other caller of
the client, nothing changes: the answer must carry the requested name.

The response contains the installation token, GitHub's expiry timestamp, the
immutable `repository_id`, the canonical `repository` full name GitHub
returned and the `access` tier that was minted (`write` or `read`), with
`Cache-Control: no-store`:

```json
{"token": "<installation token>", "expires_at": "2030-01-01T00:00:00Z", "repository_id": 2345, "repository": "example-organization/example-repository", "access": "write"}
```

`access` is additive: clients that ignore it keep working, and brokers before
`0.11.0` never send it because they mint only the write tier.

`POST /v1/workspace` is the repository-independent connection proof the
adapter uses for host-level discovery outside a repository checkout. It takes
the same headers (its body is not read), runs the same credential gate, then
the installation gate and a read of the Workspace's Team through the same
revoked `members: read` plus `metadata: read` probe. It mints no repository
token and returns, with `Cache-Control: no-store`:

```json
{"workspace_id": "customer-team", "organization": "example-organization", "github_team_id": 4001, "github_team_slug": "customer-team"}
```

`GET /health` returns `204` only after startup policy verification has
succeeded.

Every `POST /v1/token` passes these gates in order; a failed gate never issues
a scoped repository token. The Team gate itself first mints a short-lived
`members: read` plus `metadata: read` probe token, performs its reads and
revokes the probe, so a Team or grant refusal has already cost that probe mint
and revocation; it only guarantees that no final repository token exists:

1. credential: unknown Workspace or wrong credential, no GitHub traffic;
2. body shape and, for the name form, owner: the owner must equal
   `github_owner.login` case-insensitively, no GitHub traffic;
3. installation gate: exact App identity, Organization target, selection mode
   and permissions (the Node adapter at startup, the Worker on every request);
4. Team gate: the Workspace's Team exists with the asserted identity and holds
   a grant on the repository, whose role selects the tier; then the
   one-repository mint of that tier.

| Status | `error` | Meaning |
| --- | --- | --- |
| `401` | `workspace_unauthorized` | Unknown Workspace id or wrong credential. No GitHub traffic. |
| `400` | `invalid_request` | Body is not exactly one of the two forms. No GitHub traffic. |
| `403` | `repository_denied` | The repository belongs to another owner than the policy's Organization. The name form is refused without GitHub traffic; the id form after the live readback. |
| `403` | `team_grant_missing` | Live GitHub readback shows the Workspace's Team is gone, has a different identity than the policy asserts, or holds no grant (none of pull, triage, push, maintain or admin) on the repository; or the repository id is not visible to the installation. |
| `502` | `token_unavailable` | GitHub was unreachable, rate-limited or over quota, returned an unexpected shape, the mint left the requested scope (since `0.13.0` the broker revokes such a token with its own credential before refusing), or the body exceeded the size limit. |
| `415` | `unsupported_media_type` | Body is not JSON. |

`POST /v1/workspace` uses the same codes: `401 workspace_unauthorized` with no
GitHub traffic, `403 team_grant_missing` when the Workspace's Team is gone or
its identity differs from the policy, `502 token_unavailable` on any GitHub
failure and `415` for a non-JSON media type. It never returns `400` or
`repository_denied` because it names no repository.

`POST /v1/oidc/token` takes a GitHub Actions OIDC token instead of a Workspace
credential and has its own codes; see
[CI runners: GitHub Actions OIDC purposes](#ci-runners-github-actions-oidc-purposes).

The Team gate runs live on every mint with a short-lived `members: read` plus
`metadata: read` probe token that is revoked immediately afterwards. Its read
requests are:

1. `GET /organizations/{org_id}/team/{team_id}` proves the Team still exists in
   the installation's Organization and matches the asserted identity
   (Organization `members: read`).
2. Id form only: `GET /repositories/{id}` learns the repository's current
   `full_name` and `owner.id`; an owner other than `github_owner.id` is
   `repository_denied`, and a repository the installation cannot see is
   `team_grant_missing`.
3. `GET /organizations/{org_id}/team/{team_id}/repos/{owner}/{repo}` with
   `Accept: application/vnd.github.v3.repository+json` returns the repository
   with the Team's `permissions`. The broker requires the returned
   `owner.id` to equal `github_owner.id`, at least one of `pull`, `triage`,
   `push`, `maintain` or `admin` to be `true` and, for the id form, the
   returned id to equal the requested id. `admin`, `maintain` or `push`
   selects the write tier; otherwise `triage` or `pull` selects the read tier.
   A read ceiling selects the read tier for every grant, and so does a
   contents ceiling on the policy's `conglomerate_hosts` repository.
   A `404` or a payload without any of these is `team_grant_missing`
   (Organization `members: read`; GitHub also lists this endpoint under
   repository `administration: read`, which is not required). GitHub answers
   `404` here for a Team without a grant even on a public repository, so a
   public repository is not readable through the broker unless the Team was
   granted it. The probe also needs repository `metadata: read`: without it
   GitHub answers `404` for every private repository the probe cannot see,
   which would look like a missing grant.

The token is minted for the repository id GitHub returned in step 3, with the
permission set of the tier that step selected within the Workspace's
permission ceiling. Archived repositories are not special-cased: GitHub
itself refuses writes to them.
Nothing from these readbacks is cached: revoking a Team grant on GitHub
refuses the next token without a restart, granting one makes the next request
succeed, and a token already issued expires on GitHub's installation-token
schedule.

In `selected` installation mode a repository must also be added to the App
installation on GitHub before a token can be minted for it; until then the
probe cannot see it and the request is refused. In `all` mode every
Organization repository is installed, so the Team grant alone decides. Both
are GitHub-side actions an Organization Admin performs without the broker
operator.

#### GitHub request budget

The installation gate is one request. A successful Team gate costs four GitHub
requests for the name form (probe mint, Team read, grant read, probe
revocation) and five for the id form (plus the repository read). A missing
Team refuses early after three (probe mint, Team read, probe revocation).
Including the final scoped mint, one accepted token request costs:

| Path | GitHub requests |
| --- | --- |
| Node adapter, accepted name form | 5 (Team gate 4 + scoped mint 1) |
| Node adapter, accepted id form | 6 (Team gate 5 + scoped mint 1) |
| Worker adapter, accepted name form | 6 (installation gate 1 + Team gate 4 + scoped mint 1) |
| Worker adapter, accepted id form | 7 (installation gate 1 + Team gate 5 + scoped mint 1) |
| Node adapter, accepted `POST /v1/workspace` | 3 (probe mint, Team read, probe revocation) |
| Worker adapter, accepted `POST /v1/workspace` | 4 (installation gate 1 + the same 3) |
| `policy check --live` | 1 + per Workspace: probe mint, Team read, one Team repository list page per 100 repositories, probe revocation (a missing Team skips the list) |

Denied credentials, invalid bodies and foreign owners in the name form cost
zero GitHub requests.

All of these requests draw on the installation's GitHub rate limit. A
rate-limit or quota response, like any other GitHub failure, fails closed as
`502 token_unavailable` (or a non-zero `policy check --live` exit) and issues
no scoped repository token; the Team gate's probe token may already have been
minted and revoked by then. There is no readback cache to fall back on.

Both runtime adapters reject an invalid route, media type or Workspace
credential before consuming the request body. An authenticated token body is
read with a hard `1024`-byte streaming limit before JSON parsing.

The Node broker parses the policy and Workspace credentials once, verifies the
exact live GitHub installation and only then starts listening. Policy or
credential changes become active only through a verified service restart;
deployment automation must recreate the workload whenever either mounted input
changes. A repository newly granted to a Team needs neither.

`installation_repository_selection` is an explicit assertion with the values
`selected` or `all`. The installation gate compares the mode, not a
repository set. An `all` installation lets the Team grant alone decide and
increases the private key's provider-side blast radius to every Organization
repository; it should be a reviewed deployment decision, not an implicit
fallback.

Operators can revalidate the same live contract without starting another
listener:

```sh
node src/broker.mjs --verify-only
```

The command reads the same mounted policy, App key and Workspace credentials,
performs the exact live installation readback, emits no secret or token, and
exits non-zero on drift. Deployment automation should run it on every
desired-state apply in addition to the startup gate.

### Policy check and migration gate

`policy check` is the operator-side readback that gates a policy before it is
deployed to either adapter. It runs on the operator's machine, so
`BROKER_POLICY_FILE` and `GITHUB_APP_PRIVATE_KEY_FILE` may point at any custody
path; only the serving commands require the runtime mounts.

```sh
BROKER_POLICY_FILE=./policy.json \
node src/broker.mjs policy check

GITHUB_APP_ID=1234 \
GITHUB_APP_PRIVATE_KEY_FILE=/path/in/operator/custody/github-app.pem \
BROKER_POLICY_FILE=./policy.json \
node src/broker.mjs policy check --live
```

Without `--live` the command only parses the policy and prints the exact
permission set each tier asks for under this policy, then the Workspace to
Team binding; it needs no key and makes no GitHub call:

```text
lazurio.github_app_broker.policy.v3 owner=example-org installation=2001
write tier (push/maintain/admin grant) asks for: actions=write checks=read contents=write issues=write members=read pull_requests=write
read tier (pull/triage grant) asks for: actions=read checks=read contents=read issues=write members=read pull_requests=read
WORKSPACE   TEAM_ID  TEAM_SLUG
alpha-team  4001     alpha-team
```

A policy with a [read](#read-only-workspaces-permission_ceiling) or
[contents](#contents-only-workspaces-permission_ceiling-contents) permission
ceiling adds its sets and a `CEILING` column. A policy with
[OIDC purposes](#the-oidc-purpose-table) adds them after the table, one line
per rule with the exact set it asks for (a policy without Workspaces prints
`no Workspaces` instead of the table):

```text
oidc audience=https://github-broker.example.com runners=github-hosted deployment_repositories=3101/1001,7101/7001
purpose deployment-apply repository=caller workflow=.github/workflows/lazurio-rollout.yml per_run=2
  push,workflow_dispatch refs/heads/main environment=production asks for: administration=read checks=read contents=write issues=read members=read organization_administration=read pull_requests=read
  pull_request_target refs/heads/main environment=- read-only asks for: administration=read checks=read contents=read issues=read members=read organization_administration=read pull_requests=read
```

A purpose that names its [callers](#naming-the-callers-of-a-purpose-callers)
prints them as `<repository id>/<owner id>` pairs; a purpose line without
`callers=` serves every listed Deployment Repo:

```text
purpose conglomerate-host-read repository=3101 callers=7101/7001 workflow=.github/workflows/lazurio-rollout.yml per_run=2
```

`--live` adds nothing for OIDC purposes beyond the installation gate, which
already compares the permissions they rely on.

With `--live` it first performs the same installation verification as
`--verify-only`, then, with one `members: read` plus `metadata: read` probe
token per Workspace, verifies the Team identity and lists the Team's live
repository grants of the policy's Organization with the tier each one mints:

```text
WORKSPACE   TEAM_ID  TEAM_SLUG   REPOSITORY_ID  REPOSITORY            ROLE   ACCESS  STATUS   DETAIL
alpha-team  4001     alpha-team  3001           example-org/alpha     write  write   ok
alpha-team  4001     alpha-team  3003           example-org/gamma     admin  write   ok
alpha-team  4001     alpha-team  3004           example-org/handbook  read   read    ok
beta-team   4002     ?           -              -                     -      -       refused  Workspace beta-team GitHub Team 4002 no longer exists in the Organization
2 Workspaces checked, 1 Teams ok, 1 refused; 3 repository grants (2 write, 1 read)
```

The repository rows are information: they show the Team's live grants as the
probe sees them and the tier a token for each would have. In `selected`
installation mode a listed repository is mintable only while it is also
installed for the App; the check does not prove that per repository. A Team
with no grant prints one `ok` row saying so. The output contains no token or
credential. The command exits non-zero only when a Team is missing or its
identity differs from the policy, or when the installation differs from the
policy. The check never edits
GitHub; a refused row is fixed by restoring the Team on GitHub or reviewing
the policy, never by the broker.

### Cloudflare Workers

The Worker is a separate broker service. It is not deployed on a Conglomerate
Host or Organization Host and it receives neither their SSH credentials nor
their filesystems. Concrete Worker names, accounts, routes, customer ids,
policy and secrets belong to the restricted deployment owner, not this public
repository.

The Worker reads these deployment bindings:

- `GITHUB_APP_ID`: the decimal App id asserted by the policy;
- `GITHUB_APP_PRIVATE_KEY`: the App private key as unencrypted PKCS#8 PEM;
- `BROKER_POLICY_JSON`: the same complete policy document used by the Node
  adapter; and
- one independent secret per Workspace, named
  `WORKSPACE_CREDENTIAL_<WORKSPACE_ID>`, where the lowercase Workspace id is
  uppercased and `-` becomes `_` (for example `blue-team` becomes
  `WORKSPACE_CREDENTIAL_BLUE_TEAM`); and
- when the policy declares `oidc`, the Durable Object binding
  `OIDC_RUN_GUARD` of the class `OidcRunGuard`, which holds each workflow
  run's used OIDC token ids and grant counts.

The first four classes are secrets or policy and none belongs in Git or
Wrangler configuration. Workspace ids make the secret-binding mapping injective because
policy ids allow only lowercase letters, digits and hyphens. Credential values
must remain unique. A missing, malformed or duplicated binding makes the
Worker return `503 configuration_unavailable` without disclosing which secret
failed; so does a policy with `oidc` on a Worker without `OIDC_RUN_GUARD`.
The public `wrangler.jsonc` declares the Durable Object binding and the
migration that creates its class (`new_sqlite_classes`, which needs no paid
plan); a deployment that uses its own Wrangler configuration adds both.

Unlike the always-on Node process, a Worker has no trustworthy startup phase.
It therefore parses the policy and credential snapshot on each request and,
after a valid Workspace credential, a valid body and (for the name form) the
owner check, verifies the exact live GitHub installation and then the live
Team grant immediately before every token mint. Bad credentials, invalid
bodies and foreign-owner names never trigger GitHub traffic. `GET
/health` proves only that the current Worker bindings form a valid local
configuration, including an importable RSA PKCS#8 App key; a successful token
request is the live installation proof.

Prepare and validate the customer-neutral bundle locally:

```sh
npm ci
npm test
npm run check
```

`npm run check` includes a pinned Wrangler `--dry-run`. A real deployment must
use the deployment-owned Cloudflare account and explicit Worker name, load all
secrets through Cloudflare secret custody, then record the exact public source
commit and resulting immutable Worker version id. This repository deliberately
does not declare an account id, customer route or shared production Worker.

## CI runners: GitHub Actions OIDC purposes

Since `0.13.0` the Worker adapter serves short-lived GitHub Actions runners,
such as the runner mode of Lazurio Machines rollouts, which plans and applies
on a GitHub-hosted runner instead of an operator's computer. A job of an
allowlisted Deployment Repo presents its GitHub Actions OIDC token and names a
purpose; the broker mints one installation token for that purpose's one
repository with that purpose's exact permission set. No repository,
Environment or Organization secret holds a broker credential, and the job
never sees the App private key.

```http
POST /v1/oidc/token
Authorization: Bearer <GitHub Actions OIDC token, audience = this broker's public origin>
Content-Type: application/json

{"purpose": "deployment-apply"}
```

The body is exactly one purpose name. The response has the shape of
`/v1/token` plus the exact permission set, with `Cache-Control: no-store`;
`access` is `write` when any permission of the set is `write`, else `read`:

```json
{"token": "<installation token>", "expires_at": "2030-01-01T00:00:00Z", "repository_id": 3101, "repository": "example-organization/deployment", "access": "write", "permissions": {"contents": "write", "pull_requests": "read"}}
```

### The `oidc` purpose table

Purposes are reviewed policy, not code. A complete example with synthetic ids
is [`examples/policy.oidc.example.json`](./examples/policy.oidc.example.json):

```json
"oidc": {
  "audience": "https://github-broker.example.com",
  "runner_environments": ["github-hosted"],
  "deployment_repositories": [
    { "repository_id": 3101, "repository_owner_id": 1001 },
    { "repository_id": 7101, "repository_owner_id": 7001 }
  ],
  "purposes": [
    {
      "purpose": "deployment-apply",
      "repository": "caller",
      "workflow": ".github/workflows/lazurio-rollout.yml",
      "rules": [
        { "events": ["push", "workflow_dispatch"], "ref": "refs/heads/main", "environment": "production" },
        { "events": ["pull_request_target"], "ref": "refs/heads/main", "environment": null, "read_only": true }
      ],
      "permissions": { "administration": "read", "checks": "read", "contents": "write", "issues": "read", "members": "read", "organization_administration": "read", "pull_requests": "read" },
      "max_grants_per_run": 2
    }
  ]
}
```

- `audience` is this broker's exact public origin (`https`, no path, port or
  trailing slash). A token GitHub issued for any other audience, such as the
  rollout gateway's, or for several audiences at once, is refused.
- `deployment_repositories` lists the callers by immutable repository id and
  the owner id that repository must still have. A transferred repository keeps
  its id, so the owner id is checked too.
- `runner_environments` is optional and defaults to `["github-hosted"]`; add
  `"self-hosted"` only for a domain that accepts self-hosted runners.
- `purposes[]` names, per purpose:
  - `purpose`: the name a caller sends;
  - `repository`: `"caller"`, the calling Deployment Repo itself, which must
    belong to the policy's Organization, or `{"repository_id": N}`, one fixed
    repository of the policy's Organization that every listed Deployment Repo
    may read, or only the purpose's `callers` when it names them;
  - `callers` (optional, since `0.14.0`): the listed Deployment Repos that
    alone may ask for this purpose, each exactly as `deployment_repositories`
    lists it. Absent, every listed Deployment Repo may ask, as before; see
    [Naming the callers of a purpose](#naming-the-callers-of-a-purpose-callers);
  - `workflow`: the one workflow file the job must be defined in;
  - `rules`: each with `events`, one exact branch `ref`, `environment` (a GitHub
    Environment name, or `null` for a job without one) and optional
    `read_only`, which lowers every permission of the set to `read`;
  - `permissions`: the exact set, within the installation's accepted
    permissions (GitHub adds `metadata: read`);
  - `max_grants_per_run`: how many tokens of this purpose one workflow run
    attempt may receive (1 to 100).

Unknown keys are refused at every level, so a misspelled rule fails closed.
Two rules are code: a rule whose purpose asks for any `write` and that admits
an event other than `push` or `workflow_dispatch`, the only events whose
initiator needs write access to the repository, must be `read_only`; and `ref`
is one exact branch, so a `pull_request` run, whose ref is
`refs/pull/<n>/merge` and whose workflow file comes from the pull request,
never matches.

A later purpose is one more entry. For example, if the rollout gateway's
Permit-ledger probe ran as a workflow of the Deployment Repo, its read would be:

```json
{ "purpose": "gateway-ledger-read", "repository": "caller", "workflow": ".github/workflows/lazurio-ledger-probe.yml", "rules": [{ "events": ["schedule", "workflow_dispatch"], "ref": "refs/heads/main", "environment": null }], "permissions": { "contents": "read" }, "max_grants_per_run": 1 }
```

No deployment enables it with this release.

### Naming the callers of a purpose (`callers`)

`deployment_repositories` is one list for the whole broker, and a purpose
without `callers` is open to every Deployment Repo on it. That suits
`machines-release`, which every admitted Organization's runner reads. Since
`0.14.0` a purpose can instead name the Deployment Repos that alone may ask for
it, for example when exactly one other Organization's rollout workflow may read
one fixed repository of the broker's Organization:

```json
{
  "purpose": "conglomerate-host-read",
  "repository": { "repository_id": 3101 },
  "callers": [
    { "repository_id": 7101, "repository_owner_id": 7001 }
  ],
  "workflow": ".github/workflows/lazurio-rollout.yml",
  "rules": [
    { "events": ["push", "workflow_dispatch"], "ref": "refs/heads/main", "environment": "production" },
    { "events": ["pull_request_target"], "ref": "refs/heads/main", "environment": null }
  ],
  "permissions": { "contents": "read" },
  "max_grants_per_run": 2
}
```

Here `3101` stands for the broker Organization's own Deployment Repo, which
holds its Conglomerate Host Record, and `7101` for the Deployment Repo of a
guest Organization whose lanes run on that Conglomerate Host. Only `7101`
receives the token. Every other listed Deployment Repo, `3101` itself
included, is refused with `403 caller_not_admitted` and keeps every purpose
that names no callers. The example policy carries the same entry.

- A caller is written exactly as `deployment_repositories` lists it: the
  immutable `repository_id` and the `repository_owner_id` it must still have.
  `callers` only narrows that list and never admits a repository that is not
  on it. The policy fails to load for a caller that `deployment_repositories`
  does not list or lists with another owner id, for a duplicate, an unknown
  key, an empty list or `null`.
- For a purpose with `"repository": "caller"`, every caller must be a
  Deployment Repo of the policy's Organization, since no other could ever be
  admitted.
- Admission checks `callers` right after the purpose lookup, before the runner
  and the rules. A listed Deployment Repo that is not a caller learns only that
  it may not ask for this purpose, and its request reaches neither the run
  guard nor GitHub.
- A named caller still has to meet every rule of the purpose. It then holds
  the purpose's whole permission set on the whole fixed repository for up to an
  hour: with `contents: read` that is every file of the repository, not only
  the one its runner needs. Whoever can merge to the caller's default branch
  controls that job, so naming a caller is the reviewed decision to let them
  read it.
- To withdraw one caller, remove its entry. To withdraw the last one, remove
  the purpose, never only the `callers` key: a purpose without `callers` is open
  to every listed Deployment Repo. The policy fails to load if a Deployment Repo
  is removed from `deployment_repositories` while a purpose still names it.

Purposes stay reviewed policy, not code: `callers` is one more key of a
purpose entry, and the broker's source holds no purpose or caller of any
Organization. This release only makes such an entry possible; the runner that
asks for a purpose like this and each broker's policy entry are separate,
reviewed changes.

### Admission and refusals

Every request passes these gates in order; the first failure is the answer,
with one concrete code. Nothing before step 11 costs a GitHub API request
(verifying the token may fetch GitHub's published signing keys, see
[Token verification](#token-verification)):

1. media type `application/json` (`415 unsupported_media_type`);
2. a bearer OIDC token that verifies (`401`, see
   [Token verification](#token-verification));
3. the body is exactly `{"purpose": "<name>"}` (`400 invalid_request`);
4. `repository_id` is a listed Deployment Repo (`403 repository_not_admitted`).
   Any GitHub workflow anywhere can request a token for this audience, so a
   caller that is not listed learns nothing else;
5. `repository_owner_id` is the listed owner (`403 repository_owner_mismatch`);
6. the purpose is configured (`403 purpose_unknown`);
7. for a purpose that names `callers`, the caller is one of them
   (`403 caller_not_admitted`);
8. for `repository: "caller"`, the caller belongs to the policy's Organization
   (`403 repository_denied`);
9. `runner_environment` is admitted (`403 runner_not_allowed`), and one rule
   admits the job: its `event_name` (`403 event_not_allowed`), its `ref`
   (`403 ref_not_allowed`), `workflow_ref` equal to
   `<repository>/<workflow>@<ref>` (`403 workflow_not_allowed`), which GitHub
   sends on every token and on which admission keys; `job_workflow_ref`, which
   GitHub documents for a job that runs a reusable workflow and need not send
   for a job defined directly in the file, either absent or equal to
   `workflow_ref`, so no reusable workflow stands between the reviewed file and
   the token (`403 job_workflow_not_allowed`); and its GitHub Environment
   (`403 environment_mismatch`). With several rules, the refusal names the
   check of the rule that came closest;
10. the run guard: each OIDC token once (`401 token_replayed`) and each purpose
    at most `max_grants_per_run` times per workflow run attempt
    (`429 rate_limited`);
11. the live installation gate, exactly as for Workspaces, and the
    one-repository mint (`502 token_unavailable` on any GitHub failure or a
    response outside the requested scope, which the broker revokes first).

| Status | `error` | Meaning |
| --- | --- | --- |
| `400` | `invalid_request` | The body is not exactly one purpose name. |
| `401` | `token_missing`, `token_malformed`, `token_algorithm_refused`, `token_key_unknown`, `token_signature_invalid`, `token_issuer_mismatch`, `token_audience_mismatch`, `token_expired`, `token_not_yet_valid`, `token_claims_invalid` | The OIDC token does not verify as a GitHub Actions token for this broker. |
| `401` | `token_replayed` | This OIDC token was already used. |
| `403` | `repository_not_admitted`, `repository_owner_mismatch`, `purpose_unknown`, `caller_not_admitted`, `repository_denied`, `runner_not_allowed`, `event_not_allowed`, `ref_not_allowed`, `workflow_not_allowed`, `job_workflow_not_allowed`, `environment_mismatch` | The verified caller is not admitted for this purpose. |
| `404` | `not_found` | This broker's policy declares no `oidc` purposes, or the adapter is the Node adapter. |
| `415` | `unsupported_media_type` | The body is not JSON. |
| `429` | `rate_limited` | The workflow run attempt already received its tokens of this purpose. A rerun is a new attempt. |
| `502` | `token_unavailable` | GitHub or the run guard failed, the installation drifted from the policy, the mint left its scope, or the body exceeded the size limit. |
| `503` | `jwks_unavailable` | GitHub's signing keys could not be fetched. |

### Token verification

The Worker verifies the token with [jose](https://github.com/panva/jose): the
issuer `https://token.actions.githubusercontent.com`, `RS256` only, a required
key id (a token without one would otherwise verify against a key set that
holds a single key), required `exp` and `iat`, `60` seconds of clock
tolerance and no `iat` in the future. The broker's `audience` must be the
token's only audience: `aud` is that string, or an array holding exactly it.
jose alone also accepts an array that merely contains it, so the broker checks
`aud` again after jose. GitHub's key set comes
from its JWKS endpoint, cached by jose per Worker isolate for at most ten
minutes, refetched for an unknown key id at most once per 30-second cooldown,
each fetch bounded by five seconds. A key set that cannot be fetched is
`503 jwks_unavailable`, never a refusal of the token. Admission reads only the
verified claims: ids such as `repository_id` stay GitHub's decimal strings and
a job without a GitHub Environment has `environment: null`, as a job without
`job_workflow_ref` has `job_workflow_ref: null`.

### Run guard

One Durable Object per workflow run attempt, named
`<repository_id>/<run_id>/<run_attempt>` from verified claims, records the
run's used OIDC token ids (`jti`) and its grant count per purpose. It is
consulted after admission and before GitHub, and it only refuses: a repeated
token id, or a purpose that reached `max_grants_per_run`. A rerun of failed
jobs is a new attempt with its own budget. A token id is kept until it can no
longer verify; the whole record deletes itself seven days after its first
grant. If the Durable Object cannot answer, the request fails closed as
`502 token_unavailable`.

### Reading the root and its Modules (`modules`, since `0.18.0`)

The scheduled derived plan of an apps host (HumanAndMachine-ai/Machines#1550,
H2 cut 2) reads the Organization root's `modules.manifest.json`, each Module's
`lazurio.module.json` and check runs, and the root's merge evidence (the pull
request of a commit, its reviews, the merger's permission). One purpose with a
`modules` read gives it one read-only token for exactly that:

```json
{
  "purpose": "apps-derived-read",
  "repository": { "repository_id": 3301 },
  "callers": [{ "repository_id": 3101, "repository_owner_id": 1001 }],
  "workflow": ".github/workflows/lazurio-rollout.yml",
  "rules": [{ "events": ["schedule"], "ref": "refs/heads/main", "environment": null, "read_only": true }],
  "permissions": { "checks": "read", "contents": "read", "pull_requests": "read" },
  "max_grants_per_run": 1,
  "modules": { "manifest": "modules.manifest.json", "workspace": "example-org-apps-01" }
}
```

- **Its shape is fixed.** `repository` is the root by id, `callers` names the
  Deployment Repos that may ask, every rule admits only `schedule` without a
  GitHub Environment, and `permissions` are exactly `checks`, `contents` and
  `pull_requests`, each `read`. `modules.workspace` names a Workspace of the
  policy, whose Team's live grants bound the Modules. The policy refuses
  anything else.
- **The manifest alone never widens the token.** On every request the broker
  reads, with a revoked probe, the root's default branch head and
  `modules.manifest.json` at exactly that commit. Then, for each active slot
  (every slot whose `status` is not `planned_slot`), it reads the repository by
  name and the Workspace Team's live grant on it.
  - A `pull` or `triage` grant puts the Module in the token.
  - A slot without a grant (a Module without an app) is left out.
  - A slot of another owner (a Guest Module, which never runs on this
    Organization's apps host) is left out.

  The answer lists every left-out slot with its reason in `excluded`
  (`team_grant_missing`, `other_owner`), so nothing is dropped silently.
- **A mismatch refuses the whole request, and no partial token is ever
  minted:**
  - a `push` grant or more, as on a data repository: `409 module_grant_not_read`;
  - a repository renamed, moved to another owner or gone:
    `409 module_repository_moved`;
  - no manifest, or a manifest that is not JSON, has no `module_slots`, lists
    more than 256 slots, has a slot without a slug, or names no GitHub
    repository for an active slot: `409 module_manifest_invalid`. As in
    Machines, a repeated slug (a Module and a Guest Module may share one) or
    repository is no error; the token holds each repository once;
  - more than 100 repositories, the root included: `409 module_scope_too_large`.
    An Organization with more Modules needs another design.
- **The answer binds the root commit.** Besides `token`, `expires_at`,
  `repository_id`, `repository`, `access` and `permissions`, it carries
  `root_commit` (the head the manifest was read at), `modules` (`[{repository_id,
  repository}]`) and `excluded` (`[{slug, repository, reason}]`). The caller
  must stop, or ask again, when the root's head has moved before it uses the
  token.
- **Why each read is there.** The derived plan calls, with this one token:
  - `contents` of the root: `modules.manifest.json` at its head, and whether
    that commit is on the default branch;
  - `pull_requests` of the root: the pull request that merged the commit, its
    reviews and its merger. Without them a manifest change nobody reviewed
    could not be told from a reviewed one;
  - `contents` of each Module: `lazurio.module.json`, which says whether the
    Module has an app;
  - `checks` of each Module: whether its commit is green.
- **The scope is wider than the minimum in two ways.** One token has one
  permission set, so the root also gets `checks: read` (check runs and their
  output) and every Module also gets `pull_requests: read` (pull requests with
  their descriptions, reviews and comments), which nothing here uses. Two
  tokens, one for the root and one for the Modules, would avoid both. The
  merger's permission and a branch need only `metadata: read`, which GitHub
  adds.
- **The root is not bounded by the Team.** The reviewed policy names it by id;
  the Team's grants bound only the Modules.
- **Who holds the token.** The Deployment Repo's scheduled job, on a
  GitHub-hosted runner, not the apps server. A self-hosted runner is refused
  (`403 runner_not_allowed`) even when the policy admits one for other purposes.
  Whoever holds a leaked one can read the root and those Modules until it
  expires, at most one hour after it was minted.
- **Audit.** The audit line of a grant carries the root commit, the exact
  repository ids and the left-out slots, never the token. When the audit sink
  fails, the decision stands and the Worker writes one line
  `lazurio.github_app_broker.audit.v1 audit_failed event=oidc_token status=<n>`
  without request data.

### The rollout purposes and their permissions

Lazurio's rollout runner uses two purposes:

| Purpose | Served by | Repository | Rules | Permission set | Per run |
| --- | --- | --- | --- | --- | --- |
| `deployment-apply` | each Organization's own broker | `caller`: the Organization's Deployment Repo | `push` or `workflow_dispatch` on `refs/heads/main` in Environment `production`; `pull_request_target` on `refs/heads/main` without an Environment, `read_only` | `administration: read`, `checks: read`, `contents: write`, `issues: read`, `members: read`, `organization_administration: read`, `pull_requests: read` | 2 |
| `machines-release` | the broker of the Organization that publishes Machines releases | `{"repository_id": <the Machines repository>}` | the same events, refs and Environments, none `read_only` (the set has no write) | `contents: read` | 4 |

A `pull_request_target` Plan run of `deployment-apply` receives the same set
with every permission at `read`. The current runner does not ask for it: its
Plan job asks only for `machines-release`.

Each permission of `deployment-apply` serves the runner's live Permit evidence
and the Permit consumption push, and the set is the runner's contract:

- `pull_requests: read` reads the merged pull request, its files and reviews;
- `issues: read` reads the pull request's issue events. GitHub lists that
  endpoint under both the Issues and the Pull requests permission, and which of
  them an installation token needs has not been probed yet;
- `checks: read` reads the check runs of the reviewed head;
- `administration: read` reads the repository rulesets with their bypass
  actors. GitHub documents that it returns `bypass_actors` only to a caller
  with write access to the ruleset; whether `administration: read` is enough
  must be proven by the live probe before the first apply;
- `members: read` reads the Organization's Owners;
- `organization_administration: read` is what the runner contract names for
  the Organization's plan. GitHub documents the narrower Organization `Plan`
  permission (`organization_plan: read`) for that field; if the live probe
  confirms it, the deployment replaces the one with the other in its policy,
  without a broker change;
- `contents: write` is the push that consumes the Permit in that one
  repository (and reads its `CODEOWNERS`). GitHub has no narrower installation
  permission for pushing a ref.

Repository collaborators, rulesets as such and repository metadata are read
with GitHub's automatic `metadata: read`.

### Revocation

The token is an ordinary installation token that expires on GitHub's schedule
(at most one hour). Its holder revokes it earlier with GitHub's
`DELETE /installation/token`, authenticated with the token itself, as runner
mode does at the end of every run. The broker keeps no copy and therefore has
no revocation route. It revokes a token itself only when GitHub returns one
outside the requested repository or permission set, before refusing the
request; since `0.13.0` this also applies to Workspace tokens.

### Audit lines

The Worker writes one JSON line per decision of this route to its log stream:

```json
{"schema_version": "lazurio.github_app_broker.audit.v1", "at": "2026-10-17T12:00:00.000Z", "event": "oidc_token", "decision": "granted", "status": 200, "code": "granted", "purpose": "deployment-apply", "caller": {"repository_id": "3101", "repository_owner_id": "1001", "repository": "example-organization/deployment", "event_name": "push", "ref": "refs/heads/main", "environment": "production", "workflow_ref": "...", "job_workflow_ref": "...", "runner_environment": "github-hosted", "run_id": "9001", "run_attempt": "1", "actor_id": "5001", "actor": "example-user", "sha": "...", "jti": "..."}, "grant": {"repository_id": 3101, "repository": "example-organization/deployment", "access": "write", "permissions": {"...": "..."}, "expires_at": "..."}}
```

A refusal carries its code, `grant: null` and, for a token that did not
verify, `caller: null`. A line never contains an installation token, the OIDC
token or a request header. It does contain the GitHub login of the workflow's
actor, so the log is the deployment owner's private record; retaining it
(Workers Logs, Logpush or a tail) is a deployment setting. The Workspace routes
write no audit lines.

### GitHub request budget

An accepted request costs two GitHub requests (the installation gate and the
scoped mint) and one Durable Object request; GitHub's key set adds one fetch at
most every ten minutes per isolate, or on an unknown key id at most once per
30 seconds. Refusals before the run guard cost no GitHub request.

### Deploying OIDC purposes

Each Organization's private deployment configuration adds, by name (values
stay in the deployment owner's custody):

1. **App permissions.** `deployment-apply` needs the installation to hold
   repository `Administration: Read`, `Issues: Read` (an accepted
   `Read and write` also serves) and Organization `Administration: Read`, or
   Organization `Plan: Read` once the probe confirms it. The App owner adds the
   missing ones to the App once; each Organization owner then accepts them.
   Because the installation gate compares permissions exactly, the policy's
   `installation_permissions` must declare the whole newly accepted set in the
   same short window; in between every token request of that Organization,
   Workspaces included, is `502 token_unavailable`, exactly as with
   `workflows: write`. `machines-release` needs only `contents: read`, which
   every installation already holds.
2. **Policy.** `oidc.audience` (the broker's public origin, exactly as the
   runner's repository variable names it), `oidc.deployment_repositories`
   (the Organization's Deployment Repo ids with their owner id; on the broker
   that serves `machines-release`, every admitted Organization's Deployment
   Repo) and `oidc.purposes` (`deployment-apply`; on that broker also
   `machines-release` with the Machines repository id). Run `policy check`
   before deploying it.
3. **Worker.** The Durable Object binding `OIDC_RUN_GUARD` to the class
   `OidcRunGuard` and its migration, from the public `wrangler.jsonc` or added
   to a deployment-owned one, and retention of the Worker's log stream for the
   audit lines.
4. **Installation repositories.** In `selected` mode the Deployment Repo, and
   on the `machines-release` broker the Machines repository, are installed for
   the App.

Rollout order:

1. Release `0.13.0` and deploy it unchanged to every broker. A policy without
   `oidc` keeps exactly its previous behavior and has no new route, so this
   step needs no Organization's approval of new behavior.
2. **Ring 0, the reference Organization's broker**, first: accept the App
   permissions, deploy the policy with `deployment-apply` for its Deployment
   Repo and prove the refusal matrix and one grant there. Its runs also need
   `machines-release` from the next step before a Plan or apply can run end to
   end.
3. **The broker of the Organization that publishes Machines releases**, which
   also serves real users: only with its Organization Admin's go, add
   `machines-release` (allowlisting Ring 0's Deployment Repo first) and its own
   `deployment-apply`.
4. **Every other Organization's broker**, each after its owner accepted the
   App permissions; then add its Deployment Repo to the `machines-release`
   allowlist.

Rolling a broker back below `0.13.0` removes the route (an older broker ignores
the `oidc` key), so runners fail closed; a policy with `"workspaces": []` is
refused by an older broker, so keep a Workspace or do not roll that broker
back.

A purpose that names `callers` needs broker `0.14.0`. Release and deploy it
first: a policy without `callers` behaves exactly as on `0.13.0`, so this step
needs no Organization's approval of new behavior. A `0.13.0` broker refuses
the unknown key and with it the whole policy: the Worker answers every request,
Workspaces included, with `503 configuration_unavailable`, and the Node broker
does not start. It never serves such a purpose to every listed Deployment Repo.
For the same reason, remove every purpose that names `callers` before rolling a
broker back below `0.14.0`; deleting only the key would open the purpose to
every listed Deployment Repo.

## Conglomerate Hosts

A Conglomerate Host's access service reads each served Organization's
membership and Deployment Repo about once a minute. It holds no GitHub token,
Workspace credential or App key: it signs a short assertion with an Ed25519 key
it generated, and the broker reads that key's public part from a document in
its own Organization's Deployment Repo. Design and threat model:
[ARCHITECTURE.md](./ARCHITECTURE.md#conglomerate-host-callers).

### Policy key `conglomerate_hosts`

Optional. A policy with it may declare no Workspace and no OIDC purpose.

```json
"conglomerate_hosts": {
  "audience": "https://github-broker.example.com",
  "repository_id": 3101,
  "ref": "machines-evidence-v1",
  "directory": "access/conglomerate-hosts",
  "approved_writers": [{ "id": 5001, "login": "example-reviewer" }],
  "key_ref_protection": "ruleset"
}
```

- `audience`: this broker's exact public origin.
- `repository_id`: the Organization's own Deployment Repo; the mint checks
  live that it belongs to the policy's Organization.
- `ref`: the branch the key documents live on, written as its short name.
- `directory`: a relative path of plain lowercase segments.
- `approved_writers`: besides the Organization's Owners, the only accounts
  that may have write access to that repository while the route serves (by
  immutable id; the login is for review), at most 20, possibly empty. Whoever
  can write the key document can obtain `members: read` through it, so this
  list is the Organization's decision who may.
- `key_ref_protection`: `"ruleset"` on a paid plan: the broker verifies live
  that two active rulesets apply to the ref: one with `update` that only this
  App and the Organization's Owners bypass (an `Integration` bypass actor with
  this App's id and the `OrganizationAdmin` role), which shuts every other
  GitHub App and deploy key out of the key documents, and one with
  `deletion` and `non_fast_forward` without any bypass actor, since GitHub
  applies a ruleset's bypass to all of its rules. `"none"` on a plan without rulesets for
  private repositories, where the Organization accepts that other Apps with
  `contents: write` could write the ref.

The token's permission set is fixed: `contents: read` and `members: read`
(GitHub adds `metadata: read`). It is not configurable.

### Key documents

One per host, at `<directory>/<host id>.json` on `ref`, written by the
Organization's own tooling (Machines projects it with the Organization's lane
applies). The broker accepts exactly this shape:

```json
{
  "schema_version": "machines.conglomerate-host-broker-key.v1",
  "host": "example-conglomerate-host",
  "organization_id": 1001,
  "broker_key": "ed25519:<unpadded base64url of the 32 key bytes>",
  "source": { "repository_id": 3102, "evidence_commit": "<40 or 64 hex>", "evidence_path": "<path>" },
  "written_at": "2026-11-02T11:00:00Z"
}
```

`host` must equal the assertion's `kid` and `organization_id` the policy's
Organization id. Nothing is cached: removing the document refuses the next
request.

### `POST /v1/host/token`

```http
POST /v1/host/token
Authorization: Bearer <compact JWS>
Content-Type: application/json

{}
```

The JWS header is exactly `{"alg": "EdDSA", "kid": "<host id>"}` (an optional
`"typ": "JWT"` is accepted); its claims are exactly `aud` (this broker's
origin), `iss` (the host id), `iat`, `exp` (at most 60 s after `iat`) and
`jti` (22 to 128 base64url characters, random per request). Times are checked
with 30 s of tolerance, and again by a fresh clock after the body is read and
before the grant. The answer has the shape of the OIDC route's:

```json
{
  "token": "<installation token>",
  "expires_at": "2026-11-02T13:00:00Z",
  "repository_id": 3101,
  "repository": "example-org/deployment",
  "access": "read",
  "permissions": { "contents": "read", "members": "read" }
}
```

Refusals, each `{"error": "<code>"}`:

| Status | Codes |
| --- | --- |
| 400 | `invalid_request` (the body is not `{}`) |
| 401 | `assertion_missing`, `assertion_malformed`, `assertion_algorithm_refused`, `assertion_audience_mismatch`, `assertion_claims_invalid`, `assertion_lifetime_too_long`, `assertion_not_yet_valid`, `assertion_expired`, `assertion_signature_invalid`, `assertion_replayed` |
| 403 | `host_unknown` (no key document), `host_key_invalid`, `organization_mismatch`, `deployment_repository_writer_not_approved` (a writer of the repository is neither an Owner nor an approved writer), `deployment_repository_write_key` (a deploy key can write the repository), `key_ref_unprotected` (no ruleset protects the key ref as `key_ref_protection: "ruleset"` requires); all checked after the signature |
| 415 | `unsupported_media_type` |
| 429 | `rate_limited`: the broker's 60 key document reads per hour, before any assertion is verified, or a host's 12 tokens per hour |
| 502 | `token_unavailable` |

Every decision writes one audit line (`route: "host"`, the host id, the
Organization id and, for a grant, repository, permissions and expiry); never a
token, an assertion or a key document.

### Precondition: who writes the Deployment Repo

Whoever can write the key document's ref can obtain `members: read` through
it, so the route assumes that every account with write access to the
configured repository is an Owner of the Organization or an account its
`approved_writers` names, that no deploy key can write it, and that no GitHub
App other than Lazurio for GitHub can write the key ref. The broker checks the
first two live and refuses otherwise (`deployment_repository_writer_not_approved`,
`deployment_repository_write_key`; the installation must accept
`administration: read`). The third it checks through the ruleset that
`key_ref_protection: "ruleset"` requires on a paid plan
(`key_ref_unprotected`); on a plan without rulesets for private repositories
(`"none"`) it is the Organization's accepted precondition. Tokens of this App
that can write the repository already carry `members: read` (a Workspace with
the contents ceiling, whose write set does not, mints only `contents: read`
there, and the parser refuses an OIDC purpose that could write it without). A
key document such a
token wrote keeps minting after the token or grant ends: the broker checks the
current writers, never who wrote a document. That durable access is accepted
with its boundary: the document mints until it is removed or replaced, which
the Organization's next lane apply does with the host's own key. The
repository's Git history keeps every change of a key document, and the ruleset
nobody bypasses keeps that history from deletion and rewrite; it shows what
changed and when, not who pushed it (commit metadata is the writer's own, and
every write through this App appears as this App). An Owner-confirmed key
fingerprint is a possible later step, not part of `0.15.0`
([#32](https://github.com/Lazurio/github-app/issues/32)).

### Deploying

The route uses the run guard's Durable Object binding (`OIDC_RUN_GUARD`) under
its own names, so a policy with `conglomerate_hosts` needs that binding; no new
class or migration. Release and deploy `0.15.0` first. A `0.14.0` broker
ignores the key, so the host's requests get `404` and fail closed; a policy
with only `conglomerate_hosts` and neither Workspaces nor OIDC purposes is
refused by `0.14.0` as a whole (`503 configuration_unavailable`). The Node
adapter lists the key in `policy check` and answers `404` on the route.

## Container build

The Dockerfile deliberately has no floating base-image default:

```sh
docker build \
  --build-arg NODE_RUNTIME_IMAGE='node:24.19.0-bookworm@sha256:<digest>' \
  -t lazurio-github-app-broker:<source-commit> .
```

Operators must pin the complete image reference and attest the resulting image
id. No customer policy, secret or App credential is baked into the image.
The committed `.dockerignore` sends only the broker `src/`, reusable `adapter/`
and the required license bundle as build-context payload.

## Brokered GitHub CLI adapter

The reusable adapter is shipped in the image at
`/opt/lazurio/github-app/adapter`. A Workspace image copies the two JavaScript
files from an exact OCI digest, installs the official `gh` binary separately
as `/usr/local/libexec/lazurio/gh-real`, creates the root-owned read-only
directory `/usr/local/share/lazurio/gh-config`, and exposes
`adapter/brokered-gh.mjs` as `gh`.

The adapter has four command classes:

1. local help/version invokes real `gh` without any token;
2. exactly `gh auth status --json hosts` and `gh api user --jq .login`
   perform an uncached live broker proof and report the truthful machine actor
   `lazurio-for-github[bot]`;
3. all other `auth`, `config`, `alias`, `extension`, host override and
   cross-repository `search` surfaces fail closed; and
4. repository commands resolve one exact repository from `--repo`/`-R`,
   `GH_REPO` or the current checkout's brokered HTTPS origin, mint a fresh
   scoped token, and invoke real `gh` with the token only in the child process
   environment. Without a target the command fails closed and asks to run
   inside a Team repository or pass `--repo OWNER/REPO`; there is no default
   repository.

`gh run rerun <run-id> --repo OWNER/REPO` follows the fourth class. It uses the
same one-repository token as other repository commands and does not require a
human `gh auth` login or a synthetic source commit. The adapter does not claim
to narrow GitHub's `actions: write` permission to that single verb.

The adapter refuses no repository command by access tier. It sends the
repository, receives whichever tier the broker minted and runs official `gh`
with that token; GitHub decides. With a read-tier token, a Git credential
helper built on `requestGitHubAppToken` serves `git clone`, `fetch` and `pull`,
and `gh repo view`, `gh api` reads, `gh pr list`, `gh pr view`, `gh pr checks`
and `gh run view` and, where the policy declares `issues: write`,
`gh issue create` work. A `git push` fails
with GitHub's own `403` permission error. A `gh` command GitHub refuses, such
as `gh pr create`, keeps official `gh`'s error and exit code. After any failed
command under the read tier the adapter adds one conditional stderr line: if
GitHub refused a change, the read access is the reason; any other error is
GitHub's own; an issue can propose the change once the Organization accepted
the Issues permission. A refusal therefore does not look like a broker outage,
and an unrelated failure is not misdiagnosed as one.

`gh pr checks` and `--json statusCheckRollup`, which T3's pull request list
uses, also ask GitHub for the workflow run behind each GitHub Actions check.
That is Actions data, which is why the read tier asks for `actions: read`; the
write tier's `actions: write` already includes it.

`requestGitHubAppToken` returns the minted `access`. It accepts `read` or
`write`, treats a missing value as `write` (brokers before `0.11.0` mint only
that tier) and refuses any other value as an invalid broker response.

Current T3 PR operations explicitly pass `--hostname github.com` to official
`gh`. The adapter accepts only that exact host on repository commands; the
discovery/viewer envelopes remain exact, a missing value or any other host is
denied, and the argument is forwarded unchanged rather than interpreted as a
second authority.

The host-level authenticated indicator means only that the broker accepted a
fresh proof. Inside a repository checkout (or with `GH_REPO`) the proof mints
and discards a token for that repository. Anywhere else, such as the Folder
root from which Launchpad and T3 run discovery, it calls `POST /v1/workspace`,
which proves the live installation and the Workspace's Team without minting a
repository token. A failure of whichever proof applies reports the
unauthenticated host shape; a failed repository proof does not fall back to the
Workspace proof. The indicator is not an Organization-wide capability claim.
Every actual command resolves and authorizes its own repository again.

The adapter holds no repository list. It sends the repository name, and it
accepts only a broker response whose `repository` names the same repository
(case-insensitively) and whose `repository_id` is a positive integer. A
leftover `GITHUB_REPOSITORY_POLICY_JSON` from a `0.9.0` Workspace is ignored.

Required Workspace environment:

- `GITHUB_TOKEN_BROKER_URL`: the exact deployment-owned broker origin;
- `GITHUB_BROKER_WORKSPACE_ID`: immutable lowercase Workspace id; and
- `GITHUB_BROKER_CLIENT_CREDENTIAL_FILE=/run/secrets/github_broker_client_token`.

The Iotor-compatible local lane keeps the fixed
`http://github-token-broker:8787` origin only while the fixed remote config is
absent. A remote Organization Host mounts the root-owned read-only
`/run/config/github_broker_client.json` file with exactly this closed contract:

```json
{
  "schema_version": "lazurio.github_broker_client.v1",
  "origin": "https://github-broker.example.com"
}
```

When this file exists, the adapter accepts only a canonical HTTPS origin
without credentials, a path, query, fragment or non-default port. It discovers
the fixed path independently of environment variables, reads it before the
Workspace credential and requires the environment origin to match. Removing or
changing an environment variable therefore cannot bypass or redirect the pin;
plaintext local transport remains available only to the legacy lane with no
mounted remote config.

The adapter does not persist `hosts.yml`, a PAT or an installation token. It
forces `GH_PAGER=cat`, removes browser/editor/pager overrides, uses an isolated
read-only `GH_CONFIG_DIR`, denies multi-repository search, and never rewrites a
REST or GraphQL request.

### Compatibility matrix

| Component | Validated version |
| --- | --- |
| Lazurio T3 Code | `lazurio-pilot-prestable-20260817.1` |
| GitHub CLI | `2.97.0` |
| Node.js | `24.19.0` |
| Adapter | `0.14.0` |
| Cloudflare Wrangler | `4.127.1` |
| jose (Worker bundle) | `6.2.12` |

Upstream T3 or `gh` command-envelope drift must pass the exact contract tests
before deployment. A proven user-only GraphQL query is a separate minimal T3
review gate; the adapter must not disguise it.

## Immutable releases

The manual `Lazurio for GitHub Release` workflow accepts only an existing
semantic-version tag and its exact source SHA. It refuses an existing Release
or OCI tag, publishes only `ghcr.io/lazurio/github-app:<version>` (never
`latest`), attaches SBOM/provenance/attestation evidence, and creates the
matching public GitHub Release. Consumers pin the resulting OCI digest, not
the mutable tag.

## License and third-party software

Lazurio for GitHub is licensed under the
[Apache License 2.0](./LICENSE). The OCI image carries this license and the
[third-party notices](./THIRD_PARTY_NOTICES.md), including the unmodified MIT
License for the pinned official GitHub CLI 2.97.0 distribution. Release assets
repeat the same license bundle alongside checksums, SBOM, provenance and the
GitHub attestation. The Worker bundle includes jose 6.2.12, the broker's only
runtime dependency, under its MIT License
([`third_party/jose/LICENSE.md`](./third_party/jose/LICENSE.md)); the OCI image
does not contain it.

## Security

Read [SECURITY.md](./SECURITY.md) before reporting a vulnerability. Do not put
tokens, private keys, customer policy or live infrastructure identifiers in a
public issue.
