// SPDX-License-Identifier: Apache-2.0
// The `modules` read of an OIDC purpose (Machines#1550, H2 cut 2, K1: `apps-derived-read`).
import assert from "node:assert/strict";
import test from "node:test";

import {
  MODULES_MAX_REPOSITORIES,
  MODULES_PURPOSE_PERMISSIONS,
  OIDC_REFUSALS,
  OidcRefusal,
  admitOidcRequest,
  createBrokerHandler,
  createGithubClient,
  modulesManifestSlots,
  parsePolicy,
} from "../src/core.mjs";

// Synthetic identities only: Organization 1001 (`example-org`) with its Deployment Repo 3101, its
// root 3301 and its apps host's Workspace Team 4001; another Organization 7001.
const WORKFLOW = ".github/workflows/lazurio-rollout.yml";
const ROOT_ID = 3301;
const ROOT = "example-org/example-org_GEN3";
const ROOT_COMMIT = "a".repeat(40);
const ORG = Object.freeze({ id: 1001, login: "example-org" });

function modulesPurpose(overrides = {}) {
  return {
    purpose: "apps-derived-read",
    repository: { repository_id: ROOT_ID },
    callers: [{ repository_id: 3101, repository_owner_id: 1001 }],
    workflow: WORKFLOW,
    rules: [{ events: ["schedule"], ref: "refs/heads/main", environment: null, read_only: true }],
    permissions: { ...MODULES_PURPOSE_PERMISSIONS },
    max_grants_per_run: 1,
    modules: { manifest: "modules.manifest.json", workspace: "apps-01" },
    ...overrides,
  };
}

function policyFixture(purpose = modulesPurpose()) {
  return {
    schema_version: "lazurio.github_app_broker.policy.v3",
    github_app: { id: 42, slug: "example-app" },
    github_owner: { ...ORG },
    installation_id: 2001,
    installation_repository_selection: "all",
    installation_permissions: {
      actions: "write",
      checks: "read",
      contents: "write",
      members: "read",
      metadata: "read",
      pull_requests: "write",
    },
    workspaces: [
      {
        id: "apps-01",
        github_team_id: 4001,
        credential_file: "/run/secrets/apps-01",
        permission_ceiling: "contents",
        checks_read: true,
      },
    ],
    oidc: {
      audience: "https://github-broker.example.com",
      deployment_repositories: [
        { repository_id: 3101, repository_owner_id: 1001 },
        { repository_id: 7101, repository_owner_id: 7001 },
      ],
      purposes: [purpose],
    },
  };
}

function scheduleClaims(overrides = {}) {
  return {
    repository: "example-org/deployment",
    repository_id: "3101",
    repository_owner_id: "1001",
    event_name: "schedule",
    ref: "refs/heads/main",
    environment: null,
    workflow_ref: `example-org/deployment/${WORKFLOW}@refs/heads/main`,
    runner_environment: "github-hosted",
    run_id: "9001",
    run_attempt: "1",
    jti: "jti-1",
    exp: Math.floor(Date.now() / 1000) + 300,
    ...overrides,
  };
}

function slot(slug, repository, extra = {}) {
  return { slug, git: { url: `git@github.com:${repository}.git` }, ...extra };
}

function manifest(slots) {
  return JSON.stringify({ module_slots: slots });
}

/**
 * A synthetic GitHub for the modules mint: `repositories` by full name (id, owner id; `moved`
 * returns another full name), `grants` by full name (`pull`, `triage`, `push`, ...; absent is 404)
 * and the root's manifest text (undefined is 404).
 */
function modulesGithub({ manifestText, repositories = {}, grants = {}, mint } = {}) {
  const calls = [];
  const revoked = new Set();
  let serial = 0;
  const repositoryByName = new Map(Object.entries(repositories).map(([name, value]) => [name.toLowerCase(), { name, ...value }]));
  const fetchImpl = async (url, init) => {
    const parsed = new URL(url);
    const path = decodeURIComponent(parsed.pathname);
    const body = init.body ? JSON.parse(init.body) : undefined;
    calls.push({ method: init.method, path, search: parsed.search, accept: init.headers.Accept, body });
    if (path === "/app/installations/2001/access_tokens" && init.method === "POST") {
      serial += 1;
      const token = `ghs_synthetic_modules_token_${serial}`;
      if (body.repository_ids === undefined) {
        return Response.json({ token, expires_at: new Date(Date.now() + 3600e3).toISOString(), permissions: body.permissions });
      }
      const standard = {
        token,
        expires_at: new Date(Date.now() + 3600e3).toISOString(),
        repositories: body.repository_ids.map((id) => ({ id, owner: { id: 1001 } })),
        permissions: { ...body.permissions, metadata: "read" },
      };
      return Response.json(mint ? mint(standard, body) : standard);
    }
    if (path === "/installation/token" && init.method === "DELETE") {
      revoked.add(init.headers.Authorization.slice("Bearer ".length));
      return new Response(null, { status: 204 });
    }
    if (path === "/organizations/1001/team/4001") {
      return Response.json({ id: 4001, slug: "production-applications", organization: { ...ORG } });
    }
    if (path === `/repositories/${ROOT_ID}`) {
      return Response.json({ id: ROOT_ID, full_name: ROOT, owner: { ...ORG }, default_branch: "main" });
    }
    if (path === `/repos/${ROOT}/commits/main`) return Response.json({ sha: ROOT_COMMIT });
    if (path === `/repos/${ROOT}/contents/modules.manifest.json`) {
      assert.equal(parsed.searchParams.get("ref"), ROOT_COMMIT, "the manifest is read at the head commit");
      if (manifestText === undefined) return new Response("", { status: 404 });
      const content = Buffer.from(manifestText, "utf8").toString("base64");
      return Response.json({ type: "file", encoding: "base64", size: manifestText.length, content });
    }
    const team = /^\/organizations\/1001\/team\/4001\/repos\/([^/]+\/[^/]+)$/.exec(path);
    if (team) {
      const known = repositoryByName.get(team[1].toLowerCase());
      const role = grants[team[1]];
      if (!known || role === undefined) return new Response("", { status: 404 });
      const permissions = { pull: true, triage: role !== "pull", push: ["push", "maintain", "admin"].includes(role) };
      return Response.json({ id: known.id, full_name: known.name, owner: { id: known.owner ?? 1001 }, permissions });
    }
    const repo = /^\/repos\/([^/]+\/[^/]+)$/.exec(path);
    if (repo) {
      const known = repositoryByName.get(repo[1].toLowerCase());
      if (!known) return new Response("", { status: 404 });
      return Response.json({ id: known.id, full_name: known.moved ?? known.name, owner: { id: known.owner ?? 1001 } });
    }
    throw new Error(`unexpected request ${init.method} ${path}`);
  };
  const client = createGithubClient({ appId: "42", signJwt: async () => "c2lnbmF0dXJl", fetchImpl });
  return { client, calls, revoked };
}

const MODULES = {
  "example-org/dochazka": { id: 5001 },
  "example-org/clients": { id: 5002 },
  "example-org/notes": { id: 5003 },
  "example-org/clients-data": { id: 5004 },
};

function tokenIds(github) {
  const mint = github.calls.find(({ path, body }) => path === "/app/installations/2001/access_tokens" && body?.repository_ids);
  return mint?.body.repository_ids;
}

async function refusedWith(run, code) {
  await assert.rejects(run, (error) => error instanceof OidcRefusal && error.code === code, code);
}

// ------------------------------------------------------------------ policy

test("a modules purpose parses only in its narrow shape", () => {
  const policy = parsePolicy(policyFixture());
  assert.deepEqual(policy.oidc.purposes[0].modules, { manifest: "modules.manifest.json", workspace: "apps-01" });
  const refusals = [
    [{ callers: undefined }, /modules needs callers/],
    [{ repository: "caller" }, /root repository by id/],
    [{ permissions: { contents: "read", checks: "read" } }, /exactly the permissions/],
    [{ permissions: { ...MODULES_PURPOSE_PERMISSIONS, members: "read" } }, /exactly the permissions/],
    [{ rules: [{ events: ["push"], ref: "refs/heads/main", environment: null, read_only: true }] }, /only the schedule event/],
    [{ rules: [{ events: ["schedule", "workflow_dispatch"], ref: "refs/heads/main", environment: null, read_only: true }] }, /only the schedule event/],
    [{ rules: [{ events: ["schedule"], ref: "refs/heads/main", environment: "production", read_only: true }] }, /only the schedule event/],
    [{ modules: { manifest: "other.json", workspace: "apps-01" } }, /modules.manifest must be/],
    [{ modules: { manifest: "modules.manifest.json" } }, /modules/],
    [{ modules: { manifest: "modules.manifest.json", workspace: "apps-01", extra: true } }, /modules/],
    [{ modules: { manifest: "modules.manifest.json", workspace: "nobody" } }, /does not declare/],
  ];
  for (const [overrides, pattern] of refusals) {
    const purpose = modulesPurpose(overrides);
    for (const key of Object.keys(overrides)) if (overrides[key] === undefined) delete purpose[key];
    assert.throws(() => parsePolicy(policyFixture(purpose)), pattern, JSON.stringify(overrides));
  }
  // Every policy's installation accepts pull_requests (parsePolicy requires it), so the modules
  // permissions never ask for more than an installation holds.
});

test("admission: only the named caller, on schedule of main, without an Environment, on a hosted runner", () => {
  const policy = parsePolicy(policyFixture());
  const admitted = admitOidcRequest(policy, scheduleClaims(), "apps-derived-read");
  assert.equal(admitted.repository_id, ROOT_ID);
  assert.deepEqual(admitted.modules, { manifest: "modules.manifest.json", workspace: "apps-01" });
  assert.deepEqual(admitted.permissions, MODULES_PURPOSE_PERMISSIONS);
  const refused = (claims) => {
    try {
      admitOidcRequest(policy, scheduleClaims(claims), "apps-derived-read");
    } catch (error) {
      return error.code;
    }
    return "admitted";
  };
  assert.equal(refused({ repository_id: "7101", repository_owner_id: "7001", repository: "other-org/deployment" }), "caller_not_admitted");
  assert.equal(refused({ event_name: "push" }), "event_not_allowed");
  assert.equal(refused({ event_name: "workflow_dispatch" }), "event_not_allowed");
  assert.equal(refused({ ref: "refs/heads/feature" }), "ref_not_allowed");
  assert.equal(refused({ environment: "production" }), "environment_mismatch");
  assert.equal(refused({ workflow_ref: "example-org/deployment/.github/workflows/other.yml@refs/heads/main" }), "workflow_not_allowed");
  assert.equal(refused({ runner_environment: "self-hosted" }), "runner_not_allowed");
});

test("admission: a modules purpose refuses a self-hosted runner even when the policy admits one", () => {
  const raw = policyFixture();
  raw.oidc.runner_environments = ["github-hosted", "self-hosted"];
  const { modules, ...plain } = raw.oidc.purposes[0];
  assert.ok(modules);
  raw.oidc.purposes.push({ ...plain, purpose: "root-read" });
  const policy = parsePolicy(raw);
  const selfHosted = scheduleClaims({ runner_environment: "self-hosted" });
  assert.throws(() => admitOidcRequest(policy, selfHosted, "apps-derived-read"), { code: "runner_not_allowed" });
  assert.equal(admitOidcRequest(policy, selfHosted, "root-read").repository_id, ROOT_ID);
  assert.equal(admitOidcRequest(policy, scheduleClaims(), "apps-derived-read").repository_id, ROOT_ID);
});

// ------------------------------------------------------------------ manifest

test("the manifest's active slots: planned slots skipped, everything malformed refused", () => {
  assert.deepEqual(
    modulesManifestSlots(
      manifest([
        slot("dochazka", "example-org/dochazka"),
        slot("later", "example-org/later", { status: "planned_slot" }),
        { slug: "clients", git: { url: "https://github.com/example-org/clients" } },
      ]),
    ).map(({ slug, repository }) => [slug, repository.full_name]),
    [
      ["dochazka", "example-org/dochazka"],
      ["clients", "example-org/clients"],
    ],
  );
  const invalid = [
    "not json",
    JSON.stringify([]),
    JSON.stringify({ slots: [] }),
    manifest([{ git: { url: "git@github.com:example-org/a.git" } }]),
    manifest([{ slug: "a", git: { url: "https://gitlab.com/example-org/a" } }]),
    manifest([{ slug: "a" }]),
    manifest(Array.from({ length: 257 }, (_, index) => slot(`m${index}`, `example-org/m${index}`))),
  ];
  for (const text of invalid) {
    assert.throws(() => modulesManifestSlots(text), (error) => error.code === "module_manifest_invalid", text.slice(0, 60));
  }
  // A planned slot needs no repository.
  assert.deepEqual(modulesManifestSlots(manifest([{ slug: "later", status: "planned_slot" }])), []);
  // As in Machines, a repeated slug or repository is no error.
  assert.equal(
    modulesManifestSlots(manifest([slot("kb", "example-org/kb"), slot("kb", "other-org/kb"), slot("kb2", "Example-Org/KB")])).length,
    3,
  );
});

test("a Module and a Guest Module with the same slug: the Module is in the token, the Guest listed; a repeated repository once", async () => {
  const policy = parsePolicy(policyFixture());
  const github = modulesGithub({
    manifestText: manifest([
      slot("knowledgebase", "example-org/dochazka"),
      slot("knowledgebase", "other-org/knowledgebase"),
      slot("dochazka-again", "Example-Org/Dochazka"),
    ]),
    repositories: MODULES,
    grants: { "example-org/dochazka": "pull" },
  });
  const minted = await github.client.mintModulesToken(policy, ROOT_ID, policy.oidc.purposes[0].modules);
  assert.deepEqual(tokenIds(github), [ROOT_ID, 5001]);
  assert.deepEqual(minted.repositories, [{ repository_id: 5001, repository: "example-org/dochazka" }]);
  assert.deepEqual(minted.excluded, [{ slug: "knowledgebase", repository: "other-org/knowledgebase", reason: "other_owner" }]);
});

// ------------------------------------------------------------------ mint

test("the token holds the root and exactly the Modules with a read grant; the others are listed, not dropped", async () => {
  const policy = parsePolicy(policyFixture());
  const github = modulesGithub({
    manifestText: manifest([
      slot("dochazka", "example-org/dochazka"),
      slot("clients", "example-org/clients"),
      slot("notes", "example-org/notes"),
      slot("guest", "other-org/shared"),
      slot("later", "example-org/later", { status: "planned_slot" }),
    ]),
    repositories: MODULES,
    grants: { "example-org/dochazka": "pull", "example-org/clients": "triage" },
  });
  const minted = await github.client.mintModulesToken(policy, ROOT_ID, policy.oidc.purposes[0].modules);
  assert.deepEqual(tokenIds(github), [ROOT_ID, 5001, 5002]);
  assert.deepEqual(minted.root, { repository_id: ROOT_ID, repository: ROOT, commit: ROOT_COMMIT });
  assert.deepEqual(minted.repositories, [
    { repository_id: 5001, repository: "example-org/dochazka" },
    { repository_id: 5002, repository: "example-org/clients" },
  ]);
  assert.deepEqual(minted.excluded, [
    { slug: "notes", repository: "example-org/notes", reason: "team_grant_missing" },
    { slug: "guest", repository: "other-org/shared", reason: "other_owner" },
  ]);
  assert.deepEqual(minted.permissions, MODULES_PURPOSE_PERMISSIONS);
  const mint = github.calls.find(({ body }) => body?.repository_ids);
  assert.deepEqual(mint.body.permissions, MODULES_PURPOSE_PERMISSIONS);
  // The guest's repository is never read, and the probe is revoked; the delivered token is not.
  assert.ok(!github.calls.some(({ path }) => path.includes("other-org")));
  assert.deepEqual([...github.revoked], ["ghs_synthetic_modules_token_1"]);
});

test("an Organization whose Modules have no app gets the root alone and every slot listed", async () => {
  const policy = parsePolicy(policyFixture());
  const github = modulesGithub({
    manifestText: manifest([slot("notes", "example-org/notes"), slot("dochazka", "example-org/dochazka")]),
    repositories: MODULES,
    grants: {},
  });
  const minted = await github.client.mintModulesToken(policy, ROOT_ID, policy.oidc.purposes[0].modules);
  assert.deepEqual(tokenIds(github), [ROOT_ID]);
  assert.deepEqual(minted.repositories, []);
  assert.deepEqual(
    minted.excluded.map(({ slug, reason }) => [slug, reason]),
    [
      ["notes", "team_grant_missing"],
      ["dochazka", "team_grant_missing"],
    ],
  );
});

test("a mismatch refuses the whole request and mints nothing", async () => {
  const policy = parsePolicy(policyFixture());
  const cases = [
    ["a write grant (a data repository)", { grants: { "example-org/clients-data": "push" } }, [slot("data", "example-org/clients-data")], "module_grant_not_read"],
    ["a maintain grant", { grants: { "example-org/clients": "maintain" } }, [slot("clients", "example-org/clients")], "module_grant_not_read"],
    ["a renamed repository", { repositories: { ...MODULES, "example-org/clients": { id: 5002, moved: "example-org/clients-new" } }, grants: { "example-org/clients": "pull" } }, [slot("clients", "example-org/clients")], "module_repository_moved"],
    ["a transferred repository", { repositories: { ...MODULES, "example-org/clients": { id: 5002, owner: 7001 } }, grants: { "example-org/clients": "pull" } }, [slot("clients", "example-org/clients")], "module_repository_moved"],
    ["a missing repository", { grants: {} }, [slot("gone", "example-org/gone")], "module_repository_moved"],
    ["a broken manifest", {}, "{", "module_manifest_invalid"],
  ];
  for (const [label, setup, slots, code] of cases) {
    const github = modulesGithub({ repositories: MODULES, ...setup, manifestText: typeof slots === "string" ? slots : manifest(slots) });
    await refusedWith(() => github.client.mintModulesToken(policy, ROOT_ID, policy.oidc.purposes[0].modules), code);
    assert.equal(tokenIds(github), undefined, label);
    assert.deepEqual([...github.revoked], ["ghs_synthetic_modules_token_1"], `${label}: the probe is revoked`);
  }
  const missing = modulesGithub({ repositories: MODULES });
  await refusedWith(() => missing.client.mintModulesToken(policy, ROOT_ID, policy.oidc.purposes[0].modules), "module_manifest_invalid");
  assert.equal(tokenIds(missing), undefined);
});

test("at most 100 repositories, the root included; 101 refuses the whole request", async () => {
  const policy = parsePolicy(policyFixture());
  const make = (count) => {
    const repositories = {};
    const grants = {};
    const slots = [];
    for (let index = 0; index < count; index += 1) {
      const name = `example-org/m${index}`;
      repositories[name] = { id: 6000 + index };
      grants[name] = "pull";
      slots.push(slot(`m${index}`, name));
    }
    return modulesGithub({ manifestText: manifest(slots), repositories, grants });
  };
  const fits = make(MODULES_MAX_REPOSITORIES - 1);
  const minted = await fits.client.mintModulesToken(policy, ROOT_ID, policy.oidc.purposes[0].modules);
  assert.equal(tokenIds(fits).length, MODULES_MAX_REPOSITORIES);
  assert.equal(minted.repositories.length, MODULES_MAX_REPOSITORIES - 1);
  const over = make(MODULES_MAX_REPOSITORIES);
  await refusedWith(() => over.client.mintModulesToken(policy, ROOT_ID, policy.oidc.purposes[0].modules), "module_scope_too_large");
  assert.equal(tokenIds(over), undefined);
});

test("a token GitHub returns outside the requested repositories or permissions is revoked and refused", async () => {
  const policy = parsePolicy(policyFixture());
  const cases = [
    ["an extra repository", (standard) => ({ ...standard, repositories: [...standard.repositories, { id: 9999, owner: { id: 1001 } }] })],
    ["a missing repository", (standard) => ({ ...standard, repositories: standard.repositories.slice(1) })],
    ["another owner", (standard) => ({ ...standard, repositories: standard.repositories.map((r) => ({ ...r, owner: { id: 7001 } })) })],
    ["a write permission", (standard) => ({ ...standard, permissions: { ...standard.permissions, contents: "write" } })],
    ["an added permission", (standard) => ({ ...standard, permissions: { ...standard.permissions, issues: "read" } })],
  ];
  for (const [label, mint] of cases) {
    const github = modulesGithub({
      manifestText: manifest([slot("dochazka", "example-org/dochazka")]),
      repositories: MODULES,
      grants: { "example-org/dochazka": "pull" },
      mint,
    });
    await assert.rejects(() => github.client.mintModulesToken(policy, ROOT_ID, policy.oidc.purposes[0].modules), /outside the requested repositories or permissions/, label);
    assert.ok(github.revoked.has("ghs_synthetic_modules_token_2"), `${label}: the delivered token is revoked`);
  }
});

// ------------------------------------------------------------------ route

function handlerFixture({ mintModulesToken, audit } = {}) {
  const records = [];
  const handle = createBrokerHandler({
    policy: parsePolicy(policyFixture()),
    credentials: new Map([["apps-01", "apps-secret-value-with-at-least-32-bytes"]]),
    secretMatches: async (actual, expected) => actual === expected,
    github: {
      verifyTeamGrant: async () => assert.fail("not part of the OIDC route"),
      verifyWorkspaceTeam: async () => assert.fail("not part of the OIDC route"),
      mintToken: async () => assert.fail("not part of the OIDC route"),
      mintPurposeToken: async () => assert.fail("a modules purpose never mints a one-repository token"),
      mintModulesToken,
    },
    oidc: {
      verify: async () => scheduleClaims(),
      guard: { admit: async () => "admitted" },
      audit: audit ?? ((record) => records.push(record)),
      now: () => Date.parse("2026-12-06T12:00:00Z"),
    },
  });
  const call = () =>
    handle({
      method: "POST",
      path: "/v1/oidc/token",
      contentType: "application/json",
      authorization: "Bearer verified-oidc-token",
      readBody: async () => JSON.stringify({ purpose: "apps-derived-read" }),
    });
  return { call, records };
}

const MINTED = Object.freeze({
  token: `ghs_${"m".repeat(36)}`,
  expires_at: "2030-01-01T00:00:00Z",
  root: { repository_id: ROOT_ID, repository: ROOT, commit: ROOT_COMMIT },
  repositories: [{ repository_id: 5001, repository: "example-org/dochazka" }],
  excluded: [{ slug: "notes", repository: "example-org/notes", reason: "team_grant_missing" }],
  permissions: MODULES_PURPOSE_PERMISSIONS,
});

test("the route answers the token, the root commit, the Modules and the left-out slots; the audit keeps no token", async () => {
  const { call, records } = handlerFixture({ mintModulesToken: async () => MINTED });
  const answer = await call();
  assert.equal(answer.status, 200);
  assert.equal(answer.body.token, MINTED.token);
  assert.equal(answer.body.root_commit, ROOT_COMMIT);
  assert.deepEqual(answer.body.modules, MINTED.repositories);
  assert.deepEqual(answer.body.excluded, MINTED.excluded);
  assert.deepEqual(answer.body.permissions, MODULES_PURPOSE_PERMISSIONS);
  assert.equal(records.length, 1);
  assert.deepEqual(records[0].grant.repository_ids, [ROOT_ID, 5001]);
  assert.equal(records[0].grant.root_commit, ROOT_COMMIT);
  assert.deepEqual(records[0].grant.excluded, MINTED.excluded);
  assert.ok(!JSON.stringify(records).includes(MINTED.token));
});

test("the route's refusals keep their code and status, and a mint outside the admission is 502", async () => {
  for (const code of ["module_grant_not_read", "module_repository_moved", "module_manifest_invalid", "module_scope_too_large"]) {
    const { call, records } = handlerFixture({
      mintModulesToken: async () => {
        throw new OidcRefusal(code);
      },
    });
    const answer = await call();
    assert.equal(answer.status, OIDC_REFUSALS[code]);
    assert.deepEqual(answer.body, { error: code });
    assert.equal(records[0].code, code);
  }
  const wide = handlerFixture({ mintModulesToken: async () => ({ ...MINTED, permissions: { ...MODULES_PURPOSE_PERMISSIONS, contents: "write" } }) });
  assert.equal((await wide.call()).status, 502);
  const otherRoot = handlerFixture({ mintModulesToken: async () => ({ ...MINTED, root: { ...MINTED.root, repository_id: 9 } }) });
  assert.equal((await otherRoot.call()).status, 502);
  const noCommit = handlerFixture({ mintModulesToken: async () => ({ ...MINTED, root: { ...MINTED.root, commit: "main" } }) });
  assert.equal((await noCommit.call()).status, 502);
});

test("a failing audit sink keeps the decision and leaves one line without request data", async (context) => {
  const lines = [];
  context.mock.method(console, "error", (line) => lines.push(line));
  const { call } = handlerFixture({
    mintModulesToken: async () => MINTED,
    audit: () => {
      throw new Error("sink down");
    },
  });
  const answer = await call();
  assert.equal(answer.status, 200);
  assert.deepEqual(lines, ["lazurio.github_app_broker.audit.v1 audit_failed event=oidc_token status=200"]);
});

test("a broker whose policy has a modules purpose needs the modules mint", () => {
  assert.throws(
    () =>
      createBrokerHandler({
        policy: parsePolicy(policyFixture()),
        credentials: new Map(),
        secretMatches: async () => false,
        github: { verifyTeamGrant() {}, verifyWorkspaceTeam() {}, mintToken() {}, mintPurposeToken() {} },
        oidc: { verify() {}, guard: { admit() {} }, audit() {}, now: () => 0 },
      }),
    /purpose mint/,
  );
});
