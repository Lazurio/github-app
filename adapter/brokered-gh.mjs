#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import { spawnSync } from "node:child_process";

import {
  normalizeRepository,
  repositoryIdentityKey,
  requestGitHubAppToken,
  requestWorkspaceProof,
  requireHttpsGitHubOrigin,
} from "./broker-client.mjs";

export const HOSTED_GITHUB_ACTOR = "lazurio-for-github[bot]";
export const REAL_GH = "/usr/local/libexec/lazurio/gh-real";
export const READ_ONLY_GH_CONFIG_DIR = "/usr/local/share/lazurio/gh-config";

const AUTH_STATUS_ARGS = Object.freeze(["auth", "status", "--json", "hosts"]);
const VIEWER_LOGIN_ARGS = Object.freeze(["api", "user", "--jq", ".login"]);
const DENIED_COMMANDS = new Set(["auth", "alias", "config", "extension", "search"]);
const STRIPPED_ENVIRONMENT = Object.freeze([
  "ALL_PROXY",
  "BROWSER",
  "DEBUG",
  "EDITOR",
  "GH_BROWSER",
  "GH_DEBUG",
  "GH_EDITOR",
  "GH_ENTERPRISE_TOKEN",
  "GH_FORCE_TTY",
  "GH_HTTP_UNIX_SOCKET",
  "GH_TOKEN",
  "GITHUB_ENTERPRISE_TOKEN",
  "GITHUB_TOKEN",
  "HTTPS_PROXY",
  "HTTP_PROXY",
  "PAGER",
  "all_proxy",
  "https_proxy",
  "http_proxy",
]);

/** Optional: the immutable id of the one repository this gh may read. */
export const REPOSITORY_ID_VARIABLE = "LAZURIO_GITHUB_REPOSITORY_ID";
const PINNED_VALUE_FLAGS = new Set(["-H", "--header", "-X", "--method", "-q", "--jq"]);

function fail(message) {
  throw new Error(message);
}

/** The pinned repository id of the environment, or undefined when none is set. */
export function pinnedRepositoryId(environment) {
  const value = environment[REPOSITORY_ID_VARIABLE];
  if (value === undefined) return undefined;
  const id = /^[1-9][0-9]{0,15}$/.test(value) ? Number(value) : Number.NaN;
  if (!Number.isSafeInteger(id)) fail("GitHub repository id is invalid");
  return id;
}

/**
 * `repositories/<id>` or a path below it, which GitHub answers by the id alone. Only plain path
 * segments and a query: no dot segment, plain or encoded, that could lead out of the repository, and
 * no brace, which gh would fill in with a name.
 */
function pinnedEndpoint(value, repositoryId) {
  const prefix = `repositories/${repositoryId}`;
  if (value === prefix) return true;
  if (!value.startsWith(`${prefix}/`)) return false;
  const match = /^((?:\/[A-Za-z0-9._~%-]+)+)(?:\?[A-Za-z0-9._~%=&-]*)?$/.exec(value.slice(prefix.length));
  return match !== null &&
    !/%(?:2e|2f|5c)/i.test(match[1]) &&
    !match[1].split("/").some((segment) => segment === "." || segment === "..");
}

/**
 * With a pinned id gh only reads `repositories/<that id>` and paths below it. Every other way to
 * say which repository a command means (--repo, -R, `repos/<name>`, a URL, GraphQL) says it by a
 * name, and after a rename that name may be another repository's. So nothing is rewritten or
 * guessed: any other command is refused before a token is asked for.
 */
export function assertPinnedCommand(args, repositoryId) {
  let endpoints = 0;
  let valid = args[0] === "api";
  for (let index = 1; valid && index < args.length; index += 1) {
    if (PINNED_VALUE_FLAGS.has(args[index])) {
      const value = args[index + 1];
      valid = value !== undefined && (!["-X", "--method"].includes(args[index]) || value === "GET");
      index += 1;
    } else {
      valid = pinnedEndpoint(args[index], repositoryId);
      endpoints += 1;
    }
  }
  if (!valid || endpoints !== 1) {
    fail("with a pinned repository id gh only reads that repository by its id");
  }
}

function exactArgs(actual, expected) {
  return actual.length === expected.length && actual.every((value, index) => value === expected[index]);
}

function hasForbiddenHostOverride(args, environment) {
  if (environment.GH_HOST && environment.GH_HOST !== "github.com") return true;
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    if (argument === "--hostname") {
      if (args[index + 1] !== "github.com") return true;
      index += 1;
      continue;
    }
    if (argument.startsWith("--hostname=")) {
      if (argument.slice("--hostname=".length) !== "github.com") return true;
      continue;
    }
    if (/^https?:\/\//.test(argument) && !/^https:\/\/github\.com(?:\/|$)/.test(argument)) {
      return true;
    }
  }
  return false;
}

export function classifyGhCommand(args, environment = process.env) {
  if (exactArgs(args, AUTH_STATUS_ARGS)) return "auth-status";
  if (exactArgs(args, VIEWER_LOGIN_ARGS)) return "viewer-login";
  if (
    DENIED_COMMANDS.has(args[0]) ||
    args.includes("--show-token") ||
    hasForbiddenHostOverride(args, environment)
  ) {
    return "denied";
  }
  if (
    args.length === 0 ||
    exactArgs(args, ["--version"]) ||
    exactArgs(args, ["version"]) ||
    args[0] === "help" ||
    args.includes("--help") ||
    args.includes("-h")
  ) {
    return "local";
  }
  return "repository";
}

function explicitRepository(args, environment) {
  let result = environment.GH_REPO ? normalizeRepository(environment.GH_REPO) : null;
  for (let index = 0; index < args.length; index += 1) {
    let value;
    if (args[index] === "--repo" || args[index] === "-R") {
      value = args[index + 1];
      if (!value) fail("gh repository selector lacks a value");
      index += 1;
    } else if (args[index].startsWith("--repo=")) {
      value = args[index].slice("--repo=".length);
    } else {
      continue;
    }
    const parsed = normalizeRepository(value);
    if (result && repositoryIdentityKey(result) !== repositoryIdentityKey(parsed)) {
      fail("gh repository selectors disagree");
    }
    result = parsed;
  }
  return result;
}

function readCheckoutOrigin() {
  const result = spawnSync("git", ["remote", "get-url", "origin"], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
  });
  return result.status === 0 ? result.stdout.trim() : null;
}

export function resolveGhRepository({
  args,
  environment = process.env,
  readOrigin = readCheckoutOrigin,
}) {
  const selected = explicitRepository(args, environment);
  const origin = readOrigin();
  const originRepository = origin ? requireHttpsGitHubOrigin(origin) : null;
  if (
    selected &&
    originRepository &&
    repositoryIdentityKey(selected) !== repositoryIdentityKey(originRepository)
  ) {
    fail("gh repository selector does not match the current brokered checkout");
  }
  // Prefer the checkout's canonical spelling when gh/T3 supplied the same GitHub identity in a
  // different case. The original gh arguments remain untouched and official gh still executes.
  const repository = originRepository ?? selected;
  if (!repository) fail("run gh inside a Team repository checkout or pass --repo OWNER/REPO");
  return repository;
}

function sanitizedEnvironment(environment) {
  const result = { ...environment };
  for (const name of STRIPPED_ENVIRONMENT) delete result[name];
  result.GH_CONFIG_DIR = READ_ONLY_GH_CONFIG_DIR;
  result.GH_HOST = "github.com";
  result.GH_NO_EXTENSION_UPDATE_NOTIFIER = "1";
  result.GH_NO_UPDATE_NOTIFIER = "1";
  result.GH_PAGER = "cat";
  result.GH_PROMPT_DISABLED = "1";
  return result;
}

export function uncredentialedGhEnvironment(environment = process.env) {
  const result = sanitizedEnvironment(environment);
  delete result.GH_REPO;
  delete result[REPOSITORY_ID_VARIABLE];
  return result;
}

export function brokeredGhEnvironment(environment, token, repository) {
  const result = sanitizedEnvironment(environment);
  delete result[REPOSITORY_ID_VARIABLE];
  result.GH_TOKEN = token;
  result.GH_REPO = repository;
  return result;
}

export function assertReadOnlyGhConfigDirectory(stat = fs.statSync) {
  const metadata = stat(READ_ONLY_GH_CONFIG_DIR);
  if (!metadata.isDirectory() || (metadata.mode & 0o222) !== 0) {
    fail("GitHub CLI config boundary must be a read-only directory");
  }
}

function defaultRunRealGh(args, environment) {
  const child = spawnSync(REAL_GH, args, { env: environment, stdio: "inherit" });
  if (child.error) throw child.error;
  return child.status ?? 1;
}

function authenticatedStatus() {
  return {
    hosts: {
      "github.com": [
        {
          state: "success",
          active: true,
          host: "github.com",
          login: HOSTED_GITHUB_ACTOR,
          tokenSource: "lazurio-broker-live-proof",
          scopes: "",
          gitProtocol: "https",
        },
      ],
    },
  };
}

/**
 * Live connection proof for the exact T3 discovery envelopes. Inside a repository checkout (or with
 * GH_REPO) it mints and discards a token for that repository; anywhere else, such as the Folder
 * root, it asks the broker for the repository-independent Workspace proof. Throws on any failure.
 */
async function proveConnection({ environment, readOrigin, requestToken, requestWorkspace }) {
  const origin = readOrigin();
  if (origin || environment.GH_REPO) {
    const repository = resolveGhRepository({ args: [], environment, readOrigin: () => origin });
    await requestToken({ repository, environment });
    return;
  }
  await requestWorkspace({ environment });
}

export async function runBrokeredGh({
  args,
  environment = process.env,
  readOrigin = readCheckoutOrigin,
  requestToken = requestGitHubAppToken,
  requestWorkspace = requestWorkspaceProof,
  runRealGh = defaultRunRealGh,
  assertConfigDirectory = assertReadOnlyGhConfigDirectory,
  writeStdout = (value) => process.stdout.write(value),
  writeStderr = (value) => process.stderr.write(value),
}) {
  const classification = classifyGhCommand(args, environment);
  if (classification === "denied") {
    fail("this gh command is disabled in a hosted Team Workspace");
  }
  if (classification === "local") {
    assertConfigDirectory();
    return runRealGh(args, uncredentialedGhEnvironment(environment));
  }
  if (classification === "auth-status" || classification === "viewer-login") {
    try {
      await proveConnection({ environment, readOrigin, requestToken, requestWorkspace });
    } catch {
      if (classification === "auth-status") {
        writeStdout(`${JSON.stringify({ hosts: {} })}\n`);
        writeStderr("Brokered gh authentication proof failed.\n");
        return 1;
      }
      fail("GitHub broker identity proof failed");
    }
    if (classification === "auth-status") {
      writeStdout(`${JSON.stringify(authenticatedStatus())}\n`);
    } else {
      writeStdout(`${HOSTED_GITHUB_ACTOR}\n`);
    }
    return 0;
  }

  assertConfigDirectory();
  const repositoryId = pinnedRepositoryId(environment);
  if (repositoryId !== undefined) assertPinnedCommand(args, repositoryId);
  const repository = resolveGhRepository({ args, environment, readOrigin });
  const credential = await requestToken({
    repository,
    environment,
    ...(repositoryId === undefined ? {} : { repositoryId }),
  });
  // The adapter refuses nothing up front by access tier: official gh runs and GitHub decides.
  // A failed read-tier command adds one conditional notice after official gh's own error: the
  // adapter cannot tell a refused change from a bad argument or an outage, so it never claims which.
  // Asked by id, gh works under the name GitHub returned, never under the one the caller remembered.
  const current = repositoryId === undefined ? repository : credential.repository;
  const exitCode = runRealGh(args, brokeredGhEnvironment(environment, credential.token, current));
  if (exitCode !== 0 && credential.access === "read") writeStderr(readAccessNotice(current));
  return exitCode;
}

/** Context for a failed command under a read-tier token; contains no token or credential. */
export function readAccessNotice(repository) {
  return (
    `Lazurio for GitHub: this Team Environment has read access to ${repository}. ` +
    "If GitHub refused a change above (a push, pull request or other write), that is the reason; " +
    "any other error above is GitHub's own. " +
    "A change can be proposed in an issue (gh issue create) once the Organization has accepted " +
    "the app's Issues permission, or by someone with write access.\n"
  );
}

async function main() {
  const exitCode = await runBrokeredGh({ args: process.argv.slice(2) });
  process.exitCode = exitCode;
}

if (process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href) {
  main().catch((error) => {
    process.stderr.write(`Brokered gh failed closed: ${error.message}\n`);
    process.exitCode = 1;
  });
}
