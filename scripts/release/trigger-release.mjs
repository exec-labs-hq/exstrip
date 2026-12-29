#!/usr/bin/env node
// Automated release trigger for ExStrip Python (PyPI) and JS/WASM (npm) SDKs:
//   - Validates gh auth, clean working tree, branch, SemVer manifest parity, and green CI on HEAD.
//   - With --dry-run: dispatches GitHub Actions release workflow(s) with dry_run=true (no tags pushed).
//   - Without --dry-run: creates and pushes python-vX.Y.Z and/or npm-vX.Y.Z tags from main.

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const STRICT_SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

const TARGETS = {
  python: {
    label: 'Python SDK (PyPI)',
    workflow: 'release-please.yml',
    tagPrefix: 'python-v',
    readVersion: () => {
      const raw = readFileSync(path.join(ROOT, 'python/Cargo.toml'), 'utf8');
      const pkg = raw.match(/\[package\][\s\S]*?^version\s*=\s*"([^"]+)"/m);
      if (!pkg) throw new Error('Could not parse [package].version from python/Cargo.toml');
      return pkg[1].trim();
    },
  },
  npm: {
    label: 'JS & WASM SDK (npm)',
    workflow: 'release-npm.yml',
    tagPrefix: 'npm-v',
    readVersion: () => {
      const pkg = JSON.parse(readFileSync(path.join(ROOT, 'js/package.json'), 'utf8'));
      if (!pkg.version) throw new Error('Missing version in js/package.json');
      return String(pkg.version).trim();
    },
  },
};

function run(cmd, args, opts = {}) {
  return execFileSync(cmd, args, {
    cwd: ROOT,
    encoding: 'utf8',
    stdio: opts.inherit ? 'inherit' : ['ignore', 'pipe', 'pipe'],
  });
}

function usage() {
  process.stdout.write(
    'Usage: trigger-release.mjs [--target all|python|npm] [--version X.Y.Z] [--ref branch] [--dry-run] [--allow-dirty] [--skip-ci-check]\n',
  );
}

function parseArgs(argv) {
  const opts = {
    target: 'all',
    version: null,
    ref: null,
    dryRun: false,
    allowDirty: false,
    skipCiCheck: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      usage();
      process.exit(0);
    } else if (arg === '--dry-run') {
      opts.dryRun = true;
    } else if (arg === '--allow-dirty') {
      opts.allowDirty = true;
    } else if (arg === '--skip-ci-check') {
      opts.skipCiCheck = true;
    } else if (arg === '--target') {
      opts.target = argv[++i] ?? '';
    } else if (arg === '--version') {
      opts.version = argv[++i] ?? '';
    } else if (arg === '--ref') {
      opts.ref = argv[++i] ?? '';
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (!['all', 'python', 'npm'].includes(opts.target)) {
    throw new Error(`Invalid --target "${opts.target}". Expected all, python, or npm.`);
  }
  return opts;
}

function assertGhAuth() {
  try {
    run('gh', ['auth', 'status']);
  } catch {
    throw new Error('GitHub CLI is not authenticated. Run `gh auth login` first.');
  }
}

function assertCleanTree() {
  const status = run('git', ['status', '--porcelain']).trim();
  if (status) {
    throw new Error('Working tree has uncommitted changes. Commit or stash them before releasing (or pass --allow-dirty for dry-run).');
  }
}

function assertGreenCi(sha) {
  const raw = run('gh', [
    'run',
    'list',
    '--commit',
    sha,
    '--json',
    'workflowName,status,conclusion,url',
    '--limit',
    '20',
  ]).trim();
  const runs = raw ? JSON.parse(raw) : [];
  const ciRuns = runs.filter(
    (r) => !['Release Please', 'Release Python SDK (PyPI)', 'Release JS & WASM SDK (npm)'].includes(r.workflowName),
  );
  if (ciRuns.length === 0) {
    throw new Error(`No CI workflow runs found for commit ${sha.slice(0, 8)}. Wait for CI to finish or pass --skip-ci-check.`);
  }
  const failing = ciRuns.filter((r) => r.status !== 'completed' || r.conclusion !== 'success');
  if (failing.length > 0) {
    const summary = failing.map((r) => `${r.workflowName}: ${r.status}/${r.conclusion ?? 'pending'}`).join(', ');
    throw new Error(`CI is not green for commit ${sha.slice(0, 8)} (${summary}). Refusing release.`);
  }
}

function assertTagAvailable(tag) {
  const local = run('git', ['tag', '-l', tag]).trim();
  if (local === tag) {
    throw new Error(`Tag "${tag}" already exists locally. Bump version in manifest before releasing.`);
  }
  const remote = run('git', ['ls-remote', '--tags', 'origin', `refs/tags/${tag}`]).trim();
  if (remote) {
    throw new Error(`Tag "${tag}" already exists on origin. Bump version in manifest before releasing.`);
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const selectedKeys = opts.target === 'all' ? ['python', 'npm'] : [opts.target];

  assertGhAuth();
  if (!opts.allowDirty) {
    assertCleanTree();
  }

  const branch = run('git', ['rev-parse', '--abbrev-ref', 'HEAD']).trim();
  const ref = opts.ref || (opts.dryRun ? branch : 'main');
  if (!opts.dryRun && branch !== 'main') {
    throw new Error(`Releases must be triggered from "main" (currently on "${branch}").`);
  }

  const headSha = run('git', ['rev-parse', 'HEAD']).trim();
  if (!opts.dryRun) {
    run('git', ['fetch', 'origin', 'main', '--tags']);
    const remoteSha = run('git', ['rev-parse', 'origin/main']).trim();
    if (headSha !== remoteSha) {
      throw new Error(
        `Local main (${headSha.slice(0, 8)}) differs from origin/main (${remoteSha.slice(0, 8)}). Pull or push before releasing.`,
      );
    }
    if (!opts.skipCiCheck) {
      assertGreenCi(headSha);
    }
  }

  const plan = selectedKeys.map((key) => {
    const cfg = TARGETS[key];
    const manifestVersion = cfg.readVersion();
    const version = opts.version || manifestVersion;
    if (!STRICT_SEMVER_RE.test(version)) {
      throw new Error(`Invalid release version "${version}". Expected strict SemVer X.Y.Z (e.g. 0.1.0).`);
    }
    if (version !== manifestVersion) {
      throw new Error(
        `${cfg.label} version mismatch: requested ${version}, but manifest has ${manifestVersion}. Update manifest first.`,
      );
    }
    const tag = `${cfg.tagPrefix}${version}`;
    if (!opts.dryRun) {
      assertTagAvailable(tag);
    }
    return { key, ...cfg, version, tag };
  });

  process.stdout.write(
    `${opts.dryRun ? 'Dry-run' : 'Release'} plan on ${ref} (${headSha.slice(0, 8)}):\n` +
      plan.map((p) => `  - ${p.label}: v${p.version} (${opts.dryRun ? 'dry-run' : p.tag} -> ${p.workflow})`).join('\n') +
      '\n',
  );

  for (const item of plan) {
    if (opts.dryRun) {
      process.stdout.write(`Dispatching dry-run workflow ${item.workflow} on ref ${ref}...\n`);
      run('gh', ['workflow', 'run', item.workflow, '--ref', ref, '-f', 'dry_run=true'], { inherit: true });
    } else {
      process.stdout.write(`Creating and pushing tag ${item.tag}...\n`);
      run('git', ['tag', '-a', item.tag, '-m', `Release ${item.label} v${item.version}`], { inherit: true });
      run('git', ['push', 'origin', item.tag], { inherit: true });
    }
  }

  process.stdout.write(
    opts.dryRun
      ? 'Dry-run workflow(s) dispatched. Track progress with: gh run list --limit 5\n'
      : 'Release tag(s) pushed. Track publishing with: gh run list --limit 5\n',
  );
}

try {
  main();
} catch (err) {
  process.stderr.write(`Error: ${err.message}\n`);
  process.exit(1);
}
