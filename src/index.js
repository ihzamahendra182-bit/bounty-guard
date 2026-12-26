#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');

// ------------------------------------------------------------
// Bounty Guard — Security Scanner CLI
// ------------------------------------------------------------
// Scans a repository for exposed secrets, vulnerable dependencies,
// and risky file permissions. Outputs a human-readable or JSON report.
//
// Usage: node src/index.js scan [target] [--json]
// ------------------------------------------------------------

// Patterns that indicate exposed secrets or credentials
const SECRET_PATTERNS = [
  { name: 'AWS Access Key', regex: /AKIA[0-9A-Z]{16}/ },
  { name: 'AWS Secret Key', regex: /[0-9a-zA-Z/+]{40}/ },
  { name: 'GitHub Token', regex: /gh[pousr]_[A-Za-z0-9_]{36,}/ },
  { name: 'Generic API Key', regex: /(api[_-]?key|apikey)[\s:=]+['"]?([A-Za-z0-9_\-]{20,})['"]?/i },
  { name: 'Private Key Block', regex: /-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----/ },
  { name: 'JWT Token', regex: /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/ },
  { name: 'Slack Token', regex: /xox[baprs]-[0-9a-zA-Z\-]+/ },
  { name: 'Stripe Key', regex: /sk_(live|test)_[0-9a-zA-Z]{24,}/ },
  { name: 'SendGrid Key', regex: /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43,}/ },
  { name: 'Twilio Key', regex: /SK[0-9a-fA-F]{32}/ },
];

const SCAN_EXTENSIONS = [
  '.js', '.ts', '.jsx', '.tsx', '.py', '.java', '.go', '.rb', '.php',
  '.cs', '.cpp', '.c', '.h', '.swift', '.kt', '.rs', '.vue', '.svelte',
  '.json', '.yaml', '.yml', '.toml', '.ini', '.env', '.conf', '.cfg',
  '.txt', '.md', '.html', '.css', '.sh', '.bat', '.ps1',
];

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.svn', '.hg', '.venv', 'venv', '.env',
  'dist', 'build', '.next', '.nuxt', 'coverage', '.cache', '.claude',
]);

function shouldSkipDir(dirName) {
  return SKIP_DIRS.has(dirName) || dirName.startsWith('.');
}

function shouldScanFile(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  const base = path.basename(filePath).toLowerCase();

  if (base === '.env' || base === '.env.example' || base.includes('.env.')) return true;
  if (base === 'package-lock.json' || base === 'yarn.lock' || base === 'pnpm-lock.yaml') return true;

  return SCAN_EXTENSIONS.includes(ext);
}

function walkDir(dir, results = []) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (e) {
    return results;
  }

  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!shouldSkipDir(entry.name)) {
        walkDir(fullPath, results);
      }
    } else if (entry.isFile() && shouldScanFile(fullPath)) {
      results.push(fullPath);
    }
  }

  return results;
}

function readFileSafe(filePath) {
  try {
    return fs.readFileSync(filePath, 'utf8');
  } catch (e) {
    return null;
  }
}

function scanSecrets(filePath) {
  const content = readFileSafe(filePath);
  if (!content) return [];

  const findings = [];
  const lines = content.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const { name, regex } of SECRET_PATTERNS) {
      if (regex.test(line)) {
        findings.push({
          file: filePath,
          line: i + 1,
          type: name,
          match: line.trim().slice(0, 120),
          severity: 'HIGH',
        });
      }
    }
  }

  return findings;
}

function scanPermissions(filePath) {
  const findings = [];
  try {
    const stat = fs.statSync(filePath);
    const mode = stat.mode;

    if (mode & 0o002) {
      findings.push({
        file: filePath,
        issue: 'World-writable file',
        severity: 'MEDIUM',
      });
    }

    if (mode & 0o001) {
      const ext = path.extname(filePath).toLowerCase();
      if (['.js', '.ts', '.py', '.sh', '.rb', '.ps1'].includes(ext)) {
        const content = readFileSafe(filePath);
        if (content && !content.trimStart().startsWith('#!')) {
          findings.push({
            file: filePath,
            issue: 'Executable script without shebang',
            severity: 'LOW',
          });
        }
      }
    }
  } catch (e) {
  }

  return findings;
}

function scanDependencies(targetDir) {
  const findings = [];
  const lockFiles = [
    path.join(targetDir, 'package-lock.json'),
    path.join(targetDir, 'package.json'),
  ];

  for (const lockFile of lockFiles) {
    const content = readFileSafe(lockFile);
    if (!content) continue;

    try {
      const pkg = JSON.parse(content);

      if (lockFile.endsWith('package.json')) {
        const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        for (const [name, version] of Object.entries(deps)) {
          const v = String(version);
          if (v.includes('*') || v === 'latest') {
            findings.push({
              file: lockFile,
              issue: `Unpinned dependency: ${name}@${v}`,
              severity: 'MEDIUM',
            });
          }
        }
      }
    } catch (e) {
    }
  }

  return findings;
}

function scanEnvFiles(targetDir) {
  const findings = [];
  const envFiles = ['.env', '.env.local', '.env.development', '.env.production'];

  for (const name of envFiles) {
    const fullPath = path.join(targetDir, name);
    if (fs.existsSync(fullPath)) {
      if (name === '.env') {
        findings.push({
          file: fullPath,
          issue: '.env file present — verify it is not committed to git',
          severity: 'LOW',
        });
      }
    }
  }

  return findings;
}

function computeRiskScore(secrets, deps, perms, envs) {
  let score = 0;
  score += secrets.length * 2.0;
  score += deps.length * 1.0;
  score += perms.filter(p => p.severity === 'MEDIUM').length * 1.0;
  score += perms.filter(p => p.severity === 'LOW').length * 0.5;
  score += envs.length * 0.5;
  return Math.min(10, Math.round(score * 10) / 10);
}

function formatReport(target, secrets, deps, perms, envs, json) {
  const allFindings = [...secrets, ...deps, ...perms, ...envs];
  const high = allFindings.filter(f => f.severity === 'HIGH').length;
  const medium = allFindings.filter(f => f.severity === 'MEDIUM').length;
  const low = allFindings.filter(f => f.severity === 'LOW').length;
  const riskScore = computeRiskScore(secrets, deps, perms, envs);

  if (json) {
    const report = {
      target,
      scannedAt: new Date().toISOString(),
      summary: {
        secrets: secrets.length,
        vulnerableDeps: deps.length,
        permissionIssues: perms.length,
        envWarnings: envs.length,
        high, medium, low,
        riskScore,
      },
      findings: allFindings,
    };
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  console.log('\n=== Bounty Guard Scan Report ===');
  console.log(`Target: ${target}`);
  console.log(`Secrets found: ${secrets.length} (${high} HIGH)`);
  console.log(`Vulnerable deps: ${deps.length} (${medium} MEDIUM)`);
  console.log(`Permission issues: ${perms.length} (${low} LOW)`);
  console.log(`Risk score: ${riskScore} / 10`);
  console.log('');

  if (secrets.length > 0) {
    console.log('--- Exposed Secrets ---');
    for (const s of secrets) {
      console.log(`  [${s.severity}] ${s.type} in ${s.file}:${s.line}`);
      console.log(`      ${s.match}`);
    }
    console.log('');
  }

  if (deps.length > 0) {
    console.log('--- Dependency Issues ---');
    for (const d of deps) {
      console.log(`  [${d.severity}] ${d.issue} in ${d.file}`);
    }
    console.log('');
  }

  if (perms.length > 0) {
    console.log('--- Permission Issues ---');
    for (const p of perms) {
      console.log(`  [${p.severity}] ${p.issue} in ${p.file}`);
    }
    console.log('');
  }

  if (envs.length > 0) {
    console.log('--- Environment Warnings ---');
    for (const e of envs) {
      console.log(`  [${e.severity}] ${e.issue}`);
    }
    console.log('');
  }

  if (allFindings.length === 0) {
    console.log('No issues found. Repository looks clean.');
  }

  const riskLabel =
    riskScore >= 7 ? 'HIGH RISK' :
    riskScore >= 4 ? 'MEDIUM RISK' :
    'LOW RISK';
  console.log(`Overall assessment: ${riskLabel}\n`);
}

function main() {
  const args = process.argv.slice(2);
  const command = args[0];
  const target = args[1] || '.';
  const json = args.includes('--json');

  if (command !== 'scan') {
    console.log('Bounty Guard — Security Scanner CLI');
    console.log('Usage: node src/index.js scan [target] [--json]');
    process.exit(1);
  }

  const absTarget = path.resolve(target);
  if (!fs.existsSync(absTarget)) {
    console.error(`Error: path not found: ${absTarget}`);
    process.exit(1);
  }

  const files = walkDir(absTarget);
  let allSecrets = [];
  let allPerms = [];

  for (const file of files) {
    allSecrets = allSecrets.concat(scanSecrets(file));
    allPerms = allPerms.concat(scanPermissions(file));
  }

  const allDeps = scanDependencies(absTarget);
  const allEnvs = scanEnvFiles(absTarget);

  formatReport(absTarget, allSecrets, allDeps, allPerms, allEnvs, json);

  const highCount = allSecrets.filter(s => s.severity === 'HIGH').length;
  process.exit(highCount > 0 ? 1 : 0);
}

main();

module.exports = { scanSecrets, scanPermissions, scanDependencies, scanEnvFiles, computeRiskScore, formatReport, walkDir, SECRET_PATTERNS };
