'use strict';

/**
 * Enforces FleetSec SCA Quality Gate on Trivy filesystem JSON report:
 * - Direct dependencies (declared in app/package.json): BLOCK if CVSSv3 >= 8.0
 * - Indirect/transitive dependencies: BLOCK if CVSSv3 >= 9.0
 */

const fs = require('fs');
const path = require('path');

const reportPath = process.argv[2] || 'trivy-fs-report.json';
const pkgPath = process.argv[3] || path.resolve('app', 'package.json');

if (!fs.existsSync(reportPath)) {
  console.error(`Trivy report not found at: ${reportPath}`);
  process.exit(1);
}

const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
const directDeps = new Set([
  ...Object.keys(pkg.dependencies || {}),
  ...Object.keys(pkg.devDependencies || {})
]);

const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
const violations = [];
let totalVulns = 0;

function extractCvssV3(vuln) {
  let maxScore = 0;
  if (vuln.CVSS && typeof vuln.CVSS === 'object') {
    for (const source of Object.values(vuln.CVSS)) {
      if (source && typeof source.V3Score === 'number' && source.V3Score > maxScore) {
        maxScore = source.V3Score;
      }
    }
  }
  return maxScore;
}

for (const result of report.Results || []) {
  for (const v of result.Vulnerabilities || []) {
    totalVulns += 1;
    const isDirect = directDeps.has(v.PkgName);
    const cvss = extractCvssV3(v);
    const threshold = isDirect ? 8.0 : 9.0;

    if (cvss >= threshold) {
      violations.push({
        id: v.VulnerabilityID,
        pkg: v.PkgName,
        installed: v.InstalledVersion,
        fixed: v.FixedVersion || 'none',
        type: isDirect ? 'DIRECT' : 'INDIRECT',
        cvss,
        threshold
      });
    }
  }
}

console.log(`Trivy SCA Gate evaluated ${totalVulns} vulnerabilities.`);
if (violations.length > 0) {
  console.error('SCA Quality Gate FAILED! Violations found:');
  console.table(violations);
  process.exit(1);
}

console.log('SCA Quality Gate PASSED (0 direct >= 8.0, 0 indirect >= 9.0).');
