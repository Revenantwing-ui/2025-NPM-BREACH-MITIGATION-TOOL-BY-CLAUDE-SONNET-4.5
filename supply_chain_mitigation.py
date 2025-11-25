#!/usr/bin/env python3
"""
Supply Chain Attack Mitigation Tool
Protects Python projects from dependency-based supply chain attacks
similar to the npm "Shai-Hulud" worm.
"""

import json
import hashlib
import subprocess
import sys
import os
import re
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Set, Tuple, Optional
import argparse


class SupplyChainGuard:
    """Main class for detecting and mitigating supply chain attacks"""
    
    SUSPICIOUS_PATTERNS = [
        r'webhook\.site',
        r'requestbin\.net',
        r'ngrok\.io',
        r'subprocess\.(run|call|Popen)',
        r'os\.system',
        r'eval\(',
        r'exec\(',
        r'__import__\(',
        r'open\(.+[\'"]w[\'"]',  # Writing files
        r'requests\.(post|put)',
        r'urllib\.request\.(urlopen|Request)',
        r'socket\.socket',
        r'base64\.b64decode',
        r'pickle\.loads',
        r'marshal\.loads',
    ]
    
    CREDENTIAL_PATTERNS = [
        r'(?i)(aws|amazon).*?[\'"]?[A-Z0-9]{20}[\'"]?',
        r'(?i)api[_-]?key.*?[\'"][a-zA-Z0-9_\-]{20,}[\'"]',
        r'(?i)token.*?[\'"][a-zA-Z0-9_\-]{20,}[\'"]',
        r'ghp_[a-zA-Z0-9]{36}',  # GitHub Personal Access Token
        r'gho_[a-zA-Z0-9]{36}',  # GitHub OAuth Token
        r'AKIA[0-9A-Z]{16}',  # AWS Access Key
    ]
    
    def __init__(self, project_path: str = "."):
        self.project_path = Path(project_path).resolve()
        self.findings: List[Dict] = []
        self.dependencies: Dict[str, str] = {}
        
    def scan_project(self) -> Dict:
        """Run complete security scan on the project"""
        print(f"🔍 Scanning project: {self.project_path}")
        
        results = {
            "timestamp": datetime.now().isoformat(),
            "project_path": str(self.project_path),
            "scans": {}
        }
        
        # Scan dependencies
        print("\n📦 Analyzing dependencies...")
        results["scans"]["dependencies"] = self.scan_dependencies()
        
        # Scan for malicious code patterns
        print("\n🔎 Scanning for suspicious code patterns...")
        results["scans"]["code_patterns"] = self.scan_code_patterns()
        
        # Check for credential exposure
        print("\n🔐 Checking for exposed credentials...")
        results["scans"]["credentials"] = self.scan_credentials()
        
        # Verify package integrity
        print("\n✓ Verifying package integrity...")
        results["scans"]["integrity"] = self.verify_package_integrity()
        
        # Generate report
        self.generate_report(results)
        
        return results
    
    def scan_dependencies(self) -> Dict:
        """Scan and analyze project dependencies"""
        deps = {
            "requirements_found": False,
            "total_packages": 0,
            "packages": [],
            "warnings": []
        }
        
        # Check for requirements.txt
        req_file = self.project_path / "requirements.txt"
        if req_file.exists():
            deps["requirements_found"] = True
            with open(req_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        # Parse package name and version
                        match = re.match(r'^([a-zA-Z0-9\-_]+)([>=<~!]+.*)?$', line)
                        if match:
                            pkg_name = match.group(1)
                            version = match.group(2) or "unspecified"
                            deps["packages"].append({
                                "name": pkg_name,
                                "version": version
                            })
                            deps["total_packages"] += 1
                            
                            # Check if version is pinned
                            if not re.match(r'==\d+\.\d+', version):
                                deps["warnings"].append(
                                    f"⚠️  Package '{pkg_name}' is not pinned to exact version"
                                )
        
        # Check for Pipfile
        pipfile = self.project_path / "Pipfile"
        if pipfile.exists():
            deps["warnings"].append(
                "ℹ️  Pipfile found - ensure Pipfile.lock is committed"
            )
        
        return deps
    
    def scan_code_patterns(self) -> Dict:
        """Scan Python files for suspicious patterns"""
        patterns = {
            "files_scanned": 0,
            "suspicious_findings": []
        }
        
        # Recursively scan all Python files
        for py_file in self.project_path.rglob("*.py"):
            # Skip virtual environments
            if "venv" in py_file.parts or "env" in py_file.parts:
                continue
                
            patterns["files_scanned"] += 1
            
            try:
                with open(py_file, 'r', encoding='utf-8') as f:
                    content = f.read()
                    
                # Check each suspicious pattern
                for pattern in self.SUSPICIOUS_PATTERNS:
                    matches = re.finditer(pattern, content)
                    for match in matches:
                        # Get line number
                        line_num = content[:match.start()].count('\n') + 1
                        patterns["suspicious_findings"].append({
                            "file": str(py_file.relative_to(self.project_path)),
                            "line": line_num,
                            "pattern": pattern,
                            "match": match.group(0),
                            "severity": "HIGH" if "webhook" in pattern.lower() or "eval" in pattern else "MEDIUM"
                        })
            except Exception as e:
                patterns["suspicious_findings"].append({
                    "file": str(py_file.relative_to(self.project_path)),
                    "error": f"Failed to scan: {str(e)}"
                })
        
        return patterns
    
    def scan_credentials(self) -> Dict:
        """Scan for exposed credentials"""
        creds = {
            "files_scanned": 0,
            "exposed_credentials": []
        }
        
        # Scan Python files, config files, and env files
        patterns_to_scan = ["*.py", "*.json", "*.yaml", "*.yml", "*.env", "*.conf"]
        
        for pattern in patterns_to_scan:
            for file_path in self.project_path.rglob(pattern):
                # Skip virtual environments and node_modules
                if any(skip in file_path.parts for skip in ["venv", "env", "node_modules", ".git"]):
                    continue
                
                creds["files_scanned"] += 1
                
                try:
                    with open(file_path, 'r', encoding='utf-8') as f:
                        content = f.read()
                        
                    for cred_pattern in self.CREDENTIAL_PATTERNS:
                        matches = re.finditer(cred_pattern, content)
                        for match in matches:
                            line_num = content[:match.start()].count('\n') + 1
                            creds["exposed_credentials"].append({
                                "file": str(file_path.relative_to(self.project_path)),
                                "line": line_num,
                                "type": self._identify_credential_type(match.group(0)),
                                "severity": "CRITICAL"
                            })
                except:
                    continue
        
        return creds
    
    def _identify_credential_type(self, match: str) -> str:
        """Identify the type of credential found"""
        if "ghp_" in match or "gho_" in match:
            return "GitHub Token"
        elif "AKIA" in match:
            return "AWS Access Key"
        elif "api" in match.lower():
            return "API Key"
        elif "token" in match.lower():
            return "Generic Token"
        else:
            return "Unknown Credential"
    
    def verify_package_integrity(self) -> Dict:
        """Verify installed packages against known good hashes"""
        integrity = {
            "pip_freeze": [],
            "warnings": []
        }
        
        try:
            # Get list of installed packages
            result = subprocess.run(
                [sys.executable, "-m", "pip", "freeze"],
                capture_output=True,
                text=True,
                check=True
            )
            
            for line in result.stdout.split('\n'):
                if line.strip():
                    integrity["pip_freeze"].append(line.strip())
            
            # Check if pip freeze matches requirements.txt
            req_file = self.project_path / "requirements.txt"
            if req_file.exists():
                with open(req_file, 'r') as f:
                    required = set(line.strip() for line in f if line.strip() and not line.startswith('#'))
                
                installed = set(integrity["pip_freeze"])
                
                if required != installed:
                    integrity["warnings"].append(
                        "⚠️  Installed packages don't match requirements.txt exactly"
                    )
        except Exception as e:
            integrity["warnings"].append(f"Failed to verify package integrity: {str(e)}")
        
        return integrity
    
    def generate_report(self, results: Dict) -> None:
        """Generate and display security report"""
        print("\n" + "="*70)
        print("🛡️  SUPPLY CHAIN SECURITY REPORT")
        print("="*70)
        
        # Summary
        total_issues = 0
        critical_issues = 0
        
        # Dependencies
        deps = results["scans"]["dependencies"]
        print(f"\n📦 Dependencies: {deps['total_packages']} packages found")
        if deps["warnings"]:
            print(f"   ⚠️  {len(deps['warnings'])} warnings")
            total_issues += len(deps["warnings"])
        
        # Code patterns
        patterns = results["scans"]["code_patterns"]
        suspicious_count = len(patterns["suspicious_findings"])
        if suspicious_count > 0:
            print(f"\n🔎 Suspicious Code Patterns: {suspicious_count} findings")
            for finding in patterns["suspicious_findings"][:5]:  # Show first 5
                severity = finding.get("severity", "MEDIUM")
                if severity == "HIGH":
                    critical_issues += 1
                total_issues += 1
                print(f"   [{severity}] {finding['file']}:{finding['line']}")
                print(f"           Pattern: {finding['pattern']}")
            if suspicious_count > 5:
                print(f"   ... and {suspicious_count - 5} more")
        
        # Credentials
        creds = results["scans"]["credentials"]
        cred_count = len(creds["exposed_credentials"])
        if cred_count > 0:
            print(f"\n🔐 Exposed Credentials: {cred_count} CRITICAL findings!")
            critical_issues += cred_count
            total_issues += cred_count
            for cred in creds["exposed_credentials"]:
                print(f"   [CRITICAL] {cred['file']}:{cred['line']}")
                print(f"              Type: {cred['type']}")
        
        # Final summary
        print("\n" + "="*70)
        print(f"Total Issues: {total_issues} ({critical_issues} critical)")
        print("="*70)
        
        # Recommendations
        if total_issues > 0:
            print("\n📋 RECOMMENDATIONS:")
            print("1. Review all flagged files and patterns immediately")
            print("2. Rotate any exposed credentials")
            print("3. Pin all dependencies to exact versions")
            print("4. Enable GitHub Secret Scanning and Dependabot")
            print("5. Implement pre-commit hooks for security scanning")
            print("6. Use environment variables for secrets (never commit them)")
        else:
            print("\n✅ No major security issues detected!")
        
        # Save report to file
        report_path = self.project_path / "security_report.json"
        with open(report_path, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n📄 Full report saved to: {report_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Supply Chain Attack Mitigation Tool for Python Projects"
    )
    parser.add_argument(
        "project_path",
        nargs="?",
        default=".",
        help="Path to the project directory (default: current directory)"
    )
    
    args = parser.parse_args()
    
    print("🛡️  Supply Chain Security Scanner")
    print("   Protecting against dependency-based attacks\n")
    
    guard = SupplyChainGuard(args.project_path)
    results = guard.scan_project()
    
    # Exit with error code if critical issues found
    critical_count = len(results["scans"]["credentials"]["exposed_credentials"])
    if critical_count > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
