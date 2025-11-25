#!/usr/bin/env python3
"""
Pre-commit Security Hook
Automatically scans staged files for security issues before commit.
Prevents supply chain attack indicators from entering the codebase.
"""

import sys
import re
import subprocess
import json
from pathlib import Path
from typing import List, Dict, Tuple
import hashlib


class PreCommitSecurityScanner:
    """Security scanner for git pre-commit hook"""
    
    # Patterns that should BLOCK commits
    BLOCKING_PATTERNS = {
        'credential_exposure': [
            (r'ghp_[a-zA-Z0-9]{36}', 'GitHub Personal Access Token'),
            (r'gho_[a-zA-Z0-9]{36}', 'GitHub OAuth Token'),
            (r'github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}', 'GitHub Fine-grained PAT'),
            (r'glpat-[a-zA-Z0-9\-_]{20}', 'GitLab Personal Access Token'),
            (r'AKIA[0-9A-Z]{16}', 'AWS Access Key ID'),
            (r'(?i)aws_secret_access_key\s*=\s*[\'"][a-zA-Z0-9/+=]{40}[\'"]', 'AWS Secret Key'),
            (r'AIza[0-9A-Za-z\-_]{35}', 'Google API Key'),
            (r'ya29\.[0-9A-Za-z\-_]+', 'Google OAuth Token'),
            (r'sk-[a-zA-Z0-9]{48}', 'OpenAI API Key'),
            (r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,32}', 'Slack Token'),
            (r'-----BEGIN (?:RSA |DSA )?PRIVATE KEY-----', 'Private Key'),
            (r'(?i)api[_-]?key[\'"]\s*[:=]\s*[\'"][a-zA-Z0-9_\-]{20,}[\'"]', 'Generic API Key'),
        ],
        'malicious_domains': [
            (r'webhook\.site', 'webhook.site (known data exfil)'),
            (r'requestbin\.net', 'requestbin.net (data exfil)'),
            (r'pipedream\.net', 'pipedream.net (webhook service)'),
            (r'hookb\.in', 'hookb.in (data exfil)'),
            (r'beeceptor\.com', 'beeceptor.com (webhook service)'),
        ],
        'dangerous_code': [
            (r'eval\s*\(', 'eval() - code execution'),
            (r'exec\s*\(', 'exec() - code execution'),
            (r'__import__\s*\([\'"]os[\'"]|\bos\s*\)\s*\.system', 'os.system() - shell execution'),
            (r'subprocess\.(run|call|Popen)\s*\(.+shell\s*=\s*True', 'subprocess with shell=True'),
        ]
    }
    
    # Patterns that should WARN but not block
    WARNING_PATTERNS = {
        'suspicious_code': [
            (r'base64\.b64decode', 'base64 decoding'),
            (r'pickle\.loads', 'pickle deserialization'),
            (r'marshal\.loads', 'marshal deserialization'),
            (r'requests\.(post|put)\s*\([^)]*http', 'HTTP POST/PUT request'),
            (r'urllib\.request\.urlopen', 'URL opening'),
            (r'socket\.socket', 'socket creation'),
            (r'subprocess\.(run|call|Popen)', 'subprocess execution'),
        ]
    }
    
    def __init__(self):
        self.errors: List[Dict] = []
        self.warnings: List[Dict] = []
        self.files_scanned = 0
        
    def get_staged_files(self) -> List[str]:
        """Get list of staged Python and config files"""
        try:
            result = subprocess.run(
                ['git', 'diff', '--cached', '--name-only', '--diff-filter=ACM'],
                capture_output=True,
                text=True,
                check=True
            )
            
            # Filter for Python and config files
            files = []
            for line in result.stdout.strip().split('\n'):
                if line and any(line.endswith(ext) for ext in [
                    '.py', '.json', '.yaml', '.yml', '.env', 
                    '.conf', '.config', '.txt', '.toml'
                ]):
                    files.append(line)
            
            return files
        except subprocess.CalledProcessError:
            return []
    
    def get_file_content(self, filepath: str) -> str:
        """Get content of staged file"""
        try:
            # Get the staged version of the file
            result = subprocess.run(
                ['git', 'show', f':{filepath}'],
                capture_output=True,
                text=True,
                check=True
            )
            return result.stdout
        except subprocess.CalledProcessError:
            # If git show fails, read from filesystem
            try:
                with open(filepath, 'r', encoding='utf-8') as f:
                    return f.read()
            except:
                return ""
    
    def scan_content(self, filepath: str, content: str) -> Tuple[List[Dict], List[Dict]]:
        """Scan file content for security issues"""
        file_errors = []
        file_warnings = []
        
        # Scan blocking patterns
        for category, patterns in self.BLOCKING_PATTERNS.items():
            for pattern, description in patterns:
                matches = list(re.finditer(pattern, content))
                for match in matches:
                    line_num = content[:match.start()].count('\n') + 1
                    
                    # Mask sensitive data in output
                    matched_text = match.group(0)
                    if len(matched_text) > 20:
                        masked = matched_text[:8] + '***' + matched_text[-4:]
                    else:
                        masked = matched_text[:4] + '***'
                    
                    file_errors.append({
                        'file': filepath,
                        'line': line_num,
                        'category': category,
                        'description': description,
                        'matched': masked,
                        'severity': 'CRITICAL'
                    })
        
        # Scan warning patterns (only for .py files)
        if filepath.endswith('.py'):
            for category, patterns in self.WARNING_PATTERNS.items():
                for pattern, description in patterns:
                    matches = list(re.finditer(pattern, content))
                    for match in matches:
                        line_num = content[:match.start()].count('\n') + 1
                        file_warnings.append({
                            'file': filepath,
                            'line': line_num,
                            'category': category,
                            'description': description,
                            'severity': 'WARNING'
                        })
        
        return file_errors, file_warnings
    
    def scan_dependencies(self) -> List[Dict]:
        """Check if requirements.txt has unpinned versions"""
        issues = []
        req_file = Path('requirements.txt')
        
        if req_file.exists():
            try:
                result = subprocess.run(
                    ['git', 'diff', '--cached', '--name-only'],
                    capture_output=True,
                    text=True,
                    check=True
                )
                
                if 'requirements.txt' in result.stdout:
                    content = self.get_file_content('requirements.txt')
                    
                    for line_num, line in enumerate(content.split('\n'), 1):
                        line = line.strip()
                        if line and not line.startswith('#'):
                            # Check if version is pinned with ==
                            if '==' not in line:
                                issues.append({
                                    'file': 'requirements.txt',
                                    'line': line_num,
                                    'category': 'unpinned_dependency',
                                    'description': f'Unpinned dependency: {line}',
                                    'severity': 'WARNING'
                                })
            except:
                pass
        
        return issues
    
    def run_scan(self) -> bool:
        """Run complete pre-commit scan"""
        print("🔒 Running pre-commit security scan...")
        
        # Get staged files
        staged_files = self.get_staged_files()
        
        if not staged_files:
            print("✓ No relevant files to scan")
            return True
        
        print(f"📁 Scanning {len(staged_files)} file(s)...")
        
        # Scan each file
        for filepath in staged_files:
            self.files_scanned += 1
            content = self.get_file_content(filepath)
            
            if not content:
                continue
            
            errors, warnings = self.scan_content(filepath, content)
            self.errors.extend(errors)
            self.warnings.extend(warnings)
        
        # Check dependencies
        dep_issues = self.scan_dependencies()
        self.warnings.extend(dep_issues)
        
        # Display results
        return self.display_results()
    
    def display_results(self) -> bool:
        """Display scan results and return success status"""
        print()
        
        # Display critical errors
        if self.errors:
            print("=" * 70)
            print("🚨 CRITICAL SECURITY ISSUES DETECTED - COMMIT BLOCKED!")
            print("=" * 70)
            
            # Group by category
            by_category = {}
            for error in self.errors:
                cat = error['category']
                if cat not in by_category:
                    by_category[cat] = []
                by_category[cat].append(error)
            
            for category, issues in by_category.items():
                print(f"\n❌ {category.upper().replace('_', ' ')}:")
                for issue in issues:
                    print(f"   {issue['file']}:{issue['line']}")
                    print(f"   → {issue['description']}")
                    if 'matched' in issue:
                        print(f"   → Found: {issue['matched']}")
            
            print("\n" + "=" * 70)
            print("🛠️  REMEDIATION STEPS:")
            print("=" * 70)
            
            if any(e['category'] == 'credential_exposure' for e in self.errors):
                print("\n1. Remove exposed credentials from files")
                print("2. Add credentials to .env file (and add .env to .gitignore)")
                print("3. Rotate/revoke compromised credentials immediately")
                print("4. Use environment variables: os.getenv('API_KEY')")
            
            if any(e['category'] == 'malicious_domains' for e in self.errors):
                print("\n1. Remove references to data exfiltration domains")
                print("2. Review code for malicious intent")
                print("3. If legitimate, whitelist with comment explaining usage")
            
            if any(e['category'] == 'dangerous_code' for e in self.errors):
                print("\n1. Replace eval()/exec() with safer alternatives")
                print("2. Avoid shell=True in subprocess calls")
                print("3. Validate and sanitize all user inputs")
            
            print("\n💡 To bypass this check (not recommended):")
            print("   git commit --no-verify")
            print()
            
            return False
        
        # Display warnings
        if self.warnings:
            print("⚠️  Security Warnings Found:")
            print("=" * 70)
            
            # Show first 10 warnings
            for warning in self.warnings[:10]:
                print(f"   [{warning['severity']}] {warning['file']}:{warning['line']}")
                print(f"   → {warning['description']}")
            
            if len(self.warnings) > 10:
                print(f"\n   ... and {len(self.warnings) - 10} more warnings")
            
            print("\n💡 Review these warnings to ensure code security")
            print("   Commit will proceed in 3 seconds...")
            print()
            
            # Optional: uncomment to pause
            # import time
            # time.sleep(3)
        
        # Success
        if not self.errors and not self.warnings:
            print("✅ No security issues detected!")
        elif not self.errors:
            print("✅ No critical issues - commit proceeding")
        
        print()
        return True


def setup_pre_commit_hook():
    """Install the pre-commit hook"""
    git_dir = Path('.git')
    
    if not git_dir.exists():
        print("❌ Error: Not a git repository")
        return False
    
    hooks_dir = git_dir / 'hooks'
    hooks_dir.mkdir(exist_ok=True)
    
    hook_path = hooks_dir / 'pre-commit'
    
    # The hook script that will be installed
    hook_script = '''#!/usr/bin/env python3
import sys
from pathlib import Path

# Add the repo root to path so we can import the scanner
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

try:
    from pre_commit_security_hook import PreCommitSecurityScanner
    
    scanner = PreCommitSecurityScanner()
    success = scanner.run_scan()
    
    sys.exit(0 if success else 1)
    
except ImportError:
    print("⚠️  Security scanner not found - commit proceeding without scan")
    print("   Run: python pre_commit_security_hook.py --install")
    sys.exit(0)
except Exception as e:
    print(f"⚠️  Security scanner error: {e}")
    print("   Commit proceeding without scan")
    sys.exit(0)
'''
    
    try:
        # Write hook file
        with open(hook_path, 'w') as f:
            f.write(hook_script)
        
        # Make executable
        hook_path.chmod(0o755)
        
        print("✅ Pre-commit hook installed successfully!")
        print(f"   Location: {hook_path}")
        print("\n📋 The hook will now run automatically before each commit")
        print("   To bypass: git commit --no-verify (not recommended)")
        
        return True
        
    except Exception as e:
        print(f"❌ Failed to install hook: {e}")
        return False


def main():
    import argparse
    
    parser = argparse.ArgumentParser(
        description="Pre-commit security scanner for supply chain protection"
    )
    parser.add_argument(
        '--install',
        action='store_true',
        help='Install the pre-commit hook'
    )
    parser.add_argument(
        '--test',
        action='store_true',
        help='Test the scanner on staged files'
    )
    
    args = parser.parse_args()
    
    if args.install:
        setup_pre_commit_hook()
    elif args.test:
        scanner = PreCommitSecurityScanner()
        success = scanner.run_scan()
        sys.exit(0 if success else 1)
    else:
        # Run as pre-commit hook
        scanner = PreCommitSecurityScanner()
        success = scanner.run_scan()
        sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()
