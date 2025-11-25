# 🛡️ Supply Chain Security Guard

A comprehensive Python security toolkit designed to protect your projects from supply chain attacks, credential leaks, and malicious code injection. Built in response to the [CISA Alert on npm Supply Chain Compromise](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem) (Shai-Hulud worm), adapted for Python ecosystems.

## 🎯 Overview

This toolkit provides two powerful tools to secure your Python projects:

1. **Supply Chain Guard**: A comprehensive security scanner that analyzes your entire project
2. **Pre-commit Security Hook**: Automatic scanning that prevents security issues from entering your codebase

## 🚨 What It Protects Against

### Critical Threats (Blocks Commits)
- ✋ **Credential Exposure**: GitHub PATs, AWS keys, API tokens, private keys
- ✋ **Malicious Domains**: webhook.site, requestbin.net, data exfiltration endpoints
- ✋ **Dangerous Code**: eval(), exec(), unsafe subprocess calls

### Warning Signs (Alerts Only)
- ⚠️ **Suspicious Patterns**: Base64 decoding, pickle deserialization
- ⚠️ **Network Operations**: HTTP requests, socket operations
- ⚠️ **Dependency Issues**: Unpinned package versions

## 📦 Installation

### Requirements
- Python 3.7+
- Git (for pre-commit hook)

### Quick Install

```bash
# Clone the repository
git clone https://github.com/yourusername/supply-chain-security-guard.git
cd supply-chain-security-guard

# Make scripts executable
chmod +x supply_chain_guard.py pre_commit_security_hook.py

# Optional: Add to your PATH for system-wide access
echo 'export PATH="$PATH:'$(pwd)'"' >> ~/.bashrc
source ~/.bashrc
```

## 🚀 Usage

### 1. Full Project Scan

Run a comprehensive security audit of your entire project:

```bash
# Scan current directory
python supply_chain_guard.py

# Scan specific project
python supply_chain_guard.py /path/to/your/project
```

**Output:**
```
🔍 Scanning project: /home/user/myproject

📦 Analyzing dependencies...
🔎 Scanning for suspicious code patterns...
🔐 Checking for exposed credentials...
✓ Verifying package integrity...

======================================================================
🛡️  SUPPLY CHAIN SECURITY REPORT
======================================================================

📦 Dependencies: 42 packages found
   ⚠️  5 warnings

🔎 Suspicious Code Patterns: 3 findings
   [HIGH] api/utils.py:145
           Pattern: webhook\.site

🔐 Exposed Credentials: 1 CRITICAL findings!
   [CRITICAL] config.py:12
              Type: GitHub Token

======================================================================
Total Issues: 9 (1 critical)
======================================================================

📋 RECOMMENDATIONS:
1. Review all flagged files and patterns immediately
2. Rotate any exposed credentials
3. Pin all dependencies to exact versions
4. Enable GitHub Secret Scanning and Dependabot
5. Implement pre-commit hooks for security scanning
6. Use environment variables for secrets (never commit them)

📄 Full report saved to: security_report.json
```

### 2. Pre-commit Hook Installation

Automatically scan code before every commit:

```bash
# Navigate to your project
cd /path/to/your/project

# Install the hook
python /path/to/pre_commit_security_hook.py --install
```

**What happens next:**
```bash
git add file.py
git commit -m "Add new feature"

# Hook runs automatically:
🔒 Running pre-commit security scan...
📁 Scanning 1 file(s)...
✅ No security issues detected!

[main abc1234] Add new feature
 1 file changed, 10 insertions(+)
```

### 3. Test Pre-commit Hook

Test the scanner without committing:

```bash
python pre_commit_security_hook.py --test
```

## 📊 Features in Detail

### Supply Chain Guard

#### Dependency Analysis
- Scans `requirements.txt` and `Pipfile`
- Identifies unpinned package versions
- Verifies package integrity against installed versions
- Generates comprehensive dependency reports

#### Code Pattern Detection
- Scans all Python files recursively
- Detects 15+ dangerous code patterns
- Identifies potential backdoors and malicious code
- Provides severity ratings (HIGH/MEDIUM)

#### Credential Scanning
- Detects 12+ types of credentials and secrets
- Scans Python, JSON, YAML, ENV files
- Identifies GitHub tokens, AWS keys, API keys
- Masks sensitive data in reports

#### Package Integrity
- Compares `pip freeze` with `requirements.txt`
- Identifies discrepancies in dependencies
- Helps detect unauthorized package modifications

### Pre-commit Hook

#### Automatic Protection
- Runs on every `git commit`
- Scans only staged files (fast!)
- Blocks commits with critical issues
- Allows commits with warnings (after review)

#### Smart Detection
- Analyzes git-staged content
- Works with file renames and moves
- Graceful fallback on errors
- Detailed remediation guidance

## 🔧 Configuration

### Customizing Detection Patterns

Edit the patterns in `pre_commit_security_hook.py`:

```python
BLOCKING_PATTERNS = {
    'credential_exposure': [
        (r'YOUR_CUSTOM_PATTERN', 'Description'),
        # Add organization-specific patterns
    ],
}
```

### Whitelisting False Positives

Add comments to bypass specific warnings:

```python
# security-ignore: legitimate use case
eval(user_input)  # This will still be flagged but marked
```

### Adjusting Severity Levels

Modify the `WARNING_PATTERNS` to change what blocks commits:

```python
# Move pattern from WARNING to BLOCKING
BLOCKING_PATTERNS['dangerous_code'].append(
    (r'your_pattern', 'Your Description')
)
```

## 🔒 Best Practices

### For Development Teams

1. **Install Pre-commit Hook**: Make it part of your onboarding
2. **Run Full Scans Weekly**: Schedule regular security audits
3. **Pin Dependencies**: Always use exact versions (`package==1.2.3`)
4. **Use Environment Variables**: Never commit secrets
5. **Enable Branch Protection**: Require security checks in CI/CD

### For CI/CD Integration

Add to your GitHub Actions workflow:

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      
      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.10'
      
      - name: Run Security Scan
        run: |
          python supply_chain_guard.py .
          
      - name: Test Pre-commit Hook
        run: |
          python pre_commit_security_hook.py --test
```

### For Open Source Projects

1. Add `security_report.json` to `.gitignore`
2. Document security practices in SECURITY.md
3. Enable GitHub's Dependabot and Secret Scanning
4. Require signed commits for maintainers

## 🚫 Bypassing the Hook

**⚠️ Not Recommended** - Only use in emergencies:

```bash
git commit --no-verify
```

**Better approach**: Fix the issues or whitelist them with justification.

## 📋 Detection Patterns

### Credentials Detected
- GitHub Personal Access Tokens (PAT)
- GitHub OAuth Tokens
- GitLab Personal Access Tokens
- AWS Access Keys & Secret Keys
- Google API Keys & OAuth Tokens
- OpenAI API Keys
- Slack Tokens
- Private SSH/RSA Keys
- Generic API Keys (pattern-based)

### Malicious Domains Detected
- webhook.site
- requestbin.net
- pipedream.net
- hookb.in
- beeceptor.com

### Dangerous Code Patterns
- `eval()` and `exec()` functions
- `os.system()` calls
- `subprocess` with `shell=True`
- Base64 decoding (warning)
- Pickle/marshal deserialization (warning)
- Socket operations (warning)

## 🤝 Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/new-detection`)
3. Add tests for new patterns
4. Submit a pull request

### Adding New Detection Patterns

```python
# In pre_commit_security_hook.py
BLOCKING_PATTERNS = {
    'your_category': [
        (r'pattern_regex', 'Human-readable description'),
    ]
}
```

## 📚 Resources

- [CISA Alert: npm Supply Chain Compromise](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem)
- [OWASP Dependency Check](https://owasp.org/www-project-dependency-check/)
- [GitHub Secret Scanning](https://docs.github.com/en/code-security/secret-scanning)
- [Python Security Best Practices](https://python.readthedocs.io/en/latest/library/security_warnings.html)

## 🐛 Troubleshooting

### "Not a git repository" error
Ensure you're in a git-initialized directory when installing the hook.

### Hook not running
Check that `.git/hooks/pre-commit` exists and is executable:
```bash
chmod +x .git/hooks/pre-commit
```

### False positives
Add patterns to a custom whitelist or adjust severity levels in the configuration.

### Performance issues
The hook only scans staged files. For large projects, consider running full scans in CI/CD only.

## 📝 License

MIT License - See LICENSE file for details

## 🙏 Acknowledgments

- Inspired by CISA's alert on the Shai-Hulud npm supply chain attack
- Built with insights from the Python security community
- Thanks to all contributors and security researchers

## ⚠️ Disclaimer

This tool helps identify common security issues but does not guarantee complete protection. Always follow security best practices and conduct regular security audits. The tool is provided "as is" without warranty of any kind.

---

**Made with ❤️ for secure software development**

For questions or support, please open an issue on GitHub.
