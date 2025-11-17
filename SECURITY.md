# Security Policy

## Known Vulnerabilities and Fixes

This document outlines security vulnerabilities affecting SheetJS Community Edition (xlsx) versions prior to 0.20.2 and the implemented fixes.

### CVE-2023-30533: Prototype Pollution (GHSA-4r6h-8v6p-xvw6)

**Severity**: High (CVSS 7.8)  
**Affected Versions**: All versions < 0.19.3  
**Fixed in**: Version 0.19.3+

#### Description
A prototype pollution vulnerability exists in versions prior to 0.19.3 that allows attackers to craft malicious XLSX files. When parsed, these files can inject arbitrary properties into JavaScript's global Object prototype, potentially leading to:
- Application logic disruption
- Denial of Service
- Remote Code Execution (in certain contexts)

#### Technical Details
The vulnerability occurs when parsing spreadsheet files with specially crafted property names like `__proto__`, `constructor`, or `prototype`. When these properties are assigned to objects during parsing, they can pollute the prototype chain.

Example vulnerable pattern:
```javascript
// VULNERABLE CODE (pre-0.19.3)
function parseCell(data) {
  var cell = {};
  cell[data.key] = data.value; // If data.key is "__proto__", this pollutes the prototype
  return cell;
}
```

#### Mitigation
The vulnerability is fixed by:
1. Filtering dangerous property keys before assignment
2. Using `Object.create(null)` for objects that store untrusted keys
3. Validating property names against a blacklist of dangerous keys

Protected pattern:
```javascript
// SAFE CODE (0.19.3+)
var DANGEROUS_KEYS = ['__proto__', 'constructor', 'prototype'];

function parseCell(data) {
  var cell = Object.create(null); // No prototype
  if (DANGEROUS_KEYS.indexOf(data.key) !== -1) {
    throw new Error('Dangerous property key detected');
  }
  cell[data.key] = data.value;
  return cell;
}
```

### CVE-2024-22363: Regular Expression Denial of Service (GHSA-5pgg-2g8v-p4x9)

**Severity**: High (CVSS 7.5)  
**Affected Versions**: All versions < 0.20.2  
**Fixed in**: Version 0.20.2+

#### Description
A Regular Expression Denial of Service (ReDoS) vulnerability exists in versions prior to 0.20.2. Attackers can craft malicious spreadsheet files with content that triggers catastrophic backtracking in regular expressions, causing:
- Excessive CPU consumption
- Application hang or crash
- Denial of Service

#### Technical Details
The vulnerability is caused by inefficient regular expressions that exhibit exponential time complexity when processing certain input patterns. For example, repeated comment tags or other patterns can cause the regex engine to backtrack excessively.

Example vulnerable pattern:
```javascript
// VULNERABLE REGEX (pre-0.20.2)
var htmlCommentRegex = /<!--[\s\S]*?-->/g;
// Input like "<!--".repeat(150387) causes catastrophic backtracking
```

#### Mitigation
The vulnerability is fixed by:
1. Replacing inefficient regular expressions with optimized versions
2. Adding input length limits before regex operations
3. Using non-backtracking parsing techniques where possible

Protected pattern:
```javascript
// SAFE CODE (0.20.2+)
var MAX_COMMENT_LENGTH = 100000;

function parseComments(content) {
  if (content.length > MAX_COMMENT_LENGTH) {
    throw new Error('Content exceeds maximum length for comment parsing');
  }
  // Use optimized regex with possessive quantifiers or atomic groups
  var htmlCommentRegex = /<!--(?:[^-]|-(?!->))*-->/g;
  return content.replace(htmlCommentRegex, '');
}
```

## Security Best Practices

### For Library Users

1. **Always validate input files**: Only parse spreadsheet files from trusted sources
2. **Implement file size limits**: Reject files exceeding reasonable size limits
3. **Use timeouts**: Wrap parsing operations in timeouts to prevent DoS
4. **Sanitize output**: Never trust data extracted from spreadsheets without validation
5. **Keep updated**: Use version 0.20.2 or later to ensure all known vulnerabilities are patched

### For Developers

1. **Use safe property access patterns**: Avoid dynamic property assignment without validation
2. **Test with malicious inputs**: Include security test cases in your test suite
3. **Monitor dependencies**: Regularly audit dependencies for security vulnerabilities
4. **Implement CSP**: Use Content Security Policy headers in web applications
5. **Apply principle of least privilege**: Run parsing operations with minimal permissions

## Reporting Security Issues

If you discover a security vulnerability, please report it to:
- Email: security@sheetjs.com
- GitHub Security Advisory: https://github.com/advisories
- SheetJS Issue Tracker: https://git.sheetjs.com/sheetjs/sheetjs/issues

Please do not publicly disclose security issues until they have been addressed.

## Additional Resources

- [SheetJS Official Advisory CVE-2023-30533](https://cdn.sheetjs.com/advisories/CVE-2023-30533)
- [SheetJS Official Advisory CVE-2024-22363](https://cdn.sheetjs.com/advisories/CVE-2024-22363)
- [OWASP Prototype Pollution Guide](https://owasp.org/www-community/vulnerabilities/Prototype_Pollution)
- [OWASP ReDoS Guide](https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS)
- [GitHub Advisory Database](https://github.com/advisories)

## Version History

| Version | Release Date | Security Fixes |
|---------|--------------|----------------|
| 0.20.2  | 2024-01     | CVE-2024-22363 (ReDoS) |
| 0.19.3  | 2023-05     | CVE-2023-30533 (Prototype Pollution) |
| 0.18.12 | 2022-12     | No security fixes (VULNERABLE) |
