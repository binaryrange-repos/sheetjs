# Security Utilities

This directory contains security utilities to mitigate known vulnerabilities in the SheetJS xlsx library.

## Overview

The utilities in this directory provide protection against:
- **CVE-2023-30533**: Prototype Pollution vulnerability (GHSA-4r6h-8v6p-xvw6)
- **CVE-2024-22363**: Regular Expression Denial of Service (GHSA-5pgg-2g8v-p4x9)

## Modules

### prototype-pollution-guard.js

Provides utilities to prevent prototype pollution when handling object properties from untrusted sources (e.g., parsed spreadsheet data).

#### Key Functions

- `isDangerousKey(key)` - Checks if a property key is dangerous
- `safeAssign(target, key, value, throwOnDanger)` - Safely assigns properties
- `createSafeObject()` - Creates objects without prototype (recommended for untrusted data)
- `safeExtend(target, source, throwOnDanger)` - Safe version of Object.assign
- `isObjectSafe(obj)` - Validates object doesn't contain dangerous keys
- `safeDeepClone(obj, maxDepth)` - Deep clones while filtering dangerous keys

#### Usage Example

```javascript
var guard = require('./security/prototype-pollution-guard');

// Create a safe object for storing spreadsheet cell data
var cellData = guard.createSafeObject();

// Safely assign properties from parsed data
guard.safeAssign(cellData, userProvidedKey, userProvidedValue, true);

// Validate object before processing
if (!guard.isObjectSafe(parsedObject)) {
  throw new Error('Unsafe object detected');
}

// Safe deep clone
var safeCopy = guard.safeDeepClone(untrustedData);
```

### redos-guard.js

Provides utilities to prevent ReDoS attacks through input validation and safe regex patterns.

#### Key Functions

- `isLengthSafe(input, type)` - Validates input length is within safe bounds
- `validateInput(input, type)` - Throws error if input is unsafe
- `removeHtmlComments(content)` - Safely removes HTML comments
- `normalizeWhitespace(content)` - Safely normalizes whitespace
- `extractTags(content)` - Safely extracts XML/HTML tags
- `extractAttributes(tagContent)` - Safely parses tag attributes
- `decodeEntities(content)` - Safely decodes HTML entities
- `withTimeout(operation, timeoutMs)` - Wraps operations with timeout

#### Usage Example

```javascript
var redosGuard = require('./security/redos-guard');

// Validate input length before processing
try {
  redosGuard.validateInput(cellContent, 'CELL_CONTENT');
} catch (e) {
  console.error('Input too large:', e.message);
  return;
}

// Safely remove comments
var cleaned = redosGuard.removeHtmlComments(content);

// Safely parse tags
var tags = redosGuard.extractTags(xmlContent);

// Use timeout wrapper for potentially slow operations
var result = redosGuard.withTimeout(function() {
  return someRegexHeavyOperation(input);
}, 5000);

if (result === null) {
  console.error('Operation timed out - possible ReDoS attack');
}
```

## Integration Guide

### For Existing Applications

1. **Add input validation before parsing**:
```javascript
var redosGuard = require('./security/redos-guard');

function parseSpreadsheet(file) {
  // Validate file size
  if (!redosGuard.isLengthSafe(file.content, 'CELL_CONTENT')) {
    throw new Error('File too large');
  }
  
  // Proceed with parsing
  return XLSX.read(file.content);
}
```

2. **Use safe objects for cell data**:
```javascript
var guard = require('./security/prototype-pollution-guard');

function processCellData(sheetData) {
  var safeData = guard.createSafeObject();
  
  // Copy data safely
  guard.safeExtend(safeData, sheetData, false);
  
  return safeData;
}
```

3. **Wrap parsing in timeouts**:
```javascript
var redosGuard = require('./security/redos-guard');

function parseWithTimeout(content) {
  return redosGuard.withTimeout(function() {
    return XLSX.read(content);
  }, 10000); // 10 second timeout
}
```

### For New Applications

When building new applications that use SheetJS:

1. Always use `createSafeObject()` for storing spreadsheet data
2. Validate all input sizes before processing
3. Use safe regex patterns from `SAFE_PATTERNS`
4. Wrap file parsing in timeout wrappers
5. Never trust data from spreadsheets without validation

## Testing

### Testing Prototype Pollution Protection

```javascript
var guard = require('./security/prototype-pollution-guard');
var assert = require('assert');

// Test 1: Dangerous keys are detected
assert.strictEqual(guard.isDangerousKey('__proto__'), true);
assert.strictEqual(guard.isDangerousKey('constructor'), true);
assert.strictEqual(guard.isDangerousKey('normalKey'), false);

// Test 2: Safe assignment blocks dangerous keys
var obj = {};
var blocked = guard.safeAssign(obj, '__proto__', { polluted: true }, false);
assert.strictEqual(blocked, false);
assert.strictEqual(typeof obj.polluted, 'undefined');

// Test 3: Safe objects have no prototype
var safeObj = guard.createSafeObject();
assert.strictEqual(Object.getPrototypeOf(safeObj), null);
```

### Testing ReDoS Protection

```javascript
var redosGuard = require('./security/redos-guard');
var assert = require('assert');

// Test 1: Length validation
var longString = 'a'.repeat(2000000);
assert.strictEqual(redosGuard.isLengthSafe(longString, 'CELL_CONTENT'), false);

// Test 2: Comment removal doesn't hang
var maliciousComments = '<!--'.repeat(10000);
var start = Date.now();
var result = redosGuard.removeHtmlComments(maliciousComments);
var duration = Date.now() - start;
assert.ok(duration < 1000, 'Comment removal should complete quickly');

// Test 3: Tag extraction with limits
var manyTags = '<tag>'.repeat(20000);
try {
  redosGuard.extractTags(manyTags);
  assert.fail('Should throw error for too many tags');
} catch (e) {
  assert.ok(e.message.includes('Too many tags'));
}
```

## Performance Considerations

### prototype-pollution-guard.js

- `isDangerousKey()`: O(1) - uses array lookup
- `safeAssign()`: O(1) - single property check and assignment
- `createSafeObject()`: O(1) - creates object with null prototype
- `safeExtend()`: O(n) - where n is number of properties
- `safeDeepClone()`: O(n*d) - where n is nodes and d is depth

### redos-guard.js

- `isLengthSafe()`: O(1) - simple length check
- `validateInput()`: O(1) - simple length check
- `removeHtmlComments()`: O(n) - linear scan with safe regex
- `extractTags()`: O(n) - linear scan with safety limits
- `extractAttributes()`: O(n) - linear scan with safety limits

## Best Practices

1. **Always validate input sizes** before applying regex operations
2. **Use `createSafeObject()`** for objects storing untrusted keys
3. **Set reasonable timeouts** for all parsing operations
4. **Test with malicious inputs** to ensure protection works
5. **Monitor performance** to detect potential DoS attempts
6. **Log security events** for auditing and incident response
7. **Keep utilities updated** as new attack patterns emerge

## Updating the Utilities

To maintain security:

1. Monitor security advisories for new vulnerabilities
2. Update `DANGEROUS_KEYS` list as new attack vectors are discovered
3. Add new safe regex patterns as needed
4. Adjust `MAX_LENGTHS` based on your application's needs
5. Run performance tests after updates
6. Review and test all changes thoroughly

## License

These utilities are provided under the same license as the SheetJS library (Apache 2.0).

## Support

For questions or issues related to these security utilities:
- Open an issue on the repository
- Refer to SECURITY.md for vulnerability reporting
- Check the SheetJS documentation for library-specific questions
