/**
 * Example Usage of Security Utilities
 * 
 * This file demonstrates how to use the security utilities to protect
 * against CVE-2023-30533 (Prototype Pollution) and CVE-2024-22363 (ReDoS)
 */

'use strict';

// Load security utilities
var protoGuard = require('./prototype-pollution-guard');
var redosGuard = require('./redos-guard');

console.log('=== SheetJS Security Utilities Example ===\n');

// ============================================================================
// Example 1: Protecting Against Prototype Pollution
// ============================================================================

console.log('Example 1: Prototype Pollution Protection\n');

// Simulate parsing a malicious spreadsheet cell
console.log('1a. Simulating malicious cell data from parsed spreadsheet:');
var maliciousCell = Object.create(null);
maliciousCell.value = '=SUM(A1:A10)';
maliciousCell.format = 'currency';
maliciousCell['__proto__'] = { isAdmin: true }; // Attack attempt!

console.log('   Raw parsed data contains dangerous key: __proto__');

// Create a safe object for storing the data
var safeCell = protoGuard.createSafeObject();
console.log('   Created safe object with null prototype');

// Use safeExtend to copy only safe properties
protoGuard.safeExtend(safeCell, maliciousCell, false);
console.log('   Copied data with dangerous keys filtered');

// Verify the attack was blocked
var testObject = {};
console.log('   Verification: Global prototype NOT polluted:', typeof testObject.isAdmin === 'undefined');
console.log('   Safe data copied:', safeCell.value, safeCell.format);

// ============================================================================
// Example 2: Safe Property Assignment
// ============================================================================

console.log('\n2. Safe Property Assignment:\n');

var userInput = {
  cellRef: 'A1',
  propertyName: '__proto__', // User-controlled, potentially malicious
  propertyValue: { hacked: true }
};

var spreadsheetData = {};

// Unsafe way (DO NOT USE):
// spreadsheetData[userInput.propertyName] = userInput.propertyValue; // VULNERABLE!

// Safe way:
var assigned = protoGuard.safeAssign(
  spreadsheetData, 
  userInput.propertyName, 
  userInput.propertyValue, 
  false // Don't throw, just block silently
);

console.log('   Assignment blocked:', !assigned);
console.log('   Object remains safe:', typeof spreadsheetData.hacked === 'undefined');

// ============================================================================
// Example 3: Validating Parsed Objects
// ============================================================================

console.log('\n3. Validating Parsed Objects:\n');

var parsedSheet = {
  name: 'Sales Data',
  rows: 100,
  columns: ['A', 'B', 'C']
};

// Safe object
console.log('   Safe object validation:', protoGuard.isObjectSafe(parsedSheet));

// Dangerous object (simulated)
var dangerousSheet = Object.create(null);
dangerousSheet.name = 'Malicious Sheet';
dangerousSheet['__proto__'] = { exploit: true };

console.log('   Dangerous object detected:', !protoGuard.isObjectSafe(dangerousSheet));

// ============================================================================
// Example 4: Protecting Against ReDoS
// ============================================================================

console.log('\n\nExample 4: ReDoS Protection\n');

console.log('4a. Input Length Validation:');

var largeContent = 'A'.repeat(50000);
console.log('   Checking 50KB content:', redosGuard.isLengthSafe(largeContent, 'CELL_CONTENT'));

var hugeContent = 'A'.repeat(2000000);
console.log('   Checking 2MB content:', redosGuard.isLengthSafe(hugeContent, 'CELL_CONTENT'));

// ============================================================================
// Example 5: Safe HTML Comment Removal
// ============================================================================

console.log('\n5. Safe HTML Comment Removal:');

var cellWithComments = 'Value: 100 <!-- hidden comment --> USD';
var cleaned = redosGuard.removeHtmlComments(cellWithComments);
console.log('   Original:', cellWithComments);
console.log('   Cleaned: ', cleaned);

// Simulate potential ReDoS attack
console.log('\n   Testing ReDoS resistance with 1000 repeated comment markers:');
var attackString = '<!--'.repeat(1000) + ' data ' + '-->'.repeat(1000);
var startTime = Date.now();
try {
  var result = redosGuard.removeHtmlComments(attackString);
  var duration = Date.now() - startTime;
  console.log('   Handled in ' + duration + 'ms (safe from ReDoS!)');
} catch (e) {
  console.log('   Rejected at validation stage:', e.message);
}

// ============================================================================
// Example 6: Safe Tag Extraction
// ============================================================================

console.log('\n6. Safe XML/HTML Tag Extraction:');

var xmlContent = '<sheet name="Sales"><row id="1"><cell>100</cell></row></sheet>';
var tags = redosGuard.extractTags(xmlContent);
console.log('   Extracted', tags.length, 'tags from XML content');
console.log('   Tag names:', tags.map(function(t) { return t.name; }).join(', '));

// ============================================================================
// Example 7: Timeout Wrapper for Expensive Operations
// ============================================================================

console.log('\n7. Timeout Wrapper:');

// Simulate an expensive parsing operation
function expensiveOperation() {
  var count = 0;
  for (var i = 0; i < 1000000; i++) {
    count += i;
  }
  return count;
}

var result = redosGuard.withTimeout(expensiveOperation, 5000);
console.log('   Operation completed successfully:', result !== null);

// ============================================================================
// Example 8: Complete Workflow
// ============================================================================

console.log('\n\nExample 8: Complete Secure Parsing Workflow\n');

function secureParseSpreadsheet(fileContent) {
  console.log('   Step 1: Validate input length');
  try {
    redosGuard.validateInput(fileContent, 'CELL_CONTENT');
  } catch (e) {
    console.error('   Error: File too large -', e.message);
    return null;
  }
  
  console.log('   Step 2: Clean HTML comments');
  var cleaned = redosGuard.removeHtmlComments(fileContent);
  
  console.log('   Step 3: Extract and parse tags');
  var tags = redosGuard.extractTags(cleaned);
  
  console.log('   Step 4: Create safe data structure');
  var safeData = protoGuard.createSafeObject();
  
  console.log('   Step 5: Populate with validated data');
  // Simulate parsing each tag
  tags.forEach(function(tag) {
    if (!protoGuard.isDangerousKey(tag.name)) {
      safeData[tag.name] = { found: true };
    }
  });
  
  console.log('   Step 6: Validate final object');
  if (!protoGuard.isObjectSafe(safeData)) {
    console.error('   Error: Unsafe object detected!');
    return null;
  }
  
  console.log('   ✓ Parsing completed securely');
  return safeData;
}

// Test the secure workflow
var testContent = '<sheet><row><cell>Data</cell></row></sheet>';
var parsedData = secureParseSpreadsheet(testContent);
console.log('   Result:', parsedData !== null ? 'Success' : 'Failed');

// ============================================================================
// Example 9: Best Practices Summary
// ============================================================================

console.log('\n\n=== Best Practices Summary ===\n');
console.log('✓ Always use createSafeObject() for storing untrusted data');
console.log('✓ Validate input lengths before regex operations');
console.log('✓ Use safeAssign() instead of direct property assignment');
console.log('✓ Wrap expensive operations with withTimeout()');
console.log('✓ Use safeExtend() instead of Object.assign()');
console.log('✓ Validate objects with isObjectSafe() after parsing');
console.log('✓ Use safe regex patterns from SAFE_PATTERNS');
console.log('✓ Monitor and log security events');

console.log('\n=== Example Complete ===\n');
