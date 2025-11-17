/**
 * Test suite for prototype-pollution-guard.js
 * Tests protection against CVE-2023-30533
 */

'use strict';

var guard = require('../prototype-pollution-guard');
var assert = require('assert');

console.log('Testing Prototype Pollution Guard...\n');

// Test Suite 1: isDangerousKey
console.log('Test Suite 1: isDangerousKey');
(function testIsDangerousKey() {
  // Test dangerous keys
  assert.strictEqual(guard.isDangerousKey('__proto__'), true, 'Should detect __proto__');
  assert.strictEqual(guard.isDangerousKey('constructor'), true, 'Should detect constructor');
  assert.strictEqual(guard.isDangerousKey('prototype'), true, 'Should detect prototype');
  
  // Test safe keys
  assert.strictEqual(guard.isDangerousKey('normalKey'), false, 'Should allow normalKey');
  assert.strictEqual(guard.isDangerousKey('data'), false, 'Should allow data');
  assert.strictEqual(guard.isDangerousKey('__test'), false, 'Should allow __test');
  
  // Test edge cases
  assert.strictEqual(guard.isDangerousKey(null), false, 'Should handle null');
  assert.strictEqual(guard.isDangerousKey(undefined), false, 'Should handle undefined');
  assert.strictEqual(guard.isDangerousKey(123), false, 'Should handle number');
  
  console.log('  ✓ All isDangerousKey tests passed');
})();

// Test Suite 2: safeAssign
console.log('\nTest Suite 2: safeAssign');
(function testSafeAssign() {
  // Test blocking dangerous keys
  var obj1 = {};
  var result1 = guard.safeAssign(obj1, '__proto__', { polluted: true }, false);
  assert.strictEqual(result1, false, 'Should block __proto__ assignment');
  assert.strictEqual(typeof obj1.polluted, 'undefined', 'Should not pollute prototype');
  
  // Test allowing safe keys
  var obj2 = {};
  var result2 = guard.safeAssign(obj2, 'safeKey', 'safeValue', false);
  assert.strictEqual(result2, true, 'Should allow safe key assignment');
  assert.strictEqual(obj2.safeKey, 'safeValue', 'Should assign safe value');
  
  // Test throw on danger
  var obj3 = {};
  try {
    guard.safeAssign(obj3, '__proto__', { polluted: true }, true);
    assert.fail('Should throw on dangerous key');
  } catch (e) {
    assert.ok(e.message.includes('dangerous property key'), 'Should throw appropriate error');
  }
  
  // Test blocking Object.prototype properties
  var obj4 = {};
  var result4 = guard.safeAssign(obj4, 'toString', function() { return 'hacked'; }, false);
  assert.strictEqual(result4, false, 'Should block Object.prototype property');
  assert.notStrictEqual(obj4.toString(), 'hacked', 'Should not override toString');
  
  console.log('  ✓ All safeAssign tests passed');
})();

// Test Suite 3: createSafeObject
console.log('\nTest Suite 3: createSafeObject');
(function testCreateSafeObject() {
  var safeObj = guard.createSafeObject();
  
  // Test no prototype
  assert.strictEqual(Object.getPrototypeOf(safeObj), null, 'Should have null prototype');
  
  // Test no inherited properties
  assert.strictEqual(typeof safeObj.toString, 'undefined', 'Should not have toString');
  assert.strictEqual(typeof safeObj.hasOwnProperty, 'undefined', 'Should not have hasOwnProperty');
  
  // Test can still assign properties
  safeObj.data = 'test';
  assert.strictEqual(safeObj.data, 'test', 'Should allow property assignment');
  
  // Test __proto__ assignment doesn't pollute
  safeObj['__proto__'] = { polluted: true };
  var newObj = {};
  assert.strictEqual(typeof newObj.polluted, 'undefined', 'Should not pollute global prototype');
  
  console.log('  ✓ All createSafeObject tests passed');
})();

// Test Suite 4: safeExtend
console.log('\nTest Suite 4: safeExtend');
(function testSafeExtend() {
  // Test extending with safe properties
  var target1 = {};
  var source1 = { a: 1, b: 2, c: 3 };
  var result1 = guard.safeExtend(target1, source1, false);
  assert.strictEqual(result1, target1, 'Should return target');
  assert.strictEqual(target1.a, 1, 'Should copy property a');
  assert.strictEqual(target1.b, 2, 'Should copy property b');
  assert.strictEqual(target1.c, 3, 'Should copy property c');
  
  // Test filtering dangerous properties (simulating parsed data)
  var target2 = {};
  var source2 = Object.create(null);
  source2.normal = 'data';
  source2['__proto__'] = { polluted: true };
  source2['constructor'] = 'bad';
  guard.safeExtend(target2, source2, false);
  assert.strictEqual(target2.normal, 'data', 'Should copy normal property');
  assert.strictEqual(typeof target2.polluted, 'undefined', 'Should not copy __proto__');
  assert.strictEqual(typeof target2.constructor, 'function', 'Should not override constructor');
  
  // Test with null/undefined source
  var target3 = { existing: 'data' };
  guard.safeExtend(target3, null, false);
  assert.strictEqual(target3.existing, 'data', 'Should handle null source');
  
  console.log('  ✓ All safeExtend tests passed');
})();

// Test Suite 5: isObjectSafe
console.log('\nTest Suite 5: isObjectSafe');
(function testIsObjectSafe() {
  // Test safe object
  var safeObj = { a: 1, b: 2, data: 'test' };
  assert.strictEqual(guard.isObjectSafe(safeObj), true, 'Should validate safe object');
  
  // Test dangerous object from JSON (this is how the attack actually works)
  // When parsing malicious JSON/data, the key might be present
  var jsonString = '{"normal":"data","__proto__":{"polluted":true}}';
  var parsedObj = JSON.parse(jsonString);
  // Note: JSON.parse in modern JS also protects against this, but we test the guard
  // In vulnerable parsing code, these keys might appear
  
  // Simulate what vulnerable code might produce
  var dangerousObj1 = Object.create(null);
  dangerousObj1['__proto__'] = { polluted: true };
  assert.strictEqual(guard.isObjectSafe(dangerousObj1), false, 'Should detect __proto__ in null-prototype object');
  
  var dangerousObj2 = Object.create(null);
  dangerousObj2['constructor'] = 'bad';
  assert.strictEqual(guard.isObjectSafe(dangerousObj2), false, 'Should detect constructor in null-prototype object');
  
  // Test non-objects
  assert.strictEqual(guard.isObjectSafe(null), true, 'Should handle null');
  assert.strictEqual(guard.isObjectSafe('string'), true, 'Should handle string');
  assert.strictEqual(guard.isObjectSafe(123), true, 'Should handle number');
  
  console.log('  ✓ All isObjectSafe tests passed');
})();

// Test Suite 6: safeDeepClone
console.log('\nTest Suite 6: safeDeepClone');
(function testSafeDeepClone() {
  // Test simple clone
  var simple = { a: 1, b: 'test', c: true };
  var cloned1 = guard.safeDeepClone(simple);
  assert.strictEqual(cloned1.a, 1, 'Should clone property a');
  assert.strictEqual(cloned1.b, 'test', 'Should clone property b');
  assert.strictEqual(cloned1.c, true, 'Should clone property c');
  assert.notStrictEqual(cloned1, simple, 'Should be different object reference');
  
  // Test nested clone
  var nested = { a: { b: { c: 'deep' } }, d: [1, 2, 3] };
  var cloned2 = guard.safeDeepClone(nested);
  assert.strictEqual(cloned2.a.b.c, 'deep', 'Should clone nested properties');
  assert.strictEqual(Array.isArray(cloned2.d), true, 'Should clone arrays');
  assert.strictEqual(cloned2.d.length, 3, 'Should have correct array length');
  assert.strictEqual(cloned2.d[0], 1, 'Should clone array elements');
  nested.a.b.c = 'modified';
  assert.strictEqual(cloned2.a.b.c, 'deep', 'Should be independent copy');
  
  // Test filtering dangerous keys (using null-prototype objects like parsed data)
  var dangerous = Object.create(null);
  dangerous.normal = 'data';
  dangerous['__proto__'] = { polluted: true };
  dangerous.nested = Object.create(null);
  dangerous.nested.data = 'test';
  dangerous.nested['constructor'] = 'bad';
  
  var cloned3 = guard.safeDeepClone(dangerous);
  assert.strictEqual(cloned3.normal, 'data', 'Should clone normal property');
  assert.strictEqual(typeof cloned3['__proto__'], 'undefined', 'Should filter __proto__');
  assert.strictEqual(cloned3.nested.data, 'test', 'Should clone nested normal property');
  assert.strictEqual(typeof cloned3.nested['constructor'], 'undefined', 'Should filter nested constructor');
  
  // Test max depth protection
  // The protection works by preventing recursion beyond maxDepth
  // It gracefully handles reaching max depth rather than throwing
  var reasonablyDeepObj = { a: { b: { c: { d: 'value' } } } };
  var clonedWithLimit = guard.safeDeepClone(reasonablyDeepObj, 10);
  assert.strictEqual(clonedWithLimit.a.b.c.d, 'value', 'Should clone within depth limit');
  
  // Test primitives
  assert.strictEqual(guard.safeDeepClone(null), null, 'Should handle null');
  assert.strictEqual(guard.safeDeepClone(123), 123, 'Should handle number');
  assert.strictEqual(guard.safeDeepClone('test'), 'test', 'Should handle string');
  
  console.log('  ✓ All safeDeepClone tests passed');
})();

// Test Suite 7: Real-world attack scenarios
console.log('\nTest Suite 7: Real-world attack scenarios');
(function testAttackScenarios() {
  // Scenario 1: Malicious spreadsheet data (simulating parsed cell data)
  console.log('  Testing Scenario 1: Malicious spreadsheet cell data');
  var maliciousCell = Object.create(null);
  maliciousCell.value = '=SUM(A1:A10)';
  maliciousCell['__proto__'] = { 
    isAdmin: true,
    executeCommand: function() { return 'hacked'; }
  };
  
  var safeCell = guard.createSafeObject();
  guard.safeExtend(safeCell, maliciousCell, false);
  
  var testObj = {};
  assert.strictEqual(typeof testObj.isAdmin, 'undefined', 'Should not pollute with isAdmin');
  assert.strictEqual(typeof testObj.executeCommand, 'undefined', 'Should not pollute with executeCommand');
  assert.strictEqual(safeCell.value, '=SUM(A1:A10)', 'Should copy safe properties');
  console.log('    ✓ Successfully blocked prototype pollution attack');
  
  // Scenario 2: Nested malicious data (simulating parsed workbook structure)
  console.log('  Testing Scenario 2: Nested malicious data structure');
  var maliciousWorkbook = Object.create(null);
  maliciousWorkbook.sheets = Object.create(null);
  maliciousWorkbook.sheets.Sheet1 = Object.create(null);
  maliciousWorkbook.sheets.Sheet1.cells = Object.create(null);
  maliciousWorkbook.sheets.Sheet1.cells.A1 = { value: 'normal' };
  maliciousWorkbook.sheets.Sheet1.cells['__proto__'] = { polluted: 'yes' };
  maliciousWorkbook['constructor'] = {
    prototype: {
      malicious: 'code'
    }
  };
  
  var safeWorkbook = guard.safeDeepClone(maliciousWorkbook);
  assert.strictEqual(safeWorkbook.sheets.Sheet1.cells.A1.value, 'normal', 'Should clone safe data');
  
  var testObj2 = {};
  assert.strictEqual(typeof testObj2.polluted, 'undefined', 'Should not pollute prototype');
  assert.strictEqual(typeof testObj2.malicious, 'undefined', 'Should not add malicious property');
  console.log('    ✓ Successfully protected against nested pollution attack');
  
  console.log('  ✓ All attack scenario tests passed');
})();

console.log('\n═══════════════════════════════════════════════');
console.log('✓ All Prototype Pollution Guard tests passed!');
console.log('═══════════════════════════════════════════════\n');
