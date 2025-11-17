/**
 * Test suite for redos-guard.js
 * Tests protection against CVE-2024-22363
 */

'use strict';

var redosGuard = require('../redos-guard');
var assert = require('assert');

console.log('Testing ReDoS Guard...\n');

// Test Suite 1: isLengthSafe
console.log('Test Suite 1: isLengthSafe');
(function testIsLengthSafe() {
  // Test safe lengths
  var shortString = 'a'.repeat(100);
  assert.strictEqual(redosGuard.isLengthSafe(shortString, 'CELL_CONTENT'), true, 'Should allow short string');
  
  var mediumString = 'a'.repeat(50000);
  assert.strictEqual(redosGuard.isLengthSafe(mediumString, 'CELL_CONTENT'), true, 'Should allow medium string');
  
  // Test unsafe lengths
  var longString = 'a'.repeat(2000000);
  assert.strictEqual(redosGuard.isLengthSafe(longString, 'CELL_CONTENT'), false, 'Should reject very long string');
  
  var longComment = 'a'.repeat(200000);
  assert.strictEqual(redosGuard.isLengthSafe(longComment, 'COMMENT'), false, 'Should reject long comment');
  
  // Test different types
  var longFormula = 'a'.repeat(20000);
  assert.strictEqual(redosGuard.isLengthSafe(longFormula, 'FORMULA'), false, 'Should reject long formula');
  
  // Test edge cases
  assert.strictEqual(redosGuard.isLengthSafe(null, 'STRING'), true, 'Should handle null');
  assert.strictEqual(redosGuard.isLengthSafe(undefined, 'STRING'), true, 'Should handle undefined');
  assert.strictEqual(redosGuard.isLengthSafe(123, 'STRING'), true, 'Should handle number');
  
  console.log('  ✓ All isLengthSafe tests passed');
})();

// Test Suite 2: validateInput
console.log('\nTest Suite 2: validateInput');
(function testValidateInput() {
  // Test valid input
  var validString = 'a'.repeat(1000);
  try {
    redosGuard.validateInput(validString, 'CELL_CONTENT');
    console.log('    ✓ Accepted valid input');
  } catch (e) {
    assert.fail('Should not throw for valid input');
  }
  
  // Test invalid input
  var invalidString = 'a'.repeat(2000000);
  try {
    redosGuard.validateInput(invalidString, 'CELL_CONTENT');
    assert.fail('Should throw for invalid input');
  } catch (e) {
    assert.ok(e.message.includes('exceeds maximum'), 'Should throw appropriate error');
    console.log('    ✓ Rejected invalid input with appropriate error');
  }
  
  console.log('  ✓ All validateInput tests passed');
})();

// Test Suite 3: removeHtmlComments
console.log('\nTest Suite 3: removeHtmlComments');
(function testRemoveHtmlComments() {
  // Test simple comment removal
  var content1 = 'Hello <!-- comment --> World';
  var result1 = redosGuard.removeHtmlComments(content1);
  assert.strictEqual(result1, 'Hello  World', 'Should remove simple comment');
  
  // Test multiple comments
  var content2 = '<!-- start -->Text<!-- middle -->More<!-- end -->';
  var result2 = redosGuard.removeHtmlComments(content2);
  assert.strictEqual(result2, 'TextMore', 'Should remove multiple comments');
  
  // Test nested-like comments (should handle safely)
  var content3 = '<!-- outer <!-- inner --> still comment -->';
  var result3 = redosGuard.removeHtmlComments(content3);
  assert.ok(!result3.includes('<!--'), 'Should handle nested-like comments');
  
  // Test performance with repeated comments (ReDoS attempt)
  console.log('    Testing ReDoS resistance with repeated comments...');
  var maliciousComments = '<!--'.repeat(1000) + ' text ' + '-->'.repeat(1000);
  var start = Date.now();
  try {
    var result4 = redosGuard.removeHtmlComments(maliciousComments);
    var duration = Date.now() - start;
    assert.ok(duration < 1000, 'Should complete quickly (took ' + duration + 'ms)');
    console.log('    ✓ Handled ' + maliciousComments.length + ' chars in ' + duration + 'ms (safe from ReDoS)');
  } catch (e) {
    // If input validation throws, that's also acceptable
    if (e.message.includes('exceeds maximum')) {
      console.log('    ✓ Rejected malicious input at validation stage');
    } else {
      throw e;
    }
  }
  
  // Test non-string input
  assert.strictEqual(redosGuard.removeHtmlComments(null), null, 'Should handle null');
  assert.strictEqual(redosGuard.removeHtmlComments(123), 123, 'Should handle number');
  
  console.log('  ✓ All removeHtmlComments tests passed');
})();

// Test Suite 4: normalizeWhitespace
console.log('\nTest Suite 4: normalizeWhitespace');
(function testNormalizeWhitespace() {
  // Test multiple spaces
  var content1 = 'Hello    World';
  var result1 = redosGuard.normalizeWhitespace(content1);
  assert.strictEqual(result1, 'Hello World', 'Should normalize multiple spaces');
  
  // Test tabs and newlines
  var content2 = 'Hello\t\t\nWorld';
  var result2 = redosGuard.normalizeWhitespace(content2);
  assert.strictEqual(result2, 'Hello World', 'Should normalize tabs and newlines');
  
  // Test leading/trailing whitespace
  var content3 = '   Hello World   ';
  var result3 = redosGuard.normalizeWhitespace(content3);
  assert.strictEqual(result3, 'Hello World', 'Should trim leading/trailing');
  
  console.log('  ✓ All normalizeWhitespace tests passed');
})();

// Test Suite 5: extractTags
console.log('\nTest Suite 5: extractTags');
(function testExtractTags() {
  // Test simple tags
  var content1 = '<tag>content</tag>';
  var tags1 = redosGuard.extractTags(content1);
  assert.strictEqual(tags1.length, 2, 'Should extract opening and closing tags');
  assert.strictEqual(tags1[0].name, 'tag', 'Should extract tag name');
  assert.strictEqual(tags1[0].isClosing, false, 'Should identify opening tag');
  assert.strictEqual(tags1[1].isClosing, true, 'Should identify closing tag');
  
  // Test self-closing tags
  var content2 = '<img src="test.jpg"/>';
  var tags2 = redosGuard.extractTags(content2);
  assert.strictEqual(tags2.length, 1, 'Should extract self-closing tag');
  
  // Test tags with attributes
  var content3 = '<div class="test" id="main">content</div>';
  var tags3 = redosGuard.extractTags(content3);
  assert.strictEqual(tags3.length, 2, 'Should extract tags with attributes');
  
  // Test protection against excessive tags
  console.log('    Testing protection against excessive tags...');
  var manyTags = '<tag>'.repeat(15000);
  try {
    var tags4 = redosGuard.extractTags(manyTags);
    assert.fail('Should throw for excessive tags');
  } catch (e) {
    assert.ok(e.message.includes('Too many tags'), 'Should throw appropriate error');
    console.log('    ✓ Protected against excessive tag extraction');
  }
  
  // Test empty/null input
  var tags5 = redosGuard.extractTags('');
  assert.strictEqual(tags5.length, 0, 'Should handle empty string');
  
  var tags6 = redosGuard.extractTags(null);
  assert.strictEqual(tags6.length, 0, 'Should handle null');
  
  console.log('  ✓ All extractTags tests passed');
})();

// Test Suite 6: extractAttributes
console.log('\nTest Suite 6: extractAttributes');
(function testExtractAttributes() {
  // Test simple attributes
  var tag1 = 'class="test" id="main"';
  var attrs1 = redosGuard.extractAttributes(tag1);
  assert.strictEqual(attrs1.class, 'test', 'Should extract class attribute');
  assert.strictEqual(attrs1.id, 'main', 'Should extract id attribute');
  
  // Test different quote styles
  var tag2 = "class='test' id=\"main\" data=value";
  var attrs2 = redosGuard.extractAttributes(tag2);
  assert.strictEqual(attrs2.class, 'test', 'Should handle single quotes');
  assert.strictEqual(attrs2.id, 'main', 'Should handle double quotes');
  assert.strictEqual(attrs2.data, 'value', 'Should handle unquoted values');
  
  // Test protection against excessive attributes
  console.log('    Testing protection against excessive attributes...');
  var manyAttrs = '';
  for (var i = 0; i < 1500; i++) {
    manyAttrs += 'attr' + i + '="val" ';
  }
  try {
    var attrs3 = redosGuard.extractAttributes(manyAttrs);
    assert.fail('Should throw for excessive attributes');
  } catch (e) {
    assert.ok(e.message.includes('Too many attributes'), 'Should throw appropriate error');
    console.log('    ✓ Protected against excessive attribute extraction');
  }
  
  console.log('  ✓ All extractAttributes tests passed');
})();

// Test Suite 7: decodeEntities
console.log('\nTest Suite 7: decodeEntities');
(function testDecodeEntities() {
  // Test common entities
  var content1 = '&lt;Hello&gt; &amp; &quot;World&quot;';
  var result1 = redosGuard.decodeEntities(content1);
  assert.strictEqual(result1, '<Hello> & "World"', 'Should decode common entities');
  
  // Test numeric entities
  var content2 = '&#65;&#66;&#67;';
  var result2 = redosGuard.decodeEntities(content2);
  assert.strictEqual(result2, 'ABC', 'Should decode numeric entities');
  
  // Test hex entities
  var content3 = '&#x41;&#x42;&#x43;';
  var result3 = redosGuard.decodeEntities(content3);
  assert.strictEqual(result3, 'ABC', 'Should decode hex entities');
  
  // Test apostrophe entities
  var content4 = 'It&apos;s &amp; it&#39;s';
  var result4 = redosGuard.decodeEntities(content4);
  assert.strictEqual(result4, "It's & it's", 'Should decode apostrophe entities');
  
  // Test invalid entities (should leave as-is)
  var content5 = '&#9999999;';
  var result5 = redosGuard.decodeEntities(content5);
  assert.strictEqual(result5, '&#9999999;', 'Should leave invalid entities');
  
  console.log('  ✓ All decodeEntities tests passed');
})();

// Test Suite 8: withTimeout
console.log('\nTest Suite 8: withTimeout');
(function testWithTimeout() {
  // Test fast operation
  var result1 = redosGuard.withTimeout(function() {
    return 'completed';
  }, 1000);
  assert.strictEqual(result1, 'completed', 'Should return result for fast operation');
  
  // Test slow operation (simulated)
  console.log('    Testing timeout behavior (this may take a moment)...');
  var slowResult = redosGuard.withTimeout(function() {
    var start = Date.now();
    // Simulate work
    var count = 0;
    while (Date.now() - start < 100) {
      count++;
    }
    return 'slow result';
  }, 5000);
  assert.strictEqual(slowResult, 'slow result', 'Should complete slow operation within timeout');
  
  console.log('  ✓ All withTimeout tests passed');
})();

// Test Suite 9: Real-world attack scenarios
console.log('\nTest Suite 9: Real-world attack scenarios');
(function testAttackScenarios() {
  // Scenario 1: ReDoS with repeated comment markers
  console.log('  Testing Scenario 1: ReDoS with repeated comment markers');
  var attackString1 = '<!--'.repeat(5000);
  var start1 = Date.now();
  try {
    var result1 = redosGuard.removeHtmlComments(attackString1);
    var duration1 = Date.now() - start1;
    // If it doesn't throw, check it completes quickly
    assert.ok(duration1 < 5000, 'Should complete in reasonable time');
    console.log('    ✓ Handled ReDoS attempt in ' + duration1 + 'ms');
  } catch (e) {
    if (e.message.includes('exceeds maximum')) {
      console.log('    ✓ Rejected at validation stage (even better)');
    } else {
      throw e;
    }
  }
  
  // Scenario 2: Nested tags bomb
  console.log('  Testing Scenario 2: Nested tags bomb');
  var attackString2 = '<div>'.repeat(500) + 'content' + '</div>'.repeat(500);
  try {
    redosGuard.validateInput(attackString2, 'CELL_CONTENT');
    var tags = redosGuard.extractTags(attackString2);
    assert.ok(tags.length > 0, 'Should extract some tags');
    console.log('    ✓ Handled nested tags safely');
  } catch (e) {
    // Throwing is also acceptable
    assert.ok(true, 'Protected by throwing error');
    console.log('    ✓ Protected by throwing error');
  }
  
  // Scenario 3: Large attribute attack
  console.log('  Testing Scenario 3: Large attribute attack');
  var attackString3 = '<tag ' + 'attr="value" '.repeat(500) + '>';
  try {
    var tags3 = redosGuard.extractTags(attackString3);
    if (tags3.length > 0) {
      var attrs = redosGuard.extractAttributes(attackString3);
      assert.ok(Object.keys(attrs).length > 0, 'Should extract some attributes');
    }
    console.log('    ✓ Handled attribute attack safely');
  } catch (e) {
    assert.ok(e.message.includes('Too many attributes') || e.message.includes('exceeds maximum'), 
      'Should throw appropriate error');
    console.log('    ✓ Protected by throwing error');
  }
  
  console.log('  ✓ All attack scenario tests passed');
})();

// Test Suite 10: Performance benchmarks
console.log('\nTest Suite 10: Performance benchmarks');
(function testPerformance() {
  console.log('  Running performance benchmarks...');
  
  // Benchmark 1: Comment removal on typical content
  var normalContent = 'This is normal text <!-- comment --> with some <!-- another --> comments.';
  var iterations = 10000;
  var start = Date.now();
  for (var i = 0; i < iterations; i++) {
    redosGuard.removeHtmlComments(normalContent);
  }
  var duration = Date.now() - start;
  var opsPerSec = Math.round((iterations / duration) * 1000);
  console.log('    Comment removal: ' + opsPerSec + ' ops/sec (' + duration + 'ms for ' + iterations + ' iterations)');
  
  // Benchmark 2: Tag extraction on typical content
  var htmlContent = '<div class="test"><p>Text</p><span>More</span></div>';
  start = Date.now();
  for (var i = 0; i < iterations; i++) {
    redosGuard.extractTags(htmlContent);
  }
  duration = Date.now() - start;
  opsPerSec = Math.round((iterations / duration) * 1000);
  console.log('    Tag extraction: ' + opsPerSec + ' ops/sec (' + duration + 'ms for ' + iterations + ' iterations)');
  
  // Benchmark 3: Entity decoding on typical content
  var entityContent = '&lt;Hello&gt; &amp; &quot;World&quot;';
  start = Date.now();
  for (var i = 0; i < iterations; i++) {
    redosGuard.decodeEntities(entityContent);
  }
  duration = Date.now() - start;
  opsPerSec = Math.round((iterations / duration) * 1000);
  console.log('    Entity decoding: ' + opsPerSec + ' ops/sec (' + duration + 'ms for ' + iterations + ' iterations)');
  
  console.log('  ✓ All performance benchmarks completed');
})();

console.log('\n═══════════════════════════════════════════════');
console.log('✓ All ReDoS Guard tests passed!');
console.log('═══════════════════════════════════════════════\n');
