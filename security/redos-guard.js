/**
 * ReDoS (Regular Expression Denial of Service) Guard
 * 
 * Provides utilities to prevent ReDoS vulnerabilities (CVE-2024-22363)
 * by implementing safe regex patterns and input validation.
 * 
 * @module security/redos-guard
 */

'use strict';

/**
 * Maximum allowed length for various content types to prevent ReDoS
 * @const {Object}
 */
var MAX_LENGTHS = {
  CELL_CONTENT: 1000000,    // 1MB for cell content
  COMMENT: 100000,          // 100KB for comments
  FORMULA: 10000,           // 10KB for formulas
  STRING: 1000000           // 1MB for general strings
};

/**
 * Safe regex patterns that avoid catastrophic backtracking
 * These replace vulnerable patterns commonly found in spreadsheet parsing
 * @const {Object}
 */
var SAFE_PATTERNS = {
  // Safe HTML comment pattern - uses negated character class to avoid backtracking
  HTML_COMMENT: /<!--(?:[^-]|-(?!->))*-->/g,
  
  // Safe whitespace pattern - limited quantifier
  WHITESPACE: /[\s]+/g,
  
  // Safe XML tag pattern - non-greedy with boundaries
  XML_TAG: /<([a-zA-Z0-9:_-]+)(?:\s[^>]*?)?(?:\/)?>|<\/([a-zA-Z0-9:_-]+)>/g,
  
  // Safe attribute pattern - specific character classes instead of wildcard
  XML_ATTR: /([a-zA-Z0-9:_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/g,
  
  // Safe entity pattern - bounded length
  HTML_ENTITY: /&(?:#[0-9]{1,6}|#x[0-9a-fA-F]{1,6}|[a-zA-Z][a-zA-Z0-9]{0,31});/g
};

/**
 * Validates that input length is within safe bounds
 * 
 * @param {string} input - The input string to validate
 * @param {string} type - The type of content (CELL_CONTENT, COMMENT, FORMULA, STRING)
 * @returns {boolean} True if length is safe, false otherwise
 */
function isLengthSafe(input, type) {
  if (typeof input !== 'string') {
    return true;
  }
  
  var maxLength = MAX_LENGTHS[type] || MAX_LENGTHS.STRING;
  return input.length <= maxLength;
}

/**
 * Validates input before applying regex operations
 * Throws error if input is unsafe to prevent ReDoS
 * 
 * @param {string} input - The input string to validate
 * @param {string} type - The type of content
 * @throws {Error} If input exceeds safe length
 */
function validateInput(input, type) {
  if (!isLengthSafe(input, type)) {
    var maxLength = MAX_LENGTHS[type] || MAX_LENGTHS.STRING;
    throw new Error('Input length exceeds maximum safe length (' + maxLength + ') for ' + type);
  }
}

/**
 * Safely removes HTML comments from content
 * Uses optimized regex pattern to avoid ReDoS
 * 
 * @param {string} content - The content to process
 * @returns {string} Content with comments removed
 */
function removeHtmlComments(content) {
  if (typeof content !== 'string') {
    return content;
  }
  
  validateInput(content, 'COMMENT');
  return content.replace(SAFE_PATTERNS.HTML_COMMENT, '');
}

/**
 * Safely normalizes whitespace in content
 * 
 * @param {string} content - The content to process
 * @returns {string} Content with normalized whitespace
 */
function normalizeWhitespace(content) {
  if (typeof content !== 'string') {
    return content;
  }
  
  validateInput(content, 'STRING');
  return content.replace(SAFE_PATTERNS.WHITESPACE, ' ').trim();
}

/**
 * Safely extracts XML/HTML tags from content
 * Uses bounded pattern to prevent backtracking
 * 
 * @param {string} content - The content to process
 * @returns {Array<Object>} Array of tag objects {name, attributes, selfClosing}
 */
function extractTags(content) {
  if (typeof content !== 'string') {
    return [];
  }
  
  validateInput(content, 'CELL_CONTENT');
  
  var tags = [];
  var match;
  var regex = SAFE_PATTERNS.XML_TAG;
  regex.lastIndex = 0; // Reset regex state
  
  while ((match = regex.exec(content)) !== null) {
    tags.push({
      name: match[1] || match[2],
      fullMatch: match[0],
      isClosing: !!match[2],
      index: match.index
    });
    
    // Safety check: prevent infinite loops
    if (tags.length > 10000) {
      throw new Error('Too many tags detected - possible malicious input');
    }
  }
  
  return tags;
}

/**
 * Safely extracts attributes from XML/HTML tag
 * 
 * @param {string} tagContent - The tag content to parse
 * @returns {Object} Object with attribute key-value pairs
 */
function extractAttributes(tagContent) {
  if (typeof tagContent !== 'string') {
    return {};
  }
  
  validateInput(tagContent, 'STRING');
  
  var attributes = {};
  var match;
  var regex = SAFE_PATTERNS.XML_ATTR;
  regex.lastIndex = 0; // Reset regex state
  
  while ((match = regex.exec(tagContent)) !== null) {
    var name = match[1];
    var value = match[2] || match[3] || match[4] || '';
    attributes[name] = value;
    
    // Safety check: prevent infinite loops
    if (Object.keys(attributes).length > 1000) {
      throw new Error('Too many attributes detected - possible malicious input');
    }
  }
  
  return attributes;
}

/**
 * Safely decodes HTML entities
 * 
 * @param {string} content - The content with entities
 * @returns {string} Content with decoded entities
 */
function decodeEntities(content) {
  if (typeof content !== 'string') {
    return content;
  }
  
  validateInput(content, 'STRING');
  
  // Use a safe entity map for common entities
  var entityMap = {
    '&lt;': '<',
    '&gt;': '>',
    '&amp;': '&',
    '&quot;': '"',
    '&apos;': "'",
    '&#39;': "'"
  };
  
  // First handle named entities
  var result = content;
  for (var entity in entityMap) {
    if (entityMap.hasOwnProperty(entity)) {
      result = result.split(entity).join(entityMap[entity]);
    }
  }
  
  // Then handle numeric entities with safe regex
  result = result.replace(/&#([0-9]{1,6});/g, function(match, num) {
    var code = parseInt(num, 10);
    if (code >= 0 && code <= 0x10FFFF) {
      return String.fromCharCode(code);
    }
    return match;
  });
  
  result = result.replace(/&#x([0-9a-fA-F]{1,6});/g, function(match, hex) {
    var code = parseInt(hex, 16);
    if (code >= 0 && code <= 0x10FFFF) {
      return String.fromCharCode(code);
    }
    return match;
  });
  
  return result;
}

/**
 * Creates a timeout wrapper for regex operations
 * Returns null if operation takes too long
 * 
 * @param {Function} operation - The regex operation to perform
 * @param {number} timeoutMs - Timeout in milliseconds (default: 5000)
 * @returns {*} Result of operation or null on timeout
 */
function withTimeout(operation, timeoutMs) {
  timeoutMs = timeoutMs || 5000;
  
  var start = Date.now();
  var result;
  
  try {
    result = operation();
    
    // Check if operation took too long
    if (Date.now() - start > timeoutMs) {
      throw new Error('Operation exceeded timeout');
    }
  } catch (e) {
    if (e.message.indexOf('timeout') !== -1) {
      return null;
    }
    throw e;
  }
  
  return result;
}

// Export functions
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    MAX_LENGTHS: MAX_LENGTHS,
    SAFE_PATTERNS: SAFE_PATTERNS,
    isLengthSafe: isLengthSafe,
    validateInput: validateInput,
    removeHtmlComments: removeHtmlComments,
    normalizeWhitespace: normalizeWhitespace,
    extractTags: extractTags,
    extractAttributes: extractAttributes,
    decodeEntities: decodeEntities,
    withTimeout: withTimeout
  };
}
