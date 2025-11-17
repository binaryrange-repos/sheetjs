/**
 * Prototype Pollution Guard
 * 
 * Provides utilities to prevent prototype pollution vulnerabilities (CVE-2023-30533)
 * when handling object property assignments from untrusted sources.
 * 
 * @module security/prototype-pollution-guard
 */

'use strict';

/**
 * List of dangerous property keys that can lead to prototype pollution
 * @const {Array<string>}
 */
var DANGEROUS_KEYS = [
  '__proto__',
  'constructor',
  'prototype'
];

/**
 * Checks if a property key is dangerous and could lead to prototype pollution
 * 
 * @param {string} key - The property key to check
 * @returns {boolean} True if the key is dangerous, false otherwise
 */
function isDangerousKey(key) {
  if (typeof key !== 'string') {
    return false;
  }
  return DANGEROUS_KEYS.indexOf(key) !== -1;
}

/**
 * Safely assigns a property to an object, preventing prototype pollution
 * 
 * @param {Object} target - The target object
 * @param {string} key - The property key
 * @param {*} value - The value to assign
 * @returns {boolean} True if assignment was successful, false if blocked
 * @throws {Error} If key is dangerous (when throwOnDanger is true)
 */
function safeAssign(target, key, value, throwOnDanger) {
  if (isDangerousKey(key)) {
    if (throwOnDanger) {
      throw new Error('Attempt to assign dangerous property key: ' + key);
    }
    return false;
  }
  
  // Additional check for any property that tries to modify prototype chain
  if (key in Object.prototype) {
    if (throwOnDanger) {
      throw new Error('Attempt to override Object.prototype property: ' + key);
    }
    return false;
  }
  
  target[key] = value;
  return true;
}

/**
 * Creates a safe object without prototype that can be used for storing untrusted keys
 * This is the recommended approach for objects that will store arbitrary keys from
 * untrusted sources like parsed spreadsheet data.
 * 
 * @returns {Object} An object with null prototype
 */
function createSafeObject() {
  return Object.create(null);
}

/**
 * Safely extends target object with properties from source, filtering dangerous keys
 * Similar to Object.assign but with prototype pollution protection
 * 
 * @param {Object} target - The target object
 * @param {Object} source - The source object
 * @param {boolean} throwOnDanger - Whether to throw on dangerous keys (default: false)
 * @returns {Object} The target object
 */
function safeExtend(target, source, throwOnDanger) {
  if (!source || typeof source !== 'object') {
    return target;
  }
  
  var keys = Object.keys(source);
  for (var i = 0; i < keys.length; i++) {
    var key = keys[i];
    safeAssign(target, key, source[key], throwOnDanger);
  }
  
  return target;
}

/**
 * Validates an object doesn't contain dangerous keys
 * 
 * @param {Object} obj - The object to validate
 * @returns {boolean} True if object is safe, false otherwise
 */
function isObjectSafe(obj) {
  if (!obj || typeof obj !== 'object') {
    return true;
  }
  
  var keys = Object.keys(obj);
  for (var i = 0; i < keys.length; i++) {
    if (isDangerousKey(keys[i])) {
      return false;
    }
  }
  
  return true;
}

/**
 * Deep clones an object while filtering out dangerous keys
 * 
 * @param {*} obj - The object to clone
 * @param {number} maxDepth - Maximum recursion depth (default: 10)
 * @returns {*} The cloned object
 */
function safeDeepClone(obj, maxDepth) {
  maxDepth = maxDepth || 10;
  
  if (obj === null || typeof obj !== 'object') {
    return obj;
  }
  
  if (maxDepth <= 0) {
    throw new Error('Maximum clone depth exceeded');
  }
  
  if (Array.isArray(obj)) {
    return obj.map(function(item) {
      return safeDeepClone(item, maxDepth - 1);
    });
  }
  
  var clone = createSafeObject();
  var keys = Object.keys(obj);
  
  for (var i = 0; i < keys.length; i++) {
    var key = keys[i];
    if (!isDangerousKey(key)) {
      clone[key] = safeDeepClone(obj[key], maxDepth - 1);
    }
  }
  
  return clone;
}

// Export functions
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    isDangerousKey: isDangerousKey,
    safeAssign: safeAssign,
    createSafeObject: createSafeObject,
    safeExtend: safeExtend,
    isObjectSafe: isObjectSafe,
    safeDeepClone: safeDeepClone,
    DANGEROUS_KEYS: DANGEROUS_KEYS
  };
}
