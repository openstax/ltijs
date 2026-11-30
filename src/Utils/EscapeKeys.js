// MongoDB-compatible stores (notably AWS DocumentDB) reject field names that contain '.' or start with '$'.
// Claims copied from LTI tokens can carry such keys (vendor extensions, custom parameters), so document keys
// are escaped on write and unescaped on read using look-alike full-width characters.
const DOT = '.'
const DOLLAR = '$'
const ESCAPED_DOT = '\uFF0E' // FULLWIDTH FULL STOP
const ESCAPED_DOLLAR = '\uFF04' // FULLWIDTH DOLLAR SIGN

const isPlainObject = value => {
  if (value === null || typeof value !== 'object') return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

// Rebuilds plain objects and arrays with every key passed through mapKey. Other values (Date, ObjectId,
// Buffer, primitives) are returned as they are.
const mapKeys = (value, mapKey) => {
  if (Array.isArray(value)) return value.map(v => mapKeys(v, mapKey))
  if (!isPlainObject(value)) return value
  const mapped = {}
  for (const [key, v] of Object.entries(value)) {
    // defineProperty keeps a '__proto__' key as an own property instead of invoking the prototype setter
    Object.defineProperty(mapped, mapKey(key), { value: mapKeys(v, mapKey), enumerable: true, writable: true, configurable: true })
  }
  return mapped
}

const escapeKey = key => {
  const escaped = key.split(DOT).join(ESCAPED_DOT)
  return escaped.startsWith(DOLLAR) ? ESCAPED_DOLLAR + escaped.slice(1) : escaped
}

const unescapeKey = key => {
  const unescaped = key.split(ESCAPED_DOT).join(DOT)
  return unescaped.startsWith(ESCAPED_DOLLAR) ? DOLLAR + unescaped.slice(1) : unescaped
}

const escapeKeys = value => mapKeys(value, escapeKey)
const unescapeKeys = value => mapKeys(value, unescapeKey)

module.exports = { escapeKeys, unescapeKeys }
