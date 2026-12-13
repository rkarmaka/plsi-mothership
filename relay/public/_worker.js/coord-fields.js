// Strict request fields (contracts/COORD.md §10.1; 008D.2 final review, 2026-12-13): the one check every COORD
// operation since 008D.2 makes of its input before it reads a value. No route uses it yet.
// exactly(input, names) holds only for a plain object (its prototype the plain object prototype, or none) whose own
// properties are exactly `names`, each an enumerable data property. So a missing field, an unexpected one (an unknown
// name, a symbol key, a hidden property, an own __proto__), an accessor, which is never invoked, an inherited field and
// any other input (null, a primitive, an array, a function, a map, a class instance) fail it. The caller refuses such a
// request whole as bad_request, before any store call, and echoes nothing of it. An operation authenticated by a
// presented secret checks the secret first. The operations built before 008D.2 do not use it yet (COORD §10.1).
export const exactly = (input, names) => input !== null && typeof input === 'object'
  && [Object.prototype, null].includes(Object.getPrototypeOf(input)) && Reflect.ownKeys(input).length === names.length
  && names.every((n) => {
    const d = Object.getOwnPropertyDescriptor(input, n);
    return d?.enumerable === true && 'value' in d;
  });
