// Import base asserts
import {
	assertEquals,
	assertRejects,
	assertStrictEquals,
	assertThrows
} from "@std/assert";

// Inject mocha equivalents in global
import { afterEach, beforeAll, beforeEach, describe, it } from "test_suite";
globalThis.afterEach = afterEach;
globalThis.before = beforeAll;
globalThis.beforeEach = beforeEach;
globalThis.describe = describe;

// Do nothing when b (fn) is undefined
// Pass empty function as "done()" for now, tests are run in node anyways
globalThis.it = Object.assign(
	(a, b, c, d) => {
		if (typeof b !== "undefined") {
			it(
				a,
				async () => {
					await b(() => {});
				},
				c,
				d
			);
		}
	},
	{
		skip: () => {},
	}
);

// Like chai, refuse values that cannot be empty
const countItems = (a) => {
	if (typeof a === "string" || Array.isArray(a)) return a.length;
	if (a instanceof Map || a instanceof Set) return a.size;
	if (typeof a !== "object" || a === null || a instanceof WeakMap || a instanceof WeakSet) {
		throw new TypeError("isEmpty expects a string, a collection or an object");
	}
	return Object.keys(a).length;
};

// Generate chai-style asserts
const assert = Object.assign(() => {}, {
	equal: (a, b) => assertEquals(a, b),
	deepEqual: (a, b) => assertEquals(a, b),
	deepStrictEqual: (a, b) => assertEquals(a, b),
	strictEqual: (a, b) => assertEquals(a, b),
	instanceOf: (a, b) => assertEquals(true, a instanceof b),
	typeOf: (a, b) => assertEqual(a, typeof b),
	ok: (a) => assertEqual(true, a),
	throws: (a, b, c, d) => assertThrows(a, b, c, d),
	isRejected: async (a, b, c, d) => {
		return await assertRejects(() => a, b, c, d);
	},
	isFunction: (a) => assertEquals(typeof a, "function"),
	isTrue: (a) => assertEquals(true, a),
	isObject: (a) => assertEquals(typeof a, "object"),
	isNumber: (a) => assertEquals(typeof a, "number"),
	isString: (a) => assertEquals(typeof a, "string"),
	isArray: (a) => assertEquals(Array.isArray(a), true),
	isBoolean: (a) => assertEquals(typeof a, "boolean"),
	isUndefined: (a) => assertEquals(typeof a, "undefined"),
	isNull: (a) => assertStrictEquals(a, null),
	isFalse: (a) => assertStrictEquals(a, false),
	isDefined: (a) => assertEquals(typeof a !== "undefined", true),
	isEmpty: (a) => assertEquals(countItems(a), 0),
	notProperty: (a, b) => assertEquals(b in a, false),
	include: (a, b) => assertEquals(true, a.includes(b)),
});

const use = () => {};

export { assert, use };
