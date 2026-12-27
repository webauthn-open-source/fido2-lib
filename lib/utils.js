import * as tools from "./toolbox.js";

function ab2str(buf) {
	let str = "";
	new Uint8Array(buf).forEach((ch) => {
		str += String.fromCharCode(ch);
	});
	return str;
}

function isBase64Url(str) {
	return !!str.match(/^[A-Za-z0-9\-_]+={0,2}$/);
}

// Only accepts canonical encodings: strings that differ in more than padding or alphabet never decode to the same bytes
function isBase64OrBase64Url(str) {
	const unpadded = str.replace(/={1,2}$/, "");
	if (!/^(?:[A-Za-z0-9_-]+|[A-Za-z0-9+/]+)$/.test(unpadded) ||
		(unpadded !== str && str.length % 4 !== 0)) {
		return false;
	}

	// the last character of an incomplete group has 4 or 2 unused bits, which have to be zero
	switch (unpadded.length % 4) {
		case 1:
			return false;
		case 2:
			return /[AQgw]/.test(unpadded.slice(-1));
		case 3:
			return /[AEIMQUYcgkosw048]/.test(unpadded.slice(-1));
		default:
			return true;
	}
}

function isPem(pem) {
	if (typeof pem !== "string") {
		return false;
	}

	const pemRegex = /^-----BEGIN .+-----$\n([A-Za-z0-9+/=]|\n)*^-----END .+-----$/m;
	return !!pem.match(pemRegex);
}

function isPositiveInteger(n) {
	return n >>> 0 === parseFloat(n);
}

function abToBuf(ab) {
	return new Uint8Array(ab).buffer;
}

function abToInt(ab) {
	if (!(ab instanceof ArrayBuffer)) {
		throw new Error("abToInt: expected ArrayBuffer");
	}

	const buf = new Uint8Array(ab);
	let cnt = ab.byteLength - 1;
	let ret = 0;
	buf.forEach((byte) => {
		ret |= byte << (cnt * 8);
		cnt--;
	});

	return ret;
}

function abToPem(type, ab) {
	if (typeof type !== "string") {
		throw new Error(
			"abToPem expected 'type' to be string like 'CERTIFICATE', got: " +
				type,
		);
	}

	const str = coerceToBase64(ab, "pem buffer");

	return [
		`-----BEGIN ${type}-----\n`,
		...str.match(/.{1,64}/g).map((s) => s + "\n"),
		`-----END ${type}-----\n`,
	].join("");
}

/**
 * Creates a new Uint8Array based on two different ArrayBuffers
 *
 * @private
 * @param {ArrayBuffers} buffer1 The first buffer.
 * @param {ArrayBuffers} buffer2 The second buffer.
 * @return {ArrayBuffers} The new ArrayBuffer created out of the two.
 */
const appendBuffer = function(buffer1, buffer2) {
	const tmp = new Uint8Array(buffer1.byteLength + buffer2.byteLength);
	tmp.set(new Uint8Array(buffer1), 0);
	tmp.set(new Uint8Array(buffer2), buffer1.byteLength);
	return tmp.buffer;
};

function coerceToArrayBuffer(buf, name) {
	if (!name) {
		throw new TypeError("name not specified in coerceToArrayBuffer");
	}

	// Handle empty strings
	if (typeof buf === "string" && buf === "") {
		buf = new Uint8Array(0);

		// Handle base64url and base64 strings
	} else if (typeof buf === "string") {
		// base64 to base64url
		buf = buf.replace(/\+/g, "-").replace(/\//g, "_").replace("=", "");
		// base64 to Buffer
		buf = tools.base64.toArrayBuffer(buf, true);
	}

	// Extract typed array from Array
	if (Array.isArray(buf)) {
		buf = new Uint8Array(buf);
	}

	// Extract ArrayBuffer from Node buffer
	if (typeof Buffer !== "undefined" && buf instanceof Buffer) {
		buf = new Uint8Array(buf);
		buf = buf.buffer;
	}

	// Extract arraybuffer from TypedArray
	if (buf instanceof Uint8Array) {
		buf = buf.slice(0, buf.byteLength, buf.buffer.byteOffset).buffer;
	}

	// error if none of the above worked
	if (!(buf instanceof ArrayBuffer)) {
		throw new TypeError(`could not coerce '${name}' to ArrayBuffer`);
	}

	return buf;
}

function coerceToBase64(thing, name) {
	if (!name) {
		throw new TypeError("name not specified in coerceToBase64");
	}

	if (typeof thing !== "string") {
		try {
			thing = tools.base64.fromArrayBuffer(
				coerceToArrayBuffer(thing, name),
			);
		} catch (_err) {
			throw new Error(`could not coerce '${name}' to string`);
		}
	}

	return thing;
}

function str2ab(str) {
	const buf = new ArrayBuffer(str.length);
	const bufView = new Uint8Array(buf);
	for (let i = 0, strLen = str.length; i < strLen; i++) {
		bufView[i] = str.charCodeAt(i);
	}
	return buf;
}

function coerceToBase64Url(thing, name) {
	if (!name) {
		throw new TypeError("name not specified in coerceToBase64");
	}

	if (typeof thing === "string") {
		// Convert from base64 to base64url
		thing = thing.replace(/\+/g, "-").replace(/\//g, "_").replace(/={0,2}$/g, "");
	}

	if (typeof thing !== "string") {
		try {
			thing = tools.base64.fromArrayBuffer(
				coerceToArrayBuffer(thing, name),
				true,
			);
		} catch (_err) {
			throw new Error(`could not coerce '${name}' to string`);
		}
	}

	return thing;
}

// Merged with previous arrayBufferEquals
function arrayBufferEquals(b1, b2) {
	if (
		!(b1 instanceof ArrayBuffer) ||
		!(b2 instanceof ArrayBuffer)
	) {
		return false;
	}

	if (b1.byteLength !== b2.byteLength) {
		return false;
	}
	b1 = new Uint8Array(b1);
	b2 = new Uint8Array(b2);
	for (let i = 0; i < b1.byteLength; i++) {
		if (b1[i] !== b2[i]) return false;
	}
	return true;
}

function abToHex(ab) {
	if (!(ab instanceof ArrayBuffer)) {
		throw new TypeError("Invalid argument passed to abToHex");
	}
	const result = Array.prototype.map.call(
		new Uint8Array(ab),
		(x) => ("00" + x.toString(16)).slice(-2),
	).join("");

	return result;
}

function b64ToJsObject(b64, desc) {
	return JSON.parse(ab2str(coerceToArrayBuffer(b64, desc)));
}

function jsObjectToB64(obj) {
	return tools.base64.fromString(
		JSON.stringify(obj).replace(/[\u{0080}-\u{FFFF}]/gu, ""),
	);
}

function pemToBase64(pem) {
	
	// Clean up base64 string
	if (typeof pem === "string" || pem instanceof String) {
		pem = pem.replace(/\r/g, "");
	}
	
	if (!isPem(pem)) {
		throw new Error("expected PEM string as input");
	}

	// Remove trailing \n
	pem = pem.replace(/\n$/, "");

	// Split on \n
	let pemArr = pem.split("\n");

	// remove first and last lines
	pemArr = pemArr.slice(1, pemArr.length - 1);
	return pemArr.join("");
}

/**
 * Reads the head of a CBOR data item. Throws if it is a tag: the CTAP2 canonical CBOR encoding form, which WebAuthn
 * uses, has no tags, so there is no need to decode such data.
 *
 * @private
 * @param {Uint8Array} bytes CBOR data.
 * @param {number} i Offset of the data item.
 * @returns {{majorType: number, info: number, argument: number, end: number}} The end is after the content of a string,
 * but before the items in an array or map. It is NaN or after the end of the data if the data is truncated.
 */
function readCborHead(bytes, i) {
	const majorType = bytes[i] >> 5;
	const info = bytes[i++] & 0x1f;

	// the argument (value, length or tag number) is in the initial byte, or in the 1, 2, 4 or 8 bytes after it
	let argument = info;
	if (info >= 24 && info <= 27) {
		argument = 0;
		for (let n = 1 << (info - 24); n > 0; n--) {
			argument = argument * 256 + bytes[i++];
		}
	}

	// skip the content of byte strings and text strings
	if ((majorType === 2 || majorType === 3) && info < 28) {
		i += argument;
	}

	// 64 only marks a byte string as Uint8Array, cbor-x adds it when an attestation object is re-encoded
	if (majorType === 6 && argument !== 64) {
		throw new Error("CBOR tag " + argument + " is not allowed");
	}

	return { majorType, info, argument, end: i };
}

/**
 * Throws if CBOR data contains a tag.
 *
 * @private
 * @param {Uint8Array} bytes One or more CBOR data items.
 */
function rejectCborTags(bytes) {
	let i = 0;
	while (i < bytes.length) {
		i = readCborHead(bytes, i).end;
	}
}

/**
 * Returns the length of the first CBOR data item, including everything nested in it. Throws if the item is truncated,
 * contains a tag, or has an indefinite length, which the CTAP2 canonical CBOR encoding form does not allow.
 *
 * @private
 * @param {Uint8Array} bytes One or more CBOR data items.
 * @returns {number} Length in bytes.
 */
function cborItemLength(bytes) {
	let i = 0;
	let remaining = 1;
	while (remaining > 0 && i < bytes.length) {
		const { majorType, info, argument, end } = readCborHead(bytes, i);
		if (info > 27) {
			throw new Error("CBOR data item has an indefinite or invalid length");
		}
		if (majorType === 4) remaining += argument;
		if (majorType === 5) remaining += argument * 2;
		if (majorType === 6) remaining++;
		remaining--;
		i = end;
	}
	// negated, because either can be NaN if the data ends within a head
	if (!(remaining === 0 && i <= bytes.length)) {
		throw new Error("CBOR data item is truncated");
	}
	return i;
}

export {
	arrayBufferEquals,
	abToBuf,
	abToHex,
	abToInt,
	abToPem,
	ab2str,
	appendBuffer,
	b64ToJsObject,
	cborItemLength,
	coerceToArrayBuffer,
	coerceToBase64,
	coerceToBase64Url,
	isBase64OrBase64Url,
	isBase64Url,
	isPem,
	isPositiveInteger,
	jsObjectToB64,
	pemToBase64,
	rejectCborTags,
	str2ab,
	tools
};
