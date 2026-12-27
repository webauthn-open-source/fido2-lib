// Testing lib
import * as chai from "chai";
import * as chaiAsPromised from "chai-as-promised";

// Helpers

import { coerceToArrayBuffer, tools } from "../lib/main.js";
import { cosePublicKey } from "./fixtures/cosePublicKey.js";

// Test subject
import { parseAttestationObject, parseAuthenticatorData, parseAuthnrAttestationResponse } from "../lib/main.js";

chai.use(chaiAsPromised.default);
const { assert } = chai;

describe("bad clientData", function() {
	it("zero length ArrayBuffer");
	it("ArrayBuffer full of random bytes");
	it("string, but not base64");
	it("malformed JSON");
	it("missing challenge");
	it("challenge isn't bytes");
	it("missing origin");
	it("origin isn't string");
	it("missing type");
	it("type isn't string");
	it("missing malformed tokenBinding");
	it("has hashAlgorithm (removed in WD-08)");
	it("has clientExtensions (removed in WD-08)");
	it("has authenticatorExtensions (removed in WD-08)");
	it("has tokenBindingId (removed in WD-07)");
});

describe("bad attestationObject", function() {
	it("zero length ArrayBuffer");
	it("ArrayBuffer full of random bytes");
	it("string, but not base64");
	/*it("malformed CBOR", async function () {
    await expect((async function () {
      const malformedAttestationObject = Buffer.from(
        "a363666d74506e6f6e656761747453746d74a068617574684461746159012649960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d976341000000000000000000000000000000000000000000a20008a2dd5eac1a86a8cd6ed36cd698949689e5bafc4eb05f4579e87d93ba976b2e7376b9b6dfd716e164140ff979a6d4f344b53d6d26e0867bf414b69103bb65cbb2daf7f4112835f064cb1b59a8e584a421da8bd89e387a0b7eeab723ecd79d484c316bfbaec54601b47367490a839ada1401f33d2d258b97ae418ca559346529f5aa37de63127557d04346c7cdeebd25542f2c17fc39389952a26c3ae2a6a6a51ca5010203262001215820bb11cddd6e9e869d1559729a30d89ed49f3631524215961271abbbe28d7b731f225820dbd639132e2ee561965b830530a6a024f1098888f313550515921184c86acac3",
        "hex",
      );
      return await parseAttestationObject(
        coerceToArrayBuffer(
          malformedAttestationObject,
          "malformedAttestationObject",
        ),
      );
    })()).to.be.rejectedWith(
      TypeError,
      "couldn't parse attestationObject CBOR",
    );
  });*/
	it("missing fmt", async function() {
		const missingFmt = {
			attStmt: {},
		};
		await assert.isRejected(
			parseAttestationObject(
				coerceToArrayBuffer(
					tools.cbor.encode(missingFmt),
					"missingFmt",
				),
			),
			Error, "expected attestation CBOR to contain a 'fmt' string",
		);
	});
	it("fmt not string", function() {
		const fmtAdNumber = {
			fmt: 1,
			attStmt: {},
		};
		return assert.isRejected(
			parseAttestationObject(
				coerceToArrayBuffer(
					tools.cbor.encode(fmtAdNumber),
					"fmtAdNumber",
				),
			),
			Error, "expected attestation CBOR to contain a 'fmt' string",
		);
	});
	it("missing attStmt", function() {
		const missingAttStmt = {
			fmt: "none",
		};
		return assert.isRejected(
			parseAttestationObject(
				coerceToArrayBuffer(
					tools.cbor.encode(missingAttStmt),
					"missingAttStmt",
				),
			),
			Error, "expected attestation CBOR to contain a 'attStmt' object",
		);
	});
	it("malformed attStmt", function() {
		const malformedAttStmt = {
			fmt: "none",
			attStmt: "attStmt",
		};
		return assert.isRejected(
			parseAttestationObject(
				coerceToArrayBuffer(
					tools.cbor.encode(malformedAttStmt),
					"malformedAttStmt"
				),
			),
			Error, "expected attestation CBOR to contain a 'attStmt' object",
		);
	});
	it("missing authData", function() {
		const missingAuthData = {
			fmt: "none",
			attStmt: {},
		};
		return assert.isRejected(
			parseAttestationObject(
				coerceToArrayBuffer(
					tools.cbor.encode(missingAuthData),
					"missingAuthData",
				),
			),
			Error, "expected attestation CBOR to contain a 'authData' byte sequence",
		);
	});
	it("malformed authData", function() {
		const malformedAuthData = {
			fmt: "none",
			attStmt: {},
			authData: "authData",
		};
		return assert.isRejected(
			parseAttestationObject(
				coerceToArrayBuffer(
					tools.cbor.encode(malformedAuthData),
					"malformedAuthData",
				),
			),
			Error, "expected attestation CBOR to contain a 'authData' byte sequence",
		);
	});
});

describe("bad authenticatorData", function() {
	const authData = (flags, ...rest) => Uint8Array.from([...new Uint8Array(32), flags, 0, 0, 0, 0, ...rest]).buffer;
	const cose = new Uint8Array(tools.base64.toArrayBuffer(cosePublicKey.exampleBase64));
	const credential = [...new Uint8Array(16), 0, 1, 0, ...cose];
	const credProtect = [0xa1, 0x6b, ...new TextEncoder().encode("credProtect"), 0x03];

	it("zero length ArrayBuffer", async function() {
		const err = await assert.isRejected(
			parseAuthenticatorData(new ArrayBuffer(0)),
			Error,
			"authnrDataArrayBuffer is too short: expected at least 37 bytes",
		);
		assert.isFalse(err instanceof RangeError);
	});
	it("truncated authenticatorData (< 37 bytes)", async function() {
		const err = await assert.isRejected(
			parseAuthenticatorData(new ArrayBuffer(27)),
			Error,
			"authnrDataArrayBuffer is too short: expected at least 37 bytes",
		);
		assert.isFalse(err instanceof RangeError);
	});
	it("ArrayBuffer full of random bytes");
	it("string, but not base64");
	it("malformed CBOR");
	it("AT flag set, but no attestation data", async function() {
		const buf = new Uint8Array(37);
		buf[32] = 0x41; // UP + AT
		const err = await assert.isRejected(
			parseAuthenticatorData(buf.buffer),
			Error,
			"authnrDataArrayBuffer is too short for attested credential data",
		);
		assert.isFalse(err instanceof RangeError);
	});
	it("AT flag set, but truncated credential ID", async function() {
		const buf = new Uint8Array(55); // 37 + 16 (aaguid) + 2 (credIdLen)
		buf[32] = 0x41; // UP + AT
		buf[53] = 0x00;
		buf[54] = 0x20; // claims 32-byte credId, 0 bytes remaining
		const err = await assert.isRejected(
			parseAuthenticatorData(buf.buffer),
			Error,
			"authnrDataArrayBuffer is too short for credential ID",
		);
		assert.isFalse(err instanceof RangeError);
	});
	it("ED flag set, but no extension data", async function() {
		await assert.isRejected(parseAuthenticatorData(authData(0x81)), Error, "extensions missing");
		await assert.isRejected(parseAuthenticatorData(authData(0xc1, ...credential)), Error, "extensions missing");
	});
	it("ED flag not set, but data at the end", async function() {
		const message = "authnrDataArrayBuffer has unexpected bytes at the end, but the ED flag is not set";
		for (const rest of [[0x00], [0xa0], credProtect]) {
			await assert.isRejected(parseAuthenticatorData(authData(0x01, ...rest)), Error, message);
			await assert.isRejected(parseAuthenticatorData(authData(0x41, ...credential, ...rest)), Error, message);
		}
	});
	it("extensions are not a map", async function() {
		for (const rest of [[0x00], [0x80], [0x40], [0xf6], [0xff], [0x81, ...credProtect]]) {
			await assert.isRejected(parseAuthenticatorData(authData(0x81, ...rest)), Error, "extensions are not a CBOR map");
			await assert.isRejected(parseAuthenticatorData(authData(0xc1, ...credential, ...rest)), Error, "extensions are not a CBOR map");
		}
	});
	it("data after the extensions", async function() {
		const message = "authnrDataArrayBuffer has unexpected bytes after the extensions";
		for (const rest of [[0x00], [0xa0], credProtect]) {
			await assert.isRejected(parseAuthenticatorData(authData(0x81, ...credProtect, ...rest)), Error, message);
			await assert.isRejected(parseAuthenticatorData(authData(0xc1, ...credential, ...credProtect, ...rest)), Error, message);
		}
	});
	it("truncated extensions", async function() {
		for (let length = 1; length < credProtect.length; length++) {
			await assert.isRejected(parseAuthenticatorData(authData(0x81, ...credProtect.slice(0, length))), Error, "CBOR data item is truncated");
		}
	});
	it("truncated publicKey", async function() {
		for (let length = 19; length < credential.length; length++) {
			await assert.isRejected(parseAuthenticatorData(authData(0x41, ...credential.slice(0, length))), Error, "CBOR data item is truncated");
		}
	});
	it("huge lengths", async function() {
		const max = new Array(8).fill(0xff);
		const huge = [
			[0xbb, ...max], // map
			[0xbb, 0x80, 0, 0, 0, 0, 0, 0, 0], // 2^63 entries, so 2^64 items
			[0xba, 0xff, 0xff, 0xff, 0xff],
			[0xa1, 0x00, 0x9b, ...max], // array
			[0xa1, 0x00, 0x5b, ...max], // byte string
			[0xa1, 0x00, 0x7b, ...max.slice(1), 0xf5], // text string, would lead back to the start in 64 bits
			[0xa1, 0x00, 0x5b, 0, 0, 0, 1, 0, 0, 0, 0], // byte string, would be empty in 32 bits
		];
		for (const item of huge) {
			await assert.isRejected(parseAuthenticatorData(authData(0x81, ...item, 0x00)), Error, "CBOR data item is truncated");
			await assert.isRejected(parseAuthenticatorData(authData(0x41, ...credential.slice(0, 19), ...item, 0x00)), Error, "CBOR data item is truncated");
		}
	});
	it("indefinite and reserved lengths", async function() {
		for (const item of [[0xbf, 0xff], [0xa1, 0x00, 0x9f, 0xff], [0xa1, 0x00, 0x5f, 0xff], [0xbc]]) {
			const message = "CBOR data item has an indefinite or invalid length";
			await assert.isRejected(parseAuthenticatorData(authData(0x81, ...item)), Error, message);
			await assert.isRejected(parseAuthenticatorData(authData(0x41, ...credential.slice(0, 19), ...item)), Error, message);
		}
	});
	it("deeply nested, but truncated extensions", async function() {
		const buf = new Uint8Array(1000000).fill(0x81);
		buf.set(new Uint8Array(authData(0x81, 0xa1, 0x00)));
		await assert.isRejected(parseAuthenticatorData(buf.buffer), Error, "CBOR data item is truncated");
	});
	it("AT flag set, but random data"); // priority
	it("ED flag set, but random data"); // priority
	it("RFU1 set");
	it("RFU3 set");
	it("RFU4 set");
	it("RFU5 set");
	it("publicKey is random bytes"); // priority
});

describe("extensions in authenticatorData", function() {
	const authData = (...extensions) => Uint8Array.from([...new Uint8Array(32), 0x81, 0, 0, 0, 0, ...extensions]).buffer;

	it("can be empty", async function() {
		assert.deepEqual((await parseAuthenticatorData(authData(0xa0))).get("webAuthnExtensions"), [{}]);
	});
	it("can contain every kind of data item", async function() {
		const value = {
			ints: [0, 23, 24, 255, 256, 65536, 2 ** 40, -1, -500],
			simple: [true, false, null, 1.5, 1.1],
			text: ["", "é", "x".repeat(300)],
			nested: { empty: [[], {}], map: { a: [{ b: [1] }] } },
		};
		assert.deepEqual((await parseAuthenticatorData(authData(...tools.cbor.encode(value)))).get("webAuthnExtensions"), [value]);
	});
	it("can contain bytes that look like other data items", async function() {
		const [ext] = (await parseAuthenticatorData(authData(0xa1, 0x61, 0x61, 0x58, 0x03, 0xbf, 0xc1, 0x9b))).get("webAuthnExtensions");
		assert.deepEqual([...ext.a], [0xbf, 0xc1, 0x9b]);
	});
});

describe("CBOR tags", function() {
	const cbor = (value) => [...tools.cbor.encode(value)];
	const authData = (flags, ...rest) => [...new Uint8Array(32), flags, 0, 0, 0, 0, ...rest];
	const attestationObject = (attStmt, authDataItem) => Uint8Array.from([
		0xa3, ...cbor("fmt"), ...cbor("packed"), ...cbor("attStmt"), ...attStmt, ...cbor("authData"), ...authDataItem,
	]).buffer;
	const tagged = [0xc1, 0x00];
	const notAllowed = "CBOR tag 1 is not allowed";

	it("are rejected in the attestation statement", async function() {
		const badAlg = attestationObject([0xa1, ...cbor("alg"), ...tagged], [0x40]);
		const message = "couldn't parse attestationObject CBOR";
		await assert.isRejected(parseAttestationObject(badAlg), TypeError, message);
		await assert.isRejected(parseAuthnrAttestationResponse({ response: { attestationObject: badAlg } }), TypeError, message);
	});
	it("are rejected in the credential public key", async function() {
		const credential = [...new Uint8Array(16), 0, 1, 0, 0xa1, 0x01, ...tagged];
		await assert.isRejected(parseAuthenticatorData(Uint8Array.from(authData(0x41, ...credential)).buffer), Error, notAllowed);
	});
	it("are rejected in extensions", async function() {
		const extensions = [0xa1, ...cbor("ext"), ...tagged];
		await assert.isRejected(parseAuthenticatorData(Uint8Array.from(authData(0x81, ...extensions)).buffer), Error, notAllowed);
	});
	it("are accepted when they only mark a Uint8Array", async function() {
		const attStmt = [0xa2, ...cbor("alg"), 0x26, ...cbor("sig"), 0xd8, 0x40, 0x41, 0x00];
		const parsed = await parseAttestationObject(attestationObject(attStmt, [0xd8, 0x40, 0x58, 37, ...authData(0x01)]));
		assert.strictEqual(parsed.get("sig").byteLength, 1);
		assert.strictEqual(parsed.get("rawAuthnrData").byteLength, 37);

		const extensions = [0xa1, ...cbor("ext"), 0xd8, 0x40, 0x41, 0x05];
		const [{ ext }] = (await parseAuthenticatorData(Uint8Array.from(authData(0x81, ...extensions)).buffer)).get("webAuthnExtensions");
		assert.deepEqual([...ext], [5]);
	});
});

describe("bad signature", function() {
	it("zero length ArrayBuffer");
	it("string, but not base64");
	it("random bytes");
	it("off by one byte"); // priority
});

describe("bad attestation statements", function() {
	it("u2f");
	it("none");
	it("tpm");
});
