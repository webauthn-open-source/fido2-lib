// Testing lib
import * as chai from "chai";
import * as chaiAsPromised from "chai-as-promised";

// Helpers

import { coerceToArrayBuffer, tools } from "../lib/main.js";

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
	it("ED flag set, but no extension data"); // priority
	it("AT flag set, but random data"); // priority
	it("ED flag set, but random data"); // priority
	it("RFU1 set");
	it("RFU3 set");
	it("RFU4 set");
	it("RFU5 set");
	it("publicKey is random bytes"); // priority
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
