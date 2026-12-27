// Testing lib
import * as chai from "chai";
import * as chaiAsPromised from "chai-as-promised";

// Test subject
import { abToHex, CertManager, coerceToBase64Url, Fido2Lib, PublicKey } from "../lib/main.js";

// Fixtures
import { attestationCaCert, vectors } from "./fixtures/specVectors.js";

chai.use(chaiAsPromised.default);
const { assert } = chai;

const fromHex = (hex) => Uint8Array.from(hex.match(/../g), (byte) => parseInt(byte, 16)).buffer;

const f2l = new Fido2Lib({
	rpId: "example.org",
	cryptoParams: [-7, -8, -35, -36, -53, -257],
});

// Section of the specification, description, expected attestation type
const supported = [
	["16.2", "ES256, no attestation", undefined],
	["16.3", "ES256, self attestation", "self"],
	["16.4", "ES256, crossOrigin", undefined],
	["16.5", "ES256, topOrigin", undefined],
	["16.6", "ES256, very long credential ID", undefined],
	["16.7", "ES256, packed attestation", "basic"],
	["16.8", "ES384, packed attestation", "basic"],
	["16.9", "ES512, packed attestation", "basic"],
	["16.10", "RS256, packed attestation", "basic"],
	["16.11", "Ed25519, packed attestation", "basic"],
	["16.13", "ES256, TPM attestation", "AttCA"],
];

// Section of the specification, description, expected error
const unsupported = [
	// The android-key attestation format is not implemented
	["16.14", "ES256, android-key attestation", "no support for attestation format: android-key"],
	// Only the real Apple root is trusted, the vector is issued by the test CA of the specification
	["16.15", "ES256, apple attestation", "certificate chain does not lead to the Apple WebAuthn Root CA"],
	// U2F authenticators have no AAGUID, the vector contains a non-zero one
	["16.16", "ES256, fido-u2f attestation", "expected AAGUID to be zero"],
];

// Sections with a response from a cross-origin iframe
const crossOriginSections = ["16.4", "16.5"];

function ceremony(section, name) {
	const { credentialId, [name]: { challenge, ...response } } = vectors[section];
	const id = fromHex(credentialId);
	return {
		result: {
			id,
			rawId: id,
			response: Object.fromEntries(Object.entries(response).map(([key, hex]) => [key, fromHex(hex)])),
		},
		expected: {
			challenge: coerceToBase64Url(fromHex(challenge), "challenge"),
			origin: "https://example.org",
			factor: "either",
		},
	};
}

function register(section, changeResponse = () => {}) {
	const { result, expected } = ceremony(section, "registration");
	changeResponse(result.response);
	return f2l.attestationResult(result, { ...expected, crossOrigin: crossOriginSections.includes(section) });
}

function login(section, publicKey, changeResponse = () => {}) {
	const { result, expected } = ceremony(section, "authentication");
	changeResponse(result.response);
	return f2l.assertionResult(result, { ...expected, publicKey, prevCounter: 0, userHandle: null, crossOrigin: crossOriginSections.includes(section) });
}

// Flips the last bit of the CBOR byte string (1 or 2 byte length) that follows the given CBOR
function flipLastBit(buffer, precedingCbor) {
	const bytes = new Uint8Array(buffer);
	const start = (abToHex(buffer).indexOf(precedingCbor) + precedingCbor.length) / 2;
	const length = bytes[start] === 0x58 ? bytes[start + 1] : bytes[start + 1] * 256 + bytes[start + 2];
	bytes[start + (bytes[start] === 0x58 ? 1 : 2) + length] ^= 1;
}

describe("WebAuthn Level 3 test vectors", function() {
	beforeEach(function() {
		CertManager.removeAll();
		CertManager.addCert(fromHex(attestationCaCert));
	});

	afterEach(function() {
		CertManager.removeAll();
	});

	it("covers every vector", function() {
		assert.deepEqual([...supported, ...unsupported, ["16.12"]].map(([section]) => section).sort(), Object.keys(vectors).sort());
	});

	for (const [section, description, attestationType] of supported) {
		it(`${section} registers and logs in (${description})`, async function() {
			const registration = await register(section);
			assert.strictEqual(abToHex(registration.authnrData.get("credId")), vectors[section].credentialId);
			assert.strictEqual(registration.audit.info.get("attestation-type"), attestationType);
			assert.isFalse(registration.audit.warning.has("attesation-not-validated"));

			const publicKey = registration.authnrData.get("credentialPublicKeyPem");
			const authentication = await login(section, publicKey);
			assert.isTrue(authentication.audit.complete);

			await assert.isRejected(
				login(section, publicKey, ({ signature }) => {
					new Uint8Array(signature)[signature.byteLength - 1] ^= 1;
				}),
				Error,
				"signature validation failed",
			);
		});
	}

	for (const [section, description, attestationType] of supported.filter(([, , type]) => type)) {
		it(`${section} is rejected with a changed attestation signature (${description})`, async function() {
			await assert.isRejected(
				register(section, ({ attestationObject }) => flipLastBit(attestationObject, "63736967")), // "sig"
				Error,
				"attestation signature verification failed",
			);
		});

		// Self attestation has no certificate
		if (attestationType === "self") continue;

		it(`${section} is rejected with a changed certificate signature (${description})`, async function() {
			await assert.isRejected(
				register(section, ({ attestationObject }) => flipLastBit(attestationObject, "6378356381")), // "x5c", array of 1
				Error,
				"attestation certificate chain does not verify against a trusted root",
			);
		});
	}

	for (const [section, description, error] of unsupported) {
		it(`${section} is rejected at registration (${description})`, async function() {
			await assert.isRejected(register(section), Error, error);
		});
	}

	// Ed448 keys are not implemented. The error comes from WebCrypto and its wording depends on the
	// runtime, so it is compared to the error of importing only the key.
	it("16.12 is rejected at registration (Ed448, packed attestation)", async function() {
		const { attestationObject } = vectors["16.12"].registration;
		const keyStart = attestationObject.lastIndexOf("a401010338342007215839"); // OKP, alg -53, crv Ed448, 57 byte x
		assert.strictEqual(attestationObject.length - keyStart, 2 * 68);

		let importError;
		try {
			await new PublicKey().fromCose(fromHex(attestationObject.slice(keyStart)));
		} catch (err) {
			importError = err;
		}
		assert.instanceOf(importError, Error);
		await assert.isRejected(register("16.12"), Error, importError.message);
	});
});

describe("WebAuthn Level 3 test vectors from a cross-origin iframe", function() {
	for (const [section, topOrigin] of [["16.4", undefined], ["16.5", "https://example.com"]]) {
		it(`${section} is checked against the expected crossOrigin and topOrigin`, async function() {
			const publicKey = (await register(section)).authnrData.get("credentialPublicKeyPem");
			const run = (name, expectations) => {
				const { result, expected } = ceremony(section, name);
				return name === "registration"
					? f2l.attestationResult(result, { ...expected, ...expectations })
					: f2l.assertionResult(result, { ...expected, publicKey, prevCounter: 0, userHandle: null, ...expectations });
			};

			for (const name of ["registration", "authentication"]) {
				for (const expectations of [{ crossOrigin: true }, { topOrigin: "https://example.com" }]) {
					const { audit, clientData } = await run(name, expectations);
					assert.isTrue(audit.complete);
					assert.isTrue(clientData.get("crossOrigin"));
					assert.strictEqual(clientData.get("topOrigin"), topOrigin);
				}

				for (const expectations of [{}, { crossOrigin: false }]) {
					await assert.isRejected(run(name, expectations), Error, "clientData is from a cross-origin iframe, which was not expected");
				}
				if (topOrigin) {
					await assert.isRejected(run(name, { topOrigin: "https://example.org" }), Error, "clientData topOrigin did not match expected topOrigin");
				}
			}
		});
	}
});
