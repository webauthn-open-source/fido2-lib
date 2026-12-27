// Testing lib
import * as chai from "chai";
import * as chaiAsPromised from "chai-as-promised";

// Helpers
import { algorithmResponses } from "./fixtures/algorithmResponses.js";

// Test subject
import {
	coerceToArrayBuffer,
	coerceToBase64Url,
	Fido2AssertionResult,
	Fido2AttestationResult,
	Fido2Lib,
	noneAttestation,
	packedAttestation,
	tools
} from "../lib/main.js";
chai.use(chaiAsPromised.default);
const { assert } = chai;

const origin = "https://localhost:8443";

function ensureAttestationFormat(format) {
	try {
		Fido2Lib.addAttestationFormat(format.name, format.parseFn, format.validateFn);
	} catch (e) {
		if (!e.message.includes("already exists")) throw e;
	}
}

const allAlgorithms = [-7, -8, -35, -36, -257];

function register(name, cryptoParams = allAlgorithms) {
	const { registration } = algorithmResponses[name] || name;
	return new Fido2Lib(cryptoParams === "default" ? undefined : { cryptoParams }).attestationResult(
		{
			rawId: coerceToArrayBuffer(registration.rawId, "rawId"),
			response: {
				attestationObject: coerceToArrayBuffer(registration.attestationObject, "attestationObject"),
				clientDataJSON: coerceToArrayBuffer(registration.clientDataJSON, "clientDataJSON"),
			},
		},
		{ challenge: registration.challenge, origin, factor: "first" },
	);
}

function login(name, publicKey, signature) {
	const { registration, assertion } = algorithmResponses[name] || name;
	return new Fido2Lib().assertionResult(
		{
			rawId: coerceToArrayBuffer(registration.rawId, "rawId"),
			response: {
				authenticatorData: coerceToArrayBuffer(assertion.authenticatorData, "authenticatorData"),
				clientDataJSON: coerceToArrayBuffer(assertion.clientDataJSON, "clientDataJSON"),
				signature: coerceToArrayBuffer(signature || assertion.signature, "signature"),
				userHandle: null,
			},
		},
		{ challenge: assertion.challenge, origin, factor: "first", publicKey, prevCounter: 0, userHandle: null },
	);
}

function tamper(signature) {
	const bytes = new Uint8Array(coerceToArrayBuffer(signature, "signature"));
	bytes[bytes.length - 3] ^= 1;
	return bytes.buffer;
}

const { subtle } = tools.webcrypto;
const rsaHashes = { "-257": "SHA-256", "-258": "SHA-384", "-259": "SHA-512" };

async function generateRsaKey() {
	const pair = await subtle.generateKey(
		{ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
		true,
		["sign", "verify"],
	);
	return {
		jwk: await subtle.exportKey("jwk", pair.publicKey),
		pkcs8: await subtle.exportKey("pkcs8", pair.privateKey),
		spki: await subtle.exportKey("spki", pair.publicKey),
	};
}

// generated on first use and shared, RSA key generation is slow
let rsaKeys;
function getRsaKeys() {
	rsaKeys = rsaKeys || Promise.all([generateRsaKey(), generateRsaKey()]);
	return rsaKeys;
}

async function signRsa({ pkcs8 }, hash, data, name = "RSASSA-PKCS1-v1_5") {
	const key = await subtle.importKey("pkcs8", pkcs8, { name, hash }, false, ["sign"]);
	return subtle.sign({ name, saltLength: 32 }, key, data);
}

// a "none" registration and an unsigned login for the key, in the format of the fixtures
async function rsaResponse({ jwk }, alg) {
	const rpIdHash = new Uint8Array(await tools.hashDigest("localhost"));
	const rawId = new Uint8Array(16).fill(7);
	// CBOR map { 1: 3, 3: alg, -1: n, -2: e }, cbor-x would tag the Map
	const cose = [
		0xa4, 0x01, 0x03, 0x03, 0x39, (-1 - alg) >> 8, (-1 - alg) & 0xff,
		0x20, 0x59, 0x01, 0x00, ...new Uint8Array(coerceToArrayBuffer(jwk.n, "n")),
		0x21, 0x43, ...new Uint8Array(coerceToArrayBuffer(jwk.e, "e")),
	];
	const authData = new Uint8Array([...rpIdHash, 0x45, 0, 0, 0, 0, ...new Uint8Array(16), 0, rawId.length, ...rawId, ...cose]);
	const authenticatorData = new Uint8Array([...rpIdHash, 0x05, 0, 0, 0, 1]);
	const challenge = coerceToBase64Url(new Uint8Array(32).fill(9), "challenge");
	const clientDataJSON = (type) => new TextEncoder().encode(JSON.stringify({ type, challenge, origin }));
	const loginClientData = clientDataJSON("webauthn.get");

	return {
		registration: {
			challenge,
			rawId,
			attestationObject: tools.cbor.encode({ fmt: "none", attStmt: {}, authData }),
			clientDataJSON: clientDataJSON("webauthn.create"),
		},
		assertion: { challenge, authenticatorData, clientDataJSON: loginClientData },
		signedData: new Uint8Array([...authenticatorData, ...new Uint8Array(await tools.hashDigest(loginClientData))]),
	};
}

// returns the hashes of all signature verifications done while fn runs
async function recordVerifications(fn) {
	const verify = subtle.verify;
	const hashes = [];
	subtle.verify = (alg, key, ...args) => {
		// RSA takes the hash from the key, ECDSA from the algorithm
		hashes.push((key.algorithm.hash || alg.hash || {}).name);
		return verify.call(subtle, alg, key, ...args);
	};
	try {
		await fn();
	} finally {
		subtle.verify = verify;
	}
	return hashes;
}

const ecdsa = (namedCurve, hash) => ({ kty: 2, key: { name: "ECDSA", namedCurve }, sign: { name: "ECDSA", hash } });
const rsa = (hash) => ({
	kty: 3,
	key: { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash },
	sign: { name: "RSASSA-PKCS1-v1_5" },
});
const generated = {
	ES256: { alg: -7, crv: 1, ...ecdsa("P-256", "SHA-256") },
	ES384: { alg: -35, crv: 2, ...ecdsa("P-384", "SHA-384") },
	ES512: { alg: -36, crv: 3, ...ecdsa("P-521", "SHA-512") },
	EdDSA: { alg: -8, crv: 6, kty: 1, key: { name: "Ed25519" }, sign: { name: "Ed25519" } },
	RS256: { alg: -257, ...rsa("SHA-256") },
	RS384: { alg: -258, ...rsa("SHA-384") },
};

const cborEncoder = new tools.cbor.Encoder({ useRecords: false, useTag259ForMaps: false, tagUint8Array: false });

function rawToDer(raw) {
	const integer = (bytes) => {
		const start = bytes.findIndex((b) => b !== 0);
		const value = [...(bytes[start] & 0x80 ? [0] : []), ...bytes.slice(start)];
		return [0x02, value.length, ...value];
	};
	const half = raw.length / 2;
	const body = [...integer(raw.slice(0, half)), ...integer(raw.slice(half))];
	return new Uint8Array([0x30, ...(body.length > 127 ? [0x81] : []), body.length, ...body]);
}

function coseKey({ kty, alg, crv }, jwk) {
	const bytes = (value) => new Uint8Array(coerceToArrayBuffer(value, "jwk"));
	const cose = new Map([[1, kty], [3, alg]]);
	if (kty === 3) return cose.set(-1, bytes(jwk.n)).set(-2, bytes(jwk.e));
	cose.set(-1, crv).set(-2, bytes(jwk.x));
	return kty === 2 ? cose.set(-3, bytes(jwk.y)) : cose;
}

// the credential key signs with "hash" (default: the hash of its own algorithm), the statement claims "stmtAlg"
async function registerPackedSelf(name, { stmtAlg = generated[name].alg, hash, extensions } = {}) {
	const { subtle } = tools.webcrypto;
	const params = generated[name];
	const signHash = hash || params.sign.hash;
	const keyParams = params.kty === 3 && hash ? { ...params.key, hash } : params.key;
	const keys = await subtle.generateKey(keyParams, true, ["sign", "verify"]);
	const cose = cborEncoder.encode(coseKey(params, await subtle.exportKey("jwk", keys.publicKey)));
	const rawId = tools.randomValues(16);
	const challenge = tools.base64.fromArrayBuffer(tools.randomValues(32).buffer, true);
	const clientDataJSON = new TextEncoder().encode(JSON.stringify({ type: "webauthn.create", challenge, origin }));
	const authData = new Uint8Array([
		...new Uint8Array(await tools.hashDigest("localhost")),
		extensions ? 0xC5 : 0x45,
		...new Uint8Array(4 + 16),
		0, rawId.length, ...rawId,
		...cose,
		...(extensions ? cborEncoder.encode(extensions) : []),
	]);
	const signed = new Uint8Array([...authData, ...new Uint8Array(await tools.hashDigest(clientDataJSON))]);
	let sig = new Uint8Array(await subtle.sign({ ...params.sign, hash: signHash }, keys.privateKey, signed));
	if (params.kty === 2) sig = rawToDer(sig);
	const attestationObject = cborEncoder.encode({ fmt: "packed", attStmt: { alg: stmtAlg, sig }, authData });

	return new Fido2Lib({ cryptoParams: [...allAlgorithms, -258] }).attestationResult(
		{
			rawId: rawId.buffer,
			response: {
				attestationObject: new Uint8Array(attestationObject).buffer,
				clientDataJSON: clientDataJSON.buffer,
			},
		},
		{ challenge, origin, factor: "first" },
	);
}

describe("signature algorithms", function() {
	beforeEach(function() {
		ensureAttestationFormat(noneAttestation);
		ensureAttestationFormat(packedAttestation);
	});

	const supported = {
		"Ed25519 none": undefined,
		"Ed25519 packed-self": "self",
		"ES256 none": undefined,
		"ES256 packed-self": "self",
		"ES384 none": undefined,
		"ES384 packed-self": "self",
		"ES512 none": undefined,
		"ES512 packed-self": "self",
		"Ed25519 packed-basic:ES256-cert": "basic",
		"ES256 packed-basic:Ed25519-key-ECDSA-CA-cert": "basic",
		"Ed25519 packed-basic:Ed25519-key-ECDSA-CA-cert": "basic",
	};

	Object.entries(supported).forEach(([name, attestationType]) => {
		describe(name, function() {
			it("registers and logs in", async function() {
				const reg = await register(name);
				assert.instanceOf(reg, Fido2AttestationResult);
				assert.strictEqual(reg.audit.info.get("attestation-type"), attestationType);

				const res = await login(name, reg.authnrData.get("credentialPublicKeyPem"));
				assert.instanceOf(res, Fido2AssertionResult);
			});

			it("rejects a tampered login signature", async function() {
				const reg = await register(name);
				await assert.isRejected(
					login(name, reg.authnrData.get("credentialPublicKeyPem"), tamper(algorithmResponses[name].assertion.signature)),
					Error,
					"signature validation failed",
				);
			});
		});
	});

	["ES384 none", "ES512 none"].forEach((name) => {
		it(`rejects a ${name.split(" ")[0]} login signed over SHA-256`, async function() {
			const reg = await register(name);
			await assert.isRejected(
				login(name, reg.authnrData.get("credentialPublicKeyPem"), algorithmResponses[name].assertion.sha256Signature),
				Error,
				"signature validation failed",
			);
		});
	});

	const verifiedHash = {
		"Ed25519 none": undefined,
		"ES256 none": "SHA-256",
		"ES384 none": "SHA-384",
		"ES512 none": "SHA-512",
	};
	Object.entries(verifiedHash).forEach(([name, hash]) => {
		it(`verifies an ${name.split(" ")[0]} login exactly once`, async function() {
			const pem = (await register(name)).authnrData.get("credentialPublicKeyPem");
			assert.deepEqual(await recordVerifications(() => login(name, pem)), [hash]);
			assert.deepEqual(
				await recordVerifications(() => assert.isRejected(
					login(name, pem, tamper(algorithmResponses[name].assertion.signature)),
					Error,
					"signature validation failed",
				)),
				[hash],
			);
		});
	});

	Object.entries(rsaHashes).forEach(([alg, hash]) => {
		describe(`RS${hash.slice(4)} none`, function() {
			async function setup() {
				const [key, otherKey] = await getRsaKeys();
				const response = await rsaResponse(key, Number(alg));
				const reg = await register(response, [Number(alg)]);
				return { key, otherKey, response, reg, pem: reg.authnrData.get("credentialPublicKeyPem") };
			}

			function rejectsLogin(response, pem, signature) {
				return assert.isRejected(login(response, pem, signature), Error, "signature validation failed");
			}

			it("registers and logs in", async function() {
				const { key, response, reg, pem } = await setup();
				assert.instanceOf(reg, Fido2AttestationResult);

				const signature = await signRsa(key, hash, response.signedData);
				const hashes = await recordVerifications(async () => {
					assert.instanceOf(await login(response, pem, signature), Fido2AssertionResult);
				});
				const tried = Object.values(rsaHashes).sort();
				assert.deepEqual(hashes, tried.slice(0, tried.indexOf(hash) + 1));
			});

			it("rejects a tampered login signature", async function() {
				const { key, response, pem } = await setup();
				const signature = await signRsa(key, hash, response.signedData);
				await rejectsLogin(response, pem, tamper(signature));
				await rejectsLogin(response, pem, signature.slice(1));
			});

			it("rejects a login signature over other data", async function() {
				const { key, response, pem } = await setup();
				await rejectsLogin(response, pem, await signRsa(key, hash, response.signedData.slice(1)));
			});

			it("rejects a login signed by another key", async function() {
				const { otherKey, response, pem } = await setup();
				await rejectsLogin(response, pem, await signRsa(otherKey, hash, response.signedData));
			});

			it("rejects an RSA-PSS login signature", async function() {
				const { key, response, pem } = await setup();
				const pss = { name: "RSA-PSS", hash, saltLength: 32 };
				const signature = await signRsa(key, hash, response.signedData, pss.name);
				const publicKey = await subtle.importKey("spki", key.spki, pss, false, ["verify"]);
				assert.isTrue(await subtle.verify(pss, publicKey, signature, response.signedData));
				await rejectsLogin(response, pem, signature);
			});

			it("verifies a signature only with the hash it was made with", async function() {
				const { key, response, pem } = await setup();
				const signature = await signRsa(key, hash, response.signedData);
				for (const other of Object.values(rsaHashes)) {
					assert.strictEqual(await tools.verifySignature(pem, signature, response.signedData, other), other === hash);
				}
			});

			// WebCrypto may refuse to sign with SHA-1
			const platformCrypto = typeof process !== "undefined" && process.getBuiltinModule && process.getBuiltinModule("crypto");
			if (platformCrypto) {
				it("rejects a SHA-1 login signature", async function() {
					const { key, response, pem } = await setup();
					const privateKey = platformCrypto.createPrivateKey({ key: Buffer.from(key.pkcs8), format: "der", type: "pkcs8" });
					const signature = new Uint8Array(platformCrypto.createSign("RSA-SHA1").update(response.signedData).sign(privateKey));
					assert.isTrue(await tools.verifySignature(pem, signature, response.signedData, "SHA-1"));
					await rejectsLogin(response, pem, signature);
				});
			}
		});
	});

	// both attestation certificates are self-signed, so no trust anchor vouches for them
	for (const name of ["Ed25519 packed-basic:Ed25519-cert", "Ed25519 packed-basic:ES256-cert"]) {
		it(`does not report the self-signed attestation certificate in ${name} as validated`, async function() {
			const reg = await register(name);
			assert.isTrue(reg.audit.warning.has("attesation-not-validated"));
		});
	}

	it("exports an Ed25519 credential as an OKP JWK", async function() {
		const reg = await register("Ed25519 none");
		const jwk = reg.authnrData.get("credentialPublicKeyJwk");
		assert.strictEqual(jwk.kty, "OKP");
		assert.strictEqual(jwk.crv, "Ed25519");
		assert.strictEqual(jwk.alg, "EdDSA");
	});

	describe("packed self attestation alg", function() {
		const algEntries = {
			ES256: { algName: "ECDSA_w_SHA256", hashAlg: "SHA-256" },
			ES384: { algName: "ECDSA_w_SHA384", hashAlg: "SHA-384" },
			ES512: { algName: "ECDSA_w_SHA512", hashAlg: "SHA-512" },
			EdDSA: { algName: "EdDSA", hashAlg: undefined },
			RS256: { algName: "RSASSA-PKCS1-v1_5_w_SHA256", hashAlg: "SHA-256" },
		};
		Object.entries(algEntries).forEach(([name, algEntry]) => {
			for (const extensions of [undefined, { credProtect: 2 }]) {
				it(`accepts a matching ${name} key ${extensions ? "with" : "without"} extensions`, async function() {
					const reg = await registerPackedSelf(name, { extensions });
					assert.strictEqual(reg.audit.info.get("attestation-type"), "self");
					assert.deepStrictEqual(reg.authnrData.get("alg"), algEntry);
				});
			}
		});

		// every signature here is valid for the claimed alg, so only the comparison with the key can fail
		const mismatches = [
			["ES256", { stmtAlg: -35, hash: "SHA-384" }, "alg ECDSA_w_SHA384 does not match credential public key algorithm -7"],
			["ES256", { stmtAlg: -35, hash: "SHA-384", extensions: { credProtect: 2 } }, "alg ECDSA_w_SHA384 does not match credential public key algorithm -7"],
			["ES384", { stmtAlg: -7, hash: "SHA-256" }, "alg ECDSA_w_SHA256 does not match credential public key algorithm -35"],
			["EdDSA", { stmtAlg: -7 }, "alg ECDSA_w_SHA256 does not match credential public key algorithm -8"],
			["RS384", { stmtAlg: -257, hash: "SHA-256" }, "alg RSASSA-PKCS1-v1_5_w_SHA256 does not match credential public key algorithm -258"],
		];
		mismatches.forEach(([name, options, message]) => {
			it(`rejects alg ${options.stmtAlg} for an ${name} key ${options.extensions ? "with" : "without"} extensions`, function() {
				return assert.isRejected(registerPackedSelf(name, options), Error, "packed attestation: " + message);
			});
		});

		it("rejects a matching RS384 key as unknown algorithm", function() {
			return assert.isRejected(registerPackedSelf("RS384"), Error, "packed attestation: unknown algorithm: -258");
		});

		it("validateFn compares alg before looking at the signature", function() {
			const authnrData = new Map([
				["alg", algEntries.ES384],
				["credentialPublicKeyCose", new Uint8Array(cborEncoder.encode(new Map([[1, 2], [3, -7]]))).buffer],
			]);
			return assert.isRejected(packedAttestation.validateFn.call({ authnrData }), Error, "does not match credential public key algorithm -7");
		});
	});

	describe("cryptoParams", function() {
		const rejected = {
			"Ed25519 none": [-7, -257],
			"ES384 none": "default",
			"ES512 packed-self": "default",
			"ES256 none": [-8, -35],
			"Ed25519 packed-basic:ES256-cert": [-7],
		};
		Object.entries(rejected).forEach(([name, cryptoParams]) => {
			it(`rejects ${name} with cryptoParams ${JSON.stringify(cryptoParams)}`, function() {
				return assert.isRejected(register(name, cryptoParams), Error, "is not one of the allowed cryptoParams");
			});
		});

		const accepted = {
			"ES256 none": "default",
			"Ed25519 none": [-8],
			"ES384 packed-self": [-35],
			"ES256 packed-basic:Ed25519-key-ECDSA-CA-cert": [-7],
		};
		Object.entries(accepted).forEach(([name, cryptoParams]) => {
			it(`accepts ${name} with cryptoParams ${JSON.stringify(cryptoParams)}`, async function() {
				assert.instanceOf(await register(name, cryptoParams), Fido2AttestationResult);
			});
		});

		describe("default", function() {
			it("offers ES256, RS256 and EdDSA in this order", async function() {
				const { pubKeyCredParams } = await new Fido2Lib().attestationOptions();
				assert.deepEqual(pubKeyCredParams, [-7, -257, -8].map((alg) => ({ type: "public-key", alg })));
			});

			["Ed25519 none", "Ed25519 packed-self", "Ed25519 packed-basic:ES256-cert"].forEach((name) => {
				it(`registers and logs in with ${name}`, async function() {
					const reg = await register(name, "default");
					assert.strictEqual(reg.authnrData.get("credentialPublicKeyJwk").crv, "Ed25519");
					const pem = reg.authnrData.get("credentialPublicKeyPem");
					assert.instanceOf(await login(name, pem), Fido2AssertionResult);
					await assert.isRejected(
						login(name, pem, tamper(algorithmResponses[name].assertion.signature)),
						Error,
						"signature validation failed",
					);
				});
			});

			it("accepts RS256 and rejects RS384 and RS512", async function() {
				const [key] = await getRsaKeys();
				assert.instanceOf(await register(await rsaResponse(key, -257), "default"), Fido2AttestationResult);
				for (const alg of [-258, -259]) {
					await assert.isRejected(
						register(await rsaResponse(key, alg), "default"),
						Error,
						`credential public key algorithm ${alg} is not one of the allowed cryptoParams`,
					);
				}
			});
		});

		it("rejects an RS1 credential even when -65535 is allowed", function() {
			return assert.isRejected(register("RS1 none", [-65535]), Error, "RS1 (RSA with SHA-1) credential keys are not supported");
		});
	});
});
