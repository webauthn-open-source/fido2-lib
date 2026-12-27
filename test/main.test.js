// Testing lib
import * as chai from "chai";
import * as chaiAsPromised from "chai-as-promised";

// Helpers
import * as h from "./helpers/fido2-helpers.js";
import { Stub } from "./helpers/stub.js";
import { packedSelfAttestationResponse } from "./fixtures/packedSelfAttestationData.js";
import { tpmEccAttestation } from "./fixtures/tpmEccAttestation.js";
import { safetyNet } from "./fixtures/jwsCertificateHash.js";


// Test subject
import {
	arrayBufferEquals,
	abToBuf,
	androidSafetyNetAttestation,
	appleAttestation,
	appendBuffer,
	coerceToArrayBuffer,
	coerceToBase64Url,
	Fido2AssertionResult,
	Fido2AttestationResult,
	fidoU2fAttestation,
	MdsCollection,
	MdsEntry,
	noneAttestation,
	packedAttestation,
	PublicKey,
	tools,
	tpmAttestation,
	Fido2Lib
} from "../lib/main.js";
chai.use(chaiAsPromised.default);
const { assert } = chai;

// Test subject
function restoreAttestationFormats() {
	// add 'none' attestation format
	Fido2Lib.addAttestationFormat(
		noneAttestation.name,
		noneAttestation.parseFn,
		noneAttestation.validateFn,
	);
	// add 'u2f' attestation format
	Fido2Lib.addAttestationFormat(
		fidoU2fAttestation.name,
		fidoU2fAttestation.parseFn,
		fidoU2fAttestation.validateFn,
	);
	// add 'packed' attestation format
	Fido2Lib.addAttestationFormat(
		packedAttestation.name,
		packedAttestation.parseFn,
		packedAttestation.validateFn
	);
	// add 'tpm' attestation format
	Fido2Lib.addAttestationFormat(
		tpmAttestation.name,
		tpmAttestation.parseFn,
		tpmAttestation.validateFn
	);
	// add 'android-safetynet' attestation format
	Fido2Lib.addAttestationFormat(
		androidSafetyNetAttestation.name,
		androidSafetyNetAttestation.parseFn,
		androidSafetyNetAttestation.validateFn
	);
	// add 'apple' attestation format
	Fido2Lib.addAttestationFormat(
		appleAttestation.name,
		appleAttestation.parseFn,
		appleAttestation.validateFn
	);
}

// raw authenticator data flag bits: UP 0x01, BE 0x08, BS 0x10
const validBackupFlags = [
	["neither BE nor BS", 0x01, ["UP"]],
	["BE only", 0x09, ["UP", "BE", "RFU3"]],
	["BE and BS", 0x19, ["UP", "BE", "RFU3", "BS", "RFU4"]],
];
const backupStateWithoutEligibility = "expected Backup State (BS) flag not to be set if Backup Eligibility (BE) is not set";

describe("Fido2Lib", function() {
	it("can create FIDO server object", function() {
		const fs = new Fido2Lib();
		assert.instanceOf(fs, Fido2Lib);
		assert.isFunction(fs.attestationOptions);
		assert.isFunction(fs.attestationResult);
		assert.isFunction(fs.assertionOptions);
		assert.isFunction(fs.assertionResult);
	});

	describe("config", function() {
		it("can config timeout", function() {
			const fs = new Fido2Lib({
				timeout: 42,
			});
			assert.strictEqual(fs.config.timeout, 42);
		});

		it("can config zero timeout", function() {
			const fs = new Fido2Lib({
				timeout: 0,
			});
			assert.strictEqual(fs.config.timeout, 0);
		});

		it("has default timeout", function() {
			const fs = new Fido2Lib();
			assert.strictEqual(fs.config.timeout, 300000);
		});

		it("throws on bad timeout", function() {
			assert.throws(function() {
				new Fido2Lib({
					timeout: "foo",
				});
			}, TypeError, "expected timeout to be number, got: foo");
		});

		it("throws on NaN timeout", function() {
			assert.throws(function() {
				new Fido2Lib({
					timeout: NaN,
				});
			}, RangeError, "timeout should be zero or positive integer");
		});

		it("throws on floating point timeout", function() {
			assert.throws(function() {
				new Fido2Lib({
					timeout: 3.14,
				});
			}, RangeError, "timeout should be zero or positive integer");
		});

		it("throws on negative timeout", function() {
			assert.throws(function() {
				new Fido2Lib({
					timeout: -1,
				});
			}, RangeError, "timeout should be zero or positive integer");
		});

		it("can config rpId", function() {
			const fs = new Fido2Lib({
				rpId: "example.com",
			});
			assert.strictEqual(fs.config.rpId, "example.com");
		});

		it("throws on bad rpId", function() {
			assert.throws(function() {
				new Fido2Lib({
					rpId: -1,
				});
			}, TypeError, "expected rpId to be string, got: -1");
		});

		it("can config rpName", function() {
			const fs = new Fido2Lib({
				rpName: "ACME",
			});
			assert.strictEqual(fs.config.rpName, "ACME");
		});

		it("has default rpName", function() {
			const fs = new Fido2Lib();
			assert.strictEqual(fs.config.rpName, "Anonymous Service");
		});

		it("throws on bad rpName", function() {
			assert.throws(function() {
				new Fido2Lib({
					rpName: -1,
				});
			}, TypeError, "expected rpName to be string, got: -1");
		});

		it("can config rpIcon", function() {
			const fs = new Fido2Lib({
				rpIcon: "https://example.com/foo.png",
			});
			assert.strictEqual(fs.config.rpIcon, "https://example.com/foo.png");
		});

		it("throws on bad rpIcon", function() {
			assert.throws(function() {
				new Fido2Lib({
					rpIcon: -1,
				});
			}, TypeError, "expected rpIcon to be string, got: -1");
		});

		it("can config challengeSize", function() {
			const fs = new Fido2Lib({
				challengeSize: 128,
			});
			assert.strictEqual(fs.config.challengeSize, 128);
		});

		it("has default challengeSize", function() {
			const fs = new Fido2Lib();
			assert.strictEqual(fs.config.challengeSize, 64);
		});

		it("throws if challengeSize too small", function() {
			assert.throws(function() {
				new Fido2Lib({
					challengeSize: 31,
				});
			}, RangeError, "challenge size too small");
		});

		it("throws on bad challengeSize", function() {
			assert.throws(function() {
				new Fido2Lib({
					challengeSize: "foo",
				});
			}, TypeError, "expected challengeSize to be number, got: foo");
		});

		it("can config direct attestation", function() {
			const fs = new Fido2Lib({
				attestation: "direct",
			});
			assert.strictEqual(fs.config.attestation, "direct");
		});

		it("can config indirect attestation", function() {
			const fs = new Fido2Lib({
				attestation: "indirect",
			});
			assert.strictEqual(fs.config.attestation, "indirect");
		});

		it("can config none attestation", function() {
			const fs = new Fido2Lib({
				attestation: "none",
			});
			assert.strictEqual(fs.config.attestation, "none");
		});

		it("can config defautl attestation", function() {
			const fs = new Fido2Lib();
			assert.strictEqual(fs.config.attestation, "none");
		});

		it("throws on bad attestation string", function() {
			assert.throws(function() {
				new Fido2Lib({
					attestation: "foo",
				});
			}, TypeError, "expected attestation to be 'direct', 'indirect', 'enterprise', or 'none', got: foo");
		});

		it("throws on bad attestation type", function() {
			assert.throws(function() {
				new Fido2Lib({
					attestation: -1,
				});
			}, TypeError, "expected attestation to be 'direct', 'indirect', 'enterprise', or 'none', got: -1");
		});

		it("can config authenticatorAttachment to platform", function() {
			const fs = new Fido2Lib({
				authenticatorAttachment: "platform",
			});
			assert.strictEqual(fs.config.authenticatorAttachment, "platform");
		});

		it("can config authenticatorAttachment to cross-platform", function() {
			const fs = new Fido2Lib({
				authenticatorAttachment: "cross-platform",
			});
			assert.strictEqual(fs.config.authenticatorAttachment, "cross-platform");
		});

		it("throws if authenticatorAttachment isn't platform or cross-platform", function() {
			assert.throws(function() {
				new Fido2Lib({
					authenticatorAttachment: "bob",
				});
			}, TypeError, "expected authenticatorAttachment to be 'platform', or 'cross-platform', got: bob");
		});

		it("can config authenticatorRequireResidentKey to false", function() {
			let fs = new Fido2Lib({
				authenticatorRequireResidentKey: false,
			});
			assert.strictEqual(fs.config.authenticatorRequireResidentKey, false);
		});

		it("can config authenticatorRequireResidentKey to true", function() {
			const fs = new Fido2Lib({
				authenticatorRequireResidentKey: true,
			});
			assert.strictEqual(fs.config.authenticatorRequireResidentKey, true);
		});

		it("throws if authenticatorRequireResidentKey is non-boolean", function() {
			assert.throws(function() {
				new Fido2Lib({
					authenticatorRequireResidentKey: 0,
				});
			}, TypeError, "expected authenticatorRequireResidentKey to be boolean, got: 0");
		});

		it("can config authenticatorUserVerification to discouraged", function() {
			let fs = new Fido2Lib({
				authenticatorUserVerification: "discouraged",
			});
			assert.strictEqual(fs.config.authenticatorUserVerification, "discouraged");
		});

		it("can config authenticatorUserVerification to preferred", function() {
			const fs = new Fido2Lib({
				authenticatorUserVerification: "preferred",
			});
			assert.strictEqual(
				fs.config.authenticatorUserVerification,
				"preferred",
			);
		});

		it("can config authenticatorUserVerification to required", function() {
			const fs = new Fido2Lib({
				authenticatorUserVerification: "required",
			});
			assert.strictEqual(fs.config.authenticatorUserVerification, "required");
		});

		it("throws if authenticatorUserVerification is not required, preferred, or discouraged", function() {
			assert.throws(function() {
				new Fido2Lib({
					authenticatorUserVerification: "bob",
				});
			}, TypeError, "expected authenticatorUserVerification to be 'required', 'preferred', or 'discouraged', got: bob");
		});

		it("can config cryptoParams order", function() {
			const fs = new Fido2Lib({
				cryptoParams: [-257, -7],
			});
			assert.deepEqual(fs.config.cryptoParams, [-257, -7]);
		});

		it("can config cryptoParams value", function() {
			const fs = new Fido2Lib({
				cryptoParams: [-8],
			});
			assert.deepEqual(fs.config.cryptoParams, [-8]);
		});

		it("can config cryptoParams value", function() {
			const fs = new Fido2Lib();
			assert.deepEqual(fs.config.cryptoParams, [-7, -257, -8]);
		});

		it("throws on bad cryptoParams", function() {
			assert.throws(function() {
				new Fido2Lib({
					cryptoParams: "bob",
				});
			}, TypeError, "expected cryptoParams to be Array, got: bob");
		});

		it("throws on bad value inside cryptoParams", function() {
			assert.throws(function() {
				new Fido2Lib({
					cryptoParams: [-7, "bob", -257],
				});
			}, TypeError, "expected cryptoParam to be number, got: bob");
		});

		it("throws on empty cryptoParams", function() {
			assert.throws(function() {
				new Fido2Lib({
					cryptoParams: [],
				});
			}, TypeError, "cryptoParams must have at least one element");
		});
	});

	describe("attestationOptions", function() {
		let serv;
		beforeEach(function() {
			serv = new Fido2Lib();
		});

		it("returns excludeCredentials with ArrayBuffer ids", async function() {
			const id = new Uint8Array([1, 2, 3]).buffer;
			const opts = await serv.attestationOptions({
				excludeCredentials: [
					{ type: "public-key", id: "dGVzdA", transports: ["hybrid", "internal"] },
					{ type: "public-key", id },
				],
			});
			assert.strictEqual(opts.excludeCredentials.length, 2);
			assert.isTrue(arrayBufferEquals(opts.excludeCredentials[0].id, new Uint8Array([0x74, 0x65, 0x73, 0x74]).buffer));
			assert.deepEqual(opts.excludeCredentials[0].transports, ["hybrid", "internal"]);
			assert.isTrue(arrayBufferEquals(opts.excludeCredentials[1].id, id));
			assert.isFalse("transports" in opts.excludeCredentials[1]);
		});

		it("omits excludeCredentials when not given", async function() {
			const opts = await serv.attestationOptions();
			assert.isFalse("excludeCredentials" in opts);
		});

		const invalidExcludeCredentials = {
			"a non-array": [{ type: "public-key", id: "dGVzdA" }][0],
			"a wrong type": [{ type: "password", id: "dGVzdA" }],
			"a missing id": [{ type: "public-key" }],
			"an empty id": [{ type: "public-key", id: "" }],
			"non-string transports": [{ type: "public-key", id: "dGVzdA", transports: [1] }],
			"a null entry": [null],
		};
		Object.entries(invalidExcludeCredentials).forEach(([desc, excludeCredentials]) => {
			it(`rejects excludeCredentials with ${desc}`, function() {
				return assert.isRejected(serv.attestationOptions({ excludeCredentials }), TypeError);
			});
		});

		it("returns options", function() {
			return serv.attestationOptions().then((opts) => {
				assert.isObject(opts);
			});
		});

		it("returns a challenge", function() {
			return serv.attestationOptions().then((opts) => {
				assert.instanceOf(opts.challenge, ArrayBuffer);
				assert.strictEqual(opts.challenge.byteLength, 64);
			});
		});

		it("returns a timeout", function() {
			return serv.attestationOptions().then((opts) => {
				assert.isNumber(opts.timeout);
				assert.strictEqual(opts.timeout, 300000);
			});
		});

		it("picks up values from constructors options", function() {
			serv = new Fido2Lib({
				timeout: 42,
				rpId: "example.com",
				rpName: "ACME",
				rpIcon: "https://example.com/logo.png",
				challengeSize: 128,
				attestation: "none",
				cryptoParams: [-8, -9],
				authenticatorAttachment: "platform",
				authenticatorRequireResidentKey: false,
				authenticatorUserVerification: "required",
			});

			return serv.attestationOptions().then((opts) => {
				assert.isObject(opts);
				assert.isNumber(opts.timeout);
				assert.strictEqual(opts.timeout, 42);
				assert.isObject(opts.rp);
				assert.isString(opts.rp.id);
				assert.strictEqual(opts.rp.id, "example.com");
				assert.isString(opts.rp.name);
				assert.strictEqual(opts.rp.name, "ACME");
				assert.isString(opts.rp.icon);
				assert.strictEqual(opts.rp.icon, "https://example.com/logo.png");
				assert.instanceOf(opts.challenge, ArrayBuffer);
				assert.strictEqual(opts.challenge.byteLength, 128);
				assert.isArray(opts.pubKeyCredParams);
				assert.strictEqual(opts.pubKeyCredParams.length, 2);
				assert.deepEqual(opts.pubKeyCredParams, [
					{
						type: "public-key",
						alg: -8,
					}, {
						type: "public-key",
						alg: -9,
					},
				]);
				assert.isNumber(opts.timeout);
				assert.strictEqual(opts.timeout, 42);
				assert.isObject(opts.authenticatorSelection);
				assert.isString(opts.authenticatorSelection.authenticatorAttachment);
				assert.strictEqual(opts.authenticatorSelection.authenticatorAttachment, "platform");
				assert.isBoolean(opts.authenticatorSelection.requireResidentKey);
				assert.strictEqual(opts.authenticatorSelection.requireResidentKey, false);
				assert.isString(opts.authenticatorSelection.userVerification);
				assert.strictEqual(opts.authenticatorSelection.userVerification, "required");
				assert.isString(opts.attestation);
				assert.strictEqual(opts.attestation, "none");
			});
		});

		it("accepts extraData and returns rawChallenge", async function() {
			const extraData = new Uint8Array([0x1, 0x2, 0x3, 0x4]).buffer;
			const opts = await serv.attestationOptions({
				extraData,
			});

			const challenge = opts.challenge;
			const calculatedChallenge = await tools.hashDigest(
				appendBuffer(opts.rawChallenge, extraData),
			);
			assert.isTrue(arrayBufferEquals(challenge, calculatedChallenge), "extraData hashes match");
		});
	});

	describe("result of credential.toJSON()", function() {
		const origin = "https://localhost:8443";
		const challenge = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
		// differs between base64url and base64, and needs two padding characters
		const credId = Uint8Array.from({ length: 31 }, (_, i) => [0xfb, 0xef, 0xff][i % 3]);
		const id = tools.base64.fromArrayBuffer(credId.buffer, true);
		const base64Id = tools.base64.fromArrayBuffer(credId.buffer);
		const otherId = tools.base64.fromArrayBuffer(new Uint8Array(31).buffer, true);
		const malformedIds = ["", "=", "==", "A", "AAAAA", "AA=", "AAA==", "AAAA=", "AA===", "A+_A", "AA AA", "AAAA\n", "AA=A", "\u00e4AAA",
			// decode to the same bytes as id
			id.slice(0, -1) + "x", base64Id.replace("w==", "x=="),
		];
		const malformed = (field) => `expected '${field}' field of request to be a non-empty base64url or base64 String`;
		const notAnId = "expected 'id' or 'rawId' field of request to be ArrayBuffer";
		let registrationJson, loginJson, publicKey;

		// nothing in the input may be changed, writing to it throws
		function parseFrozen(json) {
			return JSON.parse(json, (_key, value) => Object.freeze(value));
		}

		const register = (credential) => new Fido2Lib().attestationResult(
			credential,
			{ challenge, origin, factor: "first" },
		);
		const login = (credential, allowedId = id) => new Fido2Lib().assertionResult(
			credential,
			{
				challenge, origin, factor: "first", publicKey, prevCounter: 0, userHandle: "dXNlcg",
				allowCredentials: [{ type: "public-key", id: allowedId }],
			},
		);
		const ceremonies = {
			registration: [() => registrationJson, register, "id and credId were not the same"],
			login: [() => loginJson, login, "Credential ID does not match any value in allowCredentials"],
		};

		// comparable content of a result, without the request
		function contentOf(result) {
			return JSON.stringify([result.authnrData, result.clientData, result.audit], (_key, value) => {
				if (value instanceof ArrayBuffer) return tools.base64.fromArrayBuffer(value);
				return value instanceof Map || value instanceof Set ? [...value] : value;
			});
		}

		before(async function() {
			const { subtle } = tools.webcrypto;
			const base64url = (bytes) => tools.base64.fromArrayBuffer(Uint8Array.from(bytes).buffer, true);
			const clientData = (type) => new TextEncoder().encode(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
			const rpIdHash = new Uint8Array(await tools.hashDigest("localhost"));
			const pair = await subtle.generateKey(
				{ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
				true,
				["sign", "verify"],
			);
			const { n } = await subtle.exportKey("jwk", pair.publicKey);
			const cose = [
				0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00,
				0x20, 0x59, 0x01, 0x00, ...new Uint8Array(coerceToArrayBuffer(n, "n")), 0x21, 0x43, 1, 0, 1,
			];
			const authData = Uint8Array.from([...rpIdHash, 0x45, 0, 0, 0, 0, ...new Uint8Array(16), 0, credId.length, ...credId, ...cose]);
			const common = { id, rawId: id, authenticatorAttachment: "platform", type: "public-key" };
			registrationJson = JSON.stringify({
				...common,
				clientExtensionResults: { credProps: { rk: true } },
				response: {
					clientDataJSON: base64url(clientData("webauthn.create")),
					authenticatorData: base64url(authData),
					transports: ["hybrid", "internal"],
					publicKey: base64url(new Uint8Array(await subtle.exportKey("spki", pair.publicKey))),
					publicKeyAlgorithm: -257,
					attestationObject: base64url(tools.cbor.encode({ fmt: "none", attStmt: {}, authData })),
				},
			});

			const loginAuthData = Uint8Array.from([...rpIdHash, 0x05, 0, 0, 0, 1]);
			const loginClientData = clientData("webauthn.get");
			const signature = await subtle.sign(
				"RSASSA-PKCS1-v1_5",
				pair.privateKey,
				appendBuffer(loginAuthData.buffer, await tools.hashDigest(loginClientData.buffer)),
			);
			loginJson = JSON.stringify({
				...common,
				clientExtensionResults: {},
				response: {
					clientDataJSON: base64url(loginClientData),
					authenticatorData: base64url(loginAuthData),
					signature: base64url(new Uint8Array(signature)),
					userHandle: "dXNlcg",
				},
			});

			publicKey = (await register({ ...JSON.parse(registrationJson), rawId: credId.buffer })).authnrData.get("credentialPublicKeyPem");
		});

		it("registers and logs in", async function() {
			const registration = await register(parseFrozen(registrationJson));
			assert.instanceOf(registration, Fido2AttestationResult);
			assert.deepEqual(registration.authnrData.get("transports"), ["hybrid", "internal"]);
			assert.isTrue(arrayBufferEquals(registration.authnrData.get("credId"), credId.buffer));
			const assertion = await login(parseFrozen(loginJson));
			assert.instanceOf(assertion, Fido2AssertionResult);
			assert.isTrue(arrayBufferEquals(assertion.clientData.get("rawId"), credId.buffer));
			assert.strictEqual(assertion.authnrData.get("counter"), 1);
		});

		it("rejects a login with a signature over other data", function() {
			const credential = JSON.parse(loginJson);
			// same length and flags, but another counter
			const authenticatorData = new Uint8Array(coerceToArrayBuffer(credential.response.authenticatorData, "authenticatorData"));
			authenticatorData[36]++;
			credential.response.authenticatorData = tools.base64.fromArrayBuffer(authenticatorData.buffer, true);
			return assert.isRejected(login(credential), Error, "signature validation failed");
		});

		Object.entries(ceremonies).forEach(([name, [getJson, run, mismatch]]) => {
			const runWith = (fields) => run(parseFrozen(JSON.stringify({ ...JSON.parse(getJson()), ...fields })));

			it(`accepts base64url and base64 ids (${name})`, async function() {
				for (const value of [id, id + "==", base64Id, base64Id.replace("==", "")]) {
					for (const ids of [{ rawId: value }, { id: value, rawId: undefined }, { id: value, rawId: null }]) {
						const result = await runWith(ids);
						assert.isTrue(arrayBufferEquals(result.clientData.get("rawId"), credId.buffer));
					}
				}
			});

			it(`rejects malformed ids (${name})`, async function() {
				for (const value of malformedIds) {
					await assert.isRejected(runWith({ rawId: value }), TypeError, malformed("rawId"));
					await assert.isRejected(runWith({ rawId: undefined, id: value }), TypeError, malformed("id"));
				}
				for (const value of [0, 1, true, false, {}, [1]]) {
					await assert.isRejected(runWith({ rawId: value }), TypeError, notAnId);
					await assert.isRejected(runWith({ rawId: undefined, id: value }), TypeError, notAnId);
				}
				await assert.isRejected(runWith({ rawId: undefined, id: undefined }), TypeError, notAnId);
			});

			it(`rejects the id of another credential and prefers rawId (${name})`, async function() {
				await assert.isRejected(runWith({ rawId: otherId }), Error, mismatch);
				await assert.isRejected(runWith({ rawId: undefined, id: otherId }), Error, mismatch);
				await runWith({ id: otherId });
			});

			it(`accepts an ArrayBuffer rawId next to any id (${name})`, async function() {
				for (const value of [undefined, id, otherId, ...malformedIds]) {
					const result = await run({ ...parseFrozen(getJson()), rawId: credId.buffer, id: value });
					assert.strictEqual(result.request.rawId, credId.buffer);
				}
			});

			it(`accepts an ArrayBuffer id (${name})`, async function() {
				for (const rawId of [undefined, null, "", id, id + "="]) {
					const result = await run({ ...parseFrozen(getJson()), rawId, id: credId.buffer });
					assert.isTrue(arrayBufferEquals(result.clientData.get("rawId"), credId.buffer));
				}
			});

			it(`ignores the values of unused fields (${name})`, async function() {
				const expected = contentOf(await run(parseFrozen(getJson())));
				const { response } = JSON.parse(getJson());
				const unused = name === "registration" ? ["authenticatorData", "publicKey", "publicKeyAlgorithm"] : ["publicKey", "transports"];
				for (const bogus of [undefined, null, "", "bogus!", otherId, -7, {}, [1], { appid: true }]) {
					const result = await runWith({
						authenticatorAttachment: bogus,
						clientExtensionResults: bogus,
						response: { ...response, ...Object.fromEntries(unused.map((field) => [field, bogus])) },
					});
					assert.strictEqual(contentOf(result), expected);
				}
			});
		});

		it("rejects a login if the id is not allowed", function() {
			return assert.isRejected(login(parseFrozen(loginJson), otherId), Error, ceremonies.login[2]);
		});

		describe("transports", function() {
			async function transportsOf(topLevel, inResponse) {
				const credential = JSON.parse(registrationJson);
				credential.transports = topLevel;
				credential.response.transports = inResponse;
				return (await register(parseFrozen(JSON.stringify(credential)))).authnrData.get("transports");
			}

			it("are taken from the top level, else from the response", async function() {
				assert.deepEqual(await transportsOf(["usb"], ["nfc"]), ["usb"]);
				assert.deepEqual(await transportsOf([], ["nfc"]), []);
				assert.deepEqual(await transportsOf(undefined, ["nfc"]), ["nfc"]);
				assert.deepEqual(await transportsOf(null, ["nfc"]), ["nfc"]);
				assert.deepEqual(await transportsOf(undefined, []), []);
				assert.deepEqual(await transportsOf(["usb"], "ignored"), ["usb"]);
			});

			it("may be missing", async function() {
				assert.isUndefined(await transportsOf(undefined, undefined));
				assert.isUndefined(await transportsOf(undefined, null));
				assert.isNull(await transportsOf(null, undefined));
			});

			it("are validated in both places", async function() {
				for (const [value, message] of [
					["usb", "expected transports to be 'null' or 'array<string>'"],
					["", "expected transports to be 'null' or 'array<string>'"],
					[{}, "expected transports to be 'null' or 'array<string>'"],
					[["usb", 1], "expected transports[1] to be 'string'"],
				]) {
					await assert.isRejected(transportsOf(value, ["usb"]), Error, message);
					await assert.isRejected(transportsOf(undefined, value), Error, message);
				}
			});
		});
	});

	describe("attestationResult", function() {
		let serv;
		beforeEach(function() {
			serv = new Fido2Lib();
		});

		it("validates a credential request with 'none' attestation", async function() {
			const expectations = {
				challenge: "33EHav-jZ1v9qwH783aU-j0ARx6r5o-YHh-wd7C6jPbd7Wh6ytbIZosIIACehwf9-s6hXhySHO-HHUjEwZS29w",
				origin: "https://localhost:8443",
				factor: "either",
			};

			const res = await serv.attestationResult(
				h.lib.makeCredentialAttestationNoneResponse,
				expectations,
			);

			assert.instanceOf(res, Fido2AttestationResult);
			return res;
		});

		it("validates a credential request against several expected origins", async function() {
			const expectations = {
				challenge: "33EHav-jZ1v9qwH783aU-j0ARx6r5o-YHh-wd7C6jPbd7Wh6ytbIZosIIACehwf9-s6hXhySHO-HHUjEwZS29w",
				origin: ["https://localhost:8443", "android:apk-key-hash:abc"],
				rpId: "localhost",
				factor: "either",
			};

			const res = await serv.attestationResult(
				h.lib.makeCredentialAttestationNoneResponse,
				expectations,
			);

			assert.instanceOf(res, Fido2AttestationResult);
		});

		it("rejects a credential request whose origin matches none of the expected origins", function() {
			const expectations = {
				challenge: "33EHav-jZ1v9qwH783aU-j0ARx6r5o-YHh-wd7C6jPbd7Wh6ytbIZosIIACehwf9-s6hXhySHO-HHUjEwZS29w",
				origin: ["https://example.com", "android:apk-key-hash:abc"],
				rpId: "localhost",
				factor: "either",
			};

			return assert.isRejected(
				serv.attestationResult(h.lib.makeCredentialAttestationNoneResponse, expectations),
				Error,
				"clientData origin did not match expected origin",
			);
		});

		describe("credential id length", function() {
			// swaps the credential id of a 'none' attestation, which has no signature over it
			function resultWithCredIdLength(length) {
				const { response } = h.lib.makeCredentialAttestationNoneResponse;
				const attestation = tools.cbor.decode(new Uint8Array(response.attestationObject));
				const authData = new Uint8Array(attestation.authData);
				const oldLength = (authData[53] << 8) | authData[54];
				const rawId = new Uint8Array(length).fill(0xa5);
				attestation.authData = new Uint8Array([
					...authData.slice(0, 53),
					length >> 8,
					length & 0xff,
					...rawId,
					...authData.slice(55 + oldLength),
				]);

				return serv.attestationResult(
					{
						rawId: rawId.buffer,
						response: {
							attestationObject: new Uint8Array(tools.cbor.encode(attestation)).buffer,
							clientDataJSON: response.clientDataJSON,
						},
					},
					{
						challenge: "33EHav-jZ1v9qwH783aU-j0ARx6r5o-YHh-wd7C6jPbd7Wh6ytbIZosIIACehwf9-s6hXhySHO-HHUjEwZS29w",
						origin: "https://localhost:8443",
						factor: "either",
					},
				);
			}

			it("validates a credential id of 1023 bytes", async function() {
				const res = await resultWithCredIdLength(1023);
				assert.instanceOf(res, Fido2AttestationResult);
				assert.strictEqual(res.authnrData.get("credId").byteLength, 1023);
			});

			it("rejects a credential id of 1024 bytes", function() {
				return assert.isRejected(
					resultWithCredIdLength(1024),
					Error,
					"authnrData credId should be at most 1023 bytes, got 1024",
				);
			});
		});

		describe("credential type", function() {
			const respond = (extra) => serv.attestationResult({ ...h.lib.makeCredentialAttestationNoneResponse, ...extra }, {
				challenge: "33EHav-jZ1v9qwH783aU-j0ARx6r5o-YHh-wd7C6jPbd7Wh6ytbIZosIIACehwf9-s6hXhySHO-HHUjEwZS29w",
				origin: "https://localhost:8443",
				factor: "either",
			});

			it("accepts a missing type and 'public-key'", async function() {
				for (const extra of [{}, { type: undefined }, { type: "public-key" }]) {
					assert.instanceOf(await respond(extra), Fido2AttestationResult);
				}
			});

			it("rejects any other type", async function() {
				for (const type of ["password", "", null]) {
					await assert.isRejected(respond({ type }), TypeError, "expected 'type' field of request to be 'public-key', got " + type);
				}
			});
		});

		describe("'tpm' attestation with an ECC key", function() {
			function tpmEccResult(name) {
				const fixture = tpmEccAttestation[name];
				return serv.attestationResult(
					{
						rawId: coerceToArrayBuffer(fixture.rawId, "rawId"),
						response: {
							attestationObject: coerceToArrayBuffer(fixture.attestationObject, "attestationObject"),
							clientDataJSON: coerceToArrayBuffer(fixture.clientDataJSON, "clientDataJSON"),
						},
					},
					{
						challenge: fixture.challenge,
						origin: fixture.origin || "https://localhost:8443",
						rpId: fixture.rpId,
						factor: "either",
					},
				);
			}

			it("validates a credential request", async function() {
				const res = await tpmEccResult("valid");
				assert.instanceOf(res, Fido2AttestationResult);
				assert.strictEqual(res.audit.info.get("attestation-type"), "AttCA");
				assert.strictEqual(res.authnrData.get("pubArea").get("curve"), "P-256");
			});

			it("rejects a TPM key that doesn't match the credential key", function() {
				return assert.isRejected(tpmEccResult("pointMismatch"), Error, "tpm attestation: ECC point of WebAuthn credentialPublicKey and TPM publicArea did not match");
			});

			it("rejects a TPM key on another curve than the credential key", function() {
				return assert.isRejected(tpmEccResult("curveMismatch"), Error, "tpm attestation: ECC curve of WebAuthn credentialPublicKey and TPM publicArea did not match");
			});

			it("rejects an unsupported TPM ECC curve", function() {
				return assert.isRejected(tpmEccResult("unsupportedCurve"), Error, "tpm attestation: unsupported ECC curve");
			});

			it("validates a Windows Hello credential request", async function() {
				const res = await tpmEccResult("windowsHello");
				assert.instanceOf(res, Fido2AttestationResult);
				assert.strictEqual(res.authnrData.get("pubArea").get("curve"), "P-256");
				assert.strictEqual(res.authnrData.get("alg").algName, "RSASSA-PKCS1-v1_5_w_SHA1");
			});

			it("validates a Windows Hello credential request when WebCrypto refuses SHA-1", async function() {
				const subtle = tools.webcrypto.subtle;
				const verify = subtle.verify;
				subtle.verify = (alg, ...args) => alg.hash && alg.hash.name === "SHA-1" ? Promise.resolve(false) : verify.call(subtle, alg, ...args);
				try {
					const res = await tpmEccResult("windowsHello");
					assert.instanceOf(res, Fido2AttestationResult);
				} finally {
					subtle.verify = verify;
				}
			});

			it("validates a credential request whose certificate AAGUID matches", async function() {
				const res = await tpmEccResult("conformanceAaguidMatch");
				assert.instanceOf(res, Fido2AttestationResult);
				assert.isUndefined(res.authnrData.get("certInfo").get("qualifiedSignerHashType"));
			});

			it("rejects a credential request whose certificate AAGUID doesn't match", function() {
				return assert.isRejected(tpmEccResult("conformanceAaguidMismatch"), Error, "tpm attestation: authnrData AAGUID did not match AAGUID in attestation certificate");
			});
		});

		Object.entries({
			"fido-u2f": [h.lib.makeCredentialAttestationU2fResponse, {
				challenge: "Vu8uDqnkwOjd83KLj6Scn2BgFNLFbGR7Kq_XJJwQnnatztUR7XIBL7K8uMPCIaQmKw1MCVQ5aazNJFk7NakgqA",
				origin: "https://localhost:8443",
				factor: "either",
			}],
			"packed": [h.lib.makeCredentialAttestationPackedResponse, {
				challenge: "uVX88IgRa0SSrMIRT_q7cRcdfgfRBxCgn_pkpUAnXJK2zOb307wd1OLXQ0AuNaMtBR3amk6HYzp-_VxJTPpwGw",
				origin: "https://webauthn.org",
				factor: "either",
			}],
		}).forEach(([fmt, [response, expectations]]) => {
			it(`validates a credential request with '${fmt}' attestation that was not requested`, async function() {
				const res = await serv.attestationResult(response, expectations);
				assert.instanceOf(res, Fido2AttestationResult);
				assert.strictEqual(res.authnrData.get("fmt"), fmt);
				assert.strictEqual(res.audit.info.get("attestation-type"), "basic");
			});
		});

		it("validates a packed credential that has self attestation", async function() {
			const expectations = {
				challenge: "zBNZ9XmBj4cu7xxYI_uSJauAj89yOTZX1xEqKxhQydhYCTdoKB0k8bzs3llRrBxQlNn3WyRovWvYAXmuIiswLQ",
				origin: "http://localhost:3000",
				factor: "either",
			};

			const parsedPackedSelfAttestationResponse = {
				...packedSelfAttestationResponse,
				id: tools.base64.toArrayBuffer(packedSelfAttestationResponse.id),
				rawId: tools.base64.toArrayBuffer(packedSelfAttestationResponse.rawId),
				response: {
					attestationObject: tools.base64.toArrayBuffer(packedSelfAttestationResponse.response.attestationObject),
					clientDataJSON: tools.base64.toArrayBuffer(packedSelfAttestationResponse.response.clientDataJSON),
				},
			};

			const res = await serv.attestationResult(
				parsedPackedSelfAttestationResponse,
				expectations,
			);

			assert.instanceOf(res, Fido2AttestationResult);
			return res;
		});

		it("validates a credential request with 'android-safetynet' attestation", function() {
			const serv = new Fido2Lib();
			const expectations = {
				challenge: "NrRzgRhGy5Y0NlKNhEAqs4ZFVgNGtN49ZyCTOfLk8G1EPY3vnN3zasIZynlCAyUOLdB3-AALfy1XG2MiVps_Vw",
				origin: "https://contubernio.tic.udc.es",
				factor: "second",
			};

			const makeCredentialAttestationSafetyNetResponse = {
				rawId: coerceToArrayBuffer("AcaOtf577JrxNa9lHZ9g1Npx2YgKhU0w-F_fFkzbOZNZRmh4_S4NFXBBOH75Jf5NS76jK9vcuRiamDIn63Jxxw0","rawId"),
				response: {
					attestationObject: coerceToArrayBuffer(
						"o2NmbXRxYW5kcm9pZC1zYWZldHluZXRnYXR0U3RtdKJjdmVyaTIwMTgxNzAxN2hyZXNwb25zZVkU3mV5SmhiR2NpT2lKU1V6STFOaUlzSW5nMVl5STZXeUpOU1VsR2EzcERRMEpJZFdkQmQwbENRV2RKVWtGT1kxTnJhbVJ6Tlc0MkswTkJRVUZCUVVGd1lUQmpkMFJSV1VwTGIxcEphSFpqVGtGUlJVeENVVUYzVVdwRlRFMUJhMGRCTVZWRlFtaE5RMVpXVFhoSWFrRmpRbWRPVmtKQmIxUkdWV1IyWWpKa2MxcFRRbFZqYmxaNlpFTkNWRnBZU2pKaFYwNXNZM3BGVkUxQ1JVZEJNVlZGUVhoTlMxSXhVbFJKUlU1Q1NVUkdVRTFVUVdWR2R6QjVUVVJCZUUxVVRYaE5WRkY0VGtSc1lVWjNNSGxOVkVGNFRWUkZlRTFVVVhoT1JHeGhUVWQzZUVONlFVcENaMDVXUWtGWlZFRnNWbFJOVWsxM1JWRlpSRlpSVVVsRmQzQkVXVmQ0Y0ZwdE9YbGliV3hvVFZKWmQwWkJXVVJXVVZGSVJYY3hUbUl6Vm5Wa1IwWndZbWxDVjJGWFZqTk5VazEzUlZGWlJGWlJVVXRGZDNCSVlqSTVibUpIVldkVVJYaEVUVkp6ZDBkUldVUldVVkZFUlhoS2FHUklVbXhqTTFGMVdWYzFhMk50T1hCYVF6VnFZakl3ZDJkbl"+
						"JXbE5RVEJIUTFOeFIxTkpZak5FVVVWQ1FWRlZRVUUwU1VKRWQwRjNaMmRGUzBGdlNVSkJVVU5YUlhKQ1VWUkhXa2RPTVdsYVlrNDVaV2hTWjJsbVYwSjRjV2t5VUdSbmVIY3dNMUEzVkhsS1dtWk5lR3B3TlV3M2FqRkhUbVZRU3pWSWVtUnlWVzlKWkRGNVEwbDVRazE1ZUhGbllYcHhaM1J3V0RWWGNITllWelJXWmsxb1NtSk9NVmt3T1hGNmNYQTJTa1FyTWxCYVpHOVVWVEZyUmxKQlRWZG1UQzlWZFZwMGF6ZHdiVkpZWjBkdE5XcExSSEphT1U1NFpUQTBkazFaVVhJNE9FNXhkMWN2YTJaYU1XZFVUMDVKVlZRd1YzTk1WQzgwTlRJeVFsSlhlR1ozZUdNelVVVXhLMVJMVjJ0TVEzSjJaV3MyVjJ4SmNYbGhRelV5VnpkTlJGSTRUWEJHWldKNWJWTkxWSFozWmsxU2QzbExVVXhVTUROVlREUjJkRFE0ZVVWak9ITndOM2RVUVVoTkwxZEVaemhSYjNSaGNtWTRUMEpJYTI1dldqa3lXR2wyYVdGV05uUlJjV2hTVDBoRFptZHRia05ZYVhobVZ6QjNSVmhEZG5GcFRGUmlVWFJWWWt4elV5ODRTVkowWkZocmNGRkNPVUZuVFVKQlFVZHFaMmRLV1UxSlNVTldSRUZQUW1kT1ZraFJPRUpCWmpo"+
						"RlFrRk5RMEpoUVhkRmQxbEVWbEl3YkVKQmQzZERaMWxKUzNkWlFrSlJWVWhCZDBWM1JFRlpSRlpTTUZSQlVVZ3ZRa0ZKZDBGRVFXUkNaMDVXU0ZFMFJVWm5VVlUyUkVoQ2QzTkJkbUkxTTJjdlF6QTNjSEpVZG5aM1RsRlJURmwzU0hkWlJGWlNNR3BDUW1kM1JtOUJWVzFPU0RSaWFFUnllal"+
						"YyYzFsS09GbHJRblZuTmpNd1NpOVRjM2RhUVZsSlMzZFpRa0pSVlVoQlVVVkZWMFJDVjAxRFkwZERRM05IUVZGVlJrSjZRVUpvYUhSdlpFaFNkMDlwT0haaU1rNTZZME0xZDJFeWEzVmFNamwyV25rNWJtUklUWGhpZWtWM1MzZFpTVXQzV1VKQ1VWVklUVUZMUjBneWFEQmtTRUUyVEhrNWQyRXlhM1ZhTWpsMlduazVibU16U1hsTU1HUlZWWHBHVUUxVE5XcGpibEYzU0ZGWlJGWlNNRkpDUWxsM1JrbEpVMWxZVWpCYVdFNHdURzFHZFZwSVNuWmhWMUYxV1RJNWRFMURSVWRCTVZWa1NVRlJZVTFDWjNkRFFWbEhXalJGVFVGUlNVTk5RWGRIUTJselIwRlJVVUl4Ym10RFFsRk5kMHgzV1VSV1VqQm1Ra05uZDBwcVFXdHZRMHRuU1VsWlpXRklVakJqUkc5MlRESk9lV0pETlhkaE1tdDFXakk1ZGxwNU9VaFdSazE0VkhwRmRWa3pTbk5OU1VsQ1FrRlpTMHQzV1VKQ1FVaFhaVkZKUlVGblUwSTVVVk5DT0dkRWQwRklZMEU1YkhsVlREbEdNMDFEU1ZWV1FtZEpUVXBTVjJwMVRrNUZlR3Q2ZGprNFRVeDVRVXg2UlRkNFdrOU5RVUZCUm5adWRYa3dXbmRCUVVKQlRVRlRSRUpIUVdsRlFUZGxMe"+
						"kJaVW5VemQwRkdiVmRJTWpkTk1uWmlWbU5hTDIxeWNDczBjbVpaWXk4MVNWQktNamxHTm1kRFNWRkRia3REUTBGaFkxWk9aVmxhT0VORFpsbGtSM0JDTWtkelNIaDFUVTlJYTJFdlR6UXhhbGRsUml0NlowSXhRVVZUVlZwVE5uYzNjeloyZUVWQlNESkxhaXRMVFVSaE5XOUxLekpOYzNoMFZDOVVUVFZoTVhSdlIyOUJRVUZDWWpVM2MzUktUVUZCUVZGRVFVVlpkMUpCU1dkRldHSnBiMUJpU25BNWNVTXdSR295TlRoRVJrZFRVazFCVlN0YVFqRkZhVlpGWW1KaUx6UlZkazVGUTBsQ2FFaHJRblF4T0haU2JqbDZSSFo1Y21aNGVYVmtZMGhVVDFOc00yZFVZVmxCTHpkNVZDOUNhVWcwVFVFd1IwTlRjVWRUU1dJelJGRkZRa04zVlVGQk5FbENRVkZFU1VGalVVSnNiV1E0VFVWblRHUnljbkpOWWtKVVEzWndUVmh6ZERVcmQzZ3lSR3htWVdwS1RrcFZVRFJxV1VacVdWVlJPVUl6V0RSRk1ucG1ORGx1V0ROQmVYVmFSbmhCY1U5U2JtSnFMelZxYTFrM1lUaHhUVW93YWpFNWVrWlBRaXR4WlhKNFpXTXdibWh0T0dkWmJFeGlVVzAyYzB0Wk4xQXdaWGhtY2pkSWRVc3pUV3RRTVhCbFl6RTBk"+
						"MFpGVldGSGNVUjNWV0pIWjJ3dmIybDZNemhHV0VORkswTlhPRVV4VVVGRlZXWjJZbEZRVkZsaVMzaFphaXQwUTA1c2MzTXdZbFJUYjB3eVdqSmtMMm96UW5CTU0wMUdkekI1ZUZOTEwxVlVjWGxyVEhJeVFTOU5aR2hLVVcxNGFTdEhLMDFMVWxOelVYSTJNa0Z1V21GMU9YRTJXVVp2YVNz"+
						"NVFVVklLMEUwT0ZoMFNYbHphRXg1UTFSVk0waDBLMkZMYjJoSGJuaEJOWFZzTVZoU2JYRndPRWgyWTBGME16bFFPVFZHV2tkR1NtVXdkWFpzZVdwUGQwRjZXSFZOZFRkTksxQlhVbU1pTENKTlNVbEZVMnBEUTBGNlMyZEJkMGxDUVdkSlRrRmxUekJ0Y1VkT2FYRnRRa3BYYkZGMVJFRk9RbWRyY1docmFVYzVkekJDUVZGelJrRkVRazFOVTBGM1NHZFpSRlpSVVV4RmVHUklZa2M1YVZsWGVGUmhWMlIxU1VaS2RtSXpVV2RSTUVWblRGTkNVMDFxUlZSTlFrVkhRVEZWUlVOb1RVdFNNbmgyV1cxR2MxVXliRzVpYWtWVVRVSkZSMEV4VlVWQmVFMUxVako0ZGxsdFJuTlZNbXh1WW1wQlpVWjNNSGhPZWtFeVRWUlZkMDFFUVhkT1JFcGhSbmN3ZVUxVVJYbE5WRlYzVFVSQmQwNUVTbUZOUlVsNFEzcEJTa0puVGxaQ1FWbFVRV3hXVkUxU05IZElRVmxFVmxGUlMwVjRWa2hpTWpsdVlrZFZaMVpJU2pGak0xRm5WVEpXZVdSdGJHcGFXRTE0UlhwQlVrSm5UbFpDUVUxVVEydGtWVlY1UWtSUlUwRjRWSHBGZDJkblJXbE5RVEJIUTFOeFIxTkpZak5FVVVWQ1FWRlZRVUUwU1VKRWQwRjNaMmRGUzB"+
						"GdlNVSkJVVVJSUjAwNVJqRkpkazR3TlhwclVVODVLM1JPTVhCSlVuWktlbnA1VDFSSVZ6VkVla1ZhYUVReVpWQkRiblpWUVRCUmF6STRSbWRKUTJaTGNVTTVSV3R6UXpSVU1tWlhRbGxyTDJwRFprTXpVak5XV2sxa1V5OWtUalJhUzBORlVGcFNja0Y2UkhOcFMxVkVlbEp5YlVKQ1NqVjNkV1JuZW01a1NVMVpZMHhsTDFKSFIwWnNOWGxQUkVsTFoycEZkaTlUU2tndlZVd3JaRVZoYkhST01URkNiWE5MSzJWUmJVMUdLeXRCWTNoSFRtaHlOVGx4VFM4NWFXdzNNVWt5WkU0NFJrZG1ZMlJrZDNWaFpXbzBZbGhvY0RCTVkxRkNZbXA0VFdOSk4wcFFNR0ZOTTFRMFNTdEVjMkY0YlV0R2MySnFlbUZVVGtNNWRYcHdSbXhuVDBsbk4zSlNNalY0YjNsdVZYaDJPSFpPYld0eE4zcGtVRWRJV0d0NFYxazNiMGM1YWl0S2ExSjVRa0ZDYXpkWWNrcG1iM1ZqUWxwRmNVWktTbE5RYXpkWVFUQk1TMWN3V1RONk5XOTZNa1F3WXpGMFNrdDNTRUZuVFVKQlFVZHFaMmRGZWsxSlNVSk1la0ZQUW1kT1ZraFJPRUpCWmpoRlFrRk5RMEZaV1hkSVVWbEVWbEl3YkVKQ1dYZEdRVmxKUzNkWlFrSlJWVWhCZD"+
						"BWSFEwTnpSMEZSVlVaQ2QwMURUVUpKUjBFeFZXUkZkMFZDTDNkUlNVMUJXVUpCWmpoRFFWRkJkMGhSV1VSV1VqQlBRa0paUlVaS2FsSXJSelJSTmpncllqZEhRMlpIU2tGaWIwOTBPVU5tTUhKTlFqaEhRVEZWWkVsM1VWbE5RbUZCUmtwMmFVSXhaRzVJUWpkQllXZGlaVmRpVTJGTVpDOW"+
						"pSMWxaZFUxRVZVZERRM05IUVZGVlJrSjNSVUpDUTJ0M1NucEJiRUpuWjNKQ1owVkdRbEZqZDBGWldWcGhTRkl3WTBSdmRrd3lPV3BqTTBGMVkwZDBjRXh0WkhaaU1tTjJXak5PZVUxcVFYbENaMDVXU0ZJNFJVdDZRWEJOUTJWblNtRkJhbWhwUm05a1NGSjNUMms0ZGxrelNuTk1ia0p5WVZNMWJtSXlPVzVNTW1SNlkycEpkbG96VG5sTmFUVnFZMjEzZDFCM1dVUldVakJuUWtSbmQwNXFRVEJDWjFwdVoxRjNRa0ZuU1hkTGFrRnZRbWRuY2tKblJVWkNVV05EUVZKWlkyRklVakJqU0UwMlRIazVkMkV5YTNWYU1qbDJXbms1ZVZwWVFuWmpNbXd3WWpOS05VeDZRVTVDWjJ0eGFHdHBSemwzTUVKQlVYTkdRVUZQUTBGUlJVRkhiMEVyVG01dU56aDVObkJTYW1RNVdHeFJWMDVoTjBoVVoybGFMM0l6VWs1SGEyMVZiVmxJVUZGeE5sTmpkR2s1VUVWaGFuWjNVbFF5YVZkVVNGRnlNREptWlhOeFQzRkNXVEpGVkZWM1oxcFJLMnhzZEc5T1JuWm9jMDg1ZEhaQ1EwOUpZWHB3YzNkWFF6bGhTamw0YW5VMGRGZEVVVWc0VGxaVk5sbGFXaTlZZEdWRVUwZFZPVmw2U25GUWFsazRjVE5OUkhoeWVtM"+
						"XhaWEJDUTJZMWJ6aHRkeTkzU2pSaE1rYzJlSHBWY2paR1lqWlVPRTFqUkU4eU1sQk1Va3cyZFROTk5GUjZjek5CTWsweGFqWmllV3RLV1drNGQxZEpVbVJCZGt0TVYxcDFMMkY0UWxaaWVsbHRjVzEzYTIwMWVreFRSRmMxYmtsQlNtSkZURU5SUTFwM1RVZzFOblF5UkhaeGIyWjRjelpDUW1ORFJrbGFWVk53ZUhVMmVEWjBaREJXTjFOMlNrTkRiM05wY2xOdFNXRjBhaTg1WkZOVFZrUlJhV0psZERoeEx6ZFZTelIyTkZwVlRqZ3dZWFJ1V25veGVXYzlQU0pkZlEuZXlKdWIyNWpaU0k2SW05R2VVNWtTVzQwU204M1ZsbFVkRFJrUkVnMlYxRjZkalZ3TjFac1kwZzRhV3RHVmtoTE1EUmxjWE05SWl3aWRHbHRaWE4wWVcxd1RYTWlPakUxT1RFME16TTRNRGMxTmpRc0ltRndhMUJoWTJ0aFoyVk9ZVzFsSWpvaVkyOXRMbWR2YjJkc1pTNWhibVJ5YjJsa0xtZHRjeUlzSW1Gd2EwUnBaMlZ6ZEZOb1lUSTFOaUk2SWl0clVrSk1WM1ZuVm5wNE1sbFVjVEk1VGtneVJWSnVSRzlITlVOMlRrUnRNR2N5ZGsxUWNVUlFZbFU5SWl3aVkzUnpVSEp2Wm1sc1pVMWhkR05vSWpwMGNuVmxMQ0poY0d0"+
						"RFpYSjBhV1pwWTJGMFpVUnBaMlZ6ZEZOb1lUSTFOaUk2V3lJNFVERnpWekJGVUVwamMyeDNOMVY2VW5OcFdFdzJOSGNyVHpVd1JXUXJVa0pKUTNSaGVURm5NalJOUFNKZExDSmlZWE5wWTBsdWRHVm5jbWwwZVNJNmRISjFaU3dpWlhaaGJIVmhkR2x2YmxSNWNHVWlPaUpDUVZOSlF5Sjku"+
						"S3pKWWJYUEJUSUFvamFNbThqQ1hjR3E3ZU9COWxCMnV1LUlrMmNxU29HYzBYNnlTSUNVRlotNmJSbjAtcnZDS25zazlBN0Y0bkt0UUl0dDBsaFFPUnlLOFFuUUNINnFCYlM1NjQ4akt5cFNQXzNTaEdmbWhuRk1PWWU5UlpONDA0Vi0zWl8xR3BaeElvRjZ4VWZRR2UwSUU3UVd6TEcyN3daSlFDZWwwRzZtMXU0d2JBcWllN0dBRXV0Z0tTc0dxcXdYb3NldEZCQnFzUS1mbUk3Y0lEb3pVc01pbkw0ZmE1djkwQWsyZHFLSlFyclZqRWczdzJKYTNjdmo1X0dWMFpzUlVrdDlQY2E3TnBPaGUtejE4a0xCUGpkYlhJNlZLVW1QSjNrY2xmcVZtY1VvRGk4cXVVMW1wVlJ1VTRIdy1QU2VpMEtqUDVVYTI4UTZxZEs2U2pBaGF1dGhEYXRhWMXZV8JswNgrrG46LjoHvBP-XVNbLFy4fMYY3an12FPexUUAAAAAuT_ZYfLmRi-xIoIAIkfeeABBAcaOtf577JrxNa9lHZ9g1Npx2YgKhU0w-F_fFkzbOZNZRmh4_S4NFXBBOH75Jf5NS76jK9vcuRiamDIn63Jxxw2lAQIDJiABIVggKCVQt7mNWFnqmPUTz5n6zHuR1TMvb8RmmH0E3ILATSciWCCs8K3giniEnyLwfll7C8e1g1PPckAN8JXnGWUfHuGVEA",
						"attestationObject"
					),
					clientDataJSON: coerceToArrayBuffer("eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiTnJSemdSaEd5NVkwTmxLTmhFQXFzNFpGVmdOR3RONDlaeUNUT2ZMazhHMUVQWTN2bk4zemFzSVp5bmxDQXlVT0xkQjMtQUFMZnkxWEcyTWlWcHNfVnciLCJvcmlnaW4iOiJodHRwczpcL1wvY29udHViZXJuaW8udGljLnVkYy5lcyIsImFuZHJvaWRQYWNrYWdlTmFtZSI6ImNvbS5hbmRyb2lkLmNocm9tZSJ9","clientDataJSON"),
				},
			};

			return serv.attestationResult(
				makeCredentialAttestationSafetyNetResponse,
				expectations,
			).then((res) => {
				assert.instanceOf(res, Fido2AttestationResult);
				// audit must describe the attestation cert, not the intermediate behind it
				assert.strictEqual(res.audit.info.get("organization-name"), "Google LLC");
				assert.strictEqual(res.audit.info.get("attestation-type"), "none");
				assert.strictEqual(
					res.audit.warning.get("attesation-not-validated"),
					"android-safetynet is deprecated, its certificate chain is not validated",
				);
				return res;
			});
		});

		it("validates 'android-safetynet' attestation if the certificate is signed with another hash than the response", async function() {
			const res = await new Fido2Lib().attestationResult({
				rawId: coerceToArrayBuffer(safetyNet.rawId, "rawId"),
				response: safetyNet,
			}, {
				challenge: safetyNet.challenge,
				origin: "https://example.com",
				factor: "either",
			});
			assert.isTrue(res.authnrData.get("payload").ctsProfileMatch);
			assert.isTrue(res.audit.complete);
		});

		describe("forged 'android-safetynet' attestation", function() {
			const src = h.lib.makeCredentialAttestationSafetyNetResponse;
			const rawClientData = coerceToArrayBuffer(src.response.clientDataJSON, "clientDataJSON");
			const genuine = tools.cbor.decode(
				new Uint8Array(coerceToArrayBuffer(src.response.attestationObject, "attestationObject")),
			);
			const rawAuthnrData = coerceToArrayBuffer(genuine.authData, "authData");

			// nonce and payload are genuine-looking, so only the signing key is wrong
			async function forgeResponse(header) {
				const pair = await tools.webcrypto.subtle.generateKey(
					{
						name: "RSASSA-PKCS1-v1_5",
						modulusLength: 2048,
						publicExponent: new Uint8Array([1, 0, 1]),
						hash: "SHA-256",
					},
					true,
					["sign", "verify"],
				);
				const jwk = await tools.webcrypto.subtle.exportKey("jwk", pair.publicKey);
				delete jwk.ext;
				delete jwk.key_ops;

				const clientDataHash = await tools.hashDigest(rawClientData);
				const nonce = await tools.hashDigest(appendBuffer(rawAuthnrData, clientDataHash));
				const part = (obj) =>
					coerceToBase64Url(new TextEncoder().encode(JSON.stringify(obj)), "jws part");
				const signingInput = part({ alg: "RS256", jwk, ...header }) + "." + part({
					nonce: tools.base64.fromArrayBuffer(nonce),
					timestampMs: Date.now(),
					apkPackageName: "com.google.android.gms",
					ctsProfileMatch: true,
					basicIntegrity: true,
				});
				const sig = await tools.webcrypto.subtle.sign(
					"RSASSA-PKCS1-v1_5",
					pair.privateKey,
					new TextEncoder().encode(signingInput),
				);
				return signingInput + "." + coerceToBase64Url(sig, "jws signature");
			}

			function validate(response) {
				return androidSafetyNetAttestation.validateFn.call({
					authnrData: new Map([
						["response", response],
						["rawAuthnrData", rawAuthnrData],
					]),
					clientData: new Map([["rawClientDataJson", rawClientData]]),
					audit: { journal: new Set(), info: new Map(), warning: new Map() },
				});
			}

			it("rejects a response signed with a key from its own header", async function() {
				const x5c = tools.decodeProtectedHeader(
					new TextDecoder().decode(genuine.attStmt.response),
				).x5c;
				await assert.isRejected(validate(await forgeResponse({ x5c })), Error);
			});

			it("rejects a response with no certificate chain", async function() {
				await assert.isRejected(
					validate(await forgeResponse({})),
					Error,
					"android-safetynet attestation: x5c missing from JWS header",
				);
			});
		});

		it("validates a credential request with 'apple' attestation", function() {
			const serv = new Fido2Lib();
			const expectations = {
				challenge:
          "AkSfM/TFowAdgrwV1NQ1JyTOHLuIlukj6skT5GPVDR3RsrB4eCa2JcSVd+ltFCf1XX3hl9p8NQbh3rurROnx0Q==",
				origin: "http://localhost:3000",
				factor: "either",
			};

			const makeCredentialAttestationSafetyNetResponse = {
				rawId: coerceToArrayBuffer("nYpcVrc+OjVgCMS9laIxkRR64nk=", "rawId"),
				response: {
					attestationObject: coerceToArrayBuffer(
						"o2NmbXRlYXBwbGVnYXR0U3RtdKFjeDVjglkCSDCCAkQwggHJoAMCAQICBgGAxyervjAKBggqhkjOPQQDAjBIMRwwGgYDVQQDDBNBcHBsZSBXZWJBdXRobiBDQSAxMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9ybmlhMB4XDTIyMDUxNDA5NTgyN1oXDTIyMDUxNzA5NTgyN1owgZExSTBHBgNVBAMMQGNlZDAwODVmNDUxMzEyODY0Njg3OThkNTIyOWFhODdhOThhNzYwNDQ2NzA0MWQ1YmFkODhlZDk3OTE0NzQ0MjQxGjAYBgNVBAsMEUFBQSBDZXJ0aWZpY2F0aW9uMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9ybmlhMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE0FQqXwZPjTK8bPlw3NA14XeYC5OWxmwQ2CgrSfYtW36rdiNzfRExutXjpzhM/R/yhN3fFyYxUbe9wVww6Gn4lqNVMFMwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCBPAwMwYJKoZIhvdjZAgCBCYwJKEiBCCZNn3+lBmJWg6L9fm41ptdlsARxiVBVZoDzD5WKWitqTAKBggqhkjOPQQDAgNpADBmAjEAnjE6AVjiVRlOqzw3Xj4ySG/+X9RhfI2uhD3oXRbDKrhQnIm5npuC/zy15UeW+mv6AjEA9IYWcstULcXBlL0o65cCeyZ6fysXjBMkbc7cubP/wMvX9/mZtvyC5OHTLIGyJhhGWQI4MIICNDCCAbqgAwIBAgIQViVTlcen+0Dr4ijYJghTtjAKBggqhkjOPQQDAzBLMR8wHQYDVQQDDBZBcHBsZSBXZWJBdXRobiBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9ybmlhMB4XDTIwMDMxODE4MzgwMVoXDTMwMDMxMzAwMDAwMFowSDEcMBoGA1UEAwwTQXBwbGUgV2ViQXV0aG4gQ0EgMTETMBEGA1UECgwKQXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTB2MBAGByqGSM49AgEGBSuBBAAiA2IABIMuhy8mFJGBAiW59fzWu2N4tfVfP8sEW8c1mTR1/VSQRN+b/hkhF2XGmh3aBQs41FCDQBpDT7JNES1Ww+HPv8uYkf7AaWCBvvlsvHfIjd2vRqWu4d1RW1r6q5O+nAsmkaNmMGQwEgYDVR0TAQH/BAgwBgEB/wIBADAfBgNVHSMEGDAWgBQm12TZxXjCWmfRp95rEtAbY/HG1zAdBgNVHQ4EFgQU666CxP+hrFtR1M8kYQUAvmO9d4gwDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2gAMGUCMQDdixo0gaX62du052V7hB4UTCe3W4dqQYbCsUdXUDNyJ+/lVEV+9kiVDGMuXEg+cMECMCyKYETcIB/P5ZvDTSkwwUh4Udlg7Wp18etKyr44zSW4l9DIBb7wx/eLB6VxxugOB2hhdXRoRGF0YViYSZYN5YgOjGh0NBcPZHZgW4/krrmihjLHmVzzuoMdl2NFAAAAAPJKjnDQ0/gsKTcyUjzE3loAFJ2KXFa3Pjo1YAjEvZWiMZEUeuJ5pQECAyYgASFYINBUKl8GT40yvGz5cNzQNeF3mAuTlsZsENgoK0n2LVt+Ilggq3Yjc30RMbrV46c4TP0f8oTd3xcmMVG3vcFcMOhp+JY=",
						"attestationObject"
					),
					clientDataJSON: coerceToArrayBuffer(
						"eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiQWtTZk1fVEZvd0FkZ3J3VjFOUTFKeVRPSEx1SWx1a2o2c2tUNUdQVkRSM1JzckI0ZUNhMkpjU1ZkLWx0RkNmMVhYM2hsOXA4TlFiaDNydXJST254MFEiLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjMwMDAifQ==",
						"clientDataJSON"
					),
				},
			};

			return serv
				.attestationResult(
					makeCredentialAttestationSafetyNetResponse,
					expectations
				)
				.then((res) => {
					assert.instanceOf(res, Fido2AttestationResult);
					return res;
				});
		});

		it("requires the UV flag for factor 'first' when no userVerification is given", function() {
			const expectations = {
				challenge: "33EHav-jZ1v9qwH783aU-j0ARx6r5o-YHh-wd7C6jPbd7Wh6ytbIZosIIACehwf9-s6hXhySHO-HHUjEwZS29w",
				origin: "https://localhost:8443",
				factor: "first",
			};

			return assert.isRejected(
				serv.attestationResult(
					h.lib.makeCredentialAttestationNoneResponse,
					expectations,
				),
				Error,
				"expected flag was not set: UV",
			);
		});

		["preferred", "discouraged"].forEach((userVerification) => {
			it(`throws for factor 'first' when userVerification is '${userVerification}'`, function() {
				const expectations = {
					challenge: "33EHav-jZ1v9qwH783aU-j0ARx6r5o-YHh-wd7C6jPbd7Wh6ytbIZosIIACehwf9-s6hXhySHO-HHUjEwZS29w",
					origin: "https://localhost:8443",
					factor: "first",
					userVerification,
				};

				return assert.isRejected(
					serv.attestationResult(
						h.lib.makeCredentialAttestationNoneResponse,
						expectations,
					),
					TypeError,
					"factor 'first' requires userVerification 'required', use factor 'either' to accept responses without user verification",
				);
			});
		});

		it("requires the UV flag for factor 'either' when userVerification is 'required'", function() {
			const expectations = {
				challenge: "33EHav-jZ1v9qwH783aU-j0ARx6r5o-YHh-wd7C6jPbd7Wh6ytbIZosIIACehwf9-s6hXhySHO-HHUjEwZS29w",
				origin: "https://localhost:8443",
				factor: "either",
				userVerification: "required",
			};

			return assert.isRejected(
				serv.attestationResult(
					h.lib.makeCredentialAttestationNoneResponse,
					expectations,
				),
				Error,
				"expected flag was not set: UV",
			);
		});

		["first", "second"].forEach((factor) => {
			it(`validates a credential with the UV flag set for factor '${factor}' when userVerification is 'required'`, async function() {
				const expectations = {
					challenge: "zBNZ9XmBj4cu7xxYI_uSJauAj89yOTZX1xEqKxhQydhYCTdoKB0k8bzs3llRrBxQlNn3WyRovWvYAXmuIiswLQ",
					origin: "http://localhost:3000",
					factor,
					userVerification: "required",
				};

				const parsedPackedSelfAttestationResponse = {
					...packedSelfAttestationResponse,
					id: tools.base64.toArrayBuffer(packedSelfAttestationResponse.id),
					rawId: tools.base64.toArrayBuffer(packedSelfAttestationResponse.rawId),
					response: {
						attestationObject: tools.base64.toArrayBuffer(packedSelfAttestationResponse.response.attestationObject),
						clientDataJSON: tools.base64.toArrayBuffer(packedSelfAttestationResponse.response.clientDataJSON),
					},
				};

				const res = await serv.attestationResult(
					parsedPackedSelfAttestationResponse,
					expectations,
				);

				assert.instanceOf(res, Fido2AttestationResult);
				return res;
			});
		});

		it("throws on an unknown userVerification", function() {
			const expectations = {
				challenge: "33EHav-jZ1v9qwH783aU-j0ARx6r5o-YHh-wd7C6jPbd7Wh6ytbIZosIIACehwf9-s6hXhySHO-HHUjEwZS29w",
				origin: "https://localhost:8443",
				factor: "either",
				userVerification: "sometimes",
			};

			return assert.isRejected(
				serv.attestationResult(
					h.lib.makeCredentialAttestationNoneResponse,
					expectations,
				),
				TypeError,
				"userVerification should be 'required', 'preferred' or 'discouraged'",
			);
		});

		describe("backup flags", function() {
			// 'none' attestation is unsigned, so the flags can be changed in place
			function resultWithFlags(flags, expected) {
				const src = h.lib.makeCredentialAttestationNoneResponse;
				const attestationObject = new Uint8Array(coerceToArrayBuffer(src.response.attestationObject, "attestationObject").slice(0));
				const { authData } = tools.cbor.decode(attestationObject);
				// authData is the last item of the attestation object, AT (0x40) stays set
				attestationObject[attestationObject.length - authData.length + 32] = 0x40 | flags;

				return serv.attestationResult(
					{ ...src, response: { ...src.response, attestationObject: attestationObject.buffer } },
					{
						challenge: "33EHav-jZ1v9qwH783aU-j0ARx6r5o-YHh-wd7C6jPbd7Wh6ytbIZosIIACehwf9-s6hXhySHO-HHUjEwZS29w",
						origin: "https://localhost:8443",
						factor: "either",
						...expected,
					},
				);
			}

			validBackupFlags.forEach(([desc, flags, names]) => {
				it(`validates a credential request with ${desc}`, async function() {
					const res = await resultWithFlags(flags);
					assert.instanceOf(res, Fido2AttestationResult);
					assert.strictEqual(new Uint8Array(res.authnrData.get("rawAuthnrData"))[32], 0x40 | flags);
					assert.deepEqual(res.authnrData.get("flags"), new Set([...names, "AT"]));
				});
			});

			it("rejects a credential request with BS but not BE", function() {
				return assert.isRejected(resultWithFlags(0x11), Error, backupStateWithoutEligibility);
			});

			[[true, 0x09], [false, 0x01]].forEach(([backupEligible, flags]) => {
				it(`doesn't support backupEligible ${backupEligible}`, function() {
					return assert.isRejected(resultWithFlags(flags, { backupEligible }), Error, "wrong number of expectations: should have 3 but got 4");
				});
			});
		});

		it("catches bad requests");
	});

	describe("assertionOptions", function() {
		let serv;
		beforeEach(function() {
			serv = new Fido2Lib();
		});

		it("returns a challenge", function() {
			return serv.assertionOptions().then((chal) => {
				assert.isNumber(chal.timeout);
				assert.strictEqual(chal.timeout, 300000);
				assert.instanceOf(chal.challenge, ArrayBuffer);
				assert.strictEqual(chal.challenge.byteLength, 64);
			});
		});

		it("picks up values from constructors options", function() {
			serv = new Fido2Lib({
				timeout: 42,
				rpId: "example.com",
				rpName: "ACME",
				rpIcon: "https://example.com/logo.png",
				challengeSize: 128,
				attestation: "none",
				cryptoParams: [-8, -9],
				authenticatorAttachment: "platform",
				authenticatorRequireResidentKey: false,
				authenticatorUserVerification: "required",
			});

			return serv.assertionOptions().then((opts) => {
				assert.isObject(opts);
				assert.isNumber(opts.timeout);
				assert.strictEqual(opts.timeout, 42);
				assert.isString(opts.rpId);
				assert.strictEqual(opts.rpId, "example.com");
				assert.instanceOf(opts.challenge, ArrayBuffer);
				assert.strictEqual(opts.challenge.byteLength, 128);
				assert.isString(opts.userVerification);
				assert.strictEqual(opts.userVerification, "required");
			});
		});

		it("accepts extraData and returns rawChallenge", async function() {
			const extraData = new Uint8Array([0x1, 0x2, 0x3, 0x4]).buffer;
			const opts = await serv.assertionOptions({
				extraData,
			});

			const challenge = opts.challenge;
			const calculatedChallenge = await tools.hashDigest(
				appendBuffer(opts.rawChallenge, extraData),
			);
			assert.isTrue(arrayBufferEquals(challenge, calculatedChallenge), "extraData hashes match");
		});
	});

	describe("residentKey option", function() {
		const selection = async (opts) => (await new Fido2Lib(opts).attestationOptions()).authenticatorSelection;

		Object.entries({ required: true, preferred: false, discouraged: false }).forEach(([residentKey, requireResidentKey]) => {
			it(`sets residentKey and requireResidentKey for ${residentKey}`, async function() {
				const expected = { residentKey, requireResidentKey };
				assert.deepEqual(await selection({ authenticatorResidentKey: residentKey }), expected);
				assert.deepEqual(await selection({
					authenticatorResidentKey: residentKey,
					authenticatorRequireResidentKey: requireResidentKey,
				}), expected);
			});

			it(`throws if authenticatorRequireResidentKey contradicts ${residentKey}`, function() {
				assert.throws(() => new Fido2Lib({
					authenticatorResidentKey: residentKey,
					authenticatorRequireResidentKey: !requireResidentKey,
				}), TypeError, `expected authenticatorRequireResidentKey to be ${requireResidentKey} if authenticatorResidentKey is '${residentKey}'`);
			});
		});

		it("doesn't set residentKey for authenticatorRequireResidentKey alone", async function() {
			for (const requireResidentKey of [true, false]) {
				assert.deepEqual(await selection({ authenticatorRequireResidentKey: requireResidentKey }), { requireResidentKey });
			}
			assert.isUndefined(await selection());
		});

		["foo", "", null, true].forEach((authenticatorResidentKey) => {
			it(`throws on ${JSON.stringify(authenticatorResidentKey)}`, function() {
				assert.throws(
					() => new Fido2Lib({ authenticatorResidentKey }),
					TypeError,
					"expected authenticatorResidentKey to be 'required', 'preferred', or 'discouraged', got: " + authenticatorResidentKey,
				);
			});
		});
	});

	describe("timeout and attestation options", function() {
		const optionsOf = async (opts) => {
			const serv = new Fido2Lib(opts);
			return [await serv.attestationOptions(), await serv.assertionOptions()];
		};

		it("sets the default attestation only for a registration", async function() {
			const [creation, request] = await optionsOf();
			assert.strictEqual(creation.attestation, "none");
			assert.notProperty(request, "attestation");
		});

		[undefined, null, "", false, 0].forEach((attestation) => {
			it(`uses the default for attestation ${JSON.stringify(attestation)}`, async function() {
				assert.strictEqual((await optionsOf({ attestation }))[0].attestation, "none");
			});
		});

		["direct", "indirect"].forEach((attestation) => {
			it(`passes on attestation '${attestation}'`, async function() {
				const [creation, request] = await optionsOf({ attestation });
				assert.strictEqual(creation.attestation, attestation);
				assert.notProperty(request, "attestation");
			});
		});

		it("passes on an explicit timeout", async function() {
			for (const timeout of [0, 60000, 600000]) {
				assert.deepEqual((await optionsOf({ timeout })).map((opts) => opts.timeout), [timeout, timeout]);
			}
		});

		it("uses the default timeout only for undefined", async function() {
			assert.deepEqual((await optionsOf({ timeout: undefined })).map((opts) => opts.timeout), [300000, 300000]);
			for (const timeout of [null, "", false]) {
				assert.throws(() => new Fido2Lib({ timeout }), TypeError, "expected timeout to be number");
			}
		});
	});

	describe("enterprise attestation option", function() {
		it("is passed on and accepts a credential", async function() {
			const serv = new Fido2Lib({ attestation: "enterprise" });
			assert.strictEqual((await serv.attestationOptions()).attestation, "enterprise");
			const res = await serv.attestationResult(h.lib.makeCredentialAttestationNoneResponse, {
				challenge: "33EHav-jZ1v9qwH783aU-j0ARx6r5o-YHh-wd7C6jPbd7Wh6ytbIZosIIACehwf9-s6hXhySHO-HHUjEwZS29w",
				origin: "https://localhost:8443",
				factor: "either",
			});
			assert.instanceOf(res, Fido2AttestationResult);
		});
	});

	describe("hints and attestationFormats options", function() {
		it("are only set where they apply", async function() {
			const serv = new Fido2Lib({ hints: ["hybrid", "future-hint"], attestationFormats: ["packed", "tpm"] });
			const creation = await serv.attestationOptions();
			assert.deepEqual(creation.hints, ["hybrid", "future-hint"]);
			assert.deepEqual(creation.attestationFormats, ["packed", "tpm"]);
			const request = await serv.assertionOptions();
			assert.deepEqual(request.hints, ["hybrid", "future-hint"]);
			assert.notProperty(request, "attestationFormats");
		});

		it("are omitted when not given", async function() {
			const serv = new Fido2Lib();
			for (const opts of [await serv.attestationOptions(), await serv.assertionOptions()]) {
				assert.notProperty(opts, "hints");
				assert.notProperty(opts, "attestationFormats");
			}
		});

		it("pass on empty arrays", async function() {
			const serv = new Fido2Lib({ hints: [], attestationFormats: [] });
			const opts = await serv.attestationOptions();
			assert.deepEqual(opts.hints, []);
			assert.deepEqual(opts.attestationFormats, []);
			assert.deepEqual((await serv.assertionOptions()).hints, []);
		});

		it("are copied", async function() {
			const hints = ["hybrid"];
			const attestationFormats = ["packed"];
			const serv = new Fido2Lib({ hints, attestationFormats });
			hints.push("changed");
			attestationFormats.push("changed");
			const first = await serv.attestationOptions();
			first.hints.push("changed");
			first.attestationFormats.push("changed");
			(await serv.assertionOptions()).hints.push("changed");
			const second = await serv.attestationOptions();
			assert.deepEqual(second.hints, ["hybrid"]);
			assert.deepEqual(second.attestationFormats, ["packed"]);
			assert.deepEqual((await serv.assertionOptions()).hints, ["hybrid"]);
		});

		["hints", "attestationFormats"].forEach((name) => {
			it(`throws on bad ${name}`, function() {
				for (const val of [null, "packed", {}, [1], ["packed", null], new Array(1)]) {
					assert.throws(() => new Fido2Lib({ [name]: val }), TypeError, `expected ${name} to be an array of strings`);
				}
			});
		});
	});

	describe("user option", function() {
		const serv = new Fido2Lib();
		const createUser = async (user) => (await serv.attestationOptions({ user })).user;
		const name = "alex@example.com";

		it("returns the user with an ArrayBuffer id", async function() {
			const user = await createUser({ id: "dGVzdA", name, displayName: "Alex Müller", extra: 1 });
			assert.deepEqual(Object.keys(user), ["id", "name", "displayName"]);
			assert.isTrue(arrayBufferEquals(user.id, new Uint8Array([0x74, 0x65, 0x73, 0x74]).buffer));
			assert.strictEqual(user.name, name);
			assert.strictEqual(user.displayName, "Alex Müller");
		});

		it("defaults displayName to an empty string", async function() {
			assert.strictEqual((await createUser({ id: "dGVzdA", name })).displayName, "");
		});

		it("stays empty when not given", async function() {
			assert.deepEqual((await serv.attestationOptions()).user, {});
			assert.deepEqual(await createUser(undefined), {});
		});

		it("accepts base64url and base64 ids of every length", async function() {
			for (let length = 1; length <= 64; length++) {
				// 0xfb and 0xff produce the characters that differ between the alphabets
				const bytes = new Uint8Array(length).map((_, i) => i % 2 ? 0xff : 0xfb);
				const base64 = btoa(String.fromCharCode(...bytes));
				const base64url = base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
				for (const id of [base64, base64url, bytes, bytes.buffer]) {
					assert.isTrue(arrayBufferEquals((await createUser({ id, name })).id, bytes.buffer), `${id}`);
				}
			}
		});

		it("rejects strings that aren't base64url or base64", async function() {
			for (const id of ["alex@example.com", "a b=", "A", "AAAAA", "QQ=", "QQ===", "AAA==", "AAAA=", "=", "Q=Q=", "dGVzdA\n", "Müll", "-_+/", "A".repeat(5e6) + "!"]) {
				await assert.isRejected(createUser({ id, name }), TypeError, "expected user.id to be a valid base64url string");
			}
		});

		it("rejects strings that decode to the same id as another string", async function() {
			for (const id of ["user01", "user02", "QR", "QR==", "AAB", "AAB="]) {
				await assert.isRejected(createUser({ id, name }), TypeError, "expected user.id to be a valid base64url string");
			}
		});

		it("accepts exactly the endings an encoder produces", async function() {
			const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
			for (const [start, padding] of [["/", "=="], ["AAA+/", "=="], ["A/", "="], ["+/+/A+", "="]]) {
				for (const char of chars) {
					const base64 = start + char;
					const canonical = btoa(atob(base64 + padding)) === base64 + padding;
					const base64url = base64.replace(/\+/g, "-").replace(/\//g, "_");
					for (const id of [base64, base64 + padding, base64url, base64url + padding]) {
						const accepted = await createUser({ id, name }).then(() => true, () => false);
						assert.strictEqual(accepted, canonical, id);
					}
				}
			}
		});

		it("rejects ids that aren't 1 to 64 bytes", async function() {
			for (const id of ["", new ArrayBuffer(0)]) {
				await assert.isRejected(createUser({ id, name }), TypeError, "expected user.id to be 1 to 64 bytes, got: 0");
			}
			for (const id of ["A".repeat(87), new Uint8Array(65)]) {
				await assert.isRejected(createUser({ id, name }), TypeError, "expected user.id to be 1 to 64 bytes, got: 65");
			}
			await assert.isRejected(createUser({ id: "A".repeat(5e6), name }), TypeError, "expected user.id to be 1 to 64 bytes, got: 3750000");
		});

		Object.entries({
			"null": [null, "expected user to be an object"],
			"a string": ["alex", "expected user to be an object"],
			"a missing id": [{ name }, "could not coerce 'user.id' to ArrayBuffer"],
			"a numeric id": [{ id: 1, name }, "could not coerce 'user.id' to ArrayBuffer"],
			"a missing name": [{ id: "dGVzdA" }, "expected user.name to be string, got: undefined"],
			"a null displayName": [{ id: "dGVzdA", name, displayName: null }, "expected user.displayName to be string, got: object"],
		}).forEach(([desc, [user, message]]) => {
			it(`rejects ${desc}`, function() {
				return assert.isRejected(createUser(user), TypeError, message);
			});
		});
	});

	describe("allowCredentials option", function() {
		const serv = new Fido2Lib();
		const type = "public-key";

		it("returns allowCredentials with ArrayBuffer ids", async function() {
			const id = new Uint8Array([1, 2, 3]).buffer;
			const { allowCredentials } = await serv.assertionOptions({
				allowCredentials: [{ type, id: "dGVzdA", transports: ["hybrid", "internal"], extra: 1 }, { type, id }],
			});
			assert.strictEqual(allowCredentials.length, 2);
			assert.deepEqual(Object.keys(allowCredentials[0]), ["type", "id", "transports"]);
			assert.isTrue(arrayBufferEquals(allowCredentials[0].id, new Uint8Array([0x74, 0x65, 0x73, 0x74]).buffer));
			assert.deepEqual(allowCredentials[0].transports, ["hybrid", "internal"]);
			assert.deepEqual(Object.keys(allowCredentials[1]), ["type", "id"]);
			assert.isTrue(arrayBufferEquals(allowCredentials[1].id, id));
		});

		it("omits undefined and null, but passes on an empty array", async function() {
			assert.notProperty(await serv.assertionOptions(), "allowCredentials");
			assert.notProperty(await serv.assertionOptions({ allowCredentials: undefined }), "allowCredentials");
			assert.notProperty(await serv.assertionOptions({ allowCredentials: null }), "allowCredentials");
			assert.deepEqual((await serv.assertionOptions({ allowCredentials: [] })).allowCredentials, []);
		});

		it("can be used to validate the assertion", async function() {
			const validate = async (id) => {
				const { allowCredentials } = await serv.assertionOptions({ allowCredentials: [{ type, id }] });
				return serv.assertionResult(h.lib.assertionResponse, {
					challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
					origin: "https://localhost:8443",
					factor: "either",
					publicKey: h.lib.assnPublicKey,
					prevCounter: 362,
					userHandle: null,
					allowCredentials,
				});
			};
			assert.instanceOf(await validate(h.lib.assertionResponse.rawId), Fido2AssertionResult);
			await assert.isRejected(validate("dGVzdA"), Error, "Credential ID does not match any value in allowCredentials");
		});

		Object.entries({
			"a non-array": [{}, "expected NAME to be an array"],
			"a null entry": [[null], "expected type of NAME[0] to be 'public-key'"],
			"a wrong type": [[{ type, id: "dGVzdA" }, { type: "password", id: "dGVzdA" }], "expected type of NAME[1] to be 'public-key'"],
			"non-string transports": [[{ type, id: "dGVzdA", transports: [1] }], "expected transports of NAME[0] to be an array of strings"],
			"a missing id": [[{ type }], "could not coerce 'NAME[0].id' to ArrayBuffer"],
			"an empty id": [[{ type, id: "" }], "expected id of NAME[0] to be non-empty"],
		}).forEach(([desc, [credentials, message]]) => {
			it(`rejects ${desc} like excludeCredentials`, async function() {
				await assert.isRejected(serv.assertionOptions({ allowCredentials: credentials }), TypeError, message.replace("NAME", "allowCredentials"));
				await assert.isRejected(serv.attestationOptions({ excludeCredentials: credentials }), TypeError, message.replace("NAME", "excludeCredentials"));
			});
		});
	});

	describe("assertionResult", function() {
		let serv;
		beforeEach(function() {
			serv = new Fido2Lib();
		});

		it("valid an assertion", function() {
			const expectations = {
				challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
				origin: "https://localhost:8443",
				factor: "either",
				publicKey: h.lib.assnPublicKey,
				prevCounter: 362,
				userHandle: null,
			};

			return serv.assertionResult(h.lib.assertionResponse, expectations)
				.then(
					(res) => {
						assert.instanceOf(res, Fido2AssertionResult);
						return res;
					},
				);
		});

		it("valid assertion with hybrid and internal transports in allowCredentials", async function() {
			const expectations = {
				challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
				origin: "https://localhost:8443",
				factor: "either",
				publicKey: h.lib.assnPublicKey,
				prevCounter: 362,
				userHandle: null,
				allowCredentials: [{
					id: h.lib.assertionResponse.rawId,
					type: "public-key",
					transports: ["hybrid", "internal"],
				}],
			};

			const res = await serv.assertionResult(h.lib.assertionResponse, expectations);
			assert.instanceOf(res, Fido2AssertionResult);
		});

		it("valid assertion with a credential id longer than 1023 bytes", async function() {
			const res = await serv.assertionResult(
				{ ...h.lib.assertionResponse, rawId: new ArrayBuffer(1024) },
				{
					challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
					origin: "https://localhost:8443",
					factor: "either",
					publicKey: h.lib.assnPublicKey,
					prevCounter: 362,
					userHandle: null,
				},
			);
			assert.instanceOf(res, Fido2AssertionResult);
		});

		describe("credential type", function() {
			const respond = (extra) => serv.assertionResult({ ...h.lib.assertionResponse, ...extra }, {
				challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
				origin: "https://localhost:8443",
				factor: "either",
				publicKey: h.lib.assnPublicKey,
				prevCounter: 362,
				userHandle: null,
			});

			it("accepts a missing type and 'public-key'", async function() {
				for (const extra of [{}, { type: undefined }, { type: "public-key" }]) {
					assert.instanceOf(await respond(extra), Fido2AssertionResult);
				}
			});

			it("rejects any other type", async function() {
				for (const type of ["password", "", null]) {
					await assert.isRejected(respond({ type }), TypeError, "expected 'type' field of request to be 'public-key', got " + type);
				}
			});
		});

		describe("with several expected origins", function() {
			const expectations = (origin, rpId) => ({
				challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
				origin,
				rpId,
				factor: "either",
				publicKey: h.lib.assnPublicKey,
				prevCounter: 362,
				userHandle: null,
			});

			it("accepts the origin that matches one of them", async function() {
				const res = await serv.assertionResult(
					h.lib.assertionResponse,
					expectations(["android:apk-key-hash:abc", "https://localhost:8443"], "localhost"),
				);
				assert.instanceOf(res, Fido2AssertionResult);
				assert.deepEqual(res.expectations.get("origin"), ["android:apk-key-hash:abc", "https://localhost:8443"]);
			});

			it("rejects an origin that matches none of them", function() {
				return assert.isRejected(
					serv.assertionResult(h.lib.assertionResponse, expectations(["https://example.com", "android:apk-key-hash:abc"], "localhost")),
					Error,
					"clientData origin did not match expected origin",
				);
			});

			it("requires rpId", function() {
				return assert.isRejected(
					serv.assertionResult(h.lib.assertionResponse, expectations(["https://localhost:8443"])),
					TypeError,
					"expected 'rpId' is required when 'origin' is an array",
				);
			});

			it("rejects an array with a non-string origin", function() {
				return assert.isRejected(
					serv.assertionResult(h.lib.assertionResponse, expectations(["https://localhost:8443", 5], "localhost")),
					TypeError,
					"expected 'origin' should be a non-empty array of strings",
				);
			});

			it("rejects an array with a malformed origin", function() {
				return assert.isRejected(
					serv.assertionResult(h.lib.assertionResponse, expectations(["https://localhost:8443", "http://example.com"], "localhost")),
					Error,
					"origin should be https",
				);
			});
		});

		it("valid assertion with base64url string response values", async function() {
			const toString = (ab) => coerceToBase64Url(ab, "value");
			const res = await serv.assertionResult(
				{
					rawId: h.lib.assertionResponse.rawId,
					response: {
						clientDataJSON: toString(h.lib.assertionResponse.response.clientDataJSON),
						authenticatorData: toString(h.lib.assertionResponse.response.authenticatorData),
						signature: toString(h.lib.assertionResponse.response.signature),
						userHandle: null,
					},
				},
				{
					challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
					origin: "https://localhost:8443",
					factor: "either",
					publicKey: h.lib.assnPublicKey,
					prevCounter: 362,
					userHandle: null,
				},
			);
			assert.instanceOf(res, Fido2AssertionResult);
		});

		it("valid assertion without userHandle", function() {
			const expectations = {
				challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
				origin: "https://localhost:8443",
				factor: "either",
				publicKey: h.lib.assnPublicKey,
				prevCounter: 362,
				userHandle: null,
			};

			const assertionResponse = {
				rawId: h.lib.assertionResponse.rawId,
				response: {
					clientDataJSON: h.lib.assertionResponse.response.clientDataJSON,
					authenticatorData: h.lib.assertionResponse.response.authenticatorData,
					signature: h.lib.assertionResponse.response.signature,
				},
			};

			return serv.assertionResult(assertionResponse, expectations).then(
				(res) => {
					assert.instanceOf(res, Fido2AssertionResult);
					return res;
				},
			);
		});

		it("valid assertion with null userHandle", function() {
			const expectations = {
				challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
				origin: "https://localhost:8443",
				factor: "either",
				publicKey: h.lib.assnPublicKey,
				prevCounter: 362,
				userHandle: null,
			};

			const assertionResponse = {
				rawId: h.lib.assertionResponse.rawId,
				response: {
					clientDataJSON: h.lib.assertionResponse.response.clientDataJSON,
					authenticatorData: h.lib.assertionResponse.response.authenticatorData,
					signature: h.lib.assertionResponse.response.signature,
					userHandle: null,
				},
			};

			return serv.assertionResult(assertionResponse, expectations).then(
				(res) => {
					assert.instanceOf(res, Fido2AssertionResult);
					return res;
				},
			);
		});

		it("valid assertion without counter supported", function() {
			const expectations = {
				challenge: "g_Pu32bpluktxugNNBLX-ZO5N9ub0D50bJERbKiU2GWON3md0rR9CaQYdPHdCgo-dpi1-9gbJJvmCuHDnh04Rg",
				origin: "https://mighty-fireant-84.loca.lt",
				factor: "first",
				publicKey: "-----BEGIN PUBLIC KEY-----\n" +
					"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE0dBhdNNvh2NkaNstlFhrBhi9yrjP\n" +
					"0qPqZvRRnf3zQiN9zDwJ9ZXoyO4dhKz3OIhMBJG6F+muH35fEsWBZI6dhg==\n" +
					"-----END PUBLIC KEY-----\n",
				prevCounter: 0,
				userHandle: null,
			};

			let assertionResponse = {
				rawId: coerceToArrayBuffer("7S8aQSSxqPkztahKbgw36Mr_-hE", "rawId"),
				response: {
					authenticatorData: coerceToArrayBuffer("YS67HU8UTNyqQ5f-EVzitWw5paVnpyhQli2ahN6PS6UFAAAAAA", "authenticatorData"),
					clientDataJSON: coerceToArrayBuffer("eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiZ19QdTMyYnBsdWt0eHVnTk5CTFgtWk81Tjl1YjBENTBiSkVSYktpVTJHV09OM21kMHJSOUNhUVlkUEhkQ2dvLWRwaTEtOWdiSkp2bUN1SERuaDA0UmciLCJvcmlnaW4iOiJodHRwczovL21pZ2h0eS1maXJlYW50LTg0LmxvY2EubHQifQ", "clientDataJSON"),
					signature: coerceToArrayBuffer("MEQCIEhIhQBglBn1iGMDgF4WFDG7ISJHD1C1Q60drTaijjV2AiBOnQleadMnzcMJ0EBpwoP8zr2V5lBuKvpNfJrcbC1T4w", "signature"),
				},
			};

			return serv.assertionResult(assertionResponse, expectations).then((res) => {
				assert.instanceOf(res, Fido2AssertionResult);
				return res;
			});
		});

		it("requires the UV flag for factor 'first' when no userVerification is given", function() {
			const expectations = {
				challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
				origin: "https://localhost:8443",
				factor: "first",
				publicKey: h.lib.assnPublicKey,
				prevCounter: 362,
				userHandle: null,
			};

			return assert.isRejected(
				serv.assertionResult(h.lib.assertionResponse, expectations),
				Error,
				"expected flag was not set: UV",
			);
		});

		["preferred", "discouraged"].forEach((userVerification) => {
			it(`throws for factor 'first' when userVerification is '${userVerification}'`, function() {
				const expectations = {
					challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
					origin: "https://localhost:8443",
					factor: "first",
					userVerification,
					publicKey: h.lib.assnPublicKey,
					prevCounter: 362,
					userHandle: null,
				};

				return assert.isRejected(
					serv.assertionResult(h.lib.assertionResponse, expectations),
					TypeError,
					"factor 'first' requires userVerification 'required', use factor 'either' to accept responses without user verification",
				);
			});
		});

		it("doesn't require the UV flag for factor 'second' when userVerification is 'preferred'", async function() {
			const expectations = {
				challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
				origin: "https://localhost:8443",
				factor: "second",
				userVerification: "preferred",
				publicKey: h.lib.assnPublicKey,
				prevCounter: 362,
				userHandle: null,
			};

			const res = await serv.assertionResult(h.lib.assertionResponse, expectations);

			assert.instanceOf(res, Fido2AssertionResult);
			return res;
		});

		it("requires the UV flag for factor 'second' when userVerification is 'required'", function() {
			const expectations = {
				challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
				origin: "https://localhost:8443",
				factor: "second",
				userVerification: "required",
				publicKey: h.lib.assnPublicKey,
				prevCounter: 362,
				userHandle: null,
			};

			return assert.isRejected(
				serv.assertionResult(h.lib.assertionResponse, expectations),
				Error,
				"expected flag was not set: UV",
			);
		});

		it("requires the UV flag for factor 'either' when userVerification is 'required'", function() {
			const expectations = {
				challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
				origin: "https://localhost:8443",
				factor: "either",
				userVerification: "required",
				publicKey: h.lib.assnPublicKey,
				prevCounter: 362,
				userHandle: null,
			};

			return assert.isRejected(
				serv.assertionResult(h.lib.assertionResponse, expectations),
				Error,
				"expected flag was not set: UV",
			);
		});

		["first", "second"].forEach((factor) => {
			it(`validates an assertion with the UV flag set for factor '${factor}' when userVerification is 'required'`, async function() {
				const expectations = {
					challenge: "g_Pu32bpluktxugNNBLX-ZO5N9ub0D50bJERbKiU2GWON3md0rR9CaQYdPHdCgo-dpi1-9gbJJvmCuHDnh04Rg",
					origin: "https://mighty-fireant-84.loca.lt",
					factor,
					userVerification: "required",
					publicKey: "-----BEGIN PUBLIC KEY-----\n" +
						"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE0dBhdNNvh2NkaNstlFhrBhi9yrjP\n" +
						"0qPqZvRRnf3zQiN9zDwJ9ZXoyO4dhKz3OIhMBJG6F+muH35fEsWBZI6dhg==\n" +
						"-----END PUBLIC KEY-----\n",
					prevCounter: 0,
					userHandle: null,
				};

				const assertionResponse = {
					rawId: coerceToArrayBuffer("7S8aQSSxqPkztahKbgw36Mr_-hE", "rawId"),
					response: {
						authenticatorData: coerceToArrayBuffer("YS67HU8UTNyqQ5f-EVzitWw5paVnpyhQli2ahN6PS6UFAAAAAA", "authenticatorData"),
						clientDataJSON: coerceToArrayBuffer("eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiZ19QdTMyYnBsdWt0eHVnTk5CTFgtWk81Tjl1YjBENTBiSkVSYktpVTJHV09OM21kMHJSOUNhUVlkUEhkQ2dvLWRwaTEtOWdiSkp2bUN1SERuaDA0UmciLCJvcmlnaW4iOiJodHRwczovL21pZ2h0eS1maXJlYW50LTg0LmxvY2EubHQifQ", "clientDataJSON"),
						signature: coerceToArrayBuffer("MEQCIEhIhQBglBn1iGMDgF4WFDG7ISJHD1C1Q60drTaijjV2AiBOnQleadMnzcMJ0EBpwoP8zr2V5lBuKvpNfJrcbC1T4w", "signature"),
					},
				};

				const res = await serv.assertionResult(assertionResponse, expectations);

				assert.instanceOf(res, Fido2AssertionResult);
				return res;
			});
		});

		it("ignores a userVerification inherited from the prototype chain", function() {
			const expectations = Object.assign(
				Object.create({ userVerification: "discouraged" }),
				{
					challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
					origin: "https://localhost:8443",
					factor: "first",
					publicKey: h.lib.assnPublicKey,
					prevCounter: 362,
					userHandle: null,
				},
			);

			return assert.isRejected(
				serv.assertionResult(h.lib.assertionResponse, expectations),
				Error,
				"expected flag was not set: UV",
			);
		});

		it("throws on an unknown userVerification", function() {
			const expectations = {
				challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
				origin: "https://localhost:8443",
				factor: "either",
				userVerification: "sometimes",
				publicKey: h.lib.assnPublicKey,
				prevCounter: 362,
				userHandle: null,
			};

			return assert.isRejected(
				serv.assertionResult(h.lib.assertionResponse, expectations),
				TypeError,
				"userVerification should be 'required', 'preferred' or 'discouraged'",
			);
		});

		describe("backup flags", function() {
			const { response } = h.lib.assertionResponse;
			let pair, publicKey;
			before(async function() {
				const { subtle } = tools.webcrypto;
				pair = await subtle.generateKey(
					{
						name: "RSASSA-PKCS1-v1_5",
						modulusLength: 2048,
						publicExponent: new Uint8Array([1, 0, 1]),
						hash: "SHA-256",
					},
					true,
					["sign", "verify"],
				);
				const spki = tools.base64.fromArrayBuffer(await subtle.exportKey("spki", pair.publicKey));
				publicKey = `-----BEGIN PUBLIC KEY-----\n${spki.match(/.{1,64}/g).join("\n")}\n-----END PUBLIC KEY-----\n`;
			});

			// signed over the changed flags, so only the flags can make it invalid
			async function resultWithFlags(flags, expected) {
				const authenticatorData = new Uint8Array(coerceToArrayBuffer(response.authenticatorData, "authenticatorData").slice(0));
				authenticatorData[32] = flags;
				const clientDataHash = await tools.hashDigest(coerceToArrayBuffer(response.clientDataJSON, "clientDataJSON"));
				const signature = await tools.webcrypto.subtle.sign(
					"RSASSA-PKCS1-v1_5",
					pair.privateKey,
					appendBuffer(authenticatorData.buffer, clientDataHash),
				);

				return serv.assertionResult(
					{ ...h.lib.assertionResponse, response: { ...response, authenticatorData: authenticatorData.buffer, signature } },
					{
						challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
						origin: "https://localhost:8443",
						factor: "either",
						publicKey,
						prevCounter: 362,
						userHandle: null,
						...expected,
					},
				);
			}

			validBackupFlags.forEach(([desc, flags, names]) => {
				it(`validates an assertion with ${desc}`, async function() {
					const res = await resultWithFlags(flags);
					assert.instanceOf(res, Fido2AssertionResult);
					assert.strictEqual(new Uint8Array(res.authnrData.get("rawAuthnrData"))[32], flags);
					assert.deepEqual(res.authnrData.get("flags"), new Set(names));
				});

				it(`compares backupEligible with ${desc}`, async function() {
					const eligible = names.includes("BE");
					assert.instanceOf(await resultWithFlags(flags, { backupEligible: eligible }), Fido2AssertionResult);
					assert.instanceOf(await resultWithFlags(flags, { backupEligible: undefined }), Fido2AssertionResult);
					await assert.isRejected(
						resultWithFlags(flags, { backupEligible: !eligible }),
						Error,
						eligible
							? "expected Backup Eligibility (BE) flag not to be set, as it wasn't during registration"
							: "expected Backup Eligibility (BE) flag to be set, as it was during registration",
					);
				});
			});

			[undefined, true, false].forEach((backupEligible) => {
				it(`rejects an assertion with BS but not BE when backupEligible is ${backupEligible}`, function() {
					return assert.isRejected(resultWithFlags(0x11, { backupEligible }), Error, backupStateWithoutEligibility);
				});
			});

			it("throws if backupEligible is not a boolean", function() {
				return assert.isRejected(resultWithFlags(0x09, { backupEligible: 1 }), TypeError, "expected 'backupEligible' should be Boolean, got number");
			});
		});
	});

	describe("mediation 'conditional'", function() {
		const upRequired = "expected flag was not set: UP";
		const upRequiredWithUv = "expected User Presence (UP) flag to be set if User Verification (UV) is set";
		const upOrUvRequired = "expected User Presence (UP) or User Verification (UV) flag to be set and neither was";
		const invalidMediation = "mediation should be 'silent', 'optional', 'conditional' or 'required'";
		const conditional = (extra) => ({ factor: "either", mediation: "conditional", ...extra });
		let serv;
		beforeEach(function() {
			serv = new Fido2Lib();
		});

		const registrationExpectations = (extra) => ({
			challenge: "33EHav-jZ1v9qwH783aU-j0ARx6r5o-YHh-wd7C6jPbd7Wh6ytbIZosIIACehwf9-s6hXhySHO-HHUjEwZS29w",
			origin: "https://localhost:8443",
			...extra,
		});

		// 'none' attestation is unsigned, so the flags can be changed in place
		function registration(flags) {
			const src = h.lib.makeCredentialAttestationNoneResponse;
			const attestationObject = new Uint8Array(coerceToArrayBuffer(src.response.attestationObject, "attestationObject").slice(0));
			const { authData } = tools.cbor.decode(attestationObject);
			// authData is the last item of the attestation object
			attestationObject[attestationObject.length - authData.length + 32] = flags;
			return { ...src, response: { ...src.response, attestationObject: attestationObject.buffer } };
		}

		const register = (flags, extra) => serv.attestationResult(registration(flags), registrationExpectations(extra));

		// the flags are checked before the signature
		function authenticate(flags, expectations) {
			const { response } = h.lib.assertionResponse;
			const authenticatorData = new Uint8Array(coerceToArrayBuffer(response.authenticatorData, "authenticatorData").slice(0));
			authenticatorData[32] = flags;
			return serv.assertionResult(
				{ ...h.lib.assertionResponse, response: { ...response, authenticatorData: authenticatorData.buffer } },
				Object.assign(expectations, {
					challenge: "eaTyUNnyPDDdK8SNEgTEUvz1Q8dylkjjTimYd5X7QAo-F8_Z1lsJi3BilUpFZHkICNDWY8r9ivnTgW7-XZC3qQ",
					publicKey: h.lib.assnPublicKey,
					prevCounter: 362,
					userHandle: null,
				}),
			);
		}

		[undefined, "silent", "optional", "required", "conditional"].forEach((mediation) => {
			it(`checks UP and UV of a registration with mediation '${mediation}'`, async function() {
				for (const factor of ["first", "second", "either"]) {
					for (const userVerification of factor === "first" ? [undefined, "required"] : [undefined, "required", "preferred", "discouraged"]) {
						for (const flags of [0x00, 0x01, 0x04, 0x05]) {
							const upMissing = mediation !== "conditional" && !(flags & 0x01);
							const uvMissing = (factor === "first" || userVerification === "required") && !(flags & 0x04);
							const outcome = await register(0x40 | flags, { factor, userVerification, mediation }).then(() => "accepted", (err) => err.message);
							const message = `${factor}, ${userVerification}, flags ${flags}: ${outcome}`;

							if (upMissing || uvMissing) {
								assert.isTrue(/\((UP|UV)\)|not set: (UP|UV)$/.test(outcome), message);
							} else {
								assert.strictEqual(outcome, "accepted", message);
							}
						}
					}
				}
			});
		});

		it("names UV as the missing flag", async function() {
			await assert.isRejected(register(0x40, conditional({ factor: "first" })), Error, "expected flag was not set: UV");
			await assert.isRejected(register(0x41, conditional({ userVerification: "required" })), Error, "expected flag was not set: UV");
		});

		it("still checks AT, BE and BS", async function() {
			assert.instanceOf(await register(0x48, conditional()), Fido2AttestationResult);
			assert.instanceOf(await register(0x58, conditional()), Fido2AttestationResult);
			await assert.isRejected(register(0x50, conditional()), Error, backupStateWithoutEligibility);
			await assert.isRejected(register(0x54, conditional({ factor: "first" })), Error, backupStateWithoutEligibility);
			await assert.isRejected(register(0x00, conditional()), Error);
		});

		it("throws on any other mediation and leaves the expectations unchanged", async function() {
			for (const mediation of [null, "", "Conditional", "immediate", true, 0, ["conditional"]]) {
				const expectations = registrationExpectations({ factor: "either", mediation });
				await assert.isRejected(serv.attestationResult(registration(0x41), expectations), TypeError, invalidMediation);
				assert.deepEqual(expectations, registrationExpectations({ factor: "either", mediation }));
			}
		});

		it("still requires a valid factor that fits userVerification", async function() {
			await assert.isRejected(register(0x45, { mediation: "conditional" }), TypeError, "expectedFactor should be 'first', 'second' or 'either'");
			await assert.isRejected(
				register(0x45, conditional({ factor: "first", userVerification: "preferred" })),
				TypeError,
				"factor 'first' requires userVerification 'required', use factor 'either' to accept responses without user verification",
			);
		});

		it("ignores an inherited mediation", async function() {
			const inherited = Object.assign(Object.create({ mediation: "conditional" }), registrationExpectations({ factor: "second" }));
			await assert.isRejected(serv.attestationResult(registration(0x40), inherited), Error, upRequired);

			Object.prototype.mediation = "conditional";
			try {
				await assert.isRejected(register(0x40, { factor: "second" }), Error, upRequired);
				await assert.isRejected(register(0x44, { factor: "either" }), Error, upRequiredWithUv);
			} finally {
				delete Object.prototype.mediation;
			}
		});

		it("ignores a mediation or flags sent by the client", async function() {
			const extra = { mediation: "conditional", flags: ["UV-UP-optional"] };
			const res = registration(0x44);
			await assert.isRejected(
				serv.attestationResult({ ...res, ...extra, response: { ...res.response, ...extra } }, registrationExpectations({ factor: "first" })),
				Error,
				upRequired,
			);
		});

		it("removes mediation from the expectations like factor and userVerification", async function() {
			const expectations = registrationExpectations(conditional({ userVerification: "required" }));
			await serv.attestationResult(registration(0x44), expectations);
			assert.deepEqual(Object.keys(expectations).sort(), ["challenge", "cryptoParams", "flags", "origin"]);

			// so it has to be set again for the next registration
			expectations.factor = "second";
			await assert.isRejected(serv.attestationResult(registration(0x40), expectations), Error, upRequired);
		});

		[
			["with mediation in the expectations", () => registrationExpectations({ mediation: "conditional" })],
			["with expectations reused from a registration", async () => {
				const expectations = registrationExpectations(conditional({ userVerification: "required" }));
				await serv.attestationResult(registration(0x44), expectations);
				delete expectations.cryptoParams; // not a valid expectation for assertions
				return expectations;
			}],
		].forEach(([desc, getExpectations]) => {
			it(`requires UP for an assertion ${desc}`, async function() {
				for (const [flags, expected, message] of [
					[0x00, { factor: "either" }, upOrUvRequired],
					[0x04, { factor: "either" }, upRequiredWithUv],
					[0x04, { factor: "either", userVerification: "required" }, upRequiredWithUv],
					[0x00, { factor: "second" }, upRequired],
					[0x04, { factor: "first" }, upRequired],
				]) {
					await assert.isRejected(authenticate(flags, Object.assign(await getExpectations(), expected)), Error, message);
				}

				const res = await authenticate(0x01, Object.assign(await getExpectations(), { factor: "either" }));
				assert.instanceOf(res, Fido2AssertionResult);
			});
		});
	});

	describe("length of the authenticator data", function() {
		const origin = "https://localhost:8443";
		const challenge = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
		const concat = (...parts) => Uint8Array.from(parts.flatMap((part) => [...part]));
		const text = (value) => concat([0x60 + value.length], new TextEncoder().encode(value));
		const credProtect = concat([0xa1], text("credProtect"), [0x03]);
		const both = concat([0xa2], text("credProtect"), [0x03], text("hmac-secret"), [0xf5]);
		const hmacSecret = concat([0xa1], text("hmac-secret"), [0x58, 48], new Uint8Array(48).fill(0xa1));
		const credId = new Uint8Array(32).fill(1);
		const keys = {};

		before(async function() {
			const { subtle } = tools.webcrypto;
			const usages = ["sign", "verify"];
			const bytes = (value) => new Uint8Array(tools.base64.toArrayBuffer(value, true));

			const ec = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, usages);
			const { x, y } = await subtle.exportKey("jwk", ec.publicKey);
			keys["P-256"] = {
				cose: concat([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 32], bytes(x), [0x22, 0x58, 32], bytes(y)),
			};

			const rsa = await subtle.generateKey(
				{ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
				true,
				usages,
			);
			const { n } = await subtle.exportKey("jwk", rsa.publicKey);
			keys.RSA = {
				cose: concat([0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x59, 0x01, 0x00], bytes(n), [0x21, 0x43, 1, 0, 1]),
				privateKey: rsa.privateKey,
				pem: await (await new PublicKey().fromCryptoKey(rsa.publicKey)).toPem(),
			};
		});

		const clientData = (type) => new TextEncoder().encode(JSON.stringify({ type, challenge, origin })).buffer;
		const authData = async (flags, ...rest) =>
			concat(new Uint8Array(await tools.hashDigest("localhost")), [flags, 0, 0, 0, 1], ...rest);

		async function register(keyType, flags, ...rest) {
			const data = await authData(flags, new Uint8Array(16), [0, credId.length], credId, keys[keyType].cose, ...rest);
			const res = await new Fido2Lib().attestationResult({
				rawId: credId.buffer,
				response: {
					attestationObject: Uint8Array.from(tools.cbor.encode({ fmt: "none", attStmt: {}, authData: data })).buffer,
					clientDataJSON: clientData("webauthn.create"),
				},
			}, { challenge, origin, factor: "either" });
			return res.authnrData;
		}

		async function login(flags, ...rest) {
			const authenticatorData = (await authData(flags, ...rest)).buffer;
			const clientDataJSON = clientData("webauthn.get");
			const res = await new Fido2Lib().assertionResult({
				rawId: credId.buffer,
				response: {
					authenticatorData,
					clientDataJSON,
					signature: await tools.webcrypto.subtle.sign(
						"RSASSA-PKCS1-v1_5",
						keys.RSA.privateKey,
						appendBuffer(authenticatorData, await tools.hashDigest(clientDataJSON)),
					),
				},
			}, { challenge, origin, factor: "either", publicKey: keys.RSA.pem, prevCounter: 0, userHandle: null });
			return res.authnrData;
		}

		const atEnd = "authnrDataArrayBuffer has unexpected bytes at the end, but the ED flag is not set";
		const afterExtensions = "authnrDataArrayBuffer has unexpected bytes after the extensions";

		["P-256", "RSA"].forEach((keyType) => {
			it(`returns only the credential public key and the extensions of a registration (${keyType})`, async function() {
				const without = await register(keyType, 0x41);
				assert.isUndefined(without.get("webAuthnExtensions"));
				const withOne = await register(keyType, 0xc1, credProtect);
				assert.deepEqual(withOne.get("webAuthnExtensions"), [{ credProtect: 3 }]);
				const withBoth = await register(keyType, 0xc1, both);
				assert.deepEqual(withBoth.get("webAuthnExtensions"), [{ credProtect: 3, "hmac-secret": true }]);

				for (const authnrData of [without, withOne, withBoth]) {
					assert.instanceOf(authnrData.get("credentialPublicKeyCose"), ArrayBuffer);
					assert.deepEqual(new Uint8Array(authnrData.get("credentialPublicKeyCose")), keys[keyType].cose);
				}
			});

			it(`rejects a registration with unexpected data (${keyType})`, async function() {
				await assert.isRejected(register(keyType, 0x41, credProtect), Error, atEnd);
				await assert.isRejected(register(keyType, 0xc1), Error, "extensions missing");
				await assert.isRejected(register(keyType, 0xc1, [0x80]), Error, "extensions are not a CBOR map");
				await assert.isRejected(register(keyType, 0xc1, both.slice(0, -1)), Error, "CBOR data item is truncated");
				await assert.isRejected(register(keyType, 0xc1, both, [0x00]), Error, afterExtensions);
			});
		});

		it("returns the extensions of an assertion", async function() {
			assert.isUndefined((await login(0x01)).get("webAuthnExtensions"));
			const [extensions, ...others] = (await login(0x81, hmacSecret)).get("webAuthnExtensions");
			assert.deepEqual([...extensions["hmac-secret"]], new Array(48).fill(0xa1));
			assert.isEmpty(others);
		});

		it("rejects an assertion with unexpected data", async function() {
			await assert.isRejected(login(0x01, hmacSecret), Error, atEnd);
			await assert.isRejected(login(0x81), Error, "extensions missing");
			await assert.isRejected(login(0x81, [0x00]), Error, "extensions are not a CBOR map");
			await assert.isRejected(login(0x81, hmacSecret.slice(0, -1)), Error, "CBOR data item is truncated");
			await assert.isRejected(login(0x81, hmacSecret, credProtect), Error, afterExtensions);
		});
	});

	describe("cross-origin iframes", function() {
		const origin = "https://localhost:8443";
		const challenge = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
		const partner = "https://partner.example.org";
		const other = "https://other.example.org";
		const { response, rawId } = h.lib.assertionResponse;
		let privateKey, publicKey;

		before(async function() {
			const pair = await tools.webcrypto.subtle.generateKey(
				{ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
				true,
				["sign", "verify"],
			);
			privateKey = pair.privateKey;
			publicKey = await (await new PublicKey().fromCryptoKey(pair.publicKey)).toPem();
		});

		// takes the members as text, so that they can be duplicated
		const clientData = (type, members) => new TextEncoder().encode(
			`{"type":"${type}","challenge":"${challenge}","origin":"${origin}"${members && ","}${members}}`,
		).buffer;

		const ceremonies = {
			// 'none' attestation is unsigned
			registration(members, expectations) {
				const src = h.lib.makeCredentialAttestationNoneResponse;
				return new Fido2Lib().attestationResult(
					{ ...src, response: { ...src.response, clientDataJSON: clientData("webauthn.create", members) } },
					{ challenge, origin, factor: "either", ...expectations },
				);
			},
			// signed over the client data, so only its content can make it invalid
			async login(members, expectations) {
				const clientDataJSON = clientData("webauthn.get", members);
				const authenticatorData = coerceToArrayBuffer(response.authenticatorData, "authenticatorData");
				const signature = await tools.webcrypto.subtle.sign(
					"RSASSA-PKCS1-v1_5",
					privateKey,
					appendBuffer(authenticatorData, await tools.hashDigest(clientDataJSON)),
				);
				return new Fido2Lib().assertionResult(
					{ rawId, response: { authenticatorData, clientDataJSON, signature } },
					{ challenge, origin, factor: "either", publicKey, prevCounter: 0, userHandle: null, ...expectations },
				);
			},
		};

		const notExpected = "clientData is from a cross-origin iframe, which was not expected";
		const mismatch = "clientData topOrigin did not match expected topOrigin";
		const withTop = (topOrigin, crossOrigin = true) => JSON.stringify({ crossOrigin, topOrigin }).slice(1, -1);

		for (const [name, run] of Object.entries(ceremonies)) {
			async function accepts(members, expectations, clientDataFields) {
				const res = await run(members, expectations);
				assert.isTrue(res.audit.complete);
				for (const field of ["crossOrigin", "topOrigin"]) {
					assert.strictEqual(res.clientData.has(field), field in clientDataFields);
					assert.strictEqual(res.clientData.get(field), clientDataFields[field]);
					assert.strictEqual(res.audit.journal.has(field), field in clientDataFields);
				}
			}

			it(`accepts a same-origin ${name} with any expectation`, async function() {
				for (const expectations of [{}, { crossOrigin: false }, { crossOrigin: true }, { topOrigin: partner }]) {
					await accepts("", expectations, {});
					await accepts('"crossOrigin":false', expectations, { crossOrigin: false });
					await accepts('"crossOrigin":null,"topOrigin":null', expectations, {});
				}
			});

			[
				["crossOrigin", '"crossOrigin":true', { crossOrigin: true }],
				["crossOrigin and topOrigin", withTop(partner), { crossOrigin: true, topOrigin: partner }],
				["topOrigin but crossOrigin false", withTop(partner, false), { crossOrigin: false, topOrigin: partner }],
				["topOrigin only", `"topOrigin":"${partner}"`, { topOrigin: partner }],
				["an empty topOrigin", '"topOrigin":""', { topOrigin: "" }],
				["an unparsable topOrigin", withTop("not an origin"), { crossOrigin: true, topOrigin: "not an origin" }],
			].forEach(([desc, members, fields]) => {
				it(`handles a cross-origin ${name} with ${desc}`, async function() {
					await accepts(members, { crossOrigin: true }, fields);
					await assert.isRejected(run(members, {}), Error, notExpected);
					await assert.isRejected(run(members, { crossOrigin: false }), Error, notExpected);

					for (const expectations of [{ topOrigin: partner }, { topOrigin: [other, partner] }, { crossOrigin: true, topOrigin: partner }]) {
						if (fields.topOrigin === undefined || fields.topOrigin === partner) {
							await accepts(members, expectations, fields);
						} else {
							await assert.isRejected(run(members, expectations), Error, mismatch);
						}
					}
				});
			});

			it(`rejects a ${name} with a topOrigin that is not exactly an expected one`, async function() {
				for (const topOrigin of [other, `${partner}/`, `${partner}:443`, "https://PARTNER.example.org", "http://partner.example.org", `${partner}.evil.com`, "https://example.org", origin]) {
					for (const crossOrigin of [true, false, undefined]) {
						await assert.isRejected(run(withTop(topOrigin, crossOrigin), { topOrigin: [partner] }), Error, mismatch);
					}
				}
			});

			it(`rejects a ${name} with fields of the wrong type`, async function() {
				for (const expectations of [{}, { crossOrigin: false }, { crossOrigin: true }, { topOrigin: partner }]) {
					for (const value of ['"true"', "0", "1", "[]", "{}"]) {
						await assert.isRejected(run(`"crossOrigin":${value}`, expectations), Error, "clientData crossOrigin should be boolean");
					}
					for (const value of ["false", "0", `["${partner}"]`, "{}"]) {
						await assert.isRejected(run(`"topOrigin":${value}`, expectations), Error, "clientData topOrigin should be string");
					}
				}
			});

			it(`checks the same value of a duplicate key in a ${name} that it returns`, async function() {
				await assert.isRejected(run('"crossOrigin":false,"crossOrigin":true', { crossOrigin: false }), Error, notExpected);
				const members = (first, last) => `"topOrigin":"${first}","topOrigin":"${last}"`;
				await assert.isRejected(run(members(partner, other), { topOrigin: partner }), Error, mismatch);
				await accepts(members(other, partner), { topOrigin: partner }, { topOrigin: partner });
			});

			it(`ignores a __proto__ key in a ${name}`, async function() {
				const proto = `"__proto__":{"crossOrigin":false,"topOrigin":"${partner}"}`;
				await accepts(proto, {}, {});
				await assert.isRejected(run(`"crossOrigin":true,${proto}`, { crossOrigin: false }), Error, notExpected);
				await assert.isRejected(run(`${withTop(other)},${proto}`, { topOrigin: partner }), Error, mismatch);
			});

			it(`allows a cross-origin ${name} only if it is expected`, async function() {
				const allowed = [{ crossOrigin: true }, { crossOrigin: true, topOrigin: undefined }];
				const allowedTop = [{ topOrigin: partner }, { topOrigin: [other, partner] }, { crossOrigin: undefined, topOrigin: partner }, { crossOrigin: true, topOrigin: partner }];
				const wrongTop = [{ topOrigin: other }, { topOrigin: [other] }, { crossOrigin: true, topOrigin: other }];
				const denied = [{}, { crossOrigin: undefined }, { crossOrigin: undefined, topOrigin: undefined }, { crossOrigin: false }, { crossOrigin: false, topOrigin: undefined }];

				for (const crossOrigin of [undefined, null, false, true]) {
					for (const topOrigin of [undefined, null, partner]) {
						const members = JSON.stringify({ crossOrigin, topOrigin }).slice(1, -1);
						const fields = Object.fromEntries(Object.entries({ crossOrigin, topOrigin }).filter(([, value]) => value != null));
						const isCrossOrigin = crossOrigin === true || topOrigin === partner;

						for (const expectations of [...allowed, ...allowedTop]) await accepts(members, expectations, fields);
						for (const expectations of wrongTop) {
							if (topOrigin === partner) await assert.isRejected(run(members, expectations), Error, mismatch);
							else await accepts(members, expectations, fields);
						}
						for (const expectations of denied) {
							if (isCrossOrigin) await assert.isRejected(run(members, expectations), Error, `${notExpected}, set the expected 'crossOrigin' to true or 'topOrigin' to allow it`);
							else await accepts(members, expectations, fields);
						}
					}
				}
			});

			it(`ignores expectations for a ${name} from a polluted prototype`, async function() {
				const fields = { crossOrigin: true, topOrigin: partner };
				for (const [field, value] of [["crossOrigin", true], ["topOrigin", partner], ["topOrigin", [partner]]]) {
					Object.prototype[field] = value;
					try {
						for (const expectations of [{}, { crossOrigin: undefined, topOrigin: undefined }, { crossOrigin: false }]) {
							await assert.isRejected(run(withTop(partner), expectations), Error, notExpected);
						}
						await accepts(withTop(partner), { crossOrigin: true }, fields);
						await accepts(withTop(partner), { topOrigin: partner }, fields);
						await assert.isRejected(run(withTop(partner), { topOrigin: other }), Error, mismatch);
					} finally {
						delete Object.prototype[field];
					}
				}
			});

			it(`rejects invalid expectations for a ${name}`, async function() {
				await assert.isRejected(run("", { crossOrigin: null }), TypeError, "expected 'crossOrigin' should be boolean");
				await assert.isRejected(run("", { topOrigin: null }), TypeError, "expected 'topOrigin' should be a non-empty string");
				await assert.isRejected(run('"crossOrigin":true', { topOrigin: () => true }), TypeError, "expected 'topOrigin' should be a non-empty string");
				for (const crossOrigin of ["true", 1, {}]) {
					await assert.isRejected(run('"crossOrigin":true', { crossOrigin }), TypeError, "expected 'crossOrigin' should be boolean");
				}
				await assert.isRejected(run("", { crossOrigin: false, topOrigin: partner }), TypeError, "conflicts with 'crossOrigin' being false");
			});
		}
	});

	describe("addAttestationFormat", function() {
		afterEach(function() {
			Fido2Lib.deleteAllAttestationFormats();
		});

		afterEach(function() {
			restoreAttestationFormats();
		});

		it("adds to map on success", function() {
			const serv = new Fido2Lib();
			assert.instanceOf(serv.attestationMap, Map);
			const prevSize = serv.attestationMap.size;
			const ret = Fido2Lib.addAttestationFormat("foo", function() {}, function() {});
			assert.isTrue(ret);
			assert.strictEqual(serv.attestationMap.size, prevSize + 1);
			assert.isTrue(serv.attestationMap.has("foo"));
			const newFmt = serv.attestationMap.get("foo");
			assert.isObject(newFmt);
			assert.strictEqual(Object.keys(newFmt).length, 2);
			assert.isFunction(newFmt.parseFn);
			assert.isFunction(newFmt.validateFn);
		});

		it("throws on bad fmt", function() {
			assert.throws(() => {
				Fido2Lib.addAttestationFormat({}, function() {}, function() {});
			}, TypeError, "expected 'fmt' to be string, got: object");
		});

		it("throws on duplicate fmt", function() {
			Fido2Lib.addAttestationFormat("foo", function() {}, function() {});
			assert.throws(() => {
				Fido2Lib.addAttestationFormat("foo", function() {}, function() {});
			}, Error, "can't add format: 'foo' already exists");
		});

		it("throws on bad parseFn", function() {
			assert.throws(() => {
				Fido2Lib.addAttestationFormat("foo", [], function() {});
			}, TypeError, "expected 'parseFn' to be string, got: object");
		});

		it("throws on bad validateFn", function() {
			assert.throws(() => {
				Fido2Lib.addAttestationFormat("foo", function() {}, "blah");
			}, TypeError, "expected 'validateFn' to be string, got: string");
		});
	});
	
	describe("parseAttestation", function() {
		let parseStub;
		let validateStub;
		beforeEach(function() {
			parseStub = new Stub();
			validateStub = new Stub();
			Fido2Lib.addAttestationFormat("foo", parseStub.stub(), parseStub.stub());
		});

		afterEach(function() {
			Fido2Lib.deleteAllAttestationFormats();
		});

		afterEach(function() {
			restoreAttestationFormats();
		});

		it("returns Map on success", function() {
			const arg = new Map([
				["test", "yup"],
			]);
			parseStub.return(arg);
			const ret = Fido2Lib.parseAttestation("foo", arg);
			assert.instanceOf(ret, Map);
			assert.strictEqual(parseStub.callCount, 1);
			assert.isTrue(parseStub.calledWith.includes(arg));
		});

		it("success when returning empty map", function() {
			const arg = new Map();
			parseStub.return(arg);
			const ret = Fido2Lib.parseAttestation("foo", arg);
			assert.instanceOf(ret, Map);
			assert.strictEqual(parseStub.callCount, 1);
			assert.isTrue(parseStub.calledWith.includes(arg));
		});

		it("throws if parseFn doesn't return Map", function() {
			assert.throws(() => {
				Fido2Lib.parseAttestation("foo", { test: "yup" });
			}, Error, "foo parseFn did not return a Map");
		});

		it("throws on non-string format", function() {
			assert.throws(() => {
				Fido2Lib.parseAttestation({}, { test: "yup" });
			}, TypeError, "expected 'fmt' to be string, got: object");
		});

		it("throws on missing format", function() {
			assert.throws(() => {
				Fido2Lib.parseAttestation();
			}, TypeError, "expected 'fmt' to be string, got: undefined");
		});

		it("throws on missing data", function() {
			assert.throws(() => {
				Fido2Lib.parseAttestation("foo");
			}, TypeError, "expected 'attStmt' to be object, got: undefined");
		});
	});

	describe("validateAttestation", function() {
		let parseStub;
		let validateStub;
		let fakeRequest;
		beforeEach(function() {
			parseStub = new Stub();
			validateStub = new Stub();
			Fido2Lib.addAttestationFormat("foo", parseStub.stub(), validateStub.stub());
			fakeRequest = {
				authnrData: new Map([
					["fmt", "foo"],
				]),
			};
		});

		afterEach(function() {
			Fido2Lib.deleteAllAttestationFormats();
		});

		afterEach(function() {
			restoreAttestationFormats();
		});

		// ToDo: Where does this check for a map?
		it("returns Map on success", async function() {
			validateStub.return(true);
			const ret = await Fido2Lib.validateAttestation.call(fakeRequest);
			assert.isTrue(ret);
			assert.strictEqual(validateStub.callCount, 1);
		});

		it("throws if validateFn doesn't return true", async function() {
			return assert.isRejected(Fido2Lib.validateAttestation.call(fakeRequest), Error, "foo validateFn did not return 'true'");
		});

		it("throws on non-string format", function() {
			fakeRequest.authnrData.set("fmt", {});
			return assert.isRejected(Fido2Lib.validateAttestation.call(fakeRequest), TypeError, "expected 'fmt' to be string, got: object");
		});

		it("throws on missing format", function() {
			fakeRequest.authnrData.clear();
			return assert.isRejected(Fido2Lib.validateAttestation.call(fakeRequest), TypeError, "expected 'fmt' to be string, got: undefined");
		});
	});

	describe("createMdsCollection", function() {
		it("throws if no name provided", function() {
			assert.throws(function() {
				Fido2Lib.createMdsCollection();
			}, Error, "expected 'collectionName' to be non-empty string, got: undefined");
		});

		it("returns a MdsCollection", function() {
			const mc = Fido2Lib.createMdsCollection("test");
			assert.instanceOf(mc, MdsCollection);
		});
	});

	describe("addMdsCollection", function() {
		afterEach(function() {
			Fido2Lib.clearMdsCollections();
		});

		it("throws if argument isn't a MdsCollection", function() {
			return assert.isRejected(
				Fido2Lib.addMdsCollection(),
				Error,
				"expected 'mdsCollection' to be instance of MdsCollection, got: undefined",
			);
		});

		it("sets the current global MDS collection", async function() {
			const mc = Fido2Lib.createMdsCollection("test");
			await mc.addToc(h.mds.mds2TocJwt, undefined, undefined, h.mds.mds2CheckDate);
			mc.addEntry(h.mds.mds2UafEntry);
			assert.strictEqual(mc.entryList.size, 0);
			await Fido2Lib.addMdsCollection(mc);
			assert.strictEqual(mc.entryList.size, 1);
		});

		it("can add multiple collections", async function() {
			const mc1 = Fido2Lib.createMdsCollection("fido-mds-1");
			await mc1.addToc(h.mds.mds1TocJwt, undefined, undefined, h.mds.mds2CheckDate);
			mc1.addEntry(h.mds.mds1UafEntry);
			assert.strictEqual(mc1.entryList.size, 0);
			await Fido2Lib.addMdsCollection(mc1);
			assert.strictEqual(mc1.entryList.size, 1);

			const mc2 = Fido2Lib.createMdsCollection("fido-mds-2");
			await mc2.addToc(h.mds.mds2TocJwt, undefined, undefined, h.mds.mds2CheckDate);
			mc2.addEntry(h.mds.mds2UafEntry);
			assert.strictEqual(mc2.entryList.size, 0);
			await Fido2Lib.addMdsCollection(mc2);
			assert.strictEqual(mc2.entryList.size, 1);
		});
	});

	describe("findMdsEntry", function() {
		afterEach(function() {
			Fido2Lib.clearMdsCollections();
		});

		it("throws if a global MDS collection hasn't been set", function() {
			assert.throws(function() {
				Fido2Lib.findMdsEntry("4e4e#4005");
			}, Error, "must set MDS collection before attempting to find an MDS entry");
		});

		it("finds a UAF MDS entry in the global collection", async function() {
			const mc = Fido2Lib.createMdsCollection("test");
			await mc.addToc(h.mds.mds2TocJwt, undefined, undefined, h.mds.mds2CheckDate);
			mc.addEntry(h.mds.mds2UafEntry);
			await Fido2Lib.addMdsCollection(mc);

			const entryList = Fido2Lib.findMdsEntry("4e4e#4005");
			assert.isArray(entryList);
			assert.strictEqual(entryList.length, 1);
			const entry = entryList[0];
			assert.instanceOf(entry, MdsEntry);
			assert.strictEqual(entry.aaid, "4e4e#4005");
		});

		it("finds a UAF MDS entry in the global collection", async function() {
			const mc = Fido2Lib.createMdsCollection("test");
			await mc.addToc(h.mds.mds1TocJwt, undefined, undefined, h.mds.mds2CheckDate);
			mc.addEntry(h.mds.mds1U2fEntry);
			await Fido2Lib.addMdsCollection(mc);

			const entryList = Fido2Lib.findMdsEntry(
				"923881fe2f214ee465484371aeb72e97f5a58e0a",
			);
			assert.isArray(entryList);
			assert.strictEqual(entryList.length, 1);
			const entry = entryList[0];
			assert.strictEqual(entry.protocolFamily, "u2f");
			assert.deepEqual(entry.attestationCertificateKeyIdentifiers, ["923881fe2f214ee465484371aeb72e97f5a58e0a"]);
			assert.strictEqual(entry.description, "Feitian BioPass FIDO Security Key");
		});

		it("throws if id isn't specified", async function() {
			const mc = Fido2Lib.createMdsCollection("test");
			await mc.addToc(h.mds.mds2TocJwt, undefined, undefined, h.mds.mds2CheckDate);
			mc.addEntry(h.mds.mds2UafEntry);
			await Fido2Lib.addMdsCollection(mc);

			assert.throws(function() {
				Fido2Lib.findMdsEntry();
			}, Error, "expected 'id' to be String, got: undefined");
		});

		it("can find multiple entries", async function() {
			// Add UAF 4e4e#4005 from FIDO MDS 1
			const mc1 = Fido2Lib.createMdsCollection("fido-mds1-toc");
			await mc1.addToc(h.mds.mds1TocJwt, undefined, undefined, h.mds.mds2CheckDate);
			mc1.addEntry(h.mds.mds1UafEntry4e4e4005);
			await Fido2Lib.addMdsCollection(mc1);

			// Add UAF 4e4e#4005 from FIDO MDS 2
			const mc2 = Fido2Lib.createMdsCollection("fido-mds2-toc");
			await mc2.addToc(h.mds.mds2TocJwt, undefined, undefined, h.mds.mds2CheckDate);
			mc2.addEntry(h.mds.mds2UafEntry);
			await Fido2Lib.addMdsCollection(mc2);

			const entryList = Fido2Lib.findMdsEntry("4e4e#4005");
			assert.isArray(entryList);
			assert.strictEqual(entryList.length, 2);

			// first entry from MDS1
			const entry1 = entryList[0];
			assert.strictEqual(entry1.aaid, "4e4e#4005");
			assert.isObject(entry1.collection);
			assert.strictEqual(entry1.collection.name, "fido-mds1-toc");
			assert.isUndefined(entry1.legalHeader);

			// second entry from MDS2
			const entry2 = entryList[1];
			assert.strictEqual(entry2.aaid, "4e4e#4005");
			assert.isObject(entry2.collection);
			assert.strictEqual(entry2.collection.name, "fido-mds2-toc");
			assert.isString(entry2.legalHeader); // distinguishing characteristic of MDS2
		});
	});
});
