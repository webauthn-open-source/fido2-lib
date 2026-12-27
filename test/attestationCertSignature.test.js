// Testing lib
import * as chai from "chai";
import * as chaiAsPromised from "chai-as-promised";

// Test subject
import { CertManager, coerceToArrayBuffer, Fido2Lib, MdsEntry } from "../lib/main.js";

// Helpers
import * as h from "./helpers/fido2-helpers.js";

// Fixtures
import { microsoftTpmRoot } from "./fixtures/attestationChain.js";
import { cases, sameNameRoot } from "./fixtures/attestationCertSignature.js";

chai.use(chaiAsPromised.default);
const { assert } = chai;

const f2l = new Fido2Lib({
	rpId: "example.com",
	rpName: "test",
	attestation: "direct",
	cryptoParams: [-7, -257, -8],
});

function register(id, roots) {
	CertManager.removeAll();
	roots.forEach((root) => CertManager.addCert(root));
	return attest(id);
}

function attest(id) {
	const c = cases[id];
	const response = { ...c.response, rawId: coerceToArrayBuffer(c.response.rawId, "rawId") };
	return f2l.attestationResult(response, {
		challenge: c.challenge,
		origin: "https://example.com",
		factor: "either",
		rpId: "example.com",
	});
}

const sigError = "attestation certificate chain does not verify against a trusted root";

describe("attestation certificate signature", function() {
	afterEach(function() {
		CertManager.removeAll();
	});

	it("accepts a packed certificate signed by the trusted root", async function() {
		const res = await register("R-ATT-PACKED-X5C", [cases["R-ATT-PACKED-X5C"].trustAnchor]);
		assert.isFalse(res.audit.warning.has("attesation-not-validated"));
	});

	it("rejects a packed certificate that names the trusted root but is signed by another key", async function() {
		await assert.isRejected(
			register("R-ATT-PACKED-X5C-FORGED-ISSUER", [cases["R-ATT-PACKED-X5C-FORGED-ISSUER"].trustAnchor]),
			Error,
			sigError,
		);
	});

	for (const id of ["R-ATT-PACKED-X5C-UNTRUSTED", "R-ATT-U2F-UNTRUSTED", "R-ATT-TPM-UNTRUSTED"]) {
		it(`rejects ${id} when a root with the issuer's name but a different key is trusted`, async function() {
			await assert.isRejected(register(id, [sameNameRoot]), Error, sigError);
		});

		it(`keeps the attesation-not-validated warning for ${id} when no root matches`, async function() {
			const res = await register(id, [cases[id].trustAnchor]);
			assert.isTrue(res.audit.warning.has("attesation-not-validated"));
		});
	}

	it("rejects an apple certificate chain that does not lead to the Apple WebAuthn Root CA", async function() {
		await assert.isRejected(
			register("R-ATT-APPLE-UNTRUSTED", []),
			Error,
			"apple attestation: certificate chain does not lead to the Apple WebAuthn Root CA",
		);
	});
});

describe("trust anchors per AAGUID", function() {
	const packed = "R-ATT-PACKED-X5C";
	const untrusted = "R-ATT-PACKED-X5C-UNTRUSTED";
	const defaultRootName = "R-ATT-PACKED-X5C-DEFAULT-ROOT-NAME";
	const aaguid = "817e73eb-a603-150d-cf4b-db06bdd6981c";
	const tpmAaguid = "08987058-cadc-4b81-b6e1-30de50dcbe96";
	const otherAaguid = "00112233-4455-6677-8899-aabbccddeeff";
	const root = cases[packed].trustAnchor;

	const addMetadata = (id, attestationRootCertificates) => new MdsEntry({
		aaguid: id,
		attestationRootCertificates,
		attestationTypes: ["basic_full"],
		authenticationAlgorithms: ["secp256r1_ecdsa_sha256_raw"],
		publicKeyAlgAndEncodings: ["cose"],
		userVerificationDetails: [],
	}, {});

	const attestTpm = () => f2l.attestationResult(h.lib.makeCredentialAttestationTpmResponse, {
		challenge: "wk6LqEXAMAZpqcTYlY2yor5DjiyI_b1gy9nDOtCB1yGYnm_4WG4Uk24FAr7AxTOFfQMeigkRxOTLZNrLxCvV_Q",
		origin: "https://webauthn.org",
		factor: "either",
	});

	const attestU2f = () => f2l.attestationResult(h.lib.makeCredentialAttestationU2fResponse, {
		challenge: "Vu8uDqnkwOjd83KLj6Scn2BgFNLFbGR7Kq_XJJwQnnatztUR7XIBL7K8uMPCIaQmKw1MCVQ5aazNJFk7NakgqA",
		origin: "https://localhost:8443",
		factor: "either",
	});

	const assertValidated = async (attestation, expected) => {
		const { audit } = await attestation;
		assert.strictEqual(audit.warning.has("attesation-not-validated"), !expected);
	};

	beforeEach(function() {
		CertManager.removeAll();
	});

	afterEach(function() {
		CertManager.removeAll();
	});

	for (const id of [aaguid, aaguid.toUpperCase(), aaguid.replace(/-/g, "")]) {
		it(`accepts a root listed for the AAGUID ${id}`, async function() {
			addMetadata(otherAaguid, [sameNameRoot]);
			addMetadata(id, [root]);
			await assertValidated(attest(packed), true);
		});
	}

	for (const ids of [[aaguid, otherAaguid], [otherAaguid, aaguid]]) {
		it(`doesn't accept a root listed for another AAGUID (${ids[0]} first)`, async function() {
			ids.forEach((id) => addMetadata(id, [id === aaguid ? sameNameRoot : root]));
			assert.strictEqual(CertManager.getCerts().size, 2);
			await assertValidated(attest(packed), false);
		});
	}

	it("accepts a root listed for several AAGUIDs", async function() {
		addMetadata(aaguid, [root]);
		addMetadata(otherAaguid, [root]);
		await assertValidated(attest(packed), true);
	});

	it("accepts the roots of all metadata entries for the AAGUID", async function() {
		addMetadata(aaguid, [root]);
		addMetadata(aaguid, [sameNameRoot]);
		await assertValidated(attest(packed), true);
	});

	it("doesn't accept other roots when the metadata entry has none", async function() {
		addMetadata(aaguid);
		addMetadata(otherAaguid, [root]);
		await assertValidated(attest(packed), false);
	});

	it("accepts any known root for an AAGUID that isn't listed", async function() {
		addMetadata(otherAaguid, [root]);
		await assertValidated(attest(packed), true);
	});

	for (const first of ["metadata", "certificate"]) {
		it(`accepts a certificate added through CertManager.addCert (${first} first)`, async function() {
			if (first === "certificate") CertManager.addCert(root);
			addMetadata(aaguid, [sameNameRoot]);
			addMetadata(otherAaguid, [root]);
			if (first === "metadata") CertManager.addCert(root);
			await assertValidated(attest(packed), true);
		});
	}

	it("uses the default certificates only for an AAGUID that isn't listed", async function() {
		await assert.isRejected(attest(defaultRootName), Error, sigError);
		addMetadata(aaguid);
		await assertValidated(attest(defaultRootName), false);
		CertManager.removeAll();
		addMetadata(aaguid);
		await assertValidated(attest(defaultRootName), false);
	});

	it("rejects a certificate that a root listed for the AAGUID didn't sign", async function() {
		addMetadata(aaguid, [sameNameRoot]);
		await assert.isRejected(attest(untrusted), Error, sigError);
	});

	it("ignores a root with the issuer's name that is listed for another AAGUID", async function() {
		addMetadata(aaguid, [root]);
		addMetadata(otherAaguid, [sameNameRoot]);
		await assertValidated(attest(untrusted), false);
	});

	it("forgets the listed AAGUIDs after removeAll", async function() {
		addMetadata(aaguid, [sameNameRoot]);
		CertManager.removeAll();
		addMetadata(otherAaguid, [root]);
		await assertValidated(attest(packed), true);
	});

	it("applies to 'tpm' attestation", async function() {
		addMetadata(tpmAaguid, [root]);
		addMetadata(otherAaguid, [microsoftTpmRoot]);
		await assertValidated(attestTpm(), false);
		addMetadata(tpmAaguid, [microsoftTpmRoot]);
		await assertValidated(attestTpm(), true);
	});

	it("doesn't apply to 'fido-u2f' attestation", async function() {
		await assertValidated(attestU2f(), true);
		addMetadata("00000000-0000-0000-0000-000000000000", [root]);
		await assertValidated(attestU2f(), true);
	});
});
