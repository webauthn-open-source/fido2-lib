// Testing lib
import * as chai from "chai";
import * as chaiAsPromised from "chai-as-promised";

// Test subject
import { CertManager, coerceToArrayBuffer, Fido2Lib } from "../lib/main.js";

// Fixtures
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
	const c = cases[id];
	CertManager.removeAll();
	roots.forEach((root) => CertManager.addCert(root));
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
