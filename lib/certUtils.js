import { ab2str, abToHex, arrayBufferEquals, coerceToArrayBuffer, coerceToBase64, isPem, pemToBase64, tools } from "./utils.js";

class Certificate {
	constructor(cert) {
		let decoded;

		// Clean up base64 string
		if (typeof cert === "string" || cert instanceof String) {
			cert = cert.replace(/\r/g, "").trim();
			decoded = ab2str(coerceToArrayBuffer(cert, "certificate"));
		}

		if (isPem(cert)) {
			cert = pemToBase64(cert);
		} else if (decoded && decoded.trimStart().startsWith("-----BEGIN ") && isPem(decoded)) {
			// base64 encoded PEM
			cert = pemToBase64(decoded);
		}

		// Clean up certificate
		if (typeof cert === "string" || cert instanceof String) {
			cert = cert.replace(/\n/g, "");
		}

		cert = coerceToArrayBuffer(cert, "certificate");
		if (cert.byteLength === 0) {
			throw new Error("cert was empty (0 bytes)");
		}

		const asn1 = tools.fromBER(cert);
		if (asn1.offset === -1) {
			throw new Error("error parsing ASN.1");
		}

		this._cert = new tools.pkijs.Certificate({ schema: asn1.result });
		this.warning = new Map();
		this.info = new Map();
	}

	getCommonName() {
		return this.searchForCommonName(this._cert.subject.typesAndValues);
	}

	searchForCommonName(attributes) {
		const X509_COMMON_NAME_KEY = "2.5.4.3";
		// Search the attributes for the common name of the certificate
		for (const attr of attributes) {
			if (attr.type === X509_COMMON_NAME_KEY) {
				return attr.value.valueBlock.value;
			}
		}
		// Return empty string if not found
		return "";
	}

	verify() {
		const issuerCommonName = this.getIssuer();
		const issuerCert = CertManager.getCertByCommonName(issuerCommonName);
		const _issuerCert = issuerCert ? issuerCert._cert : undefined;
		return this._cert.verify(_issuerCert)
			.catch((err) => {
				// who the hell throws a string?
				if (typeof err === "string") {
					err = new Error(err);
				}

				return Promise.reject(err);
			});
	}

	async getPublicKey() {
		const spki = this._cert.subjectPublicKeyInfo;
		if (spki.algorithm.algorithmId === "1.3.101.112") {
			return await tools.webcrypto.subtle.importKey("spki", spki.toSchema().toBER(false), { name: "Ed25519" }, true, ["verify"]);
		}
		const k = await this._cert.getPublicKey();
		return k;
	}

	async getPublicKeyJwk() {
		const publicKey = await this.getPublicKey();

		// Covert CryptoKey to JWK
		const publicKeyJwk = await tools.webcrypto.subtle.exportKey("jwk", publicKey);

		return publicKeyJwk;
	}

	getIssuer() {
		return this.searchForCommonName(this._cert.issuer.typesAndValues);
	}

	getSerial(compatibility) {
		if (compatibility === undefined) {
			console.warn("[DEPRECATION WARNING] Please use getSerial(\"v2\").");
		} else if (compatibility === "v1") {
			console.warn("[DEPRECATION WARNING] Please migrate to getSerial(\"v2\") which will return just the serial number.");
		}

		return (compatibility === "v2") 
			? this._cert.serialNumber.valueBlock.toString()
			: this.getCommonName();
	}

	getVersion() {
		// x.509 versions:
		// 0 = v1
		// 1 = v2
		// 2 = v3
		return (this._cert.version + 1);
	}

	getSubject() {
		const ret = new Map();
		const subjectItems = this._cert.subject.typesAndValues;
		for (const subject of subjectItems) {
			const kv = resolveOid(subject.type,decodeValue(subject.value.valueBlock));
			ret.set(kv.id, kv.value);
		}

		return ret;
	}

	getExtensions() {
		const ret = new Map();

		if (this._cert.extensions === undefined) return ret;

		for (const ext of this._cert.extensions) {
			let kv;

			let v = ext.parsedValue || ext.extnValue;
			try {
				if (v.valueBlock) {
					v = decodeValue(v.valueBlock);
				}
				kv = resolveOid(ext.extnID, v);
			} catch (err) {
				if (ext.critical === false) {
					this.warning.set("x509-extension-error", ext.extnID + ": " + err.message);
					continue;
				} else {
					throw err;
				}
			}

			ret.set(kv.id, kv.value);
		}

		return ret;
	}
}

function resolveOid(id, value) {
	/* eslint complexity: ["off"] */
	const ret = {
		id,
		value,
	};

	if (value && value.valueHex) value = value.valueHex;

	let retMap;
	switch (id) {
		// FIDO
		case "1.3.6.1.4.1.45724.2.1.1":
			ret.id = "fido-u2f-transports";
			ret.value = decodeU2FTransportType(value);
			return ret;
		case "1.3.6.1.4.1.45724.1.1.4":
			ret.id = "fido-aaguid";
			return ret;
			// Subject
		case "2.5.4.6":
			ret.id = "country-name";
			return ret;
		case "2.5.4.10":
			ret.id = "organization-name";
			return ret;
		case "2.5.4.11":
			ret.id = "organizational-unit-name";
			return ret;
		case "2.5.4.3":
			ret.id = "common-name";
			return ret;

			// cert attributes

		case "2.5.29.14":
			ret.id = "subject-key-identifier";
			return ret;
		case "2.5.29.15":
			ret.id = "key-usage";
			ret.value = decodeKeyUsage(value);
			return ret;
		case "2.5.29.19":
			ret.id = "basic-constraints";
			return ret;
		case "2.5.29.35":
			retMap = new Map();
			ret.id = "authority-key-identifier";
			retMap.set("key-identifier", decodeValue(value.keyIdentifier));
			// TODO: other values
			ret.value = retMap;
			return ret;
		case "2.5.29.32":
			ret.id = "certificate-policies";
			ret.value = decodeCertificatePolicies(value);
			return ret;
		case "1.3.6.1.4.1.311.21.31":
			ret.id = "policy-qualifiers";
			ret.value = decodePolicyQualifiers(value);
			return ret;
		case "2.5.29.37":
			ret.id = "ext-key-usage";
			ret.value = decodeExtKeyUsage(value);
			return ret;
		case "2.5.29.17":
			ret.id = "subject-alt-name";
			ret.value = decodeAltNames(value);
			return ret;
		case "1.3.6.1.5.5.7.1.1":
			ret.id = "authority-info-access";
			ret.value = decodeAuthorityInfoAccess(value);
			return ret;
		case "1.3.6.1.5.5.7.48.2":
			ret.id = "cert-authority-issuers";
			if (typeof value !== "object") {
				throw new Error("expect cert-authority-issues to have Object as value");
			}
			ret.value = decodeGeneralName(value.type, value.value);
			return ret;
		case "1.3.6.1.5.5.7.2.2":
			ret.id = "policy-qualifier";
			ret.value = decodeValue(value.valueBlock);
			return ret;

			// TPM
		case "2.23.133.8.3":
			ret.id = "tcg-kp-aik-certificate";
			return ret;
		case "2.23.133.2.1":
			ret.id = "tcg-at-tpm-manufacturer";
			return ret;
		case "2.23.133.2.2":
			ret.id = "tcg-at-tpm-model";
			return ret;
		case "2.23.133.2.3":
			ret.id = "tcg-at-tpm-version";
			return ret;

			// Yubico
		case "1.3.6.1.4.1.41482.2":
			ret.id = "yubico-device-id";
			ret.value = resolveOid(ab2str(value)).id;
			return ret;
		case "1.3.6.1.4.1.41482.1.1":
			ret.id = "Security Key by Yubico";
			return ret;
		case "1.3.6.1.4.1.41482.1.2":
			ret.id = "YubiKey NEO/NEO-n";
			return ret;
		case "1.3.6.1.4.1.41482.1.3":
			ret.id = "YubiKey Plus";
			return ret;
		case "1.3.6.1.4.1.41482.1.4":
			ret.id = "YubiKey Edge";
			return ret;
		case "1.3.6.1.4.1.41482.1.5":
			ret.id = "YubiKey 4/YubiKey 4 Nano";
			return ret;

			// TODO
			// 1.3.6.1.4.1.45724.1.1.4 FIDO AAGUID
			// basic-constraints Yubico FIDO2, ST Micro
			// 2.5.29.35 ST Micro
			// subject-key-identifier ST Micro
			// 1.3.6.1.4.1.41482.3.3 Yubico Firmware version, encoded as 3 bytes, like: 040300 for 4.3.0
			// 1.3.6.1.4.1.41482.3.7 Yubico serial number of the YubiKey, encoded as an integer
			// 1.3.6.1.4.1.41482.3.8 Yubico two bytes, the first encoding pin policy and the second touch policy
			// Pin policy: 01 - never, 02 - once per session, 03 - always
			// Touch policy: 01 - never, 02 - always, 03 - cached for 15s

		default:
			return ret;
	}
}

function decodeValue(valueBlock) {
	// Use property-based detection instead of constructor.name to avoid issues
	// with bundlers that rename classes (e.g., Deno v2 bundler)
	
	// Check if it's a wrapper object with valueBlock property (OctetString, BmpString, Utf8String, Constructed)
	// These are ASN.1 objects that wrap a valueBlock
	if (valueBlock && typeof valueBlock === "object" && "valueBlock" in valueBlock && valueBlock.valueBlock) {
		const innerBlock = valueBlock.valueBlock;
		
		// Constructed wrapper: only decode the first element of the array
		// (matches original case "Constructed")
		if (Array.isArray(innerBlock.value) && innerBlock.value.length > 0) {
			return decodeValue(innerBlock.value[0]);
		}
		
		// String wrapper types (BmpString, Utf8String): return the string value
		// This must come before valueHex check because string types also have valueHex
		// (matches original case "BmpString" and "Utf8String")
		if ("value" in innerBlock && typeof innerBlock.value === "string") {
			return innerBlock.value;
		}
		
		// OctetString wrapper: return the hex value
		// (matches original case "OctetString")
		if ("valueHex" in innerBlock && innerBlock.valueHex instanceof ArrayBuffer) {
			return innerBlock.valueHex;
		}
		
		// Fallback to recursively decode the inner block
		return decodeValue(innerBlock);
	}
	
	// Now handle value blocks (objects without valueBlock property)
	
	// LocalIntegerValueBlock: has valueDec getter
	// (matches original case "LocalIntegerValueBlock")
	if ("valueDec" in valueBlock) {
		return valueBlock.valueDec;
	}
	
	// LocalBitStringValueBlock: has unusedBits and valueHex
	// (matches original case "LocalBitStringValueBlock")
	if ("unusedBits" in valueBlock && "valueHex" in valueBlock && valueBlock.valueHex instanceof ArrayBuffer) {
		return new Uint8Array(valueBlock.valueHex)[0];
	}
	
	// LocalOctetStringValueBlock: has isConstructed and valueHex but no unusedBits
	// (matches original case "LocalOctetStringValueBlock")
	if ("isConstructed" in valueBlock && "valueHex" in valueBlock && !("unusedBits" in valueBlock) && valueBlock.valueHex instanceof ArrayBuffer) {
		return valueBlock.valueHex;
	}
	
	// LocalConstructedValueBlock: has value array, map over ALL elements
	// (matches original case "LocalConstructedValueBlock")
	// Must check for array specifically and NOT be a wrapper (no valueBlock property)
	if (typeof valueBlock === "object" && !("valueBlock" in valueBlock) && "value" in valueBlock && Array.isArray(valueBlock.value)) {
		return valueBlock.value.map((v) => decodeValue(v));
	}
	
	// String value blocks (LocalSimpleStringValueBlock, LocalUtf8StringValueBlock, LocalBmpStringValueBlock)
	// These are value blocks (not wrappers) with a string value property
	// (matches original case "LocalUtf8StringValueBlock", "LocalSimpleStringValueBlock", "LocalBmpStringValueBlock")
	if ("value" in valueBlock && typeof valueBlock.value === "string") {
		return valueBlock.value;
	}
	
	// If we can't determine the type, throw an error with helpful debug info
	const blockType = Object.getPrototypeOf(valueBlock).constructor.name;
	const availableProps = Object.keys(valueBlock).join(", ");
	throw new TypeError(`unknown value type when decoding certificate: ${blockType} (properties: ${availableProps})`);
}

function decodeU2FTransportType(u2fRawTransports) {
	const bitLen = 3;
	const bitCount = 8 - bitLen - 1;
	let type = (u2fRawTransports >> bitLen);
	const ret = new Set();
	for (let i = bitCount; i >= 0; i--) {
		// https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-authenticator-transports-extension-v1.2-ps-20170411.html
		if (type & 0x1) switch (i) {
			case 0:
				ret.add("bluetooth-classic");
				break;
			case 1:
				ret.add("bluetooth-low-energy");
				break;
			case 2:
				ret.add("usb");
				break;
			case 3:
				ret.add("nfc");
				break;
			case 4:
				ret.add("usb-internal");
				break;
			default:
				throw new Error("unknown U2F transport type: " + type);
		}
		type >>= 1;
	}
	return ret;
}

function decodeKeyUsage(value) {
	if (typeof value !== "number") {
		throw new Error("certificate: expected 'keyUsage' value to be number");
	}

	const retSet = new Set();

	if (value & 0x80) retSet.add("digitalSignature");
	if (value & 0x40) retSet.add("contentCommitment");
	if (value & 0x20) retSet.add("keyEncipherment");
	if (value & 0x10) retSet.add("dataEncipherment");
	if (value & 0x08) retSet.add("keyAgreement");
	if (value & 0x04) retSet.add("keyCertSign");
	if (value & 0x02) retSet.add("cRLSign");
	if (value & 0x01) retSet.add("encipherOnly");
	// decipherOnly is bit 8, in the second byte of the BIT STRING, which decodeValue does not surface

	return retSet;
}

function decodeExtKeyUsage(value) {
	let keyPurposes = value.keyPurposes;
	if (typeof value !== "object" || !Array.isArray(keyPurposes)) {
		throw new Error("expected extended key purposes to be an Array");
	}

	keyPurposes = keyPurposes.map((oid) => resolveOid(oid).id);
	return keyPurposes;
}

function decodeCertificatePolicies(value) {
	if (value && Array.isArray(value.certificatePolicies)) {
		value = value.certificatePolicies.map((policy) => resolveOid(policy.policyIdentifier, policy.policyQualifiers));
	}

	return value;
}

function decodePolicyQualifiers(value) {
	if (value && Array.isArray(value)) {
		value = value.map((qual) => resolveOid(qual.policyQualifierId, qual.qualifier));
	}

	return value;
}

function decodeAltNames(value) {
	if (typeof value !== "object" || !Array.isArray(value.altNames)) {
		throw new Error("expected alternate names to be an Array");
	}
	let altNames = value.altNames;
	altNames = altNames.map((name) => {
		if (typeof name !== "object") {
			throw new Error("expected alternate name to be an object");
		}

		if (name.type !== 4) {
			throw new Error("expected all alternate names to be of general type");
		}

		if (typeof name.value !== "object" || !Array.isArray(name.value.typesAndValues)) {
			throw new Error("malformatted alternate name");
		}

		return decodeGeneralName(name.type, name.value.typesAndValues);
	});

	return altNames;
}

function decodeAuthorityInfoAccess(v) {
	if (typeof v !== "object" || !Array.isArray(v.accessDescriptions)) {
		throw new Error("expected authority info access descriptions to be Array");
	}

	const retMap = new Map();
	v.accessDescriptions.forEach((desc) => {
		const { id, value } = resolveOid(desc.accessMethod, desc.accessLocation);
		retMap.set(id, value);
	});
	return retMap;
}

function decodeGeneralName(type, v) {
	if (typeof type !== "number") {
		throw new Error("malformed general name in x509 certificate");
	}

	let nameList;
	switch (type) {
		case 0: // other name
			throw new Error("general name 'other name' not supported");
		case 1: // rfc822Name
			throw new Error("general name 'rfc822Name' not supported");
		case 2: // dNSName
			throw new Error("general name 'dNSName' not supported");
		case 3: // x400Address
			throw new Error("general name 'x400Address' not supported");
		case 4: // directoryName
			if (!Array.isArray(v)) {
				throw new Error("expected general name 'directory name' to be Array");
			}

			nameList = new Map();
			v.forEach((val) => {
				const { id, value } = resolveOid(val.type, decodeValue(val.value));
				nameList.set(id, value);
			});
			return { directoryName: nameList };
		case 5: // ediPartyName
			throw new Error("general name 'ediPartyName' not supported");
		case 6: // uniformResourceIdentifier
			return { uniformResourceIdentifier: v };
		case 7: // iPAddress
			throw new Error("general name 'iPAddress' not supported");
		case 8: // registeredID
			throw new Error("general name 'registeredID' not supported");
		default:
			throw new Error("unknown general name type: " + type);
	}
}

class CRL {
	constructor(crl) {

		// Clean up base64 string
		if (typeof crl === "string" || crl instanceof String) {
			crl = crl.replace(/\r/g, "");
		}
		
		if (isPem(crl)) {
			crl = pemToBase64(crl);
		}
		
		crl = coerceToArrayBuffer(crl, "crl");
		const asn1 = tools.fromBER(crl);
		this._crl = new tools.pkijs.CertificateRevocationList({
			schema: asn1.result,
		});
	}
}

const MAX_ATTESTATION_CHAIN_LENGTH = 10;

async function isIssuedBy(cert, issuer) {
	if (!cert.issuer.isEqual(issuer.subject)) return false;
	try {
		return await cert.verify(issuer);
	} catch (_err) {
		return false;
	}
}

/**
 * Finds the shortest path from the first certificate to one issued by a trust anchor.
 *
 * @private
 * @returns {Promise<{path: Array, issuers: Array}>} the path and the trust anchors that issued its last certificate
 */
async function findCertPath(certs, anchors) {
	const paths = [[certs[0]]];
	let unused = certs.slice(1);
	for (const path of paths) {
		const last = path[path.length - 1];
		const issuers = [];
		for (const anchor of anchors) {
			if (await isIssuedBy(last, anchor)) issuers.push(anchor);
		}
		if (issuers.length > 0) return { path, issuers };

		const remaining = [];
		for (const cert of unused) {
			if (await isIssuedBy(last, cert)) paths.push([...path, cert]);
			else remaining.push(cert);
		}
		unused = remaining;
	}

	throw new Error("No valid certificate paths found");
}

const certMap = new Map();
// common names aren't unique, so trust anchors are kept by their DER encoding
const trustAnchorMap = new Map();
// the subset of trustAnchorMap added through CertManager.addCert, accepted for every AAGUID
const appAnchorMap = new Map();
// AAGUID => trust anchors listed for it in metadata, in the format of trustAnchorMap
const metadataAnchorMap = new Map();

function storeCert(certBuf, ...anchorMaps) {
	const cert = new Certificate(certBuf);
	const der = coerceToBase64(cert._cert.toSchema().toBER(false), "certificate");
	certMap.set(cert.getCommonName(), cert);
	[trustAnchorMap, ...anchorMaps].forEach((map) => map.set(der, cert));
}

/**
 * Adds the default certificates of the library. They only apply to AAGUIDs that aren't listed in metadata.
 *
 * @private
 */
function addDefaultCerts(certs) {
	certs.forEach((cert) => storeCert(cert));
}

/**
 * Adds the attestation root certificates of a metadata entry.
 *
 * @private
 * @param {Array} certs Attestation root certificates of the entry
 * @param {String} [aaguid] AAGUID of the entry as hex string, with or without dashes. UAF and U2F entries have none.
 */
function addMetadataCerts(certs, aaguid) {
	if (typeof aaguid !== "string") {
		certs.forEach((cert) => storeCert(cert));
		return;
	}

	aaguid = normalizeAaguid(aaguid);
	if (!metadataAnchorMap.has(aaguid)) metadataAnchorMap.set(aaguid, new Map());
	certs.forEach((cert) => storeCert(cert, metadataAnchorMap.get(aaguid)));
}

/**
 * Returns the trust anchors for an AAGUID that is listed in metadata: those listed for it
 * and those added through {@link CertManager.addCert}.
 *
 * @private
 * @param {ArrayBuffer} aaguid AAGUID from the authenticator data
 * @returns {Array<Certificate>|undefined} undefined if no metadata lists the AAGUID
 */
function getAnchorsForAaguid(aaguid) {
	const metadataAnchors = metadataAnchorMap.get(normalizeAaguid(abToHex(aaguid)));
	return metadataAnchors && [...metadataAnchors.values(), ...appAnchorMap.values()];
}

function normalizeAaguid(aaguid) {
	return aaguid.replace(/-/g, "").toLowerCase();
}

class CertManager {
	static addCert(certBuf) {
		storeCert(certBuf, appAnchorMap);

		return true;
	}

	static getCerts() {
		return new Map([...certMap]);
	}

	static getCertBySerial(serial) {
		console.warn("[DEPRECATION WARNING] Please use CertManager.getCertByCommonName(commonName).");
		return certMap.get(serial);
	}

	static getCertByCommonName(commonName) {
		return certMap.get(commonName);
	}

	static removeAll() {
		certMap.clear();
		trustAnchorMap.clear();
		appAnchorMap.clear();
		metadataAnchorMap.clear();
	}

	static async verifyCertChain(certs, roots, crls, checkDate) {
		if (!Array.isArray(certs) ||
            certs.length < 1) {
			throw new Error("expected 'certs' to be non-empty Array, got: " + certs);
		}

		certs = certs.map((cert) => {
			if (!(cert instanceof Certificate)) {
				// throw new Error("expected 'cert' to be an instance of Certificate");
				cert = new Certificate(cert);
			}

			return cert._cert;
		});

		if (!Array.isArray(roots) ||
            roots.length < 1) {
			throw new Error("expected 'roots' to be non-empty Array, got: " + roots);
		}

		roots = roots.map((r) => {
			if (!(r instanceof Certificate)) {
				// throw new Error("expected 'root' to be an instance of Certificate");
				r = new Certificate(r);
			}

			return r._cert;
		});

		crls = crls || [];
		if (!Array.isArray(crls)) {
			throw new Error("expected 'crls' to be undefined or Array, got: " + crls);
		}

		crls = crls.map((crl) => {
			if (!(crl instanceof CRL)) {
				// throw new Error("expected 'crl' to be an instance of Certificate");
				crl = new CRL(crl);
			}

			return crl._crl;
		});

		// certs are leaf first (x5c order), pkijs treats the last cert as the leaf
		const { path, issuers } = await findCertPath(certs, roots);
		path.reverse();
		// pkijs also matches anchors by key identifier only, so it gets one matching anchor at a time
		let res;
		for (const issuer of issuers) {
			const chain = new tools.pkijs.CertificateChainValidationEngine({
				trustedCerts: [issuer],
				certs: path,
				crls,
				checkDate: checkDate || new Date(),
			});

			res = await chain.verify();
			if (res.result) return res;
		}

		throw new Error(res.resultMessage);
	}

	/**
	 * Verifies an attestation certificate chain against trust anchors.
	 *
	 * The anchor is selected by its full subject name and the chain is then verified with
	 * signatures, so a certificate that only copies a trusted root's name is rejected.
	 *
	 * @param {Array} certs Attestation certificate first, followed by the rest of x5c
	 * @param {Array} [roots] Trust anchors, defaults to all certificates added to the CertManager
	 * @param {Date} [checkDate] Date the chain has to be valid at, defaults to the issuance of the
	 *   attestation certificate. The attestation signature already covers the registration's challenge,
	 *   so an attestation certificate that expired since does not make the attestation stale.
	 * @returns {Promise<boolean>} false if no trust anchor issued any certificate in the chain,
	 *   true if the chain verifies against a trust anchor or the attestation certificate itself is one
	 * @throws {Error} if a trust anchor issued a certificate in the chain but the chain does not verify
	 */
	static async verifyAttestationChain(certs, roots, checkDate) {
		if (certs.length > MAX_ATTESTATION_CHAIN_LENGTH) {
			throw new Error("attestation certificate chain is too long");
		}

		const toPkijs = (cert) => (cert instanceof Certificate ? cert : new Certificate(cert))._cert;
		const chain = certs.map(toPkijs);
		const anchors = (roots || [...trustAnchorMap.values()]).map(toPkijs);

		// metadata sometimes lists the attestation certificate itself as the trust anchor
		const der = (cert) => cert.toSchema().toBER(false);
		const attCertDer = der(chain[0]);
		if (anchors.some((anchor) => arrayBufferEquals(der(anchor), attCertDer))) {
			return true;
		}

		const anchored = chain.some((cert) => anchors.some((anchor) => cert.issuer.isEqual(anchor.subject)));
		if (!anchored) {
			return false;
		}

		try {
			await CertManager.verifyCertChain(certs, roots || [...trustAnchorMap.values()], [], checkDate || chain[0].notBefore.value);
		} catch (err) {
			throw new Error("attestation certificate chain does not verify against a trusted root: " + err.message);
		}

		return true;
	}
}

const helpers = {
	resolveOid,
};

export { addDefaultCerts, addMetadataCerts, Certificate, CertManager, CRL, getAnchorsForAaguid, helpers };
