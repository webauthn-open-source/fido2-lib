const devExternals = [
	"chai",
	"chai-as-promised",
];
const externals = [
	"@hexagon/base64",
	"url",
	"tldts",
	"punycode.js",
	"jose",
	"pkijs",
	"asn1js",
	"cbor-x",
];
const tests = [
	"test/algorithms.test.js",
	"test/asn1.test.js",
	"test/attestationCertSignature.test.js",
	"test/certUtils.test.js",
	"test/extAppId.test.js",
	"test/ext.test.js",
	"test/keyUtils.test.js",
	"test/main.test.js",
	"test/mds.test.js",
	"test/parseAndroidSafetyNetAttestationData.test.js",
	"test/parseAssertion.test.js",
	"test/parseBadData.test.js",
	"test/parseClientData.test.js",
	"test/parseExpectations.test.js",
	"test/parseNoneAttestationData.test.js",
	"test/parseNoneAttestationDataExtensions.test.js",
	"test/parsePackedAttestationData.test.js",
	"test/parsePackedSelfAttestationData.test.js",
	"test/parseTpmAttestationData.test.js",
	"test/parseU2fAttestationData.test.js",
	"test/parseJustExtensions.test.js",
	"test/parseAppleAttestationData.test.js",
	"test/response.test.js",
	"test/specVectors.test.js",
	"test/toolbox.test.js",
	"test/utils.test.js",
	"test/validator.test.js",
];

function surpressWarnings(message, warn) {
	if (message.code === "CIRCULAR_DEPENDENCY") return;
	warn(message);
}

export default [
	{
		input: "lib/main.js",
		external: [...externals],
		output: {
			file: "dist/main.cjs",
			format: "cjs",
		},
		onwarn: surpressWarnings,
	},
	{
		input: [...tests],
		external: [...externals,...devExternals],
		output: {
			dir: "test/dist/",
			format: "esm",
			entryFileNames: "[name].mjs",
			chunkFileNames: "[name]-[hash].mjs",
		},
		onwarn: surpressWarnings,
	},
];