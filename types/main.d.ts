/// <reference types="node" />

import {JWTPayload} from 'jose';

declare module "fido2-lib" {

  class MdsEntry{
    constructor(mdsEntry: Object, tocEntry: Object)
  }

  class MdsCollection{
    constructor(collectionName: string);
    addToc(tocStr: string, rootCert: string, crls: string[] |  ArrayBuffer[]): Promise<JWTPayload>
    getToc(): JWTPayload | null
    addEntry(entryStr: string): void
    validate() : Promise<void>
    findEntry(id: string | ArrayBuffer): MdsEntry | null
  }
  class Fido2Lib {
    constructor(opts?: Fido2LibOptions);

    attestationOptions(
      opts?: AttestationOptions
    ): Promise<PublicKeyCredentialCreationOptions>;
    attestationResult(
      res: AttestationResult,
      expected: ExpectedAttestationResult
    ): Promise<Fido2AttestationResult>;
    assertionOptions(
      opts?: AssertionOptions
    ): Promise<PublicKeyCredentialRequestOptions>;
    assertionResult(
      res: AssertionResult,
      expected: ExpectedAssertionResult
    ): Promise<Fido2AssertionResult>;

    static createMdsCollection(collectionName: string): MdsCollection
    static addMdsCollection(mdsCollection: MdsCollection) : Promise<void>
    static clearMdsCollections() : void
    static findMdsEntry(id: string): MdsEntry[]
  }

  interface Fido2LibOptions {
    timeout?: number;
    rpId?: string;
    rpName?: string;
    rpIcon?: string;
    challengeSize?: number;
    authenticatorAttachment?: Attachment;
    authenticatorRequireResidentKey?: boolean;
    authenticatorResidentKey?: ResidentKey;
    authenticatorUserVerification?: UserVerification;
    attestation?: Attestation;
    cryptoParams?: Array<number>;
    hints?: Hint[];
    attestationFormats?: string[];
  }

  interface AuthenticatorSelectionCriteria {
    authenticatorAttachment?: Attachment;
    residentKey?: ResidentKey;
    requireResidentKey?: boolean;
    userVerification?: UserVerification;
  }

  interface AttestationOptions {
    extensionOptions?: any;
    extraData?: string;
    excludeCredentials?: CredentialDescriptorInput[];
    user?: UserInput;
  }

  interface AssertionOptions {
    extensionOptions?: any;
    extraData?: string;
    allowCredentials?: CredentialDescriptorInput[];
  }

  interface PublicKeyCredentialCreationOptions {
    rp: { name: string; id: string; icon?: string };
    user: { id: ArrayBuffer; name: string; displayName: string };
    challenge: ArrayBuffer;
    pubKeyCredParams: Array<{ type: "public-key"; alg: number }>;
    timeout?: number;
    attestation?: Attestation;
    attestationFormats?: string[];
    hints?: Hint[];
    authenticatorSelection?: AuthenticatorSelectionCriteria;
    rawChallenge?: ArrayBuffer;
    excludeCredentials?: PublicKeyCredentialDescriptor[];
    extensions?: any;
  }

  type BinaryInput = string | ArrayBuffer;
  type Attestation = "direct" | "indirect" | "enterprise" | "none";
  type Attachment = "platform" | "cross-platform";
  type UserVerification = "required" | "preferred" | "discouraged";
  type ResidentKey = "required" | "preferred" | "discouraged";
  // other strings are allowed, but the known values are still suggested by editors
  type Hint = "security-key" | "client-device" | "hybrid" | (string & {});
  type Factor = "first" | "second" | "either";
  type Mediation = "silent" | "optional" | "conditional" | "required";

  /** `name` is used in error messages and must not be empty. */
  function coerceToBase64Url(thing: BinaryInput | Uint8Array | number[], name: string): string;

  interface AttestationResult {
    id?: BinaryInput;
    rawId?: BinaryInput;
    type?: string;
    transports?: string[];
    /** Accepted as part of `credential.toJSON()`, but not used */
    authenticatorAttachment?: string | null;
    /** Accepted as part of `credential.toJSON()`, but not used */
    clientExtensionResults?: any;
    response: {
      clientDataJSON: BinaryInput;
      attestationObject: BinaryInput;
      /** Used if the top-level `transports` is not given */
      transports?: string[];
      /** Accepted as part of `credential.toJSON()`, but not used */
      authenticatorData?: BinaryInput;
      /** Accepted as part of `credential.toJSON()`, but not used */
      publicKey?: BinaryInput | null;
      /** Accepted as part of `credential.toJSON()`, but not used */
      publicKeyAlgorithm?: number;
    };
  }

  type ExpectedOrigin =
    | { origin: string; rpId?: string }
    | { origin: string[]; rpId: string };

  interface ExpectedAttestationResultFields {
    challenge: string;
    factor: Factor;
    userVerification?: UserVerification;
    mediation?: Mediation;
    /**
     * Whether the credential may be used in an iframe that is not same-origin with its ancestors.
     * If neither this nor `topOrigin` is set, such responses are rejected.
     */
    crossOrigin?: boolean;
    /** The origin(s) of the top-level pages that may embed the iframe. Implies that cross-origin use is allowed. */
    topOrigin?: string | string[];
  }

  type ExpectedAttestationResult = ExpectedAttestationResultFields & ExpectedOrigin;

  interface Fido2AttestationResult {
    authnrData: Map<string, any>;
    clientData: Map<string, any>;
    expectations: Map<string, any>;
    request: AttestationResult;
    audit: Audit;
  }

  interface Audit {
    validExpectations: boolean;
    validRequest: boolean;
    complete: boolean;
    journal: Set<string>;
    warning: Map<string, string>;
    info: Map<string, string>;
  }

  interface PublicKeyCredentialRequestOptions {
    challenge: ArrayBuffer;
    timeout?: number;
    rpId?: string;
    attestation?: Attestation;
    userVerification?: UserVerification;
    rawChallenge?: ArrayBuffer;
    hints?: Hint[];
    extensions?: any;
    allowCredentials?: PublicKeyCredentialDescriptor[];
  }

  interface PublicKeyCredentialDescriptor {
    type: "public-key";
    id: ArrayBuffer;
    transports?: string[];
  }

  interface UserInput {
    id: BinaryInput | Uint8Array;
    name: string;
    displayName?: string;
  }

  interface CredentialDescriptorInput {
    type: "public-key";
    id: BinaryInput;
    transports?: string[];
  }

  interface AssertionResult {
    id?: BinaryInput;
    rawId?: BinaryInput;
    type?: string;
    /** Accepted as part of `credential.toJSON()`, but not used */
    authenticatorAttachment?: string | null;
    /** Accepted as part of `credential.toJSON()`, but not used */
    clientExtensionResults?: any;
    response: {
      clientDataJSON: BinaryInput;
      authenticatorData: BinaryInput;
      signature: BinaryInput;
      userHandle?: BinaryInput | null;
    };
  }

  interface ExpectedAssertionResultFields {
    challenge: string;
    factor: Factor;
    userVerification?: UserVerification;
    publicKey: string;
    prevCounter: number;
    userHandle: string | null;
    allowCredentials?: CredentialDescriptorInput[];
    /**
     * Whether the credential was backup eligible during registration: store
     * `regResult.authnrData.get("flags").has("BE")` and pass it here. Validation
     * fails if the assertion has a different value; if omitted, it isn't compared.
     * `authnrData.get("flags").has("BS")` tells whether the credential is currently backed up.
     */
    backupEligible?: boolean;
    /**
     * Whether the credential may be used in an iframe that is not same-origin with its ancestors.
     * If neither this nor `topOrigin` is set, such responses are rejected.
     */
    crossOrigin?: boolean;
    /** The origin(s) of the top-level pages that may embed the iframe. Implies that cross-origin use is allowed. */
    topOrigin?: string | string[];
  }

  type ExpectedAssertionResult = ExpectedAssertionResultFields & ExpectedOrigin;

  interface Fido2AssertionResult {
    authnrData: Map<string, any>;
    clientData: Map<string, any>;
    expectations: Map<string, any>;
    request: AssertionResult;
    audit: Audit;
  }


}
