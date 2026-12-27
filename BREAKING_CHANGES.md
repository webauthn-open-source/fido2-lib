# Breaking changes

When upgrading from v3 to v5, both sections apply.

## v5

**Attestation is no longer requested by default.** The default of `attestation` is now `"none"` instead of `"direct"`.

* This affects you if your server uses attestation data of new registrations, e.g. to check the authenticator model, its certificates or its metadata (MDS), and doesn't set `attestation` itself. You would usually get no attestation, and no error either. To keep requesting it, set the option:
  ```js
  const f2l = new Fido2Lib({ attestation: "direct" });
  ```
* Otherwise there is nothing to do. Existing credentials and logins are not affected.

**Responses from cross-origin iframes are rejected**, for registrations and logins, unless you expect them.

* This affects you if your registration or login page runs in an iframe on a page with another origin. Another subdomain of your own site is another origin as well. In this case, add one of these options to the expectations of `attestationResult` and `assertionResult`:
  ```js
  const expectations = {
      // challenge, origin, factor, ...

      // accept only these embedding pages (string or array):
      topOrigin: ["https://partner.example.org"],

      // or accept any embedding page:
      // crossOrigin: true
  };
  ```
  Not all browsers report the embedding page. With `topOrigin`, responses without this information are still accepted.
* If your pages are not embedded like this, there is nothing to do.

**The default `timeout` is 5 minutes instead of 1.** There is nothing to do. If you prefer the old value, set `timeout: 60000`.

## v4

**Node.js 22 or newer is required**, preferably the latest 22.x: versions before 22.12 can't load the library with `require`. This is the reason for the major version, and for most apps updating Node.js is the only step.

A few other changes need action only if you use the feature:

* **Other algorithms:** registrations are rejected if the algorithm of the credential isn't in `cryptoParams`. This only matters if you offer the browser algorithms that aren't in this list, e.g. by changing `pubKeyCredParams` yourself. The default is `[-7, -257, -8]` (ES256, RS256, Ed25519; without Ed25519 before 4.1). To accept ES384 and ES512 as well, set `cryptoParams: [-7, -257, -8, -35, -36]`.
* **`userVerification` in the expectations:** it was ignored before and is now checked. `factor: "first"` together with `"preferred"` or `"discouraged"` throws a `TypeError`. Use `factor: "either"` if user verification is optional, or leave out `userVerification` to keep the old behavior.
* **`android-safetynet` attestation:** it is deprecated, and `audit.info.get("attestation-type")` is now `"none"` instead of `"basic"`. Adjust your code if it relies on this value.
* **TypeScript:**
  * `ExpectedAttestationResult` and `ExpectedAssertionResult` are type aliases. Replace `interface X extends ExpectedAssertionResult { ... }` with `type X = ExpectedAssertionResult & { ... }`.
  * Binary values in the `request` of a result are typed as `string | ArrayBuffer`, and the `request` of a login is typed as `AssertionResult`.
  * `MdsCollection.getToc()` is no longer typed as a `Promise`. `await` still works.
