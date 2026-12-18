# ietf-rfc-9449

Use this package when an OAuth 2.0 client proves that it holds a key with a DPoP proof (RFC 9449), or when a server checks such a proof. Build a proof from an `IETF.RFC.`9449`.Proof.Header` and `IETF.RFC.`9449`.Proof.Claims` as an `IETF.RFC.`9449`.Proof.Unsigned`, sign its `signingInput` with your own key, and finish it with `signed(_:)`. A server reads the `DPoP` field with `IETF.RFC.`9449`.Proof.init(fields:)`, checks the signature over `signingInput` with the key in `header.key`, and checks the rest with `check(_:)` and an `IETF.RFC.`9449`.Proof.Expectation`. `IETF.RFC.`9449`.Credentials` is the `Authorization: DPoP` header, `IETF.RFC.`9449`.Challenge` the `WWW-Authenticate` challenge, `IETF.RFC.`9449`.Nonce` the `DPoP-Nonce` value and `IETF.RFC.`9449`.Confirmation` the `cnf` claim with its `jkt` member. Failures throw `IETF.RFC.`9449`.Error`, whose `code` is the OAuth error the RFC names. The package signs nothing and hashes nothing: the signature, the SHA-256 hash of an access token and the JWK thumbprint (RFC 7638) are the caller's. The token itself is ietf-rfc-7519, and its JSON ietf-rfc-8259.

Class: standard.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-9449", branch: "main")`
- `.product(name: "IETF RFC 9449", package: "ietf-rfc-9449")`

## Products

- `IETF RFC 9449` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_9449

- `IETF.RFC.9449` (enum)
- `IETF.RFC.9449.Challenge` (struct)
- `IETF.RFC.9449.Code` (enum)
- `IETF.RFC.9449.Confirmation` (struct)
- `IETF.RFC.9449.Credentials` (struct)
- `IETF.RFC.9449.Error` (struct)
- `IETF.RFC.9449.Field` (enum)
- `IETF.RFC.9449.Hash` (struct)
- `IETF.RFC.9449.Nonce` (struct)
- `IETF.RFC.9449.Proof` (struct)
- `IETF.RFC.9449.Proof.Claims` (struct)
- `IETF.RFC.9449.Proof.Expectation` (struct)
- `IETF.RFC.9449.Proof.Header` (struct)
- `IETF.RFC.9449.Proof.Unsigned` (struct)

## Laws

- A proof is a signed JWT whose header has `typ` `dpop+jwt` (compared without case), an `alg` and a `jwk` object, and whose payload has the string claims `jti`, `htm` and `htu` and a whole-number `iat`, with `ath` and `nonce` optional (section 4.2). Anything else, or an empty signature, is refused as `invalid_dpop_proof`. Other members are ignored.
- `alg` must not be `none` or an `HS` algorithm, and the key must have a `kty` and none of the private members `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth` and `k` (section 4.2).
- The header is written as `typ`, `alg`, `jwk`, and the claims as `jti`, `htm`, `htu`, `iat`, then `ath` and `nonce` when set. A parsed proof keeps its text, so `text` and `signingInput` are exactly what the client signed.
- More than one `DPoP` field, or none, is refused (section 4.3).
- `check(_:)` refuses, as `invalid_dpop_proof`, an `alg` the expectation does not accept, another `htm`, another `htu`, an `iat` outside the expected range and an `ath` other than the expected one. `htm` is compared exactly; `htu` is compared as text without its query and fragment, with no further normalization. A `nonce` other than the expected one is refused as `use_dpop_nonce` (section 8). The signature is not checked here.
- A `Hash` is 32 bytes, written as unpadded Base64URL; other text is refused. `ath` and `jkt` are both such hashes.
- A nonce is one or more NQCHAR characters (section 8.1).
- `Credentials` hold a token68 and write `DPoP <token>`; reading takes the scheme in any case. Another scheme or a malformed token is refused as `invalid_request`.
- `Challenge` writes only the parameters that are set, in the order realm, scope, error, error_description, algs, each quoted with `"` and `\` escaped; with none it is the bare word `DPoP`. Reading takes tokens or quoted strings, ignores unknown parameters, and refuses an unknown error code.
- `Confirmation` reads `cnf.jkt` from a token's claims; a missing or malformed one, or a thumbprint that differs from the proof key's in `check(_:)`, is refused as `invalid_token` (section 6).
