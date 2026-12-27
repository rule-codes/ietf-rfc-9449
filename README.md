# ietf-rfc-9449

An independent implementation of IETF RFC 9449. Not affiliated with, endorsed by or certified by the IETF.

Use this package when an OAuth 2.0 client binds its tokens to a key with DPoP, or when a server checks a DPoP proof (RFC 9449).

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €1,000 a year.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-9449", branch: "main")`
- `.product(name: "IETF RFC 9449", package: "ietf-rfc-9449")`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Lazy` here has the same name as the one of guillermomuntaner/Burritos; to use both, write:

`.product(name: "Burritos", package: "Burritos", moduleAliases: ["Lazy": "BurritosLazy"])`

Module `Storage` here has the same name as the one of supabase/supabase-swift; to use both, write:

`.product(name: "Storage", package: "supabase-swift", moduleAliases: ["Storage": "SupabaseStorage"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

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
