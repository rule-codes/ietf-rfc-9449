#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_9449
    import Testing

    extension Allocations {
        static let hash = "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"

        static let header: IETF.RFC.`8259`.Object = [
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": [
                "kty": "EC",
                "x": "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
                "y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
                "crv": "P-256",
            ],
        ]

        static let proof =
            "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ik"
            + "VDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCR"
            + "nMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JE"
            + "QSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIj"
            + "oiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwia"
            + "WF0IjoxNTYyMjYyNjE2fQ.2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg"
            + "4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg"

        @Test
        func `Hash.init(_:) builds the digest it keeps`() {
            Self.record("IETF.RFC.`9449`.Hash.init(_:)", expected: 1) {
                do throws(IETF.RFC.`9449`.Error) {
                    Benchmark.consume(try IETF.RFC.`9449`.Hash(Self.hash))
                } catch {
                    Issue.record("the counted call is refused")
                }
            }
        }

        @Test
        func `Proof.Header.init(json:) keeps the key it is given`() {
            Self.record("IETF.RFC.`9449`.Proof.Header.init(json:)", expected: 0) {
                do throws(IETF.RFC.`9449`.Error) {
                    Benchmark.consume(try IETF.RFC.`9449`.Proof.Header(json: Self.header))
                } catch {
                    Issue.record("the counted call is refused")
                }
            }
        }

        @Test
        func `Proof.init(_:) builds the token, header and claims it keeps`() {
            Self.record("IETF.RFC.`9449`.Proof.init(_:)", expected: 10) {
                do throws(IETF.RFC.`9449`.Error) {
                    Benchmark.consume(try IETF.RFC.`9449`.Proof(Self.proof))
                } catch {
                    Issue.record("the counted call is refused")
                }
            }
        }
    }
#endif
