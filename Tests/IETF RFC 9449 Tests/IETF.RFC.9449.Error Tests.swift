import IETF_RFC_9449
import Testing

@Suite struct `IETF.RFC.9449.Error Tests` {

    @Test
    func `an error is described by its code and reason`() {
        #expect("\(IETF.RFC.`9449`.Error(.invalidProof, reason: "a"))" == "invalid_dpop_proof: a")
    }
}
