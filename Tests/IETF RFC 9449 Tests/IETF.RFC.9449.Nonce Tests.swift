import IETF_RFC_9449
import Testing

@Suite struct `IETF.RFC.9449.Nonce Tests` {

    @Test
    func `8.1 a nonce holds each character of NQCHAR and no other`() throws {
        let refused: Set<UInt8> = [0x22, 0x5C]
        for byte in UInt8.min..<0x80 {
            let text = String(Unicode.Scalar(byte))
            if (0x21...0x7E).contains(byte), !refused.contains(byte) {
                #expect(try IETF.RFC.`9449`.Nonce(text).value == text)
            } else {
                #expect(
                    throws: IETF.RFC.`9449`.Error(
                        .invalidProof,
                        reason: "the nonce holds a character outside NQCHAR"
                    )
                ) {
                    try IETF.RFC.`9449`.Nonce(text)
                }
            }
        }
    }
}
