import Byte
import IETF_RFC
import IETF_RFC_8259

extension IETF.RFC.`9449` {

    enum JSON {}
}

extension IETF.RFC.`9449`.JSON {

    static func members(
        _ bytes: [Byte],
        part: String,
        _ member: (String, IETF.RFC.`8259`.Value) -> Void
    ) throws(IETF.RFC.`9449`.Error) {
        let isObject: Bool
        do throws(IETF.RFC.`8259`.Error) {
            isObject = try IETF.RFC.`8259`.Decode.members(bytes.span, member)
        } catch {
            throw .init(.invalidProof, reason: "the \(part) is not JSON: \(error)")
        }
        guard isObject else {
            throw .init(.invalidProof, reason: "the \(part) is not a JSON object")
        }
    }

    static func bytes(_ object: IETF.RFC.`8259`.Object) -> [Byte] {
        IETF.RFC.`8259`.Encode.encode(.object(object)).map(Byte.init(bitPattern:))
    }

    static func string(
        _ value: IETF.RFC.`8259`.Value?,
        _ key: String
    ) throws(IETF.RFC.`9449`.Error) -> String {
        guard let value else {
            throw .init(.invalidProof, reason: "the member '\(key)' is missing")
        }
        guard let string = value.string else {
            throw .init(.invalidProof, reason: "the member '\(key)' is not a string")
        }
        return string
    }

    static func optionalString(
        _ value: IETF.RFC.`8259`.Value?,
        _ key: String
    ) throws(IETF.RFC.`9449`.Error) -> String? {
        guard value != nil else { return nil }
        return try string(value, key)
    }
}
