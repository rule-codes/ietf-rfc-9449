import Byte
import IETF_RFC
import IETF_RFC_8259

extension IETF.RFC.`9449` {

    enum JSON {}
}

extension IETF.RFC.`9449`.JSON {

    static func object(
        _ bytes: [Byte],
        part: String
    ) throws(IETF.RFC.`9449`.Error) -> IETF.RFC.`8259`.Object {
        let value: IETF.RFC.`8259`.Value
        do throws(IETF.RFC.`8259`.Error) {
            value = try IETF.RFC.`8259`.Decode.parse(bytes)
        } catch {
            throw .init(.invalidProof, reason: "the \(part) is not JSON: \(error)")
        }
        guard let object = value.object else {
            throw .init(.invalidProof, reason: "the \(part) is not a JSON object")
        }
        return object
    }

    static func bytes(_ object: IETF.RFC.`8259`.Object) -> [Byte] {
        IETF.RFC.`8259`.Encode.encode(.object(object)).map(Byte.init(bitPattern:))
    }

    static func string(
        _ object: IETF.RFC.`8259`.Object,
        _ key: String
    ) throws(IETF.RFC.`9449`.Error) -> String {
        guard let value = object[key] else {
            throw .init(.invalidProof, reason: "the member '\(key)' is missing")
        }
        guard let string = value.string else {
            throw .init(.invalidProof, reason: "the member '\(key)' is not a string")
        }
        return string
    }

    static func optionalString(
        _ object: IETF.RFC.`8259`.Object,
        _ key: String
    ) throws(IETF.RFC.`9449`.Error) -> String? {
        guard object[key] != nil else { return nil }
        return try string(object, key)
    }
}
