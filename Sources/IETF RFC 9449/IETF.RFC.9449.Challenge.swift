public import IETF_RFC

extension IETF.RFC.`9449` {

    @frozen public struct Challenge: Hashable, Sendable {

        public var realm: String?

        public var scope: String?

        public var error: IETF.RFC.`9449`.Code?

        public var explanation: String?

        public var algorithms: [String]

        public init(
            realm: String? = nil,
            scope: String? = nil,
            error: IETF.RFC.`9449`.Code? = nil,
            explanation: String? = nil,
            algorithms: [String] = []
        ) {
            self.realm = realm
            self.scope = scope
            self.error = error
            self.explanation = explanation
            self.algorithms = algorithms
        }
    }
}

extension IETF.RFC.`9449`.Challenge {

    public var field: String {
        var parameters: [String] = []
        if let realm { parameters.append(Self.parameter("realm", realm)) }
        if let scope { parameters.append(Self.parameter("scope", scope)) }
        if let error { parameters.append(Self.parameter("error", error.rawValue)) }
        if let explanation { parameters.append(Self.parameter("error_description", explanation)) }
        if !algorithms.isEmpty { parameters.append(Self.parameter("algs", algorithms.joined(separator: " "))) }
        guard !parameters.isEmpty else { return IETF.RFC.`9449`.Credentials.scheme }
        return "\(IETF.RFC.`9449`.Credentials.scheme) \(parameters.joined(separator: ", "))"
    }

    static func parameter(_ name: String, _ value: String) -> String {
        var quoted = "\(name)=\""
        for character in value {
            if character == "\"" || character == "\\" { quoted.append("\\") }
            quoted.append(character)
        }
        quoted.append("\"")
        return quoted
    }
}

extension IETF.RFC.`9449`.Challenge {

    public init(field: String) throws(IETF.RFC.`9449`.Error) {
        var scanner = Scanner(Array(field))
        scanner.skipSpace()
        let scheme = scanner.token()
        guard scheme.lowercased() == IETF.RFC.`9449`.Credentials.scheme.lowercased() else {
            throw .init(.invalidRequest, reason: "the challenge does not use the DPoP scheme")
        }
        self.init()
        scanner.skipSpace()
        while !scanner.isAtEnd {
            let name = scanner.token().lowercased()
            scanner.skipSpace()
            guard !name.isEmpty, scanner.take("=") else {
                throw .init(.invalidRequest, reason: "the challenge has a malformed parameter")
            }
            scanner.skipSpace()
            let value = try scanner.value()
            try assign(name, value)
            scanner.skipSpace()
            guard scanner.isAtEnd || scanner.take(",") else {
                throw .init(.invalidRequest, reason: "the challenge has a malformed parameter list")
            }
            scanner.skipSpace()
        }
    }

    mutating func assign(_ name: String, _ value: String) throws(IETF.RFC.`9449`.Error) {
        switch name {
        case "realm":
            realm = value

        case "scope":
            scope = value

        case "error":
            guard let code = IETF.RFC.`9449`.Code(rawValue: value) else {
                throw .init(.invalidRequest, reason: "the challenge names the unknown error '\(value)'")
            }
            error = code

        case "error_description":
            explanation = value

        case "algs":
            algorithms = value.split(separator: " ").map(String.init)

        default:
            return
        }
    }
}
