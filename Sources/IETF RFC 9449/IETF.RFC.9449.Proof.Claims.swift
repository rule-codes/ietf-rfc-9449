import Byte
public import IETF_RFC
public import IETF_RFC_8259

extension IETF.RFC.`9449`.Proof {

    @frozen public struct Claims: Hashable {

        public let identifier: String

        public let method: String

        public let target: String

        public let issued: Int64

        public let accessToken: IETF.RFC.`9449`.Hash?

        public let nonce: IETF.RFC.`9449`.Nonce?

        public init(
            identifier: String,
            method: String,
            target: String,
            issued: Int64,
            accessToken: IETF.RFC.`9449`.Hash? = nil,
            nonce: IETF.RFC.`9449`.Nonce? = nil
        ) throws(IETF.RFC.`9449`.Error) {
            guard !identifier.isEmpty else {
                throw .init(.invalidProof, reason: "the member 'jti' is empty")
            }
            guard !method.isEmpty else {
                throw .init(.invalidProof, reason: "the member 'htm' is empty")
            }
            guard !target.isEmpty else {
                throw .init(.invalidProof, reason: "the member 'htu' is empty")
            }
            self.identifier = identifier
            self.method = method
            self.target = target
            self.issued = issued
            self.accessToken = accessToken
            self.nonce = nonce
        }
    }
}

extension IETF.RFC.`9449`.Proof.Claims {

    public init(json: IETF.RFC.`8259`.Object) throws(IETF.RFC.`9449`.Error) {
        try self.init(
            Members(
                iat: json["iat"],
                ath: json["ath"],
                nonce: json["nonce"],
                jti: json["jti"],
                htm: json["htm"],
                htu: json["htu"]
            )
        )
    }

    init(bytes: [Byte]) throws(IETF.RFC.`9449`.Error) {
        var members = Members()
        try IETF.RFC.`9449`.JSON.members(bytes, part: "payload") { key, value in members.take(key, value) }
        try self.init(members)
    }

    fileprivate struct Members {
        var iat: IETF.RFC.`8259`.Value?
        var ath: IETF.RFC.`8259`.Value?
        var nonce: IETF.RFC.`8259`.Value?
        var jti: IETF.RFC.`8259`.Value?
        var htm: IETF.RFC.`8259`.Value?
        var htu: IETF.RFC.`8259`.Value?
    }

    private init(_ members: Members) throws(IETF.RFC.`9449`.Error) {
        guard let number = members.iat?.number else {
            throw .init(.invalidProof, reason: "the member 'iat' is missing or not a number")
        }
        guard let issued = number.int64 else {
            throw .init(.invalidProof, reason: "the member 'iat' is not a whole number of seconds")
        }
        let accessToken: IETF.RFC.`9449`.Hash? =
            if let text = try IETF.RFC.`9449`.JSON.optionalString(members.ath, "ath") {
                try IETF.RFC.`9449`.Hash(text)
            } else {
                nil
            }
        let nonce: IETF.RFC.`9449`.Nonce? =
            if let text = try IETF.RFC.`9449`.JSON.optionalString(members.nonce, "nonce") {
                try IETF.RFC.`9449`.Nonce(text)
            } else {
                nil
            }
        try self.init(
            identifier: IETF.RFC.`9449`.JSON.string(members.jti, "jti"),
            method: IETF.RFC.`9449`.JSON.string(members.htm, "htm"),
            target: IETF.RFC.`9449`.JSON.string(members.htu, "htu"),
            issued: issued,
            accessToken: accessToken,
            nonce: nonce
        )
    }

    public var json: IETF.RFC.`8259`.Object {
        var members: [(key: String, value: IETF.RFC.`8259`.Value)] = [
            (key: "jti", value: .string(identifier)),
            (key: "htm", value: .string(method)),
            (key: "htu", value: .string(target)),
            (key: "iat", value: .number(.init(issued))),
        ]
        if let accessToken {
            members.append((key: "ath", value: .string(accessToken.text)))
        }
        if let nonce {
            members.append((key: "nonce", value: .string(nonce.value)))
        }
        return .init(members)
    }
}

extension IETF.RFC.`9449`.Proof.Claims.Members {

    mutating func take(_ key: String, _ value: IETF.RFC.`8259`.Value) {
        switch key {
        case "iat": iat = iat ?? value
        case "ath": ath = ath ?? value
        case "nonce": nonce = nonce ?? value
        case "jti": jti = jti ?? value
        case "htm": htm = htm ?? value
        case "htu": htu = htu ?? value
        default: break
        }
    }
}
