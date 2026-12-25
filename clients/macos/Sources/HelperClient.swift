import Foundation

struct HelperStatus: Decodable {
    let state: String
    let carrier: String?
    let server: String?
    let handshake_ms: Double?
    let rtt_ms: Double?
    let ping_pending: Bool?
    let uptime_secs: Double?
    let message: String?

    static let disconnected = HelperStatus(
        state: "disconnected", carrier: "", server: "", handshake_ms: nil, rtt_ms: nil,
        ping_pending: false, uptime_secs: 0, message: ""
    )

    var isOn: Bool { state == "connected" || state == "connecting" }
    var isConnected: Bool { state == "connected" }
    var pingPending: Bool { ping_pending ?? false }
}

struct HelperServer: Decodable, Identifiable {
    let name: String
    let host: String?
    var id: String { name }
}

struct HelperPing: Decodable {
    let name: String
    let host: String?
    let rtt_ms: Double?
    let error: String?
}

struct HelperResponse: Decodable {
    let ok: Bool
    let error: String?
    let name: String?
    let servers: [HelperServer]?
    let pings: [HelperPing]?
    let ping_pending: Bool?
    let user: String?
    let quota_bytes: UInt64?
    let expires_at: UInt64?
    let max_devices: Int?
    let key: String?
    let used_bytes: Int64?
    let active_leases: Int64?
    let sub_status: String?
    let status: HelperStatus?
}

enum HelperError: Error, LocalizedError {
    case unavailable(String)
    case io(String)
    case protocolError(String)

    var errorDescription: String? {
        switch self {
        case .unavailable(let message): return message
        case .io(let message): return message
        case .protocolError(let message): return message
        }
    }
}

/// Tiny JSON-lines client for the root helper daemon.
enum HelperClient {
    static let socketPath: String = {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return base.appendingPathComponent("Allotrope/helper.sock").path
    }()

    static func status() throws -> HelperResponse {
        try request(["cmd": "status"], timeout: 2)
    }

    static func describe(key: String) throws -> HelperResponse {
        try request(["cmd": "describe", "key": key], timeout: 3)
    }

    static func connect(key: String, carrier: String?, server: String?, device: String? = nil) throws -> HelperResponse {
        var payload: [String: Any] = ["cmd": "connect", "key": key]
        if let carrier = carrier, !carrier.isEmpty {
            payload["carrier"] = carrier
        }
        if let server = server, !server.isEmpty {
            payload["server"] = server
        }
        if let device = device, !device.isEmpty {
            payload["device"] = device
        }
        return try request(payload, timeout: 8)
    }

    static func fetchSubscription(url: String, device: String? = nil) throws -> HelperResponse {
        var payload: [String: Any] = ["cmd": "fetch_subscription", "url": url]
        if let device = device, !device.isEmpty {
            payload["device"] = device
        }
        return try request(payload, timeout: 16)
    }

    static func pingServers(key: String, carrier: String?) throws -> HelperResponse {
        var payload: [String: Any] = ["cmd": "ping_servers", "key": key]
        if let carrier = carrier, !carrier.isEmpty {
            payload["carrier"] = carrier
        }
        return try request(payload, timeout: 5)
    }

    static func requestPing() throws -> HelperResponse {
        try request(["cmd": "request_ping"], timeout: 3)
    }

    static func disconnect() throws -> HelperResponse {
        try request(["cmd": "disconnect"], timeout: 8)
    }

    static func request(_ payload: [String: Any], timeout: TimeInterval) throws -> HelperResponse {
        let path = socketPath
        guard FileManager.default.fileExists(atPath: path) else {
            throw HelperError.unavailable("helper is not installed")
        }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw HelperError.io("socket: \(String(cString: strerror(errno)))")
        }
        defer { close(fd) }

        var tv = timeval(tv_sec: Int(timeout), tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let pathBytes = Array(path.utf8CString)
        let capacity = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count <= capacity else {
            throw HelperError.io("helper socket path is too long")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            let dst = raw.baseAddress!.assumingMemoryBound(to: CChar.self)
            for (index, byte) in pathBytes.enumerated() {
                dst[index] = byte
            }
        }
        let rc = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPointer in
                Darwin.connect(fd, sockaddrPointer, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if rc != 0 {
            let code = errno
            if code == ENOENT || code == ECONNREFUSED {
                throw HelperError.unavailable("helper is not running (\(String(cString: strerror(code))))")
            }
            throw HelperError.io("connect: \(String(cString: strerror(code)))")
        }

        let data = try JSONSerialization.data(withJSONObject: payload, options: [])
        var line = data
        line.append(0x0A)
        var sent = 0
        while sent < line.count {
            let written = line.withUnsafeBytes { raw -> Int in
                let base = raw.baseAddress!.advanced(by: sent)
                return write(fd, base, line.count - sent)
            }
            if written <= 0 {
                if errno == EINTR { continue }
                throw HelperError.io("write: \(String(cString: strerror(errno)))")
            }
            sent += written
        }

        var response = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while response.count < 262_144 {
            let count = read(fd, &buffer, buffer.count)
            if count < 0 {
                if errno == EINTR { continue }
                throw HelperError.io("read: \(String(cString: strerror(errno)))")
            }
            if count == 0 { break }
            response.append(buffer, count: count)
            if buffer[0..<count].contains(0x0A) { break }
        }
        guard let newline = response.firstIndex(of: 0x0A) else {
            if response.isEmpty {
                throw HelperError.io("empty response from helper")
            }
            throw HelperError.protocolError("malformed helper response")
        }
        let body = response[response.startIndex..<newline]
        return try JSONDecoder().decode(HelperResponse.self, from: body)
    }
}
