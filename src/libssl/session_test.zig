//! Tests of `Session`: a client and a server session over buffers, with the
//! test moving the bytes between them.

const std = @import("std");
const testing = std.testing;

const lib = @import("../root_libssl.zig");
const config = lib.config;
const proto = lib.protocol;
const Session = lib.Session;

/// The test PKI's CA, a server and a client certificate it signed, and one
/// it did not.
const Pki = struct {
    ca: lib.TrustStore,
    server: lib.CertKeyPair,
    client: lib.CertKeyPair,
    selfsigned: lib.CertKeyPair,

    fn init() !Pki {
        var ca = try lib.TrustStore.init();
        errdefer ca.deinit();
        try ca.addPem(testing.allocator, @embedFile("../testdata/pki/ca.pem"));
        var server = try pair("server-ec");
        errdefer server.deinit(testing.allocator);
        var client = try pair("client");
        errdefer client.deinit(testing.allocator);
        return .{ .ca = ca, .server = server, .client = client, .selfsigned = try pair("selfsigned") };
    }

    fn pair(comptime name: []const u8) !lib.CertKeyPair {
        return lib.CertKeyPair.fromSlice(testing.allocator, @embedFile("../testdata/pki/" ++ name ++ ".pem"), @embedFile("../testdata/pki/" ++ name ++ ".key"));
    }

    fn deinit(p: *Pki) void {
        p.ca.deinit();
        p.server.deinit(testing.allocator);
        p.client.deinit(testing.allocator);
        p.selfsigned.deinit(testing.allocator);
    }

    fn clientOptions(p: *const Pki) config.Client {
        return .{ .io = testing.io, .gpa = testing.allocator, .host = "localhost", .root_ca = &p.ca };
    }

    fn serverOptions(p: *const Pki) config.Server {
        return .{ .io = testing.io, .gpa = testing.allocator, .auth = &p.server };
    }
};

/// A client and a server session with their buffers, on the heap, since a
/// session must not move.
const Pair = struct {
    client_input: [lib.input_buffer_len]u8 = undefined,
    client_output: [lib.output_buffer_len]u8 = undefined,
    server_input: [lib.input_buffer_len]u8 = undefined,
    server_output: [lib.output_buffer_len]u8 = undefined,
    client: Session = undefined,
    server: Session = undefined,
    /// The most bytes one move carries, to cut the stream into pieces.
    chunk: usize = std.math.maxInt(usize),

    fn create(client_options: config.Client, server_options: config.Server) !*Pair {
        const p = try testing.allocator.create(Pair);
        errdefer testing.allocator.destroy(p);
        p.* = .{};
        try p.client.initClient(&p.client_input, &p.client_output, client_options);
        errdefer p.client.deinit();
        try p.server.initServer(&p.server_input, &p.server_output, server_options);
        return p;
    }

    fn destroy(p: *Pair) void {
        p.client.deinit();
        p.server.deinit();
        testing.allocator.destroy(p);
    }

    /// Moves what `from` has to send into `to`, as far as `to` has room
    /// and `chunk` allows. Whether anything moved.
    fn move(p: *Pair, from: *Session, to: *Session) bool {
        const out = from.pendingOutput();
        const space = to.inputSpace();
        const n = @min(out.len, space.len, p.chunk);
        if (n == 0) return false;
        @memcpy(space[0..n], out[0..n]);
        to.received(n);
        from.sent(n);
        return true;
    }

    /// Moves bytes both ways. Whether anything moved.
    fn exchange(p: *Pair) bool {
        const to_server = p.move(&p.client, &p.server);
        const to_client = p.move(&p.server, &p.client);
        return to_server or to_client;
    }

    /// Runs both handshakes until both are done and nothing is left to
    /// move.
    fn shake(p: *Pair) !void {
        var client_done = false;
        var server_done = false;
        for (0..100_000) |_| {
            if (!client_done) client_done = try p.client.handshake();
            if (!server_done) server_done = try p.server.handshake();
            if (!p.exchange() and client_done and server_done) return;
        }
        return error.TestNoProgress;
    }

    /// Reads into `dest` on `to` until it holds `dest.len` bytes, moving
    /// what `from` sends as `to` makes room.
    fn readAll(p: *Pair, from: *Session, to: *Session, dest: []u8) !void {
        var got: usize = 0;
        for (0..100_000) |_| {
            if (got == dest.len) return;
            if (try to.read(dest[got..])) |n| {
                got += n;
            } else if (!p.move(from, to)) {
                return error.TestNoProgress;
            }
        }
        return error.TestNoProgress;
    }
};

test "a client and a server session shake hands over the caller's buffers and carry data both ways" {
    var pki = try Pki.init();
    defer pki.deinit();
    const p = try Pair.create(pki.clientOptions(), pki.serverOptions());
    defer p.destroy();
    try p.shake();

    var buf: [4]u8 = undefined;
    try p.client.write("ping");
    try p.readAll(&p.client, &p.server, &buf);
    try testing.expectEqualStrings("ping", &buf);
    try p.server.write("pong");
    try p.readAll(&p.server, &p.client, &buf);
    try testing.expectEqualStrings("pong", &buf);
    try testing.expectEqual(null, try p.server.read(&buf));
}

test "sessions agree on X25519MLKEM768 by default" {
    var pki = try Pki.init();
    defer pki.deinit();
    const p = try Pair.create(pki.clientOptions(), pki.serverOptions());
    defer p.destroy();
    try p.shake();

    try testing.expectEqual(proto.NamedGroup.x25519_ml_kem768, p.server.conn.group.?);
    try testing.expectEqual(proto.NamedGroup.x25519_ml_kem768, p.client.conn.group.?);
    try testing.expectEqual(proto.Version.tls_1_3, p.server.conn.version.?);
}

test "a handshake that arrives a byte at a time still completes" {
    var pki = try Pki.init();
    defer pki.deinit();
    const p = try Pair.create(pki.clientOptions(), pki.serverOptions());
    defer p.destroy();
    p.chunk = 1;
    try p.shake();

    var buf: [5]u8 = undefined;
    try p.client.write("hello");
    try p.readAll(&p.client, &p.server, &buf);
    try testing.expectEqualStrings("hello", &buf);
}

test "a server session that requires a client certificate refuses one it cannot trust, and the client hears why" {
    var pki = try Pki.init();
    defer pki.deinit();
    var client_options = pki.clientOptions();
    client_options.auth = &pki.selfsigned;
    var server_options = pki.serverOptions();
    server_options.client_auth = .{ .root_ca = &pki.ca, .auth_type = .require };
    const p = try Pair.create(client_options, server_options);
    defer p.destroy();

    // Under TLS 1.3 the client is done before the server has checked its
    // certificate, and hears the refusal on its next read.
    var client_done = false;
    var server_error: ?anyerror = null;
    for (0..1000) |_| {
        if (!client_done) client_done = try p.client.handshake();
        if (server_error == null) {
            _ = p.server.handshake() catch |err| {
                server_error = err;
            };
        }
        if (!p.exchange() and server_error != null) break;
    }
    try testing.expectEqual(@as(?anyerror, error.CertificateIssuerNotFound), server_error);
    try testing.expect(client_done);
    var buf: [1]u8 = undefined;
    try testing.expectError(error.TlsAlertUnknownCa, p.client.read(&buf));
}

test "a server session that requires a client certificate takes one its CA signed" {
    var pki = try Pki.init();
    defer pki.deinit();
    var client_options = pki.clientOptions();
    client_options.auth = &pki.client;
    var server_options = pki.serverOptions();
    server_options.client_auth = .{ .root_ca = &pki.ca, .auth_type = .require };
    const p = try Pair.create(client_options, server_options);
    defer p.destroy();
    try p.shake();

    var buf: [2]u8 = undefined;
    try p.client.write("hi");
    try p.readAll(&p.client, &p.server, &buf);
    try testing.expectEqualStrings("hi", &buf);
}

test "a KeyUpdate request is answered through pendingOutput, and data flows under the new keys" {
    var pki = try Pki.init();
    defer pki.deinit();
    const p = try Pair.create(pki.clientOptions(), pki.serverOptions());
    defer p.destroy();
    try p.shake();

    try p.client.requestKeyUpdate();
    try testing.expect(p.move(&p.client, &p.server));
    var buf: [5]u8 = undefined;
    // The server takes the request, which hands out nothing, and owes the
    // client its reply.
    try testing.expectEqual(null, try p.server.read(&buf));
    try testing.expect(p.move(&p.server, &p.client));
    try testing.expectEqual(null, try p.client.read(&buf));
    try testing.expectEqual(1, p.server.conn.keyUpdatesReceived());
    try testing.expectEqual(1, p.client.conn.keyUpdatesReceived());

    try p.client.write("after");
    try p.readAll(&p.client, &p.server, &buf);
    try testing.expectEqualStrings("after", &buf);
    try p.server.write("again");
    try p.readAll(&p.server, &p.client, &buf);
    try testing.expectEqualStrings("again", &buf);
}

test "close_notify ends the peer's reads, and the closed side writes no more" {
    var pki = try Pki.init();
    defer pki.deinit();
    const p = try Pair.create(pki.clientOptions(), pki.serverOptions());
    defer p.destroy();
    try p.shake();

    try p.client.close();
    try testing.expect(p.move(&p.client, &p.server));
    var buf: [1]u8 = undefined;
    try testing.expectError(error.EndOfStream, p.server.read(&buf));
    try testing.expectError(error.TlsConnectionFailed, p.client.write("late"));
}

test "a transport that ends inside a record is a truncation" {
    var pki = try Pki.init();
    defer pki.deinit();
    const p = try Pair.create(pki.clientOptions(), pki.serverOptions());
    defer p.destroy();
    try p.shake();

    try p.client.write("hello");
    const out = p.client.pendingOutput();
    const space = p.server.inputSpace();
    @memcpy(space[0 .. out.len - 1], out[0 .. out.len - 1]);
    p.server.received(out.len - 1);
    var buf: [5]u8 = undefined;
    try testing.expectEqual(null, try p.server.read(&buf));
    try testing.expectError(error.TlsConnectionTruncated, p.server.inputEnded());
    try testing.expectError(error.TlsConnectionFailed, p.server.read(&buf));
}

test "a transport that ends between records is a clean end" {
    var pki = try Pki.init();
    defer pki.deinit();
    const p = try Pair.create(pki.clientOptions(), pki.serverOptions());
    defer p.destroy();
    try p.shake();

    try p.server.inputEnded();
    var buf: [1]u8 = undefined;
    try testing.expectError(error.EndOfStream, p.server.read(&buf));
}

test "writes past the output buffer wait their turn, in order, until what is ahead of them is sent" {
    var pki = try Pki.init();
    defer pki.deinit();
    const p = try Pair.create(pki.clientOptions(), pki.serverOptions());
    defer p.destroy();
    try p.shake();

    const records = 3;
    var record: [Session.max_write_len]u8 = undefined;
    for (0..records) |i| {
        @memset(&record, @intCast('a' + i));
        try p.client.write(&record);
    }
    // Three sealed records are more than the output buffer holds.
    try testing.expect(p.client.pendingOutput().len < records * Session.max_write_len);

    const got = try testing.allocator.alloc(u8, records * Session.max_write_len);
    defer testing.allocator.free(got);
    try p.readAll(&p.client, &p.server, got);
    for (0..records) |i| {
        const part = got[i * Session.max_write_len ..][0..Session.max_write_len];
        try testing.expect(std.mem.allEqual(u8, part, @intCast('a' + i)));
    }
    try testing.expect(!p.client.outputWaits());
}

test "an idle session gives its buffers back and works on new ones" {
    var pki = try Pki.init();
    defer pki.deinit();
    const p = try Pair.create(pki.clientOptions(), pki.serverOptions());
    defer p.destroy();
    try p.shake();

    try testing.expect(p.server.buffersEmpty());
    p.server.swapBuffers(&.{}, &.{});
    try testing.expectEqual(0, p.server.inputSpace().len);

    const input = try testing.allocator.alloc(u8, lib.input_buffer_len);
    defer testing.allocator.free(input);
    const output = try testing.allocator.alloc(u8, lib.output_buffer_len);
    defer testing.allocator.free(output);
    p.server.swapBuffers(input, output);

    var buf: [4]u8 = undefined;
    try p.client.write("back");
    try p.readAll(&p.client, &p.server, &buf);
    try testing.expectEqualStrings("back", &buf);
    try p.server.write("here");
    try p.readAll(&p.server, &p.client, &buf);
    try testing.expectEqualStrings("here", &buf);
}
