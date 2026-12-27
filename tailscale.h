// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

//
// Tailscale C library.
//
// Use this library to compile Tailscale into your program and get
// an entirely userspace IP address on a tailnet.
//
// From here you can listen for other programs on your tailnet dialing
// you, or connect directly to other services.
//


#include <stddef.h>

#ifndef TAILSCALE_H
#define TAILSCALE_H

#ifdef __cplusplus
extern "C" {
#endif


// tailscale is a handle onto a Tailscale server.
typedef int tailscale;

// tailscale_new creates a tailscale server object.
//
// No network connection is initialized until tailscale_start is called.
extern tailscale tailscale_new();

// tailscale_start connects the server to the tailnet.
//
// Calling this function is optional as it will be called by the first use
// of tailscale_listen or tailscale_dial on a server.
//
// See also: tailscale_up.
//
// Returns zero on success or -1 on error, call tailscale_errmsg for details.
extern int tailscale_start(tailscale sd);

// tailscale_up connects the server to the tailnet and waits for it to be usable.
//
// To cancel an in-progress call to tailscale_up, use tailscale_close.
//
// Returns zero on success or -1 on error, call tailscale_errmsg for details.
extern int tailscale_up(tailscale sd);

// tailscale_close shuts down the server.
//
// Returns:
// 	0     - success
// 	EBADF - sd is not a valid tailscale
// 	-1    - other error, details printed to the tsnet logger
extern int tailscale_close(tailscale sd);

// The following set tailscale configuration options.
//
// Configure these options before any explicit or implicit call to tailscale_start.
//
// For details of each value see the godoc for the fields of tsnet.Server.
//
// Returns zero on success or -1 on error, call tailscale_errmsg for details.
extern int tailscale_set_dir(tailscale sd, const char* dir);
extern int tailscale_set_hostname(tailscale sd, const char* hostname);
extern int tailscale_set_authkey(tailscale sd, const char* authkey);
extern int tailscale_set_control_url(tailscale sd, const char* control_url);
extern int tailscale_set_ephemeral(tailscale sd, int ephemeral);

// tailscale_set_logfd instructs the tailscale instance to write logs to fd.
//
// An fd value of -1 means discard all logging.
//
// Returns zero on success or -1 on error, call tailscale_errmsg for details.
extern int tailscale_set_logfd(tailscale sd, int fd);

// A tailscale_conn is a connection to an address on the tailnet.
//
// It is a pipe(2) on which you can use read(2), write(2), and close(2).
// For extra control over the connection, see the tailscale_conn_* functions.
typedef int tailscale_conn;

// Returns the IP addresses of the the Tailscale server as
// a comma separated list.
//
// The provided buffer must be of sufficient size to hold the concatenated
// IPs as strings.  This is typically <ipv4>,<ipv6> but maybe empty, or
// contain any number of ips.   The caller is responsible for parsing
// the output.  You may assume the output is a list of well-formed IPs.
//
// Returns:
//  0      - Success
// 	EBADF  - sd is not a valid tailscale, or l or conn are not valid listeneras or connections
// 	ERANGE - insufficient storage for buf
extern int tailscale_getips(tailscale sd, char* buf, size_t buflen);

// tailscale_dial connects to the address on the tailnet.
//
// The newly allocated connection is written to conn_out.
//
// network is a NUL-terminated string of the form "tcp", "udp", etc.
// addr is a NUL-terminated string of an IP address or domain name.
//
// It will start the server if it has not been started yet.
//
// Returns zero on success or -1 on error, call tailscale_errmsg for details.
extern int tailscale_dial(tailscale sd, const char* network, const char* addr, tailscale_conn* conn_out);

// A tailscale_listener is a socket on the tailnet listening for connections.
//
// It is much like allocating a system socket(2) and calling listen(2).
// Accept connections with tailscale_accept and close the listener  with close.
//
// Under the hood, a tailscale_listener is one half of a socketpair itself,
// used to move the connection fd from Go to C. This means you can use epoll
// or its equivalent on a tailscale_listener to know if there is a connection
// read to accept.
typedef int tailscale_listener;

// tailscale_listen listens for a connection on the tailnet.
//
// It is the spiritual equivalent to listen(2).
// The newly allocated listener is written to listener_out.
//
// network is a NUL-terminated string of the form "tcp", "udp", etc.
// addr is a NUL-terminated string of an IP address or domain name.
//
// It will start the server if it has not been started yet.
//
// Returns zero on success or -1 on error, call tailscale_errmsg for details.
extern int tailscale_listen(tailscale sd, const char* network, const char* addr, tailscale_listener* listener_out);

// tailscale_listen_packet listens for UDP datagrams on the tailnet.
//
// It is the spiritual equivalent to socket(AF_INET, SOCK_DGRAM, 0) +
// bind(2). Unlike tailscale_listen, there is no accept(): the returned
// fd carries every datagram from every source. The caller demultiplexes
// by the per-datagram source address.
//
// network is a NUL-terminated string of "udp", "udp4", or "udp6".
// addr is a NUL-terminated string of an IP address and port (e.g.
// "0.0.0.0:7447" or "[::]:7447"); per tsnet, the IP must be present.
//
// The returned fd is one half of a SOCK_DGRAM socketpair. Each datagram
// on the wire is framed as:
//
//     [1 byte: addr_len N][N bytes: "ip:port"][payload]
//
// Reads return one such framed datagram per call (boundaries preserved
// by SOCK_DGRAM). Writes must follow the same framing.
//
// Returns zero on success or -1 on error, call tailscale_errmsg for details.
extern int tailscale_listen_packet(tailscale sd, const char* network, const char* addr, tailscale_listener* listener_out);

// tailscale_listen_packet_close closes a UDP packet listener opened by
// tailscale_listen_packet, releasing the underlying netstack port binding
// synchronously before returning.
//
// Unlike calling close(2) on the listener fd directly, this function
// coordinates with the bridge goroutines on the Go side: it closes both
// ends of the internal socketpair and calls PacketConn.Close() on the
// netstack connection, so the port is immediately available for a subsequent
// tailscale_listen_packet call on the same address.
//
// Callers must NOT call close(2) on fd after this function returns; the
// Go side already closed both ends of the socketpair.
//
// Returns:
//   0     - success
//   EBADF - fd is not a live tailscale_listener from tailscale_listen_packet
extern int tailscale_listen_packet_close(tailscale_listener fd);


// Returns the remote address for an incoming connection for a particular listener.  The address (eitehr ip4 or ip6)
// will ge written to buf on on success.
// Returns:
//   0    - Success
// 	EBADF  - sd is not a valid tailscale, or l or conn are not valid listeneras or connections
// 	ERANGE - insufficient storage for buf
extern int tailscale_getremoteaddr(tailscale_listener l, tailscale_conn conn, char* buf, size_t buflen);


// tailscale_accept accepts a connection on a tailscale_listener.
//
// It is the spiritual equivalent to accept(2).
//
// The newly allocated connection is written to conn_out.
//
// Returns:
// 	0     - success
// 	EBADF - listener is not a valid tailscale
// 	-1    - call tailscale_errmsg for details
extern int tailscale_accept(tailscale_listener listener, tailscale_conn* conn_out);

// tailscale_loopback starts a loopback address server.
//
// The server has multiple functions.
//
// It can be used as a SOCKS5 proxy onto the tailnet.
// Authentication is required with the username "tsnet" and
// the value of proxy_cred used as the password.
//
// The HTTP server also serves out the "LocalAPI" on /localapi.
// As the LocalAPI is powerful, access to endpoints requires BOTH passing a
// "Sec-Tailscale: localapi" HTTP header and passing local_api_cred as
// the basic auth password.
//
// The pointers proxy_cred_out and local_api_cred_out must be non-NIL
// and point to arrays that can hold 33 bytes. The first 32 bytes are
// the credential and the final byte is a NUL terminator.
//
// If tailscale_loopback returns, then addr_our, proxy_cred_out,
// and local_api_cred_out are all NUL-terminated.
//
// Returns zero on success or -1 on error, call tailscale_errmsg for details.
extern int tailscale_loopback(tailscale sd, char* addr_out, size_t addrlen, char* proxy_cred_out, char* local_api_cred_out);

// tailscale_status_json writes the backend status (the JSON encoding of
// ipnstate.Status, the same struct LocalAPI's /localapi/v0/status returns)
// to *json_out as a NUL-terminated, malloc'd string. The caller owns the
// string and must release it with free().
//
// Unlike reading /status over the tailscale_loopback HTTP server, this
// goes through tsnet's in-memory LocalAPI listener: it keeps working when
// the OS reclaims the loopback TCP listener from a suspended process
// (observed on iOS), where the loopback address goes permanently stale.
//
// Returns:
// 	0     - success, *json_out is set
// 	EBADF - sd is not a valid tailscale
// 	-1    - call tailscale_errmsg for details (*json_out is NULL)
extern int tailscale_status_json(tailscale sd, char** json_out);

// tailscale_enable_funnel_to_localhost_plaintext_http1 configures sd to have
// Tailscale Funnel enabled, routing requests from the public web
// (without any authentication) down to this Tailscale node, requesting new 
// LetsEncrypt TLS certs as needed, terminating TLS, and proxying all incoming
// HTTPS requests to http://127.0.0.1:localhostPort without TLS. 
//
// There should be a plaintext HTTP/1 server listening on 127.0.0.1:localhostPort
// or tsnet will serve HTTP 502 errors.
//
// Expect junk traffic from the internet from bots watching the public CT logs.
//
// Returns:
// 	0     - success
// 	EBADF - sd is not a valid tailscale
// 	-1    - other error, call tailscale_errmsg for details
extern int tailscale_enable_funnel_to_localhost_plaintext_http1(tailscale sd, int localhostPort);

// tailscale_errmsg writes the details of the last error to buf.
// 
// After returning, buf is always NUL-terminated.
//
// Returns:
// 	0      - success
// 	EBADF  - sd is not a valid tailscale
// 	ERANGE - insufficient storage for buf
extern int tailscale_errmsg(tailscale sd, char* buf, size_t buflen);


// ---------------------------------------------------------------------------
// Guest nodes: control-plane-free tunnels addressed by a connection token
// (Tailscreen share-by-token; see the guest/ Go package). A guest server
// hands out one token; any client holding it can knock. Every fd these
// functions return behaves like its tsnet counterpart: guest listener fds
// are consumed with tailscale_accept/tailscale_getremoteaddr, and guest
// datagram fds speak tailscale_listen_packet's
// [1B addr_len][addr][payload] framing.

// A handle onto a guest server. Zero is never a valid handle.
typedef int guest_server;

// A handle onto a guest client. Zero is never a valid handle.
typedef int guest_client;

// guest_server_new creates a guest server with a fresh ephemeral node key.
// The token (and therefore who can ever reach this server again) dies with
// guest_server_close.
extern guest_server guest_server_new();

// guest_server_set_derpmap_url sets the URL the server fetches its DERP
// map from at start, when no explicit map was pinned. Optional.
extern int guest_server_set_derpmap_url(guest_server gd, const char* url);

// guest_server_set_derpmap_json pins the bootstrap relay from a
// tailcfg.DERPMap JSON document (its first region), instead of fetching a
// map from the network. This is how a self-hosted relay is supplied.
extern int guest_server_set_derpmap_json(guest_server gd, const char* dm_json);

// guest_server_start connects to the DERP relay and begins accepting
// clients. Returns 0 on success; call guest_server_errmsg on error.
extern int guest_server_start(guest_server gd);

// guest_server_token writes the NUL-terminated connection token into buf.
// Only valid after guest_server_start.
extern int guest_server_token(guest_server gd, char* buf, size_t buflen);

// guest_server_listen_packet serves UDP flows to the given port on the
// server's own tunnel address, multiplexed over one datagram fd with
// tailscale_listen_packet's framing (inbound frames carry each client's
// address; outbound frames are routed by their address). One listener per
// port; close the fd (or the server) to release it.
extern int guest_server_listen_packet(guest_server gd, unsigned short port, tailscale_listener* fd_out);

// guest_server_listen serves TCP connections to the given port on the
// server's own tunnel address. Consume the returned listener with
// tailscale_accept / tailscale_getremoteaddr, exactly like a
// tailscale_listen listener.
extern int guest_server_listen(guest_server gd, unsigned short port, tailscale_listener* listener_out);

// guest_server_peers writes a NUL-terminated JSON array of the
// currently-admitted clients, [{"key":"nodekey:…","addr":"…"}], in
// admission order. addr is the source address that client's flows carry.
extern int guest_server_peers(guest_server gd, char* buf, size_t buflen);

// guest_server_remove_peer evicts the client whose node public key is
// node_key (the "key" value guest_server_peers reports): its live flows
// are closed and the key is refused for the life of this server.
extern int guest_server_remove_peer(guest_server gd, const char* node_key);

// guest_server_errmsg writes the details of the last error to buf, with
// tailscale_errmsg's semantics.
extern int guest_server_errmsg(guest_server gd, char* buf, size_t buflen);

// guest_server_close shuts the server down: all clients drop, all
// listener fds die, and the token is dead forever.
extern int guest_server_close(guest_server gd);

// guest_client_new creates a client for the given connection token. The
// tunnel comes up lazily on the first dial (DERP connect, handshake).
extern guest_client guest_client_new(const char* token);

// guest_client_dial opens a TCP connection to the given port on the
// server. The returned fd behaves like a tailscale_dial fd.
extern int guest_client_dial(guest_client cd, unsigned short port, tailscale_conn* conn_out);

// guest_client_dial_udp opens a connected UDP flow to the given port on
// the server, as a datagram fd with tailscale_listen_packet's framing
// (inbound frames carry the server's address; outbound frames' addresses
// are ignored — the flow has exactly one peer).
extern int guest_client_dial_udp(guest_client cd, unsigned short port, tailscale_listener* fd_out);

// guest_client_server_addr writes the server's tunnel address (bare IP,
// NUL-terminated, no port) into buf — the source address this client's
// inbound datagram frames carry. Valid immediately after guest_client_new.
extern int guest_client_server_addr(guest_client cd, char* buf, size_t buflen);

// guest_client_errmsg writes the details of the last error to buf, with
// tailscale_errmsg's semantics.
extern int guest_client_errmsg(guest_client cd, char* buf, size_t buflen);

// guest_client_close tears the client's tunnel down.
extern int guest_client_close(guest_client cd);

#ifdef __cplusplus
}
#endif

#endif
