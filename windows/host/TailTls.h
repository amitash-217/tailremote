#pragma once
#include <winsock2.h>
#include <cstddef>

// Optional TLS (SChannel) for the Direct Network listener. A persistent self-signed P-256 certificate
// is kept in the current user's MY store. Plain HTTP and TLS share the port (first byte is sniffed).
namespace tv::tls {
// Prepares the server credential (creates the certificate on first use). Call before serving.
bool init();
// True once init() succeeded; Direct share URLs use https in that case.
bool enabled();
// True when the first pending byte on `s` is a TLS ClientHello (does not consume it).
bool looksLikeTls(SOCKET s);
// Server handshake; registers the session for `s` on success.
bool accept(SOCKET s);
bool isTls(SOCKET s);
// Decrypted read (like recv). >0 bytes, 0 closed, <0 error.
int recv(SOCKET s, char* buf, int len);
bool sendAll(SOCKET s, const char* data, size_t len);
void forget(SOCKET s);
}
