#define SECURITY_WIN32
#include "TailTls.h"
#include <windows.h>
#include <ncrypt.h>
#include <schannel.h>
#include <security.h>
#include <wincrypt.h>
#include <algorithm>
#include <cstring>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace tv::tls {
namespace {
constexpr wchar_t kKeyName[] = L"TailRemoteDirectTLS";

struct Session {
    CtxtHandle ctx{};
    SecPkgContext_StreamSizes sizes{};
    std::vector<char> enc;   // received ciphertext not yet decrypted
    std::vector<char> plain; // decrypted bytes not yet returned
    size_t plainPos = 0;
};

std::mutex g_mutex;
bool g_ready = false;
CredHandle g_cred{};
std::unordered_map<SOCKET, std::shared_ptr<Session>> g_sessions;

std::shared_ptr<Session> find(SOCKET s) {
    std::lock_guard lock(g_mutex);
    auto it = g_sessions.find(s);
    return it == g_sessions.end() ? nullptr : it->second;
}

bool sendRaw(SOCKET s, const char* p, size_t n) {
    while (n) {
        int w = ::send(s, p, int(std::min<size_t>(n, 65536)), 0);
        if (w <= 0) return false;
        p += w;
        n -= size_t(w);
    }
    return true;
}

PCCERT_CONTEXT makeCertificate(HCERTSTORE store) {
    NCRYPT_PROV_HANDLE prov = 0;
    NCRYPT_KEY_HANDLE key = 0;
    if (NCryptOpenStorageProvider(&prov, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS) return nullptr;
    PCCERT_CONTEXT result = nullptr;
    if (NCryptCreatePersistedKey(prov, &key, BCRYPT_ECDSA_P256_ALGORITHM, kKeyName, 0, NCRYPT_OVERWRITE_KEY_FLAG) == ERROR_SUCCESS &&
        NCryptFinalizeKey(key, 0) == ERROR_SUCCESS) {
        BYTE nameBuf[256];
        CERT_NAME_BLOB subject{sizeof(nameBuf), nameBuf};
        if (CertStrToNameW(X509_ASN_ENCODING, L"CN=TailRemote", CERT_X500_NAME_STR, nullptr, nameBuf, &subject.cbData, nullptr)) {
            CRYPT_KEY_PROV_INFO kpi{};
            kpi.pwszContainerName = const_cast<LPWSTR>(kKeyName);
            kpi.pwszProvName = const_cast<LPWSTR>(MS_KEY_STORAGE_PROVIDER);
            kpi.dwProvType = 0;
            kpi.dwKeySpec = 0;
            CRYPT_ALGORITHM_IDENTIFIER alg{};
            alg.pszObjId = const_cast<LPSTR>(szOID_ECDSA_SHA256);
            SYSTEMTIME start, end;
            GetSystemTime(&start);
            end = start;
            end.wYear += 10;
            // Subject alternative names so browsers accept the certificate shape.
            CERT_ALT_NAME_ENTRY entries[2]{};
            entries[0].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
            entries[0].pwszDNSName = const_cast<LPWSTR>(L"tailremote.local");
            entries[1].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
            entries[1].pwszDNSName = const_cast<LPWSTR>(L"localhost");
            CERT_ALT_NAME_INFO names{2, entries};
            DWORD sanLen = 0;
            std::vector<BYTE> sanBytes;
            if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &names, 0, nullptr, nullptr, &sanLen)) {
                sanBytes.resize(sanLen);
                if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &names, 0, nullptr, sanBytes.data(), &sanLen))
                    sanBytes.clear();
            }
            CERT_EXTENSION ext{};
            CERT_EXTENSIONS exts{};
            if (!sanBytes.empty()) {
                ext.pszObjId = const_cast<LPSTR>(szOID_SUBJECT_ALT_NAME2);
                ext.fCritical = FALSE;
                ext.Value.cbData = sanLen;
                ext.Value.pbData = sanBytes.data();
                exts.cExtension = 1;
                exts.rgExtension = &ext;
            }
            PCCERT_CONTEXT made = CertCreateSelfSignCertificate(key, &subject, 0, &kpi, &alg, &start, &end,
                                                                 exts.cExtension ? &exts : nullptr);
            if (made) {
                CertAddCertificateContextToStore(store, made, CERT_STORE_ADD_REPLACE_EXISTING, &result);
                CertFreeCertificateContext(made);
            }
        }
    }
    if (key) NCryptFreeObject(key);
    NCryptFreeObject(prov);
    return result;
}

PCCERT_CONTEXT loadOrCreateCertificate() {
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"MY");
    if (!store) return nullptr;
    PCCERT_CONTEXT cert = CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_W, L"TailRemote", nullptr);
    if (cert) {
        // Reuse only while it is valid for another 30 days.
        FILETIME soon;
        GetSystemTimeAsFileTime(&soon);
        ULARGE_INTEGER u{soon.dwLowDateTime, soon.dwHighDateTime};
        u.QuadPart += 30ULL * 24 * 3600 * 10000000ULL;
        FILETIME limit{u.LowPart, u.HighPart};
        if (CompareFileTime(&cert->pCertInfo->NotAfter, &limit) <= 0) {
            CertFreeCertificateContext(cert);
            cert = nullptr;
        }
    }
    if (!cert) cert = makeCertificate(store);
    CertCloseStore(store, 0); // the context keeps the store alive
    return cert;
}
} // namespace

bool init() {
    std::lock_guard lock(g_mutex);
    if (g_ready) return true;
    PCCERT_CONTEXT cert = loadOrCreateCertificate();
    if (!cert) return false;
    SCHANNEL_CRED cred{};
    cred.dwVersion = SCHANNEL_CRED_VERSION;
    cred.cCreds = 1;
    cred.paCred = &cert;
    cred.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    cred.dwFlags = SCH_USE_STRONG_CRYPTO | SCH_CRED_NO_SYSTEM_MAPPER;
    TimeStamp expiry;
    SECURITY_STATUS st = AcquireCredentialsHandleW(nullptr, const_cast<LPWSTR>(UNISP_NAME_W), SECPKG_CRED_INBOUND, nullptr, &cred,
                                                    nullptr, nullptr, &g_cred, &expiry);
    if (st != SEC_E_OK) return false;
    g_ready = true;
    return true;
}

bool enabled() {
    std::lock_guard lock(g_mutex);
    return g_ready;
}

bool looksLikeTls(SOCKET s) {
    unsigned char c = 0;
    return ::recv(s, reinterpret_cast<char*>(&c), 1, MSG_PEEK) == 1 && c == 0x16;
}

bool accept(SOCKET s) {
    if (!enabled()) return false;
    auto session = std::make_shared<Session>();
    std::vector<char> in;
    bool first = true;
    for (;;) {
        char tmp[16384];
        int n = ::recv(s, tmp, sizeof(tmp), 0);
        if (n <= 0) return false;
        in.insert(in.end(), tmp, tmp + n);
        for (;;) {
            SecBuffer inBufs[2];
            inBufs[0].BufferType = SECBUFFER_TOKEN;
            inBufs[0].cbBuffer = ULONG(in.size());
            inBufs[0].pvBuffer = in.data();
            inBufs[1].BufferType = SECBUFFER_EMPTY;
            inBufs[1].cbBuffer = 0;
            inBufs[1].pvBuffer = nullptr;
            SecBufferDesc inDesc{SECBUFFER_VERSION, 2, inBufs};
            SecBuffer outBuf{0, SECBUFFER_TOKEN, nullptr};
            SecBufferDesc outDesc{SECBUFFER_VERSION, 1, &outBuf};
            ULONG attrs = 0;
            TimeStamp expiry;
            const ULONG flags = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY | ASC_REQ_STREAM |
                                ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_EXTENDED_ERROR;
            SECURITY_STATUS st = AcceptSecurityContext(&g_cred, first ? nullptr : &session->ctx, &inDesc, flags, 0, &session->ctx,
                                                       &outDesc, &attrs, &expiry);
            first = false;
            if (outBuf.pvBuffer) {
                bool ok = outBuf.cbBuffer == 0 || sendRaw(s, static_cast<const char*>(outBuf.pvBuffer), outBuf.cbBuffer);
                FreeContextBuffer(outBuf.pvBuffer);
                if (!ok) return false;
            }
            if (st == SEC_E_INCOMPLETE_MESSAGE) break; // read more
            if (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_OK) {
                std::vector<char> extra;
                if (inBufs[1].BufferType == SECBUFFER_EXTRA && inBufs[1].cbBuffer) {
                    extra.assign(in.end() - inBufs[1].cbBuffer, in.end());
                }
                in = std::move(extra);
                if (st == SEC_E_OK) {
                    if (QueryContextAttributes(&session->ctx, SECPKG_ATTR_STREAM_SIZES, &session->sizes) != SEC_E_OK) return false;
                    session->enc = std::move(in);
                    std::lock_guard lock(g_mutex);
                    g_sessions[s] = session;
                    return true;
                }
                if (in.empty()) break; // need the client's next flight
                continue;               // leftover bytes: feed them again
            }
            return false;
        }
    }
}

bool isTls(SOCKET s) { return find(s) != nullptr; }

int recv(SOCKET s, char* buf, int len) {
    auto session = find(s);
    if (!session) return ::recv(s, buf, len, 0);
    for (;;) {
        if (session->plainPos < session->plain.size()) {
            size_t n = std::min<size_t>(size_t(len), session->plain.size() - session->plainPos);
            std::memcpy(buf, session->plain.data() + session->plainPos, n);
            session->plainPos += n;
            if (session->plainPos == session->plain.size()) {
                session->plain.clear();
                session->plainPos = 0;
            }
            return int(n);
        }
        if (!session->enc.empty()) {
            SecBuffer bufs[4];
            bufs[0].BufferType = SECBUFFER_DATA;
            bufs[0].cbBuffer = ULONG(session->enc.size());
            bufs[0].pvBuffer = session->enc.data();
            for (int i = 1; i < 4; ++i) {
                bufs[i].BufferType = SECBUFFER_EMPTY;
                bufs[i].cbBuffer = 0;
                bufs[i].pvBuffer = nullptr;
            }
            SecBufferDesc desc{SECBUFFER_VERSION, 4, bufs};
            SECURITY_STATUS st = DecryptMessage(&session->ctx, &desc, 0, nullptr);
            if (st == SEC_E_OK) {
                std::vector<char> rest;
                for (int i = 1; i < 4; ++i) {
                    if (bufs[i].BufferType == SECBUFFER_DATA && bufs[i].cbBuffer) {
                        session->plain.assign(static_cast<char*>(bufs[i].pvBuffer),
                                              static_cast<char*>(bufs[i].pvBuffer) + bufs[i].cbBuffer);
                        session->plainPos = 0;
                    } else if (bufs[i].BufferType == SECBUFFER_EXTRA && bufs[i].cbBuffer) {
                        rest.assign(session->enc.end() - bufs[i].cbBuffer, session->enc.end());
                    }
                }
                // `plain` points into `enc`; it was copied above, so replacing `enc` is safe.
                session->enc = std::move(rest);
                continue;
            }
            if (st == SEC_I_CONTEXT_EXPIRED) return 0;
            if (st != SEC_E_INCOMPLETE_MESSAGE) return -1;
        }
        char tmp[16384];
        int n = ::recv(s, tmp, sizeof(tmp), 0);
        if (n <= 0) return n;
        session->enc.insert(session->enc.end(), tmp, tmp + n);
    }
}

bool sendAll(SOCKET s, const char* data, size_t len) {
    auto session = find(s);
    if (!session) return sendRaw(s, data, len);
    const size_t maxMsg = session->sizes.cbMaximumMessage;
    std::vector<char> frame;
    while (len) {
        const size_t n = std::min(len, maxMsg);
        frame.resize(session->sizes.cbHeader + n + session->sizes.cbTrailer);
        std::memcpy(frame.data() + session->sizes.cbHeader, data, n);
        SecBuffer bufs[4];
        bufs[0] = {session->sizes.cbHeader, SECBUFFER_STREAM_HEADER, frame.data()};
        bufs[1] = {ULONG(n), SECBUFFER_DATA, frame.data() + session->sizes.cbHeader};
        bufs[2] = {session->sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, frame.data() + session->sizes.cbHeader + n};
        bufs[3] = {0, SECBUFFER_EMPTY, nullptr};
        SecBufferDesc desc{SECBUFFER_VERSION, 4, bufs};
        if (EncryptMessage(&session->ctx, 0, &desc, 0) != SEC_E_OK) return false;
        if (!sendRaw(s, frame.data(), bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer)) return false;
        data += n;
        len -= n;
    }
    return true;
}

void forget(SOCKET s) {
    std::shared_ptr<Session> session;
    {
        std::lock_guard lock(g_mutex);
        auto it = g_sessions.find(s);
        if (it == g_sessions.end()) return;
        session = it->second;
        g_sessions.erase(it);
    }
    DeleteSecurityContext(&session->ctx);
}
} // namespace tv::tls
