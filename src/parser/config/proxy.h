#ifndef PROXY_H_INCLUDED
#define PROXY_H_INCLUDED

#include <map>
#include <string>
#include <vector>

#include "utils/tribool.h"

using String = std::string;
using StringArray = std::vector<String>;

enum class ProxyType
{
    Unknown,
    Shadowsocks,
    ShadowsocksR,
    VMess,
    Trojan,
    Snell,
    HTTP,
    HTTPS,
    SOCKS5,
    WireGuard,
    Hysteria,
    Hysteria2,
    AnyTLS,
    VLESS,
    OneSocks,
    HeySocks,
    TUIC,
    Mieru,
    SSH,
    Naive,
};

inline String getProxyTypeName(ProxyType type)
{
    switch(type)
    {
    case ProxyType::Shadowsocks:
        return "SS";
    case ProxyType::ShadowsocksR:
        return "SSR";
    case ProxyType::VMess:
        return "VMess";
    case ProxyType::Trojan:
        return "Trojan";
    case ProxyType::Snell:
        return "Snell";
    case ProxyType::HTTP:
        return "HTTP";
    case ProxyType::HTTPS:
        return "HTTPS";
    case ProxyType::SOCKS5:
        return "SOCKS5";
    case ProxyType::WireGuard:
        return "WireGuard";
    case ProxyType::Hysteria:
        return "Hysteria";
    case ProxyType::Hysteria2:
        return "Hysteria2";
    case ProxyType::AnyTLS:
        return "AnyTLS";
    case ProxyType::VLESS:
        return "VLESS";
    case ProxyType::OneSocks:
        return "OneSocks";
    case ProxyType::HeySocks:
        return "HeySocks";
    case ProxyType::TUIC:
        return "TUIC";
    case ProxyType::Mieru:
        return "Mieru";
    case ProxyType::SSH:
        return "SSH";
    case ProxyType::Naive:
        return "Naive";
    default:
        return "Unknown";
    }
}

struct Proxy
{
    ProxyType Type = ProxyType::Unknown;
    uint32_t Id = 0;
    uint32_t GroupId = 0;
    String Group;
    String Remark;
    String Hostname;
    uint16_t Port = 0;

    String Username;
    String Password;
    String EncryptMethod;
    String Plugin;
    String PluginOption;
    String Protocol;
    String ProtocolParam;
    String OBFS;
    String OBFSParam;
    String UserId;
    uint16_t AlterId = 0;
    String TransferProtocol;
    String FakeType;
    bool TLSSecure = false;

    String Host;
    String Path;
    String Edge;

    String QUICSecure;
    String QUICSecret;

    tribool UDP;
    tribool TCPFastOpen;
    tribool AllowInsecure;
    tribool TLS13;

    String UnderlyingProxy;

    uint16_t SnellVersion = 0;
    String ServerName;

    String SelfIP;
    String SelfIPv6;
    String PublicKey;
    String PrivateKey;
    String PreSharedKey;
    StringArray DnsServers;
    uint16_t Mtu = 0;
    String AllowedIPs = "0.0.0.0/0, ::/0";
    uint16_t KeepAlive = 0;
    String TestUrl;
    String ClientId;

    String Ports;
    String Up;
    uint32_t UpSpeed = 0;
    String Down;
    uint32_t DownSpeed = 0;
    String AuthStr;
    String SNI;
    String Fingerprint;
    String Ca;
    String CaStr;
    uint32_t RecvWindowConn = 0;
    uint32_t RecvWindow = 0;
    tribool DisableMtuDiscovery;
    uint32_t HopInterval = 0;
    StringArray Alpn;

    uint32_t CWND = 0;

    // Custom protocols extensions (OneSocks, HeySocks, VLESS-EH, BLACKSTONE UOT, TUIC)
    String PaddingLen;
    tribool E;
    String H;
    String Flow;
    String RealityPublicKey;
    String RealityShortId;
    String RealitySpiderX;
    String PacketEncoding;
    String FakeNet;
    String FakeNetTCP;
    String FakeNetUDP;
    tribool UDPOverTCP;
    uint32_t UDPOverTCPVersion = 0;

    // TUIC extensions
    String CongestionControl;
    String UdpRelayMode;
    tribool ReduceRtt;
    tribool DisableSni;
    uint16_t RequestTimeout = 0;

    // VLESS XHTTP & AnyTLS session extensions
    String XhttpMode;
    uint32_t IdleSessionCheckInterval = 0;
    uint32_t IdleSessionTimeout = 0;
    uint32_t MinIdleSession = 0;

    // Mieru extensions
    String Multiplexing;
    String HandshakeMode;
    String TrafficPattern;

    // SSH extensions
    String PrivateKeyPassphrase;
    StringArray HostKey;
    StringArray HostKeyAlgorithms;
    String ClientVersion;
    String ServerFingerprint;

    // NaiveProxy extensions
    tribool QUIC;
    uint32_t InsecureConcurrency = 0;
    std::map<String, String> ExtraHeaders;
};

#define SS_DEFAULT_GROUP "SSProvider"
#define SSR_DEFAULT_GROUP "SSRProvider"
#define V2RAY_DEFAULT_GROUP "V2RayProvider"
#define SOCKS_DEFAULT_GROUP "SocksProvider"
#define HTTP_DEFAULT_GROUP "HTTPProvider"
#define TROJAN_DEFAULT_GROUP "TrojanProvider"
#define SNELL_DEFAULT_GROUP "SnellProvider"
#define WG_DEFAULT_GROUP "WireGuardProvider"
#define HYSTERIA_DEFAULT_GROUP "HysteriaProvider"
#define HYSTERIA2_DEFAULT_GROUP "Hysteria2Provider"
#define ANYTLS_DEFAULT_GROUP "AnyTLSProvider"
#define VLESS_DEFAULT_GROUP "VLESSProvider"
#define ONESOCKS_DEFAULT_GROUP "OneSocksProvider"
#define HEYSOCKS_DEFAULT_GROUP "HeySocksProvider"
#define TUIC_DEFAULT_GROUP "TuicProvider"
#define MIERU_DEFAULT_GROUP "MieruProvider"
#define SSH_DEFAULT_GROUP "SSHProvider"
#define NAIVE_DEFAULT_GROUP "NaiveProvider"

#endif // PROXY_H_INCLUDED
