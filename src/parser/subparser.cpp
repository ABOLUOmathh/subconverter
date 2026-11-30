#include <algorithm>
#include <cctype>
#include <map>
#include <string>

#include "utils/base64/base64.h"
#include "utils/ini_reader/ini_reader.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/rapidjson_extra.h"
#include "utils/regexp.h"
#include "utils/string.h"
#include "utils/string_hash.h"
#include "utils/urlencode.h"
#include "utils/yamlcpp_extra.h"
#include "config/proxy.h"
#include "subparser.h"

namespace {

std::string stripHostBrackets(std::string host)
{
    host = trim(host);
    if(host.size() >= 2 && host.front() == '[' && host.back() == ']')
        return host.substr(1, host.size() - 2);
    return host;
}

uint32_t parseBandwidthMbps(const std::string &raw)
{
    std::string trimmed = toLower(trim(raw));
    if(trimmed.empty())
        return 0;
    double value = 0.0;
    try
    {
        size_t idx = 0;
        value = std::stod(trimmed, &idx);
        if(value <= 0.0)
            return 0;
        std::string unit = trim(trimmed.substr(idx));
        if(startsWith(unit, "g"))
            value *= 1000.0;
        else if(startsWith(unit, "k"))
            value /= 1000.0;
        return value >= 1.0 ? static_cast<uint32_t>(value + 0.5) : 1U;
    }
    catch(...)
    {
        return static_cast<uint32_t>(std::max(0, to_int(raw, 0)));
    }
}

bool splitHostPort(const std::string &hostport, std::string &host, std::string &port)
{
    std::string s = trim(hostport);
    if(s.empty())
        return false;
    if(s.front() == '[')
    {
        size_t close = s.find(']');
        if(close == std::string::npos || close + 2 > s.size() || s[close + 1] != ':')
            return false;
        host = s.substr(1, close - 1);
        port = s.substr(close + 2);
    }
    else
    {
        size_t colon = s.rfind(':');
        if(colon == std::string::npos || colon == 0 || colon + 1 >= s.size())
            return false;
        host = s.substr(0, colon);
        port = s.substr(colon + 1);
    }
    return !host.empty() && !port.empty() && std::all_of(port.begin(), port.end(), [](unsigned char ch) { return std::isdigit(ch); });
}

bool parseUserInfoHostPort(const std::string &uri, std::string &userinfo, std::string &host, std::string &port)
{
    size_t at = uri.rfind('@');
    if(at == std::string::npos)
        return false;
    userinfo = uri.substr(0, at);
    return splitHostPort(uri.substr(at + 1), host, port);
}

std::string unquoteValue(std::string s)
{
    s = trim(s);
    if(s.size() >= 2 && s.front() == '"' && s.back() == '"')
        return s.substr(1, s.size() - 2);
    return s;
}

bool parseKV(const std::string &token, std::string &key, std::string &val)
{
    size_t eq = token.find('=');
    if(eq == std::string::npos)
        return false;
    key = trim(token.substr(0, eq));
    val = unquoteValue(token.substr(eq + 1));
    return !key.empty();
}

std::string getFirstUrlArg(const std::string &query, std::initializer_list<const char *> keys)
{
    for(const char *k : keys)
    {
        std::string val = urlDecode(getUrlArg(query, k));
        if(!val.empty())
            return val;
    }
    return "";
}

std::string extractFirstPort(const std::string &port_or_range)
{
    std::string trimmed = trim(port_or_range);
    if(trimmed.empty())
        return "";
    size_t sep = trimmed.find_first_of("-:,");
    std::string first = (sep == std::string::npos) ? trimmed : trim(trimmed.substr(0, sep));
    if(first.empty() || !std::all_of(first.begin(), first.end(), [](unsigned char ch) { return std::isdigit(ch); }))
        return "";
    return first;
}

} // namespace

using namespace rapidjson;
using namespace rapidjson_ext;
using namespace YAML;

string_array ss_ciphers = {"rc4-md5", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "camellia-128-cfb", "camellia-192-cfb", "camellia-256-cfb", "bf-cfb", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "salsa20", "chacha20", "chacha20-ietf", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "2022-blake3-chacha12-poly1305", "2022-blake3-chacha8-poly1305"};
string_array ssr_ciphers = {"none", "table", "rc4", "rc4-md5", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "bf-cfb", "camellia-128-cfb", "camellia-192-cfb", "camellia-256-cfb", "cast5-cfb", "des-cfb", "idea-cfb", "rc2-cfb", "seed-cfb", "salsa20", "chacha20", "chacha20-ietf"};

std::map<std::string, std::string> parsedMD5;
std::string modSSMD5 = "f7653207090ce3389115e9c88541afe0";

//remake from speedtestutil

void commonConstruct(Proxy &node, ProxyType type, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const tribool &udp, const tribool &tfo, const tribool &scv, const tribool &tls13,  const std::string& underlying_proxy)
{
    node.Type = type;
    node.Group = group;
    node.Remark = remarks;
    node.Hostname = stripHostBrackets(server);
    node.UnderlyingProxy = underlying_proxy;
    node.Port = to_int(port);
    node.UDP = udp;
    node.TCPFastOpen = tfo;
    node.AllowInsecure = scv;
    node.TLS13 = tls13;
}

void vmessConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &add, const std::string &port, const std::string &type, const std::string &id, const std::string &aid, const std::string &net, const std::string &cipher, const std::string &path, const std::string &host, const std::string &edge, const std::string &tls, const std::string &sni, tribool udp, tribool tfo, tribool scv, tribool tls13, const std::string& underlying_proxy)
{
    commonConstruct(node, ProxyType::VMess, group, remarks, add, port, udp, tfo, scv, tls13, underlying_proxy);
    node.UserId = id.empty() ? "00000000-0000-0000-0000-000000000000" : id;
    node.AlterId = to_int(aid);
    node.EncryptMethod = cipher;
    node.TransferProtocol = net.empty() ? "tcp" : net;
    node.Edge = edge;
    node.ServerName = sni;

    if(net == "quic")
    {
        node.QUICSecure = host;
        node.QUICSecret = path;
    }
    else
    {
        node.Host = (host.empty() && !isIPv4(add) && !isIPv6(add)) ? add.data() : trim(host);
        node.Path = path.empty() ? "/" : trim(path);
    }
    node.FakeType = type;
    node.TLSSecure = tls == "tls";
}

void ssrConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &protocol, const std::string &method, const std::string &obfs, const std::string &password, const std::string &obfsparam, const std::string &protoparam, tribool udp, tribool tfo, tribool scv,const std::string& underlying_proxy)
{
    commonConstruct(node, ProxyType::ShadowsocksR, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.Password = password;
    node.EncryptMethod = method;
    node.Protocol = protocol;
    node.ProtocolParam = protoparam;
    node.OBFS = obfs;
    node.OBFSParam = obfsparam;
}

void ssConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &password, const std::string &method, const std::string &plugin, const std::string &pluginopts, tribool udp, tribool tfo, tribool scv, tribool tls13, const std::string& underlying_proxy)
{
    commonConstruct(node, ProxyType::Shadowsocks, group, remarks, server, port, udp, tfo, scv, tls13, underlying_proxy);
    node.Password = password;
    node.EncryptMethod = method;
    node.Plugin = plugin;
    node.PluginOption = pluginopts;
}

void socksConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &username, const std::string &password, tribool udp, tribool tfo, tribool scv, const std::string& underlying_proxy)
{
    commonConstruct(node, ProxyType::SOCKS5, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.Username = username;
    node.Password = password;
}

void httpConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &username, const std::string &password, bool tls, tribool tfo, tribool scv, tribool tls13,const std::string& underlying_proxy)
{
    commonConstruct(node, tls ? ProxyType::HTTPS : ProxyType::HTTP, group, remarks, server, port, tribool(), tfo, scv, tls13, underlying_proxy);
    node.Username = username;
    node.Password = password;
    node.TLSSecure = tls;
}

void trojanConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &password, const std::string &network, const std::string &host, const std::string &path, bool tlssecure, tribool udp, tribool tfo, tribool scv, tribool tls13, const std::string& underlying_proxy)
{
    commonConstruct(node, ProxyType::Trojan, group, remarks, server, port, udp, tfo, scv, tls13, underlying_proxy);
    node.Password = password;
    node.Host = host;
    node.TLSSecure = tlssecure;
    node.TransferProtocol = network.empty() ? "tcp" : network;
    node.Path = path;
}

void snellConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &password, const std::string &obfs, const std::string &host, uint16_t version, tribool udp, tribool tfo, tribool scv, const std::string& underlying_proxy)
{
    commonConstruct(node, ProxyType::Snell, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.Password = password;
    node.OBFS = obfs;
    node.Host = host;
    node.SnellVersion = version;
}

void wireguardConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server, const std::string &port, const std::string &selfIp, const std::string &selfIpv6, const std::string &privKey, const std::string &pubKey, const std::string &psk, const string_array &dns, const std::string &mtu, const std::string &keepalive, const std::string &testUrl, const std::string &clientId, const tribool &udp, const std::string& underlying_proxy)
{
    commonConstruct(node, ProxyType::WireGuard, group, remarks, server, port, udp, tribool(), tribool(), tribool(), underlying_proxy);
    node.SelfIP = selfIp;
    node.SelfIPv6 = selfIpv6;
    node.PrivateKey = privKey;
    node.PublicKey = pubKey;
    node.PreSharedKey = psk;
    node.DnsServers = dns;
    node.Mtu = to_int(mtu);
    node.KeepAlive = to_int(keepalive);
    node.TestUrl = testUrl;
    node.ClientId = clientId;
}

void hysteriaConstruct(
    Proxy &node,
    const std::string &group,
    const std::string &remarks,
    const std::string &server,
    const std::string &port,
    const std::string &ports,
    const std::string &protocol,
    const std::string &obfs_protocol,
    const std::string &up,
    const std::string &up_speed,
    const std::string &down,
    const std::string &down_speed,
    const std::string &auth,
    const std::string &auth_str,
    const std::string &obfs,
    const std::string &sni,
    const std::string &fingerprint,
    const std::string &ca,
    const std::string &ca_str,
    const std::string &recv_window_conn,
    const std::string &recv_window,
    const std::string &disable_mtu_discovery,
    const std::string &hop_interval,
    const std::string &alpn,
    tribool tfo,
    tribool scv,
    const std::string &underlying_proxy
) {
    commonConstruct(node, ProxyType::Hysteria, group, remarks, server, port, tribool(), tfo, scv, tribool(), underlying_proxy);
    node.Ports = ports;
    node.Protocol = protocol;
    node.OBFSParam = obfs_protocol;
    node.Up = trim(up);
    node.UpSpeed = parseBandwidthMbps(up);
    if (!up_speed.empty())
        node.UpSpeed = to_int(up_speed);
    node.Down = trim(down);
    node.DownSpeed = parseBandwidthMbps(down);
    if (!down_speed.empty())
        node.DownSpeed = to_int(down_speed);
    node.AuthStr = auth_str;
    if (!auth.empty())
        node.AuthStr = base64Decode(auth);
    node.TLSSecure = true;
    node.OBFS = obfs;
    node.SNI = sni;
    node.Fingerprint = fingerprint;
    node.Ca = ca;
    node.CaStr = ca_str;
    node.RecvWindowConn = to_int(recv_window_conn);
    node.RecvWindow = to_int(recv_window);
    node.DisableMtuDiscovery = disable_mtu_discovery;
    node.HopInterval = to_int(hop_interval);
    if (!alpn.empty())
    {
        node.Alpn = split(urlDecode(alpn), ",");
    }
}

void hysteria2Construct(
    Proxy &node, 
    const std::string &group,
    const std::string &remarks,
    const std::string &server, 
    const std::string &port,
    const std::string &ports,
    const std::string &up, 
    const std::string &down,
    const std::string &password,
    const std::string &obfs,
    const std::string &obfs_password,
    const std::string &sni,
    const std::string &fingerprint,
    const std::string &alpn,
    const std::string &ca,
    const std::string &caStr,
    const std::string &cwnd,
    const std::string &hop_interval, 
    tribool tfo, 
    tribool scv, 
    const std::string &underlying_proxy
) {
    commonConstruct(node, ProxyType::Hysteria2, group, remarks, server, port, tribool(), tfo, scv, tribool(), underlying_proxy);
    node.TLSSecure = true;
    node.Up = trim(up);
    node.Down = trim(down);
    node.UpSpeed = parseBandwidthMbps(up);
    node.DownSpeed = parseBandwidthMbps(down);
    node.Ports = ports;
    node.Password = password;
    node.OBFS = obfs;
    node.OBFSParam = obfs_password;
    node.SNI = sni;
    node.Fingerprint = fingerprint;
    if (!alpn.empty())
    {
        node.Alpn = split(urlDecode(alpn), ",");
    }
    node.Ca = ca;
    node.CaStr = caStr;
    node.CWND = to_int(cwnd);
    node.HopInterval = to_int(hop_interval);
}

void anyTLSConstruct(
    Proxy &node,
    const std::string &group,
    const std::string &remarks,
    const std::string &server,
    const std::string &port,
    const std::string &password,
    const std::string &sni,
    tribool udp,
    tribool tfo,
    tribool scv,
    const std::string &underlying_proxy,
    uint32_t idle_session_check_interval = 0,
    uint32_t idle_session_timeout = 0,
    uint32_t min_idle_session = 0
) {
    commonConstruct(node, ProxyType::AnyTLS, group, remarks, server, port, udp, tfo, scv, tribool(), underlying_proxy);
    node.TLSSecure = true;
    node.Password = password;
    node.SNI = sni;
    node.IdleSessionCheckInterval = idle_session_check_interval;
    node.IdleSessionTimeout = idle_session_timeout;
    node.MinIdleSession = min_idle_session;
}

void tuicConstruct(
    Proxy &node,
    const std::string &group,
    const std::string &remarks,
    const std::string &server,
    const std::string &port,
    const std::string &uuid,
    const std::string &password,
    const std::string &congestion_control,
    const std::string &alpn,
    const std::string &sni,
    const std::string &udp_relay_mode,
    tribool udp,
    tribool tfo,
    tribool scv,
    tribool reduce_rtt,
    tribool disable_sni,
    uint16_t request_timeout,
    const std::string &underlying_proxy
) {
    commonConstruct(node, ProxyType::TUIC, group, remarks, server, port, udp.is_undef() ? tribool(true) : udp, tfo, scv, tribool(), underlying_proxy);
    node.TLSSecure = true;
    node.UserId = uuid;
    node.Password = password;
    node.CongestionControl = congestion_control.empty() ? "bbr" : congestion_control;
    node.UdpRelayMode = udp_relay_mode.empty() ? "native" : udp_relay_mode;
    node.SNI = sni;
    node.ServerName = sni;
    if(!alpn.empty())
        node.Alpn = split(alpn, ",");
    else
        node.Alpn = StringArray{"h3"};
    node.ReduceRtt = reduce_rtt;
    node.DisableSni = disable_sni;
    node.RequestTimeout = request_timeout;
}

void mieruConstruct(
    Proxy &node,
    const std::string &group,
    const std::string &remarks,
    const std::string &server,
    const std::string &port,
    const std::string &ports,
    const std::string &username,
    const std::string &password,
    const std::string &transport,
    const std::string &multiplexing,
    const std::string &handshake_mode,
    const std::string &traffic_pattern,
    tribool udp,
    const std::string &underlying_proxy
) {
    std::string effective_port = port;
    if(effective_port.empty() || effective_port == "0")
        effective_port = extractFirstPort(ports);
    commonConstruct(node, ProxyType::Mieru, group, remarks, server, effective_port, udp, tribool(), tribool(), tribool(), underlying_proxy);
    node.Ports = ports;
    node.Username = username;
    node.Password = password;
    node.TransferProtocol = transport.empty() ? "TCP" : toUpper(transport);
    node.Multiplexing = multiplexing;
    node.HandshakeMode = handshake_mode;
    node.TrafficPattern = traffic_pattern;
}

void sshConstruct(
    Proxy &node,
    const std::string &group,
    const std::string &remarks,
    const std::string &server,
    const std::string &port,
    const std::string &username,
    const std::string &password,
    const std::string &private_key,
    const std::string &private_key_passphrase,
    const StringArray &host_key,
    const StringArray &host_key_algorithms,
    const std::string &client_version,
    const std::string &server_fingerprint,
    const std::string &underlying_proxy
) {
    commonConstruct(node, ProxyType::SSH, group, remarks, server, port.empty() ? "22" : port, tribool(), tribool(), tribool(), tribool(), underlying_proxy);
    node.Username = username;
    node.Password = password;
    node.PrivateKey = private_key;
    node.PrivateKeyPassphrase = private_key_passphrase;
    node.HostKey = host_key;
    node.HostKeyAlgorithms = host_key_algorithms;
    node.ClientVersion = client_version;
    node.ServerFingerprint = server_fingerprint;
}

void naiveConstruct(
    Proxy &node,
    const std::string &group,
    const std::string &remarks,
    const std::string &server,
    const std::string &port,
    const std::string &username,
    const std::string &password,
    const std::string &sni,
    const std::string &fingerprint,
    const StringArray &alpn,
    tribool quic,
    const std::string &congestion_control,
    uint32_t insecure_concurrency,
    tribool uot,
    uint32_t uot_version,
    tribool udp,
    tribool tfo,
    tribool scv,
    const std::string &underlying_proxy
) {
    commonConstruct(node, ProxyType::Naive, group, remarks, server, port.empty() ? "443" : port, udp, tfo, scv, tribool(), underlying_proxy);
    node.TLSSecure = true;
    node.Username = username;
    node.Password = password;
    node.SNI = sni;
    node.ServerName = sni;
    node.Fingerprint = fingerprint;
    node.Alpn = alpn;
    node.QUIC = quic;
    node.CongestionControl = congestion_control;
    node.InsecureConcurrency = insecure_concurrency;
    node.UDPOverTCP = uot;
    node.UDPOverTCPVersion = uot_version;
}

void explodeVmess(std::string vmess, Proxy &node)
{
    std::string version, ps, add, port, type, id, aid, net, path, host, tls, sni;
    Document jsondata;
    std::vector<std::string> vArray;

    if(regMatch(vmess, "vmess://([A-Za-z0-9-_]+)\\?(.*)")) //shadowrocket style link
    {
        explodeShadowrocket(vmess, node);
        return;
    }
    else if(regMatch(vmess, "vmess://(.*?)@(.*)"))
    {
        explodeStdVMess(vmess, node);
        return;
    }
    else if(regMatch(vmess, "vmess1://(.*?)\\?(.*)")) //kitsunebi style link
    {
        explodeKitsunebi(vmess, node);
        return;
    }
    vmess = urlSafeBase64Decode(regReplace(vmess, "(vmess|vmess1)://", ""));
    if(regMatch(vmess, "(.*?) = (.*)"))
    {
        explodeQuan(vmess, node);
        return;
    }
    jsondata.Parse(vmess.data());
    if(jsondata.HasParseError() || !jsondata.IsObject())
        return;

    version = "1"; //link without version will treat as version 1
    GetMember(jsondata, "v", version); //try to get version

    GetMember(jsondata, "ps", ps);
    GetMember(jsondata, "add", add);
    port = GetMember(jsondata, "port");
    if(port == "0")
        return;
    GetMember(jsondata, "type", type);
    GetMember(jsondata, "id", id);
    GetMember(jsondata, "aid", aid);
    GetMember(jsondata, "net", net);
    GetMember(jsondata, "tls", tls);

    GetMember(jsondata, "host", host);
    GetMember(jsondata, "sni", sni);
    switch(to_int(version))
    {
    case 1:
        if(!host.empty())
        {
            vArray = split(host, ";");
            if(vArray.size() == 2)
            {
                host = vArray[0];
                path = vArray[1];
            }
        }
        break;
    case 2:
        path = GetMember(jsondata, "path");
        break;
    }

    add = trim(add);

    std::string fp, alpn, scv;
    GetMember(jsondata, "fp", fp);
    GetMember(jsondata, "alpn", alpn);
    GetMember(jsondata, "scv", scv);
    if(scv.empty())
        GetMember(jsondata, "allowInsecure", scv);

    vmessConstruct(node, V2RAY_DEFAULT_GROUP, ps, add, port, type, id, aid, net, "auto", path, host, "", tls, sni);
    if(!fp.empty())
        node.Fingerprint = fp;
    if(!alpn.empty())
        node.Alpn = split(alpn, ",");
    if(!scv.empty())
        node.AllowInsecure = (scv == "1" || scv == "true");
}

void explodeVmessConf(std::string content, std::vector<Proxy> &nodes)
{
    Document json;
    rapidjson::Value nodejson, settings;
    std::string group, ps, add, port, type, id, aid, net, path, host, edge, tls, cipher, subid, sni;
    tribool udp, tfo, scv;
    int configType;
    uint32_t index = nodes.size();
    std::map<std::string, std::string> subdata;
    std::map<std::string, std::string>::iterator iter;
    std::string streamset = "streamSettings", tcpset = "tcpSettings", wsset = "wsSettings";
    regGetMatch(content, "((?i)streamsettings)", 2, 0, &streamset);
    regGetMatch(content, "((?i)tcpsettings)", 2, 0, &tcpset);
    regGetMatch(content, "((?1)wssettings)", 2, 0, &wsset);

    json.Parse(content.data());
    if(json.HasParseError() || !json.IsObject())
        return;
    try
    {
        if(json.HasMember("outbounds")) //single config
        {
            if(json["outbounds"].Size() > 0 && json["outbounds"][0].HasMember("settings") && json["outbounds"][0]["settings"].HasMember("vnext") && json["outbounds"][0]["settings"]["vnext"].Size() > 0)
            {
                Proxy node;
                nodejson = json["outbounds"][0];
                add = GetMember(nodejson["settings"]["vnext"][0], "address");
                port = GetMember(nodejson["settings"]["vnext"][0], "port");
                if(port == "0")
                    return;
                if(nodejson["settings"]["vnext"][0]["users"].Size())
                {
                    id = GetMember(nodejson["settings"]["vnext"][0]["users"][0], "id");
                    aid = GetMember(nodejson["settings"]["vnext"][0]["users"][0], "alterId");
                    cipher = GetMember(nodejson["settings"]["vnext"][0]["users"][0], "security");
                }
                if(nodejson.HasMember(streamset.data()))
                {
                    net = GetMember(nodejson[streamset.data()], "network");
                    tls = GetMember(nodejson[streamset.data()], "security");
                    if(net == "ws")
                    {
                        if(nodejson[streamset.data()].HasMember(wsset.data()))
                            settings = nodejson[streamset.data()][wsset.data()];
                        else
                            settings.RemoveAllMembers();
                        path = GetMember(settings, "path");
                        if(settings.HasMember("headers"))
                        {
                            host = GetMember(settings["headers"], "Host");
                            edge = GetMember(settings["headers"], "Edge");
                        }
                    }
                    if(nodejson[streamset.data()].HasMember(tcpset.data()))
                        settings = nodejson[streamset.data()][tcpset.data()];
                    else
                        settings.RemoveAllMembers();
                    if(settings.IsObject() && settings.HasMember("header"))
                    {
                        type = GetMember(settings["header"], "type");
                        if(type == "http")
                        {
                            if(settings["header"].HasMember("request"))
                            {
                                if(settings["header"]["request"].HasMember("path") && settings["header"]["request"]["path"].Size())
                                    settings["header"]["request"]["path"][0] >> path;
                                if(settings["header"]["request"].HasMember("headers"))
                                {
                                    host = GetMember(settings["header"]["request"]["headers"], "Host");
                                    edge = GetMember(settings["header"]["request"]["headers"], "Edge");
                                }
                            }
                        }
                    }
                }
                vmessConstruct(node, V2RAY_DEFAULT_GROUP, add + ":" + port, add, port, type, id, aid, net, cipher, path, host, edge, tls, "", udp, tfo, scv);
                nodes.emplace_back(std::move(node));
            }
            return;
        }
    }
    catch(std::exception & e)
    {
        //writeLog(0, "VMessConf parser throws an error. Leaving...", LOG_LEVEL_WARNING);
        //return;
        //ignore
        throw;
    }
    //read all subscribe remark as group name
    for(uint32_t i = 0; i < json["subItem"].Size(); i++)
        subdata.insert(std::pair<std::string, std::string>(json["subItem"][i]["id"].GetString(), json["subItem"][i]["remarks"].GetString()));

    for(uint32_t i = 0; i < json["vmess"].Size(); i++)
    {
        Proxy node;
        if(json["vmess"][i]["address"].IsNull() || json["vmess"][i]["port"].IsNull() || json["vmess"][i]["id"].IsNull())
            continue;

        //common info
        json["vmess"][i]["remarks"] >> ps;
        json["vmess"][i]["address"] >> add;
        port = GetMember(json["vmess"][i], "port");
        if(port == "0")
            continue;
        json["vmess"][i]["subid"] >> subid;

        if(!subid.empty())
        {
            iter = subdata.find(subid);
            if(iter != subdata.end())
                group = iter->second;
        }
        if(ps.empty())
            ps = add + ":" + port;

        scv = GetMember(json["vmess"][i], "allowInsecure");
        json["vmess"][i]["configType"] >> configType;
        switch(configType)
        {
        case 1: //vmess config
            json["vmess"][i]["headerType"] >> type;
            json["vmess"][i]["id"] >> id;
            json["vmess"][i]["alterId"] >> aid;
            json["vmess"][i]["network"] >> net;
            json["vmess"][i]["path"] >> path;
            json["vmess"][i]["requestHost"] >> host;
            json["vmess"][i]["streamSecurity"] >> tls;
            json["vmess"][i]["security"] >> cipher;
            json["vmess"][i]["sni"] >> sni;
            vmessConstruct(node, V2RAY_DEFAULT_GROUP, ps, add, port, type, id, aid, net, cipher, path, host, "", tls, sni, udp, tfo, scv);
            break;
        case 3: //ss config
            json["vmess"][i]["id"] >> id;
            json["vmess"][i]["security"] >> cipher;
            ssConstruct(node, SS_DEFAULT_GROUP, ps, add, port, id, cipher, "", "", udp, tfo, scv);
            break;
        case 4: //socks config
            socksConstruct(node, SOCKS_DEFAULT_GROUP, ps, add, port, "", "", udp, tfo, scv);
            break;
        default:
            continue;
        }
        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSS(std::string ss, Proxy &node)
{
    std::string ps, password, method, server, port, plugins, plugin, pluginopts, addition, group = SS_DEFAULT_GROUP, secret;
    //std::vector<std::string> args, secret;
    ss = replaceAllDistinct(ss.substr(5), "/?", "?");
    if(strFind(ss, "#"))
    {
        auto sspos = ss.find('#');
        ps = urlDecode(ss.substr(sspos + 1));
        ss.erase(sspos);
    }

    if(strFind(ss, "?"))
    {
        addition = ss.substr(ss.find('?') + 1);
        plugins = urlDecode(getUrlArg(addition, "plugin"));
        auto pluginpos = plugins.find(';');
        plugin = plugins.substr(0, pluginpos);
        pluginopts = plugins.substr(pluginpos + 1);
        group = getUrlArg(addition, "group");
        if(!group.empty())
            group = urlSafeBase64Decode(group);
        std::string uot_val = getUrlArg(addition, "uot");
        if(uot_val.empty())
            uot_val = getUrlArg(addition, "udp-over-tcp");
        std::string uot_ver = getUrlArg(addition, "uot-version");
        if(uot_ver.empty())
            uot_ver = getUrlArg(addition, "udp-over-tcp-version");
        ss.erase(ss.find('?'));
    }
    if(strFind(ss, "@"))
    {
        if(!parseUserInfoHostPort(ss, secret, server, port))
            return;
        std::string decoded_secret = urlSafeBase64Decode(secret);
        if(regGetMatch(decoded_secret, "([^:]+?):(.*)", 3, 0, &method, &password))
        {
            if(regGetMatch(secret, "([^:]+?):(.*)", 3, 0, &method, &password))
                return;
        }
    }
    else
    {
        std::string decoded = urlSafeBase64Decode(ss);
        std::string creds;
        if(!parseUserInfoHostPort(decoded, creds, server, port))
            return;
        if(regGetMatch(creds, "([^:]+?):(.*)", 3, 0, &method, &password))
            return;
    }
    if(port == "0")
        return;
    if(ps.empty())
        ps = server + ":" + port;

    password = urlDecode(password);
    ssConstruct(node, group, ps, server, port, password, method, plugin, pluginopts);
    std::string uot_val_check = getUrlArg(addition, "uot");
    if(uot_val_check.empty())
        uot_val_check = getUrlArg(addition, "udp-over-tcp");
    std::string uot_ver_check = getUrlArg(addition, "uot-version");
    if(uot_ver_check.empty())
        uot_ver_check = getUrlArg(addition, "udp-over-tcp-version");
    if(!uot_val_check.empty())
        node.UDPOverTCP = (uot_val_check == "1" || uot_val_check == "true");
    if(!uot_ver_check.empty())
        node.UDPOverTCPVersion = to_int(uot_ver_check, 1);
    else if(node.UDPOverTCP.get())
        node.UDPOverTCPVersion = 1;
    if(node.UDPOverTCP.is_undef() && strFind(node.Password, "#BLACKSTONE"))
    {
        node.UDPOverTCP = true;
        node.UDPOverTCPVersion = 1;
    }
}

void explodeSSD(std::string link, std::vector<Proxy> &nodes)
{
    Document jsondata;
    uint32_t index = nodes.size(), listType = 0, listCount = 0;
    std::string group, port, method, password, server, remarks;
    std::string plugin, pluginopts;
    std::map<uint32_t, std::string> node_map;

    link = urlSafeBase64Decode(link.substr(6));
    jsondata.Parse(link.c_str());
    if(jsondata.HasParseError() || !jsondata.IsObject())
        return;
    if(!jsondata.HasMember("servers"))
        return;
    GetMember(jsondata, "airport", group);

    if(jsondata["servers"].IsArray())
    {
        listType = 0;
        listCount = jsondata["servers"].Size();
    }
    else if(jsondata["servers"].IsObject())
    {
        listType = 1;
        listCount = jsondata["servers"].MemberCount();
        uint32_t node_index = 0;
        for(rapidjson::Value::MemberIterator iter = jsondata["servers"].MemberBegin(); iter != jsondata["servers"].MemberEnd(); iter++)
        {
            node_map.emplace(node_index, iter->name.GetString());
            node_index++;
        }
    }
    else
        return;

    rapidjson::Value singlenode;
    for(uint32_t i = 0; i < listCount; i++)
    {
        //get default info
        port = GetMember(jsondata, "port");
        method = GetMember(jsondata, "encryption");
        password = GetMember(jsondata, "password");
        plugin = GetMember(jsondata, "plugin");
        pluginopts = GetMember(jsondata, "plugin_options");

        //get server-specific info
        switch(listType)
        {
        case 0:
            singlenode = jsondata["servers"][i];
            break;
        case 1:
            singlenode = jsondata["servers"].FindMember(node_map[i].data())->value;
            break;
        default:
            continue;
        }
        singlenode["server"] >> server;
        GetMember(singlenode, "remarks", remarks);
        GetMember(singlenode, "port", port);
        GetMember(singlenode, "encryption", method);
        GetMember(singlenode, "password", password);
        GetMember(singlenode, "plugin", plugin);
        GetMember(singlenode, "plugin_options", pluginopts);

        if(port == "0")
            continue;

        Proxy node;
        ssConstruct(node, group, remarks, server, port, password, method, plugin, pluginopts);
        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSSAndroid(std::string ss, std::vector<Proxy> &nodes)
{
    std::string ps, password, method, server, port, group = SS_DEFAULT_GROUP;
    std::string plugin, pluginopts;

    Document json;
    auto index = nodes.size();
    //first add some extra data before parsing
    ss = "{\"nodes\":" + ss + "}";
    json.Parse(ss.data());
    if(json.HasParseError() || !json.IsObject())
        return;

    for(uint32_t i = 0; i < json["nodes"].Size(); i++)
    {
        Proxy node;
        server = GetMember(json["nodes"][i], "server");
        if(server.empty())
            continue;
        ps = GetMember(json["nodes"][i], "remarks");
        port = GetMember(json["nodes"][i], "server_port");
        if(port == "0")
            continue;
        if(ps.empty())
            ps = server + ":" + port;
        password = GetMember(json["nodes"][i], "password");
        method = GetMember(json["nodes"][i], "method");
        plugin = GetMember(json["nodes"][i], "plugin");
        pluginopts = GetMember(json["nodes"][i], "plugin_opts");

        ssConstruct(node, group, ps, server, port, password, method, plugin, pluginopts);
        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSSConf(std::string content, std::vector<Proxy> &nodes)
{
    Document json;
    std::string ps, password, method, server, port, plugin, pluginopts, group = SS_DEFAULT_GROUP;
    auto index = nodes.size();

    json.Parse(content.data());
    if(json.HasParseError() || !json.IsObject())
        return;
    const char *section = json.HasMember("version") && json.HasMember("servers") ? "servers" : "configs";
    if(!json.HasMember(section))
        return;
    GetMember(json, "remarks", group);

    for(uint32_t i = 0; i < json[section].Size(); i++)
    {
        Proxy node;
        ps = GetMember(json[section][i], "remarks");
        port = GetMember(json[section][i], "server_port");
        if(port == "0")
            continue;
        server = GetMember(json[section][i], "server");
        if(ps.empty())
            ps = server + ":" + port;

        password = GetMember(json[section][i], "password");
        method = GetMember(json[section][i], "method");
        plugin = GetMember(json[section][i], "plugin");
        pluginopts = GetMember(json[section][i], "plugin_opts");

        node.Id = index;
        ssConstruct(node, group, ps, server, port, password, method, plugin, pluginopts);
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSSR(std::string ssr, Proxy &node)
{
    std::string strobfs;
    std::string remarks, group, server, port, method, password, protocol, protoparam, obfs, obfsparam;
    ssr = replaceAllDistinct(ssr.substr(6), "\r", "");
    ssr = urlSafeBase64Decode(ssr);
    if(strFind(ssr, "/?"))
    {
        strobfs = ssr.substr(ssr.find("/?") + 2);
        ssr = ssr.substr(0, ssr.find("/?"));
        group = urlSafeBase64Decode(getUrlArg(strobfs, "group"));
        remarks = urlSafeBase64Decode(getUrlArg(strobfs, "remarks"));
        obfsparam = regReplace(urlSafeBase64Decode(getUrlArg(strobfs, "obfsparam")), "\\s", "");
        protoparam = regReplace(urlSafeBase64Decode(getUrlArg(strobfs, "protoparam")), "\\s", "");
    }

    if(regGetMatch(ssr, "(\\S+):(\\d+?):(\\S+?):(\\S+?):(\\S+?):(\\S+)", 7, 0, &server, &port, &protocol, &method, &obfs, &password))
        return;
    password = urlSafeBase64Decode(password);
    if(port == "0")
        return;

    if(group.empty())
        group = SSR_DEFAULT_GROUP;
    if(remarks.empty())
        remarks = server + ":" + port;

    if(find(ss_ciphers.begin(), ss_ciphers.end(), method) != ss_ciphers.end() && (obfs.empty() || obfs == "plain") && (protocol.empty() || protocol == "origin"))
    {
        ssConstruct(node, group, remarks, server, port, password, method, "", "");
    }
    else
    {
        ssrConstruct(node, group, remarks, server, port, protocol, method, obfs, password, obfsparam, protoparam);
    }
}

void explodeSSRConf(std::string content, std::vector<Proxy> &nodes)
{
    Document json;
    std::string remarks, group, server, port, method, password, protocol, protoparam, obfs, obfsparam, plugin, pluginopts;
    auto index = nodes.size();

    json.Parse(content.data());
    if(json.HasParseError() || !json.IsObject())
        return;

    if(json.HasMember("local_port") && json.HasMember("local_address")) //single libev config
    {
        Proxy node;
        server = GetMember(json, "server");
        port = GetMember(json, "server_port");
        remarks = server + ":" + port;
        method = GetMember(json, "method");
        obfs = GetMember(json, "obfs");
        protocol = GetMember(json, "protocol");
        if(find(ss_ciphers.begin(), ss_ciphers.end(), method) != ss_ciphers.end() && (obfs.empty() || obfs == "plain") && (protocol.empty() || protocol == "origin"))
        {
            plugin = GetMember(json, "plugin");
            pluginopts = GetMember(json, "plugin_opts");
            ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method, plugin, pluginopts);
        }
        else
        {
            protoparam = GetMember(json, "protocol_param");
            obfsparam = GetMember(json, "obfs_param");
            ssrConstruct(node, SSR_DEFAULT_GROUP, remarks, server, port, protocol, method, obfs, password, obfsparam, protoparam);
        }
        nodes.emplace_back(std::move(node));
        return;
    }

    for(uint32_t i = 0; i < json["configs"].Size(); i++)
    {
        Proxy node;
        group = GetMember(json["configs"][i], "group");
        if(group.empty())
            group = SSR_DEFAULT_GROUP;
        remarks = GetMember(json["configs"][i], "remarks");
        server = GetMember(json["configs"][i], "server");
        port = GetMember(json["configs"][i], "server_port");
        if(port == "0")
            continue;
        if(remarks.empty())
            remarks = server + ":" + port;

        password = GetMember(json["configs"][i], "password");
        method = GetMember(json["configs"][i], "method");

        protocol = GetMember(json["configs"][i], "protocol");
        protoparam = GetMember(json["configs"][i], "protocolparam");
        obfs = GetMember(json["configs"][i], "obfs");
        obfsparam = GetMember(json["configs"][i], "obfsparam");

        ssrConstruct(node, group, remarks, server, port, protocol, method, obfs, password, obfsparam, protoparam);
        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeSocks(std::string link, Proxy &node)
{
    std::string group, remarks, server, port, username, password;
    if(strFind(link, "socks://")) //v2rayn socks link
    {
        if(strFind(link, "#"))
        {
            auto pos = link.find('#');
            remarks = urlDecode(link.substr(pos + 1));
            link.erase(pos);
        }
        link = urlSafeBase64Decode(link.substr(8));
        if(strFind(link, "@"))
        {
            std::string creds;
            if(!parseUserInfoHostPort(link, creds, server, port))
                return;
            size_t colon = creds.find(':');
            if(colon == std::string::npos)
                return;
            username = creds.substr(0, colon);
            password = creds.substr(colon + 1);
        }
        else if(!splitHostPort(link, server, port))
            return;
    }
    else if(strFind(link, "https://t.me/socks") || strFind(link, "tg://socks")) //telegram style socks link
    {
        server = getUrlArg(link, "server");
        port = getUrlArg(link, "port");
        username = urlDecode(getUrlArg(link, "user"));
        password = urlDecode(getUrlArg(link, "pass"));
        remarks = urlDecode(getUrlArg(link, "remarks"));
        group = urlDecode(getUrlArg(link, "group"));
    }
    if(group.empty())
        group = SOCKS_DEFAULT_GROUP;
    if(remarks.empty())
        remarks = server + ":" + port;
    if(port == "0")
        return;

    socksConstruct(node, group, remarks, server, port, username, password);
}

void explodeHTTP(const std::string &link, Proxy &node)
{
    std::string group, remarks, server, port, username, password;
    server = getUrlArg(link, "server");
    port = getUrlArg(link, "port");
    username = urlDecode(getUrlArg(link, "user"));
    password = urlDecode(getUrlArg(link, "pass"));
    remarks = urlDecode(getUrlArg(link, "remarks"));
    group = urlDecode(getUrlArg(link, "group"));

    if(group.empty())
        group = HTTP_DEFAULT_GROUP;
    if(remarks.empty())
        remarks = server + ":" + port;
    if(port == "0")
        return;

    httpConstruct(node, group, remarks, server, port, username, password, strFind(link, "/https"));
}

void explodeHTTPSub(std::string link, Proxy &node)
{
    std::string group, remarks, server, port, username, password;
    std::string addition;
    bool tls = strFind(link, "https://");
    auto pos = link.find('?');
    if(pos != std::string::npos)
    {
        addition = link.substr(pos + 1);
        link.erase(pos);
        remarks = urlDecode(getUrlArg(addition, "remarks"));
        group = urlDecode(getUrlArg(addition, "group"));
    }
    link.erase(0, link.find("://") + 3);
    link = urlSafeBase64Decode(link);
    if(strFind(link, "@"))
    {
        if(regGetMatch(link, "(.*?):(.*?)@(.*):(.*)", 5, 0, &username, &password, &server, &port))
            return;
    }
    else
    {
        if(regGetMatch(link, "(.*):(.*)", 3, 0, &server, &port))
            return;
    }

    if(group.empty())
        group = HTTP_DEFAULT_GROUP;
    if(remarks.empty())
        remarks = server + ":" + port;
    if(port == "0")
        return;

    httpConstruct(node, group, remarks, server, port, username, password, tls);
}

void explodeTrojan(std::string trojan, Proxy &node)
{
    std::string server, port, psk, addition, group, remark, host, sni, path, network;
    tribool tfo, scv;
    if(startsWith(trojan, "trojan-go://"))
        trojan.erase(0, 12);
    else if(startsWith(trojan, "trojan://"))
        trojan.erase(0, 9);

    string_size pos = trojan.rfind('#');
    if(pos != std::string::npos)
    {
        remark = urlDecode(trojan.substr(pos + 1));
        trojan.erase(pos);
    }
    pos = trojan.find('?');
    if(pos != std::string::npos)
    {
        addition = trojan.substr(pos + 1);
        trojan.erase(pos);
    }

    if(!parseUserInfoHostPort(trojan, psk, server, port))
        return;
    if(port == "0" || port.empty())
        return;
    psk = urlDecode(psk);

    sni = urlDecode(getUrlArg(addition, "sni"));
    if(sni.empty())
        sni = urlDecode(getUrlArg(addition, "peer"));
    host = urlDecode(getUrlArg(addition, "host"));
    if(host.empty())
        host = urlDecode(getUrlArg(addition, "obfs-host"));
    tfo = getUrlArg(addition, "tfo");
    scv = getUrlArg(addition, "allowInsecure");
    if(scv.is_undef())
        scv = getUrlArg(addition, "insecure");
    group = urlDecode(getUrlArg(addition, "group"));

    tribool udp;
    std::string udp_str = getUrlArg(addition, "udp");
    if(!udp_str.empty())
        udp = (udp_str == "1" || udp_str == "true");
    else
        udp = true; // Trojan default is UDP enabled

    std::string net_type = getUrlArg(addition, "type");
    if(net_type.empty())
        net_type = getUrlArg(addition, "network");
    if(net_type == "ws" || net_type == "websocket")
    {
        network = "ws";
        path = getUrlArg(addition, "path");
        if(path.empty())
            path = getUrlArg(addition, "obfs-uri");
        if(path.empty())
            path = getUrlArg(addition, "uri");
    }
    else if(net_type == "grpc")
    {
        network = "grpc";
        path = getUrlArg(addition, "serviceName");
        if(path.empty())
            path = getUrlArg(addition, "path");
    }

    if(getUrlArg(addition, "ws") == "1")
    {
        path = getUrlArg(addition, "wspath");
        if(path.empty())
            path = getUrlArg(addition, "path");
        network = "ws";
    }

    // Support SIP003 / Trojan-Go / Sub-Store plugin parameters
    // format: plugin=websocket;path=/ws;host=example.com or plugin=obfs-local;obfs=websocket;...
    std::string plugin = urlDecode(getUrlArg(addition, "plugin"));
    std::string plugin_opts = urlDecode(getUrlArg(addition, "plugin-opts"));
    if(plugin_opts.empty())
        plugin_opts = urlDecode(getUrlArg(addition, "plugin_opts"));
    std::string combined_plugin = plugin + (plugin_opts.empty() ? "" : (";" + plugin_opts));
    if(!combined_plugin.empty())
    {
        string_array opts = split(combined_plugin, ";");
        for(const auto &raw_opt : opts)
        {
            std::string opt = trim(raw_opt);
            if(opt.empty())
                continue;
            string_size eq = opt.find('=');
            if(eq == std::string::npos)
            {
                if(opt == "websocket" || opt == "ws" || opt == "v2ray-plugin")
                    network = "ws";
                continue;
            }
            std::string key = trim(opt.substr(0, eq));
            std::string val = trim(opt.substr(eq + 1));
            if(val.find('%') != std::string::npos)
                val = urlDecode(val);

            if((key == "obfs" || key == "mode") && (val == "websocket" || val == "ws"))
                network = "ws";
            else if(key == "websocket" && (val == "1" || val == "true"))
                network = "ws";
            else if((key == "path" || key == "obfs-uri" || key == "uri") && path.empty())
                path = val;
            else if((key == "host" || key == "obfs-host") && host.empty() && !val.empty())
                host = val;
            else if((key == "peer" || key == "sni") && sni.empty() && !val.empty())
                sni = val;
            else if((key == "allowInsecure" || key == "insecure" || key == "skip-cert-verify") && scv.is_undef())
                scv = (val == "1" || val == "true");
            else if(key == "udp" && udp.is_undef())
                udp = (val == "1" || val == "true");
        }
    }

    if(path.empty())
        path = getUrlArg(addition, "path");
    if(path.empty())
        path = getUrlArg(addition, "obfs-uri");
    if(path.empty())
        path = getUrlArg(addition, "uri");
    if(path.empty())
        path = getUrlArg(addition, "wspath");
    if(path.substr(0, 3) == "%2F" || path.find('%') != std::string::npos)
        path = urlDecode(path);

    if(remark.empty())
        remark = server + ":" + port;
    if(group.empty())
        group = TROJAN_DEFAULT_GROUP;

    trojanConstruct(node, group, remark, server, port, psk, network, host, path, true, udp, tfo, scv);
    if(!sni.empty())
    {
        node.SNI = sni;
        node.ServerName = sni;
    }
    else if(!host.empty())
    {
        node.SNI = host;
        node.ServerName = host;
    }
    node.Host = host;

    std::string pbk = urlDecode(getUrlArg(addition, "pbk"));
    if(pbk.empty()) pbk = urlDecode(getUrlArg(addition, "public-key"));
    if(pbk.empty()) pbk = urlDecode(getUrlArg(addition, "publickey"));
    std::string sid = urlDecode(getUrlArg(addition, "sid"));
    if(sid.empty()) sid = urlDecode(getUrlArg(addition, "short-id"));
    if(sid.empty()) sid = urlDecode(getUrlArg(addition, "shortid"));
    std::string spx = urlDecode(getUrlArg(addition, "spx"));
    if(spx.empty()) spx = urlDecode(getUrlArg(addition, "spider-x"));
    if(spx.empty()) spx = urlDecode(getUrlArg(addition, "spiderx"));
    std::string fp = urlDecode(getUrlArg(addition, "fp"));
    if(fp.empty()) fp = urlDecode(getUrlArg(addition, "fingerprint"));
    std::string flow = urlDecode(getUrlArg(addition, "flow"));
    std::string alpn = urlDecode(getUrlArg(addition, "alpn"));

    if(!pbk.empty())
        node.RealityPublicKey = pbk;
    if(!sid.empty())
        node.RealityShortId = sid;
    if(!spx.empty())
        node.RealitySpiderX = spx;
    if(!fp.empty())
        node.Fingerprint = fp;
    if(!flow.empty())
        node.Flow = flow;
    if(!alpn.empty())
        node.Alpn = split(alpn, ",");
}

void explodeVless(std::string vless, Proxy &node)
{
    std::string server, port, uuid, addition, group, remark, flow, security, sni, host, pbk, sid, spx, net, path, xhttp_mode, fp, encryption, e_val, h_val, udp_val, alpn, packet_encoding;
    tribool scv;
    vless.erase(0, 8);
    string_size pos = vless.rfind('#');
    if(pos != std::string::npos)
    {
        remark = urlDecode(vless.substr(pos + 1));
        vless.erase(pos);
    }
    pos = vless.find('?');
    if(pos != std::string::npos)
    {
        addition = vless.substr(pos + 1);
        vless.erase(pos);
    }

    if(vless.find('@') == std::string::npos)
    {
        std::string decoded = base64Decode(vless);
        if(decoded.find('@') != std::string::npos)
            vless = decoded;
    }

    if(!parseUserInfoHostPort(vless, uuid, server, port))
        return;
    if(port == "0" || port.empty())
        return;
    uuid = urlDecode(uuid);

    if(startsWith(uuid, "auto:"))
        uuid.erase(0, 5);

    if(remark.empty())
        remark = urlDecode(getUrlArg(addition, "remarks"));

    flow = urlDecode(getUrlArg(addition, "flow"));
    security = toLower(urlDecode(getUrlArg(addition, "security")));
    encryption = urlDecode(getUrlArg(addition, "encryption"));
    sni = urlDecode(getUrlArg(addition, "sni"));
    if(sni.empty())
        sni = urlDecode(getUrlArg(addition, "peer"));
    host = urlDecode(getUrlArg(addition, "host"));
    fp = urlDecode(getUrlArg(addition, "fp"));
    if(fp.empty())
        fp = urlDecode(getUrlArg(addition, "fingerprint"));
    pbk = urlDecode(getUrlArg(addition, "pbk"));
    sid = urlDecode(getUrlArg(addition, "sid"));
    spx = urlDecode(getUrlArg(addition, "spx"));
    if(spx.empty()) spx = urlDecode(getUrlArg(addition, "spider-x"));
    if(spx.empty()) spx = urlDecode(getUrlArg(addition, "spiderx"));
    alpn = urlDecode(getUrlArg(addition, "alpn"));
    packet_encoding = urlDecode(getUrlArg(addition, "packetEncoding"));
    if(packet_encoding.empty()) packet_encoding = urlDecode(getUrlArg(addition, "packet_encoding"));
    if(packet_encoding.empty()) packet_encoding = urlDecode(getUrlArg(addition, "packet-encoding"));
    if(packet_encoding.empty())
        packet_encoding = "xudp";
    else if(packet_encoding == "none")
        packet_encoding = "";
    net = urlDecode(getUrlArg(addition, "type"));
    path = urlDecode(getUrlArg(addition, "path"));
    if(path.empty() && net == "grpc")
        path = urlDecode(getUrlArg(addition, "serviceName"));
    xhttp_mode = urlDecode(getUrlArg(addition, "mode"));
    e_val = urlDecode(getUrlArg(addition, "e"));
    h_val = urlDecode(getUrlArg(addition, "h"));
    group = urlDecode(getUrlArg(addition, "group"));

    node.Type = ProxyType::VLESS;
    node.Remark = remark.empty() ? (server + ":" + port) : remark;
    node.Hostname = stripHostBrackets(server);
    node.Port = to_int(port, 443);
    node.UserId = uuid;
    node.Flow = flow;
    node.EncryptMethod = encryption;
    node.TLSSecure = (security == "tls" || security == "reality" || !pbk.empty());
    node.ServerName = sni;
    node.SNI = sni;
    node.Host = host;
    node.Fingerprint = fp;
    node.RealityPublicKey = pbk;
    node.RealityShortId = sid;
    node.RealitySpiderX = spx;
    node.PacketEncoding = packet_encoding;
    if(!alpn.empty())
        node.Alpn = split(alpn, ",");
    node.TransferProtocol = net.empty() ? "tcp" : net;
    node.Path = path;
    node.XhttpMode = xhttp_mode;
    if(!e_val.empty())
        node.E = (e_val == "1" || e_val == "true");
    scv = getUrlArg(addition, "allowInsecure");
    if(scv.is_undef())
        scv = getUrlArg(addition, "insecure");
    node.AllowInsecure = scv;
    udp_val = getUrlArg(addition, "udp");
    if(!udp_val.empty())
        node.UDP = (udp_val == "1" || udp_val == "true");
    else
        node.UDP = true;
    node.H = h_val;
    node.Group = group.empty() ? VLESS_DEFAULT_GROUP : group;
}

void explodeOneSocks(std::string onesocks, Proxy &node)
{
    std::string server, port, password, addition, group, remark, cipher, padding_len, e_val, h_val, uot_val, uot_ver_val, udp_val;
    if(startsWith(onesocks, "onesocks://"))
        onesocks.erase(0, 11);
    else if(startsWith(onesocks, "os://"))
        onesocks.erase(0, 5);

    string_size pos = onesocks.rfind('#');
    if(pos != std::string::npos)
    {
        remark = urlDecode(onesocks.substr(pos + 1));
        onesocks.erase(pos);
    }
    pos = onesocks.find('?');
    if(pos != std::string::npos)
    {
        addition = onesocks.substr(pos + 1);
        onesocks.erase(pos);
    }

    if(!parseUserInfoHostPort(onesocks, password, server, port))
        return;
    if(port == "0" || port.empty())
        return;

    password = urlDecode(password);

    cipher = urlDecode(getUrlArg(addition, "cipher"));
    if(cipher.empty())
        cipher = "aes-128-ctr";
    padding_len = urlDecode(getUrlArg(addition, "padding"));
    if(padding_len.empty())
        padding_len = urlDecode(getUrlArg(addition, "padding_len"));
    if(padding_len.empty())
        padding_len = urlDecode(getUrlArg(addition, "padding-len"));

    uot_val = getUrlArg(addition, "uot");
    if(uot_val.empty())
        uot_val = getUrlArg(addition, "udp-over-tcp");
    if(!uot_val.empty())
        node.UDPOverTCP = (uot_val == "1" || uot_val == "true");

    uot_ver_val = getUrlArg(addition, "uot-version");
    if(uot_ver_val.empty())
        uot_ver_val = getUrlArg(addition, "udp-over-tcp-version");
    if(!uot_ver_val.empty())
        node.UDPOverTCPVersion = to_int(uot_ver_val, 0);

    udp_val = getUrlArg(addition, "udp");
    if(!udp_val.empty())
        node.UDP = (udp_val == "1" || udp_val == "true");
    else
        node.UDP = true;

    e_val = urlDecode(getUrlArg(addition, "e"));
    h_val = urlDecode(getUrlArg(addition, "h"));
    group = urlDecode(getUrlArg(addition, "group"));

    node.Type = ProxyType::OneSocks;
    node.Remark = remark.empty() ? (server + ":" + port) : remark;
    node.Hostname = stripHostBrackets(server);
    node.Port = to_int(port, 8388);
    node.Password = password;
    node.EncryptMethod = cipher;
    node.PaddingLen = padding_len;
    if(!e_val.empty())
        node.E = (e_val == "1" || e_val == "true");
    node.H = h_val;
    node.Group = group.empty() ? ONESOCKS_DEFAULT_GROUP : group;
}

void explodeHeySocks(std::string heysocks, Proxy &node)
{
    std::string server, port, password, addition, group, remark, cipher, padding_len, fake_net, path, e_val, h_val;
    std::string fake_tcp, fake_udp, uot_val, uot_ver_val, udp_val;

    if(startsWith(heysocks, "heysocks://"))
        heysocks.erase(0, 11);
    else if(startsWith(heysocks, "xhttp://"))
        heysocks.erase(0, 8);

    string_size pos = heysocks.rfind('#');
    if(pos != std::string::npos)
    {
        remark = urlDecode(heysocks.substr(pos + 1));
        heysocks.erase(pos);
    }
    pos = heysocks.find('?');
    if(pos != std::string::npos)
    {
        addition = heysocks.substr(pos + 1);
        heysocks.erase(pos);
    }

    if(!parseUserInfoHostPort(heysocks, password, server, port))
        return;
    if(port == "0" || port.empty())
        return;

    password = urlDecode(password);

    cipher = urlDecode(getUrlArg(addition, "cipher"));
    if(cipher.empty())
        cipher = "aes-128-ctr";
    padding_len = urlDecode(getUrlArg(addition, "padding"));
    if(padding_len.empty())
        padding_len = urlDecode(getUrlArg(addition, "padding_len"));
    if(padding_len.empty())
        padding_len = urlDecode(getUrlArg(addition, "padding-len"));

    fake_tcp = urlDecode(getUrlArg(addition, "fake-tcp"));
    fake_udp = urlDecode(getUrlArg(addition, "fake-udp"));
    fake_net = urlDecode(getUrlArg(addition, "fake_net"));
    if(fake_net.empty())
        fake_net = urlDecode(getUrlArg(addition, "fake-net"));

    uot_val = getUrlArg(addition, "uot");
    if(uot_val.empty())
        uot_val = getUrlArg(addition, "udp-over-tcp");
    if(!uot_val.empty())
        node.UDPOverTCP = (uot_val == "1" || uot_val == "true");

    uot_ver_val = getUrlArg(addition, "uot-version");
    if(uot_ver_val.empty())
        uot_ver_val = getUrlArg(addition, "udp-over-tcp-version");
    if(!uot_ver_val.empty())
        node.UDPOverTCPVersion = to_int(uot_ver_val, 0);

    udp_val = getUrlArg(addition, "udp");
    if(!udp_val.empty())
        node.UDP = (udp_val == "1" || udp_val == "true");
    else
        node.UDP = true;

    path = urlDecode(getUrlArg(addition, "path"));
    e_val = urlDecode(getUrlArg(addition, "e"));
    h_val = urlDecode(getUrlArg(addition, "h"));
    group = urlDecode(getUrlArg(addition, "group"));

    node.Type = ProxyType::HeySocks;
    node.Remark = remark.empty() ? (server + ":" + port) : remark;
    node.Hostname = stripHostBrackets(server);
    node.Port = to_int(port, 8388);
    node.Password = password;
    node.EncryptMethod = cipher;
    node.PaddingLen = padding_len;
    node.FakeNet = fake_net;
    node.FakeNetTCP = fake_tcp;
    node.FakeNetUDP = fake_udp;
    node.Path = path;
    if(!e_val.empty())
        node.E = (e_val == "1" || e_val == "true");
    node.H = h_val;
    node.Group = group.empty() ? HEYSOCKS_DEFAULT_GROUP : group;
}

void explodeQuan(const std::string &quan, Proxy &node)
{
    std::string strTemp, itemName, itemVal;
    std::string group = V2RAY_DEFAULT_GROUP, ps, add, port, cipher, type = "none", id, aid = "0", net = "tcp", path, host, edge, tls;
    string_array configs, vArray, headers;
    strTemp = regReplace(quan, "(.*?) = (.*)", "$1,$2");
    configs = split(strTemp, ",");

    if(configs[1] == "vmess")
    {
        if(configs.size() < 6)
            return;
        ps = trim(configs[0]);
        add = trim(configs[2]);
        port = trim(configs[3]);
        if(port == "0")
            return;
        cipher = trim(configs[4]);
        id = trim(replaceAllDistinct(configs[5], "\"", ""));

        //read link
        for(uint32_t i = 6; i < configs.size(); i++)
        {
            vArray = split(configs[i], "=");
            if(vArray.size() < 2)
                continue;
            itemName = trim(vArray[0]);
            itemVal = trim(vArray[1]);
            switch(hash_(itemName))
            {
            case "group"_hash:
                group = itemVal;
                break;
            case "over-tls"_hash:
                tls = itemVal == "true" ? "tls" : "";
                break;
            case "tls-host"_hash:
                host = itemVal;
                break;
            case "obfs-path"_hash:
                path = replaceAllDistinct(itemVal, "\"", "");
                break;
            case "obfs-header"_hash:
                headers = split(replaceAllDistinct(replaceAllDistinct(itemVal, "\"", ""), "[Rr][Nn]", "|"), "|");
                for(std::string &x : headers)
                {
                    if(regFind(x, "(?i)Host: "))
                        host = x.substr(6);
                    else if(regFind(x, "(?i)Edge: "))
                        edge = x.substr(6);
                }
                break;
            case "obfs"_hash:
                if(itemVal == "ws")
                    net = "ws";
                break;
            default:
                continue;
            }
        }
        if(path.empty())
            path = "/";

        vmessConstruct(node, group, ps, add, port, type, id, aid, net, cipher, path, host, edge, tls, "");
    }
}

void explodeNetch(std::string netch, Proxy &node)
{
    Document json;
    std::string type, group, remark, address, port, username, password, method, plugin, pluginopts;
    std::string protocol, protoparam, obfs, obfsparam, id, aid, transprot, faketype, host, edge, path, tls, sni;
    tribool udp, tfo, scv;
    netch = urlSafeBase64Decode(netch.substr(8));

    json.Parse(netch.data());
    if(json.HasParseError() || !json.IsObject())
        return;
    type = GetMember(json, "Type");
    group = GetMember(json, "Group");
    remark = GetMember(json, "Remark");
    address = GetMember(json, "Hostname");
    udp = GetMember(json, "EnableUDP");
    tfo = GetMember(json, "EnableTFO");
    scv = GetMember(json, "AllowInsecure");
    port = GetMember(json, "Port");
    if(port == "0")
        return;
    method = GetMember(json, "EncryptMethod");
    password = GetMember(json, "Password");
    if(remark.empty())
        remark = address + ":" + port;
    switch(hash_(type))
    {
    case "SS"_hash:
        plugin = GetMember(json, "Plugin");
        pluginopts = GetMember(json, "PluginOption");
        if(group.empty())
            group = SS_DEFAULT_GROUP;
        ssConstruct(node, group, remark, address, port, password, method, plugin, pluginopts, udp, tfo, scv);
        break;
    case "SSR"_hash:
        protocol = GetMember(json, "Protocol");
        obfs = GetMember(json, "OBFS");
        if(find(ss_ciphers.begin(), ss_ciphers.end(), method) != ss_ciphers.end() && (obfs.empty() || obfs == "plain") && (protocol.empty() || protocol == "origin"))
        {
            plugin = GetMember(json, "Plugin");
            pluginopts = GetMember(json, "PluginOption");
            if(group.empty())
                group = SS_DEFAULT_GROUP;
            ssConstruct(node, group, remark, address, port, password, method, plugin, pluginopts, udp, tfo, scv);
        }
        else
        {
            protoparam = GetMember(json, "ProtocolParam");
            obfsparam = GetMember(json, "OBFSParam");
            if(group.empty())
                group = SSR_DEFAULT_GROUP;
            ssrConstruct(node, group, remark, address, port, protocol, method, obfs, password, obfsparam, protoparam, udp, tfo, scv);
        }
        break;
    case "VMess"_hash:
        id = GetMember(json, "UserID");
        aid = GetMember(json, "AlterID");
        transprot = GetMember(json, "TransferProtocol");
        faketype = GetMember(json, "FakeType");
        host = GetMember(json, "Host");
        path = GetMember(json, "Path");
        edge = GetMember(json, "Edge");
        tls = GetMember(json, "TLSSecure");
        sni = GetMember(json, "ServerName");
        if(group.empty())
            group = V2RAY_DEFAULT_GROUP;
        vmessConstruct(node, group, remark, address, port, faketype, id, aid, transprot, method, path, host, edge, tls, sni, udp, tfo, scv);
        break;
    case "Socks5"_hash:
        username = GetMember(json, "Username");
        if(group.empty())
            group = SOCKS_DEFAULT_GROUP;
        socksConstruct(node, group, remark, address, port, username, password, udp, tfo, scv);
        break;
    case "HTTP"_hash:
    case "HTTPS"_hash:
        if(group.empty())
            group = HTTP_DEFAULT_GROUP;
        httpConstruct(node, group, remark, address, port, username, password, type == "HTTPS", tfo, scv);
        break;
    case "Trojan"_hash:
        host = GetMember(json, "Host");
        path = GetMember(json, "Path");
        transprot = GetMember(json, "TransferProtocol");
        tls = GetMember(json, "TLSSecure");
        if(group.empty())
            group = TROJAN_DEFAULT_GROUP;
        trojanConstruct(node, group, remark, address, port, password, transprot, host, path, tls == "true", udp, tfo, scv);
        break;
    case "Snell"_hash:
        obfs = GetMember(json, "OBFS");
        host = GetMember(json, "Host");
        aid = GetMember(json, "SnellVersion");
        if(group.empty())
            group = SNELL_DEFAULT_GROUP;
        snellConstruct(node, group, remark, address, port, password, obfs, host, to_int(aid, 0), udp, tfo, scv);
        break;
    default:
        return;
    }
}

void explodeClash(Node yamlnode, std::vector<Proxy> &nodes)
{
    Node singleproxy;
    uint32_t index = nodes.size();
    const std::string section = yamlnode["proxies"].IsDefined() ? "proxies" : "Proxy";
    auto parseAlpnList = [](const Node &alpnNode, StringArray &out) {
        if(alpnNode.IsSequence())
        {
            out.clear();
            for(const auto &a : alpnNode)
                out.emplace_back(safe_as<std::string>(a));
        }
        else if(alpnNode.IsDefined() && !alpnNode.IsNull())
        {
            std::string alpn_str = safe_as<std::string>(alpnNode);
            if(!alpn_str.empty())
                out = split(alpn_str, ",");
        }
    };
    auto parseDurationSec = [](const Node &n) -> uint32_t {
        if(!n.IsDefined() || n.IsNull())
            return 0;
        std::string s = trim(safe_as<std::string>(n));
        if(!s.empty() && (s.back() == 's' || s.back() == 'S'))
            s.pop_back();
        int val = to_int(s, 0);
        return val > 0 ? static_cast<uint32_t>(val) : 0;
    };
    for(uint32_t i = 0; i < yamlnode[section].size(); i++)
    {
        std::string proxytype, ps, server, port, cipher, group, password, underlying_proxy; //common
        std::string type = "none", id, aid = "0", net = "tcp", path, host, edge, tls, sni; //vmess
        std::string plugin, pluginopts, pluginopts_mode, pluginopts_host, pluginopts_mux; //ss
        std::string protocol, protoparam, obfs, obfsparam; //ssr
        std::string user; //socks
        std::string ip, ipv6, private_key, public_key, mtu; //wireguard
        std::string ports, obfs_protocol, up, up_speed, down, down_speed, auth, auth_str, fingerprint, ca, ca_str, recv_window_conn, recv_window, disable_mtu_discovery, hop_interval, alpn; //hysteria
        std::string obfs_password, cwnd; //hysteria2
        std::string flow, pbk, sid, spx, packet_encoding, padding_len, fake_net, e_val, h_val, xhttp_mode; // custom protocols
        string_array dns_server;
        tribool udp, tfo, scv;
        Proxy node;
        singleproxy = yamlnode[section][i];
        singleproxy["type"] >>= proxytype;
        singleproxy["name"] >>= ps;
        singleproxy["server"] >>= server;
        singleproxy["port"] >>= port;
        singleproxy["underlying-proxy"] >>= underlying_proxy;
        if((port.empty() || port == "0") && !(proxytype == "mieru" && singleproxy["port-range"].IsDefined()))
            continue;
        udp = safe_as<std::string>(singleproxy["udp"]);
        tfo = safe_as<std::string>(singleproxy["fast-open"]);
        scv = safe_as<std::string>(singleproxy["skip-cert-verify"]);
        switch(hash_(proxytype))
        {
        case "vmess"_hash:
            group = V2RAY_DEFAULT_GROUP;

            singleproxy["uuid"] >>= id;
            singleproxy["alterId"] >>= aid;
            singleproxy["cipher"] >>= cipher;
            net = singleproxy["network"].IsDefined() ? safe_as<std::string>(singleproxy["network"]) : "tcp";
            singleproxy["servername"] >>= sni;
            switch(hash_(net))
            {
            case "http"_hash:
                singleproxy["http-opts"]["path"][0] >>= path;
                singleproxy["http-opts"]["headers"]["Host"][0] >>= host;
                edge.clear();
                break;
            case "ws"_hash:
                if(singleproxy["ws-opts"].IsDefined())
                {
                    path = singleproxy["ws-opts"]["path"].IsDefined() ? safe_as<std::string>(singleproxy["ws-opts"]["path"]) : "/";
                    singleproxy["ws-opts"]["headers"]["Host"] >>= host;
                    singleproxy["ws-opts"]["headers"]["Edge"] >>= edge;
                }
                else
                {
                    path = singleproxy["ws-path"].IsDefined() ? safe_as<std::string>(singleproxy["ws-path"]) : "/";
                    singleproxy["ws-headers"]["Host"] >>= host;
                    singleproxy["ws-headers"]["Edge"] >>= edge;
                }
                break;
            case "h2"_hash:
                singleproxy["h2-opts"]["path"] >>= path;
                singleproxy["h2-opts"]["host"][0] >>= host;
                edge.clear();
                break;
            case "grpc"_hash:
                singleproxy["servername"] >>= host;
                singleproxy["grpc-opts"]["grpc-service-name"] >>= path;
                edge.clear();
                break;
            }
            tls = safe_as<std::string>(singleproxy["tls"]) == "true" ? "tls" : "";

            vmessConstruct(node, group, ps, server, port, "", id, aid, net, cipher, path, host, edge, tls, sni, udp, tfo, scv, tribool(), underlying_proxy);
            fingerprint.clear();
            singleproxy["client-fingerprint"] >>= fingerprint;
            if(!fingerprint.empty())
                node.Fingerprint = fingerprint;
            if(singleproxy["alpn"].IsDefined())
            {
                node.Alpn.clear();
                for(const auto &a : singleproxy["alpn"])
                    node.Alpn.emplace_back(safe_as<std::string>(a));
            }
            break;
        case "ss"_hash:
            group = SS_DEFAULT_GROUP;

            singleproxy["cipher"] >>= cipher;
            singleproxy["password"] >>= password;
            if(singleproxy["plugin"].IsDefined())
            {
                switch(hash_(safe_as<std::string>(singleproxy["plugin"])))
                {
                case "obfs"_hash:
                    plugin = "obfs-local";
                    if(singleproxy["plugin-opts"].IsDefined())
                    {
                        singleproxy["plugin-opts"]["mode"] >>= pluginopts_mode;
                        singleproxy["plugin-opts"]["host"] >>= pluginopts_host;
                    }
                    break;
                case "v2ray-plugin"_hash:
                    plugin = "v2ray-plugin";
                    if(singleproxy["plugin-opts"].IsDefined())
                    {
                        singleproxy["plugin-opts"]["mode"] >>= pluginopts_mode;
                        singleproxy["plugin-opts"]["host"] >>= pluginopts_host;
                        tls = safe_as<bool>(singleproxy["plugin-opts"]["tls"]) ? "tls;" : "";
                        singleproxy["plugin-opts"]["path"] >>= path;
                        pluginopts_mux = safe_as<bool>(singleproxy["plugin-opts"]["mux"]) ? "mux=4;" : "";
                    }
                    break;
                default:
                    break;
                }
            }
            else if(singleproxy["obfs"].IsDefined())
            {
                plugin = "obfs-local";
                singleproxy["obfs"] >>= pluginopts_mode;
                singleproxy["obfs-host"] >>= pluginopts_host;
            }
            else
                plugin.clear();

            switch(hash_(plugin))
            {
            case "simple-obfs"_hash:
            case "obfs-local"_hash:
                pluginopts = "obfs=" + pluginopts_mode;
                pluginopts += pluginopts_host.empty() ? "" : ";obfs-host=" + pluginopts_host;
                break;
            case "v2ray-plugin"_hash:
                pluginopts = "mode=" + pluginopts_mode + ";" + tls + pluginopts_mux;
                if(!pluginopts_host.empty())
                    pluginopts += "host=" + pluginopts_host + ";";
                if(!path.empty())
                    pluginopts += "path=" + path + ";";
                break;
            }

            //support for go-shadowsocks2
            if(cipher == "AEAD_CHACHA20_POLY1305")
                cipher = "chacha20-ietf-poly1305";
            else if(strFind(cipher, "AEAD"))
            {
                cipher = replaceAllDistinct(replaceAllDistinct(cipher, "AEAD_", ""), "_", "-");
                std::transform(cipher.begin(), cipher.end(), cipher.begin(), ::tolower);
            }

            ssConstruct(node, group, ps, server, port, password, cipher, plugin, pluginopts, udp, tfo, scv,  tribool(), underlying_proxy);
            if(singleproxy["udp-over-tcp"].IsDefined())
                node.UDPOverTCP = safe_as<std::string>(singleproxy["udp-over-tcp"]) == "true";
            else if(singleproxy["uot"].IsDefined())
                node.UDPOverTCP = safe_as<std::string>(singleproxy["uot"]) == "true";
            if(singleproxy["udp-over-tcp-version"].IsDefined())
                node.UDPOverTCPVersion = to_int(safe_as<std::string>(singleproxy["udp-over-tcp-version"]), 1);
            else if(node.UDPOverTCP.get())
                node.UDPOverTCPVersion = 1;
            if(node.UDPOverTCP.is_undef() && strFind(node.Password, "#BLACKSTONE"))
            {
                node.UDPOverTCP = true;
                node.UDPOverTCPVersion = 1;
            }
            break;
        case "socks5"_hash:
            group = SOCKS_DEFAULT_GROUP;

            singleproxy["username"] >>= user;
            singleproxy["password"] >>= password;

            socksConstruct(node, group, ps, server, port, user, password, tribool(),  tribool(),  tribool(), underlying_proxy);
            break;
        case "ssr"_hash:
            group = SSR_DEFAULT_GROUP;

            singleproxy["cipher"] >>= cipher;
            if(cipher == "dummy") cipher = "none";
            singleproxy["password"] >>= password;
            singleproxy["protocol"] >>= protocol;
            singleproxy["obfs"] >>= obfs;
            if(singleproxy["protocol-param"].IsDefined())
                singleproxy["protocol-param"] >>= protoparam;
            else
                singleproxy["protocolparam"] >>= protoparam;
            if(singleproxy["obfs-param"].IsDefined())
                singleproxy["obfs-param"] >>= obfsparam;
            else
                singleproxy["obfsparam"] >>= obfsparam;

            ssrConstruct(node, group, ps, server, port, protocol, cipher, obfs, password, obfsparam, protoparam, udp, tfo, scv, underlying_proxy);
            break;
        case "http"_hash:
            group = HTTP_DEFAULT_GROUP;

            singleproxy["username"] >>= user;
            singleproxy["password"] >>= password;
            singleproxy["tls"] >>= tls;

            httpConstruct(node, group, ps, server, port, user, password, tls == "true", tfo, scv, tribool(), underlying_proxy);
            break;
        case "trojan"_hash:
            group = TROJAN_DEFAULT_GROUP;
            singleproxy["password"] >>= password;
            singleproxy["sni"] >>= sni;
            if(sni.empty())
                singleproxy["servername"] >>= sni;
            singleproxy["network"] >>= net;
            host.clear();
            path.clear();
            switch(hash_(net))
            {
            case "grpc"_hash:
                singleproxy["grpc-opts"]["grpc-service-name"] >>= path;
                if(path.empty())
                    singleproxy["grpc-opts"]["service-name"] >>= path;
                break;
            case "ws"_hash:
                if(singleproxy["ws-opts"].IsDefined())
                {
                    singleproxy["ws-opts"]["path"] >>= path;
                    singleproxy["ws-opts"]["headers"]["Host"] >>= host;
                    if(host.empty())
                        singleproxy["ws-opts"]["headers"]["host"] >>= host;
                }
                else
                {
                    singleproxy["ws-path"] >>= path;
                    singleproxy["ws-headers"]["Host"] >>= host;
                }
                break;
            default:
                net = "tcp";
                path.clear();
                break;
            }

            trojanConstruct(node, group, ps, server, port, password, net, host.empty() ? sni : host, path, true, udp, tfo, scv, tribool(), underlying_proxy);
            if(!sni.empty())
            {
                node.SNI = sni;
                node.ServerName = sni;
            }
            if(!host.empty())
                node.Host = host;

            flow.clear(); pbk.clear(); sid.clear(); spx.clear(); fingerprint.clear();
            singleproxy["flow"] >>= flow;
            singleproxy["client-fingerprint"] >>= fingerprint;
            if(singleproxy["reality-opts"].IsDefined())
            {
                singleproxy["reality-opts"]["public-key"] >>= pbk;
                singleproxy["reality-opts"]["short-id"] >>= sid;
                singleproxy["reality-opts"]["spider-x"] >>= spx;
            }
            if(!flow.empty())
                node.Flow = flow;
            if(!fingerprint.empty())
                node.Fingerprint = fingerprint;
            if(!pbk.empty())
                node.RealityPublicKey = pbk;
            if(!sid.empty())
                node.RealityShortId = sid;
            if(!spx.empty())
                node.RealitySpiderX = spx;
            if(singleproxy["alpn"].IsDefined())
            {
                node.Alpn.clear();
                for(const auto &a : singleproxy["alpn"])
                    node.Alpn.emplace_back(safe_as<std::string>(a));
            }
            break;
        case "snell"_hash:
            group = SNELL_DEFAULT_GROUP;
            singleproxy["psk"] >> password;
            singleproxy["obfs-opts"]["mode"] >>= obfs;
            singleproxy["obfs-opts"]["host"] >>= host;
            singleproxy["version"] >>= aid;

            snellConstruct(node, group, ps, server, port, password, obfs, host, to_int(aid, 0), udp, tfo, scv, underlying_proxy);
            break;
        case "wireguard"_hash:
        {
            group = WG_DEFAULT_GROUP;
            std::string client_id_str;
            singleproxy["public-key"] >>= public_key;
            singleproxy["private-key"] >>= private_key;
            singleproxy["dns"] >>= dns_server;
            singleproxy["mtu"] >>= mtu;
            singleproxy["preshared-key"] >>= password;
            singleproxy["ip"] >>= ip;
            singleproxy["ipv6"] >>= ipv6;
            if(singleproxy["reserved"].IsSequence())
            {
                string_array res_parts;
                for(const auto &r : singleproxy["reserved"])
                    res_parts.emplace_back(safe_as<std::string>(r));
                client_id_str = join(res_parts, ",");
            }
            else if(singleproxy["reserved"].IsDefined())
            {
                singleproxy["reserved"] >>= client_id_str;
            }

            wireguardConstruct(node, group, ps, server, port, ip, ipv6, private_key, public_key, password, dns_server, mtu, "0", "", client_id_str, udp, underlying_proxy);
            if(singleproxy["allowed-ips"].IsSequence())
            {
                string_array allowed;
                for(const auto &ip_item : singleproxy["allowed-ips"])
                    allowed.emplace_back(safe_as<std::string>(ip_item));
                if(!allowed.empty())
                    node.AllowedIPs = join(allowed, ", ");
            }
            break;
        }
        case "hysteria"_hash:
            group = HYSTERIA_DEFAULT_GROUP;
            singleproxy["ports"] >>= ports;
            singleproxy["protocol"] >>= protocol;
            singleproxy["obfs-protocol"] >>= obfs_protocol;
            singleproxy["up"] >>= up;
            singleproxy["up-speed"] >>= up_speed;
            singleproxy["down"] >>= down;
            singleproxy["down-speed"] >>= down_speed;
            singleproxy["auth"] >>= auth;
            singleproxy["auth-str"] >>= auth_str;
            if (auth_str.empty())
                singleproxy["auth_str"] >>= auth_str;
            singleproxy["obfs"] >>= obfs;
            singleproxy["sni"] >>= sni;
            singleproxy["fingerprint"] >>= fingerprint;
            singleproxy["ca"] >>= ca;
            singleproxy["ca-str"] >>= ca_str;
            singleproxy["recv-window-conn"] >>= recv_window_conn;
            singleproxy["recv-window"] >>= recv_window;
            singleproxy["disable-mtu-discovery"] >>= disable_mtu_discovery;
            if (disable_mtu_discovery.empty())
                singleproxy["disable_mtu_discovery"] >>= disable_mtu_discovery;
            singleproxy["hop-interval"] >>= hop_interval;

            hysteriaConstruct(node, group, ps, server, port, ports, protocol, obfs_protocol, up, up_speed, down, down_speed, auth, auth_str, obfs, sni, fingerprint, ca, ca_str, recv_window_conn, recv_window, disable_mtu_discovery, hop_interval, "", tfo, scv, underlying_proxy);
            parseAlpnList(singleproxy["alpn"], node.Alpn);
            break;
        case "hysteria2"_hash:
            group = HYSTERIA2_DEFAULT_GROUP;
            singleproxy["ports"] >>= ports;
            singleproxy["up"] >>= up;
            singleproxy["down"] >>= down;
            singleproxy["password"] >>= password;
            if (password.empty())
                singleproxy["auth"] >>= password; 
            singleproxy["obfs"] >>= obfs;
            singleproxy["obfs-password"] >>= obfs_password;
            singleproxy["sni"] >>= sni;
            singleproxy["fingerprint"] >>= fingerprint;
            singleproxy["ca"] >>= ca;
            singleproxy["ca-str"] >>= ca_str;
            singleproxy["cwnd"] >>= cwnd;
            singleproxy["hop-interval"] >>= hop_interval;

            hysteria2Construct(node, group, ps, server, port, ports, up, down, password, obfs, obfs_password, sni, fingerprint, "", ca, ca_str, cwnd, hop_interval, tfo, scv, underlying_proxy);
            parseAlpnList(singleproxy["alpn"], node.Alpn);
            break;
        case "anytls"_hash:
            group = ANYTLS_DEFAULT_GROUP;
            singleproxy["password"] >>= password;
            singleproxy["sni"] >>= sni;
            if(sni.empty())
                singleproxy["servername"] >>= sni;
            singleproxy["client-fingerprint"] >>= fingerprint;
            if(fingerprint.empty())
                singleproxy["fingerprint"] >>= fingerprint;

            anyTLSConstruct(node, group, ps, server, port, password, sni, udp, tfo, scv, underlying_proxy,
                            parseDurationSec(singleproxy["idle-session-check-interval"]),
                            parseDurationSec(singleproxy["idle-session-timeout"]),
                            to_int(safe_as<std::string>(singleproxy["min-idle-session"]), 0));
            node.Fingerprint = fingerprint;
            parseAlpnList(singleproxy["alpn"], node.Alpn);
            break;
        case "tuic"_hash:
            group = TUIC_DEFAULT_GROUP;
            id.clear(); password.clear(); sni.clear();
            singleproxy["uuid"] >>= id;
            singleproxy["password"] >>= password;
            if(password.empty())
                singleproxy["token"] >>= password;
            singleproxy["sni"] >>= sni;
            if(sni.empty())
                singleproxy["server-name"] >>= sni;
            if(sni.empty())
                singleproxy["servername"] >>= sni;
            if(singleproxy["alpn"].IsSequence())
            {
                StringArray alpn_list;
                for(size_t i = 0; i < singleproxy["alpn"].size(); ++i)
                    alpn_list.push_back(singleproxy["alpn"][i].as<std::string>());
                node.Alpn = alpn_list;
            }
            else if(singleproxy["alpn"].IsDefined())
            {
                std::string alpn_str;
                singleproxy["alpn"] >>= alpn_str;
                node.Alpn = split(alpn_str, ",");
            }
            if(node.Alpn.empty())
                node.Alpn = StringArray{"h3"};

            singleproxy["congestion-controller"] >>= node.CongestionControl;
            if(node.CongestionControl.empty())
                singleproxy["congestion_control"] >>= node.CongestionControl;
            if(node.CongestionControl.empty())
                node.CongestionControl = "bbr";

            singleproxy["udp-relay-mode"] >>= node.UdpRelayMode;
            if(node.UdpRelayMode.empty())
                singleproxy["udp_relay_mode"] >>= node.UdpRelayMode;
            if(node.UdpRelayMode.empty())
                node.UdpRelayMode = "native";

            if(singleproxy["reduce-rtt"].IsDefined())
                node.ReduceRtt = singleproxy["reduce-rtt"].as<bool>();
            else if(singleproxy["zero-rtt-handshake"].IsDefined())
                node.ReduceRtt = singleproxy["zero-rtt-handshake"].as<bool>();

            if(singleproxy["disable-sni"].IsDefined())
                node.DisableSni = singleproxy["disable-sni"].as<bool>();

            if(singleproxy["request-timeout"].IsDefined())
                node.RequestTimeout = singleproxy["request-timeout"].as<uint16_t>();

            node.Type = ProxyType::TUIC;
            node.Remark = ps;
            node.Hostname = server;
            node.Port = to_int(port, 443);
            node.UserId = id;
            node.Password = password;
            node.SNI = sni;
            node.ServerName = sni;
            node.TLSSecure = true;
            node.UDP = udp.is_undef() ? tribool(true) : udp;
            node.TCPFastOpen = tfo;
            node.AllowInsecure = scv;
            node.Group = group;
            break;
        case "vless"_hash:
            group = VLESS_DEFAULT_GROUP;
            flow.clear(); pbk.clear(); sid.clear(); spx.clear(); fingerprint.clear(); e_val.clear(); h_val.clear(); path.clear(); host.clear(); sni.clear(); packet_encoding.clear(); cipher.clear();
            singleproxy["uuid"] >>= id;
            singleproxy["flow"] >>= flow;
            singleproxy["encryption"] >>= cipher;
            singleproxy["client-fingerprint"] >>= fingerprint;
            if(singleproxy["reality-opts"].IsDefined())
            {
                singleproxy["reality-opts"]["public-key"] >>= pbk;
                singleproxy["reality-opts"]["short-id"] >>= sid;
                singleproxy["reality-opts"]["spider-x"] >>= spx;
            }
            singleproxy["packet-encoding"] >>= packet_encoding;
            net = singleproxy["network"].IsDefined() ? safe_as<std::string>(singleproxy["network"]) : "tcp";
            sni = singleproxy["servername"].IsDefined() ? safe_as<std::string>(singleproxy["servername"]) : safe_as<std::string>(singleproxy["sni"]);
            singleproxy["tls"] >>= tls;
            if(singleproxy["e"].IsDefined())
                singleproxy["e"] >>= e_val;
            if(singleproxy["h"].IsDefined())
                singleproxy["h"] >>= h_val;

            switch(hash_(net))
            {
            case "ws"_hash:
                if(singleproxy["ws-opts"].IsDefined())
                {
                    path = singleproxy["ws-opts"]["path"].IsDefined() ? safe_as<std::string>(singleproxy["ws-opts"]["path"]) : "/";
                    singleproxy["ws-opts"]["headers"]["Host"] >>= host;
                    if(host.empty())
                        singleproxy["ws-opts"]["headers"]["host"] >>= host;
                }
                else
                {
                    path = singleproxy["ws-path"].IsDefined() ? safe_as<std::string>(singleproxy["ws-path"]) : "/";
                    singleproxy["ws-headers"]["Host"] >>= host;
                }
                break;
            case "grpc"_hash:
                singleproxy["grpc-opts"]["grpc-service-name"] >>= path;
                if(path.empty())
                    singleproxy["grpc-opts"]["service-name"] >>= path;
                singleproxy["servername"] >>= host;
                break;
            case "splithttp"_hash:
            case "xhttp"_hash:
                if(singleproxy["xhttp-opts"].IsDefined())
                {
                    path = singleproxy["xhttp-opts"]["path"].IsDefined() ? safe_as<std::string>(singleproxy["xhttp-opts"]["path"]) : "/";
                    singleproxy["xhttp-opts"]["headers"]["Host"] >>= host;
                    if(host.empty())
                        singleproxy["xhttp-opts"]["headers"]["host"] >>= host;
                    singleproxy["xhttp-opts"]["mode"] >>= xhttp_mode;
                }
                else if(singleproxy["splithttp-opts"].IsDefined())
                {
                    path = singleproxy["splithttp-opts"]["path"].IsDefined() ? safe_as<std::string>(singleproxy["splithttp-opts"]["path"]) : "/";
                    singleproxy["splithttp-opts"]["headers"]["Host"] >>= host;
                    if(host.empty())
                        singleproxy["splithttp-opts"]["headers"]["host"] >>= host;
                    singleproxy["splithttp-opts"]["mode"] >>= xhttp_mode;
                }
                break;
            case "httpupgrade"_hash:
                if(singleproxy["httpupgrade-opts"].IsDefined())
                {
                    path = singleproxy["httpupgrade-opts"]["path"].IsDefined() ? safe_as<std::string>(singleproxy["httpupgrade-opts"]["path"]) : "/";
                    singleproxy["httpupgrade-opts"]["headers"]["Host"] >>= host;
                    if(host.empty())
                        singleproxy["httpupgrade-opts"]["headers"]["host"] >>= host;
                }
                break;
            default:
                break;
            }

            node.Type = ProxyType::VLESS;
            node.Remark = ps;
            node.Hostname = stripHostBrackets(server);
            node.Port = to_int(port, 443);
            node.UserId = id;
            node.Flow = flow;
            node.EncryptMethod = cipher;
            node.TLSSecure = (tls == "true" || !pbk.empty());
            node.ServerName = sni.empty() ? host : sni;
            node.SNI = node.ServerName;
            node.RealityPublicKey = pbk;
            node.RealityShortId = sid;
            node.RealitySpiderX = spx;
            node.PacketEncoding = packet_encoding;
            node.Fingerprint = fingerprint;
            node.XhttpMode = xhttp_mode;
            if(singleproxy["alpn"].IsDefined())
            {
                node.Alpn.clear();
                for(const auto &a : singleproxy["alpn"])
                    node.Alpn.emplace_back(safe_as<std::string>(a));
            }
            node.TransferProtocol = net;
            node.Path = path;
            node.Host = host;
            node.UDP = udp;
            node.TCPFastOpen = tfo;
            node.AllowInsecure = scv;
            node.Group = group;
            if(!e_val.empty())
                node.E = (e_val == "1" || e_val == "true");
            node.H = h_val;
            break;
        case "os"_hash:
        case "onesocks"_hash:
            group = ONESOCKS_DEFAULT_GROUP;
            padding_len.clear(); e_val.clear(); h_val.clear(); cipher.clear(); password.clear();
            singleproxy["cipher"] >>= cipher;
            singleproxy["password"] >>= password;
            singleproxy["padding-len"] >>= padding_len;
            if(padding_len.empty())
                singleproxy["padding_len"] >>= padding_len;
            if(singleproxy["e"].IsDefined())
                singleproxy["e"] >>= e_val;
            if(singleproxy["h"].IsDefined())
                singleproxy["h"] >>= h_val;

            node.Type = ProxyType::OneSocks;
            node.Remark = ps;
            node.Hostname = server;
            node.Port = to_int(port, 8388);
            node.EncryptMethod = cipher.empty() ? "aes-128-ctr" : cipher;
            node.Password = password;
            node.PaddingLen = padding_len;
            node.UDP = udp;
            node.TCPFastOpen = tfo;
            node.AllowInsecure = scv;
            node.Group = group;
            if(singleproxy["udp-over-tcp"].IsDefined())
                node.UDPOverTCP = singleproxy["udp-over-tcp"].as<bool>();
            else if(singleproxy["uot"].IsDefined())
                node.UDPOverTCP = singleproxy["uot"].as<bool>();
            if(singleproxy["udp-over-tcp-version"].IsDefined())
                node.UDPOverTCPVersion = singleproxy["udp-over-tcp-version"].as<uint32_t>();
            else if(singleproxy["uot-version"].IsDefined())
                node.UDPOverTCPVersion = singleproxy["uot-version"].as<uint32_t>();
            if(!e_val.empty())
                node.E = (e_val == "1" || e_val == "true");
            node.H = h_val;
            break;
        case "xhttp"_hash:
        case "heysocks"_hash:
            group = HEYSOCKS_DEFAULT_GROUP;
            padding_len.clear(); fake_net.clear(); path.clear(); e_val.clear(); h_val.clear(); cipher.clear(); password.clear();
            singleproxy["cipher"] >>= cipher;
            singleproxy["password"] >>= password;
            singleproxy["padding-len"] >>= padding_len;
            if(padding_len.empty())
                singleproxy["padding_len"] >>= padding_len;
            if(singleproxy["fake-net"].IsMap())
            {
                singleproxy["fake-net"]["tcp"] >>= node.FakeNetTCP;
                singleproxy["fake-net"]["udp"] >>= node.FakeNetUDP;
            }
            else
            {
                singleproxy["fake-net"] >>= fake_net;
                if(fake_net.empty())
                    singleproxy["fake_net"] >>= fake_net;
            }
            singleproxy["path"] >>= path;
            if(singleproxy["e"].IsDefined())
                singleproxy["e"] >>= e_val;
            if(singleproxy["h"].IsDefined())
                singleproxy["h"] >>= h_val;

            node.Type = ProxyType::HeySocks;
            node.Remark = ps;
            node.Hostname = server;
            node.Port = to_int(port, 8388);
            node.EncryptMethod = cipher.empty() ? "aes-128-ctr" : cipher;
            node.Password = password;
            node.PaddingLen = padding_len;
            node.FakeNet = fake_net;
            node.Path = path;
            node.UDP = udp;
            node.TCPFastOpen = tfo;
            node.AllowInsecure = scv;
            node.Group = group;
            if(singleproxy["udp-over-tcp"].IsDefined())
                node.UDPOverTCP = singleproxy["udp-over-tcp"].as<bool>();
            else if(singleproxy["uot"].IsDefined())
                node.UDPOverTCP = singleproxy["uot"].as<bool>();
            if(singleproxy["udp-over-tcp-version"].IsDefined())
                node.UDPOverTCPVersion = singleproxy["udp-over-tcp-version"].as<uint32_t>();
            else if(singleproxy["uot-version"].IsDefined())
                node.UDPOverTCPVersion = singleproxy["uot-version"].as<uint32_t>();
            if(!e_val.empty())
                node.E = (e_val == "1" || e_val == "true");
            node.H = h_val;
            break;
        case "mieru"_hash:
        {
            std::string transport, multiplexing, handshake_mode, traffic_pattern;
            group = MIERU_DEFAULT_GROUP;
            singleproxy["port-range"] >>= ports;
            singleproxy["username"] >>= user;
            singleproxy["password"] >>= password;
            singleproxy["transport"] >>= transport;
            if(transport.empty())
                singleproxy["protocol"] >>= transport;
            singleproxy["multiplexing"] >>= multiplexing;
            singleproxy["handshake-mode"] >>= handshake_mode;
            singleproxy["traffic-pattern"] >>= traffic_pattern;
            mieruConstruct(node, group, ps, server, port, ports, user, password, transport, multiplexing, handshake_mode, traffic_pattern, udp, underlying_proxy);
            break;
        }
        case "ssh"_hash:
        {
            std::string priv_passphrase, client_version, server_fp;
            StringArray host_key, host_key_algorithms;
            group = SSH_DEFAULT_GROUP;
            singleproxy["username"] >>= user;
            if(user.empty())
                singleproxy["user"] >>= user;
            singleproxy["password"] >>= password;
            singleproxy["private-key"] >>= private_key;
            if(private_key.empty())
                singleproxy["private_key"] >>= private_key;
            singleproxy["private-key-passphrase"] >>= priv_passphrase;
            parseAlpnList(singleproxy["host-key"], host_key);
            parseAlpnList(singleproxy["host-key-algorithms"], host_key_algorithms);
            singleproxy["client-version"] >>= client_version;
            singleproxy["server-fingerprint"] >>= server_fp;
            sshConstruct(node, group, ps, server, port, user, password, private_key, priv_passphrase, host_key, host_key_algorithms, client_version, server_fp, underlying_proxy);
            break;
        }
        case "naive"_hash:
        {
            std::string cc;
            StringArray alpn_list;
            tribool quic, uot;
            uint32_t insecure_concurrency = 0, uot_version = 0;
            group = NAIVE_DEFAULT_GROUP;
            singleproxy["username"] >>= user;
            if(user.empty())
                singleproxy["user"] >>= user;
            singleproxy["password"] >>= password;
            singleproxy["sni"] >>= sni;
            if(sni.empty())
                singleproxy["servername"] >>= sni;
            singleproxy["client-fingerprint"] >>= fingerprint;
            if(fingerprint.empty())
                singleproxy["fingerprint"] >>= fingerprint;
            parseAlpnList(singleproxy["alpn"], alpn_list);
            if(singleproxy["quic"].IsDefined())
                quic = (safe_as<std::string>(singleproxy["quic"]) == "true");
            singleproxy["quic-congestion-control"] >>= cc;
            insecure_concurrency = to_int(safe_as<std::string>(singleproxy["insecure-concurrency"]), 0);
            if(singleproxy["udp-over-tcp"].IsMap())
            {
                uot = (safe_as<std::string>(singleproxy["udp-over-tcp"]["enabled"]) == "true");
                uot_version = to_int(safe_as<std::string>(singleproxy["udp-over-tcp"]["version"]), 0);
            }
            else if(singleproxy["udp-over-tcp"].IsDefined())
            {
                uot = (safe_as<std::string>(singleproxy["udp-over-tcp"]) == "true");
            }
            else if(singleproxy["uot"].IsDefined())
            {
                uot = (safe_as<std::string>(singleproxy["uot"]) == "true");
            }
            if(!uot_version && singleproxy["udp-over-tcp-version"].IsDefined())
                uot_version = to_int(safe_as<std::string>(singleproxy["udp-over-tcp-version"]), 0);
            naiveConstruct(node, group, ps, server, port, user, password, sni, fingerprint, alpn_list, quic, cc, insecure_concurrency, uot, uot_version, udp, tfo, scv, underlying_proxy);
            if(singleproxy["extra-headers"].IsMap())
            {
                for(const auto &kv : singleproxy["extra-headers"])
                    node.ExtraHeaders[safe_as<std::string>(kv.first)] = safe_as<std::string>(kv.second);
            }
            break;
        }
        default:
            continue;
        }

        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeStdVMess(std::string vmess, Proxy &node)
{
    std::string add, port, type, id, aid, net, path, host, tls, remarks;
    std::string addition;
    vmess = vmess.substr(8);
    string_size pos;

    pos = vmess.rfind('#');
    if(pos != std::string::npos)
    {
        remarks = urlDecode(vmess.substr(pos + 1));
        vmess.erase(pos);
    }
    const std::string stdvmess_matcher = R"(^([a-z]+)(?:\+([a-z]+))?:([\da-f]{4}(?:[\da-f]{4}-){4}[\da-f]{12})-(\d+)@(.+):(\d+)(?:\/?\?(.*))?$)";
    if(regGetMatch(vmess, stdvmess_matcher, 8, 0, &net, &tls, &id, &aid, &add, &port, &addition))
        return;

    switch(hash_(net))
    {
    case "tcp"_hash:
    case "kcp"_hash:
        type = getUrlArg(addition, "type");
        break;
    case "http"_hash:
    case "ws"_hash:
        host = getUrlArg(addition, "host");
        path = getUrlArg(addition, "path");
        break;
    case "quic"_hash:
        type = getUrlArg(addition, "security");
        host = getUrlArg(addition, "type");
        path = getUrlArg(addition, "key");
        break;
    default:
        return;
    }

    if(remarks.empty())
        remarks = add + ":" + port;

    vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, add, port, type, id, aid, net, "auto", path, host, "", tls, "");
}

void explodeShadowrocket(std::string rocket, Proxy &node)
{
    std::string add, port, type, id, aid, net = "tcp", path, host, tls, cipher, remarks;
    std::string obfs; //for other style of link
    std::string addition;
    rocket = rocket.substr(8);

    string_size pos = rocket.find('?');
    addition = rocket.substr(pos + 1);
    rocket.erase(pos);

    if(regGetMatch(urlSafeBase64Decode(rocket), "(.*?):(.*)@(.*):(.*)", 5, 0, &cipher, &id, &add, &port))
        return;
    if(port == "0")
        return;
    remarks = urlDecode(getUrlArg(addition, "remarks"));
    obfs = getUrlArg(addition, "obfs");
    if(!obfs.empty())
    {
        if(obfs == "websocket")
        {
            net = "ws";
            host = getUrlArg(addition, "obfsParam");
            path = getUrlArg(addition, "path");
        }
    }
    else
    {
        net = getUrlArg(addition, "network");
        host = getUrlArg(addition, "wsHost");
        path = getUrlArg(addition, "wspath");
    }
    tls = getUrlArg(addition, "tls") == "1" ? "tls" : "";
    aid = getUrlArg(addition, "aid");

    if(aid.empty())
        aid = "0";

    if(remarks.empty())
        remarks = add + ":" + port;

    vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, add, port, type, id, aid, net, cipher, path, host, "", tls, "");
}

void explodeKitsunebi(std::string kit, Proxy &node)
{
    std::string add, port, type, id, aid = "0", net = "tcp", path, host, tls, cipher = "auto", remarks;
    std::string addition;
    string_size pos;
    kit = kit.substr(9);

    pos = kit.find('#');
    if(pos != std::string::npos)
    {
        remarks = kit.substr(pos + 1);
        kit = kit.substr(0, pos);
    }

    pos = kit.find('?');
    addition = kit.substr(pos + 1);
    kit = kit.substr(0, pos);

    if(regGetMatch(kit, "(.*?)@(.*):(.*)", 4, 0, &id, &add, &port))
        return;
    pos = port.find('/');
    if(pos != std::string::npos)
    {
        path = port.substr(pos);
        port.erase(pos);
    }
    if(port == "0")
        return;
    net = getUrlArg(addition, "network");
    tls = getUrlArg(addition, "tls") == "true" ? "tls" : "";
    host = getUrlArg(addition, "ws.host");

    if(remarks.empty())
        remarks = add + ":" + port;

    vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, add, port, type, id, aid, net, cipher, path, host, "", tls, "");
}


void explodeStdHysteria2(std::string hysteria2, Proxy &node) {
    std::string add, port, password, host, insecure, up, down, alpn, obfs, obfs_password, remarks, sni, fingerprint, ports;
    std::string addition;
    tribool scv;
    hysteria2 = hysteria2.substr(12);
    string_size pos;

    pos = hysteria2.rfind("#");
    if (pos != hysteria2.npos) {
        remarks = urlDecode(hysteria2.substr(pos + 1));
        hysteria2.erase(pos);
    }

    pos = hysteria2.rfind("?");
    if (pos != hysteria2.npos) {
        addition = hysteria2.substr(pos + 1);
        hysteria2.erase(pos);
    }

    if (strFind(hysteria2, "@")) {
        if (!parseUserInfoHostPort(hysteria2, password, add, port))
            return;
        password = urlDecode(password);
    } else {
        password = urlDecode(getUrlArg(addition, "password"));
        if (password.empty())
            return;
        if (!splitHostPort(hysteria2, add, port))
            return;
    }

    ports = urlDecode(getUrlArg(addition, "mport"));
    if (ports.empty())
        ports = urlDecode(getUrlArg(addition, "ports"));
    if (ports.empty())
        ports = port;

    scv = getUrlArg(addition, "insecure");
    if (scv.is_undef())
        scv = getUrlArg(addition, "allowInsecure");
    up = urlDecode(getUrlArg(addition, "up"));
    if (up.empty())
        up = urlDecode(getUrlArg(addition, "upmbps"));
    down = urlDecode(getUrlArg(addition, "down"));
    if (down.empty())
        down = urlDecode(getUrlArg(addition, "downmbps"));
    alpn = urlDecode(getUrlArg(addition, "alpn"));
    obfs = urlDecode(getUrlArg(addition, "obfs"));
    obfs_password = urlDecode(getUrlArg(addition, "obfs-password"));
    sni = urlDecode(getUrlArg(addition, "sni"));
    if (sni.empty())
        sni = urlDecode(getUrlArg(addition, "peer"));
    fingerprint = urlDecode(getUrlArg(addition, "pinSHA256"));
    if (fingerprint.empty())
        fingerprint = urlDecode(getUrlArg(addition, "fp"));
    if (remarks.empty())
        remarks = add + ":" + port;

    hysteria2Construct(node, HYSTERIA2_DEFAULT_GROUP, remarks, add, port, ports, up, down, password, obfs, obfs_password, sni, fingerprint, alpn, "", "", "", "", tribool(), scv, "");
    return;
}

void explodeHysteria(std::string hysteria, Proxy &node) {
    if (startsWith(hysteria, "hy://"))
        hysteria.erase(0, 5);
    else if (startsWith(hysteria, "hysteria://"))
        hysteria.erase(0, 11);

    std::string add, port, auth, up, down, alpn, obfs, obfs_param, remarks, sni, protocol, ports;
    std::string addition;
    tribool scv;
    string_size pos = hysteria.rfind('#');
    if (pos != std::string::npos) {
        remarks = urlDecode(hysteria.substr(pos + 1));
        hysteria.erase(pos);
    }
    pos = hysteria.rfind('?');
    if (pos != std::string::npos) {
        addition = hysteria.substr(pos + 1);
        hysteria.erase(pos);
    }

    if (strFind(hysteria, "@")) {
        if (regGetMatch(hysteria, R"(^(.*?)@(.*)[:](\d+)$)", 4, 0, &auth, &add, &port))
            return;
    } else {
        auth = getUrlArg(addition, "auth");
        if (auth.empty())
            auth = getUrlArg(addition, "auth_str");
        if (regGetMatch(hysteria, R"(^(.*)[:](\d+)$)", 3, 0, &add, &port))
            return;
    }
    if (port == "0" || port.empty())
        return;

    ports = getUrlArg(addition, "mport");
    if (ports.empty())
        ports = getUrlArg(addition, "ports");
    if (ports.empty())
        ports = port;

    protocol = getUrlArg(addition, "protocol");
    if (protocol.empty())
        protocol = "udp";
    up = getUrlArg(addition, "up");
    if (up.empty())
        up = getUrlArg(addition, "upmbps");
    down = getUrlArg(addition, "down");
    if (down.empty())
        down = getUrlArg(addition, "downmbps");
    alpn = getUrlArg(addition, "alpn");
    obfs = getUrlArg(addition, "obfs");
    obfs_param = getUrlArg(addition, "obfsParam");
    if (obfs_param.empty())
        obfs_param = getUrlArg(addition, "obfs-param");
    sni = getUrlArg(addition, "peer");
    if (sni.empty())
        sni = getUrlArg(addition, "sni");
    scv = getUrlArg(addition, "insecure");
    if (remarks.empty())
        remarks = add + ":" + port;

    hysteriaConstruct(node, HYSTERIA_DEFAULT_GROUP, remarks, add, port, ports, protocol, "", up, "", down, "", auth, auth, obfs_param.empty() ? obfs : obfs_param, sni, "", "", "", "", "", "", "", alpn, tribool(), scv, "");
}

void explodeHysteria2(std::string hysteria2, Proxy &node) {
    hysteria2 = regReplace(hysteria2, "(hysteria2|hy2)://", "hysteria2://");

    // replace /? with ?
    hysteria2 = regReplace(hysteria2, "/\\?", "?", true, false);
    if (regMatch(hysteria2, "hysteria2://(.*?)[:](.*)")) {
        explodeStdHysteria2(hysteria2, node);
        return;
    }
}

void explodeAnyTLS(std::string anytls, Proxy &node) {
    std::string add, port, password, sni, fp, alpn, remarks;
    std::string addition;
    tribool udp, scv;

    anytls = anytls.substr(9);
    string_size pos;
    pos = anytls.rfind('#');
    if (pos != std::string::npos) {
        remarks = urlDecode(anytls.substr(pos + 1));
        anytls.erase(pos);
    }

    pos = anytls.rfind('?');
    if (pos != std::string::npos) {
        addition = anytls.substr(pos + 1);
        anytls.erase(pos);
    }

    if (!parseUserInfoHostPort(anytls, password, add, port))
        return;
    if (port == "0" || port.empty())
        return;
    password = urlDecode(password);
    sni = urlDecode(getUrlArg(addition, "sni"));
    if (sni.empty())
        sni = urlDecode(getUrlArg(addition, "peer"));
    fp = urlDecode(getUrlArg(addition, "fp"));
    if (fp.empty())
        fp = urlDecode(getUrlArg(addition, "client-fingerprint"));
    alpn = urlDecode(getUrlArg(addition, "alpn"));
    std::string udp_str = getUrlArg(addition, "udp");
    if (!udp_str.empty())
        udp = (udp_str == "1" || udp_str == "true");
    else
        udp = true;
    scv = getUrlArg(addition, "insecure");
    if (scv.is_undef())
        scv = getUrlArg(addition, "allowInsecure");
    std::string idle_check_str = getFirstUrlArg(addition, {"idle_session_check_interval", "idle-session-check-interval"});
    std::string idle_timeout_str = getFirstUrlArg(addition, {"idle_session_timeout", "idle-session-timeout"});
    std::string min_idle_str = getFirstUrlArg(addition, {"min_idle_session", "min-idle-session"});
    auto parseSec = [](std::string v) -> uint32_t {
        if (!v.empty() && (v.back() == 's' || v.back() == 'S'))
            v.pop_back();
        int n = to_int(v, 0);
        return n > 0 ? static_cast<uint32_t>(n) : 0;
    };
    if (remarks.empty())
        remarks = add + ":" + port;
    anyTLSConstruct(node, ANYTLS_DEFAULT_GROUP, remarks, add, port, password, sni, udp, tribool(), scv, "",
                    parseSec(idle_check_str), parseSec(idle_timeout_str),
                    static_cast<uint32_t>(std::max(0, to_int(min_idle_str, 0))));
    node.ServerName = sni;
    if (!fp.empty())
        node.Fingerprint = fp;
    if (!alpn.empty())
        node.Alpn = split(alpn, ",");
}

void explodeMieru(std::string mieru, Proxy &node) {
    if (!startsWith(mieru, "mierus://"))
        return;
    mieru.erase(0, 9);
    std::string remarks, addition;
    string_size pos = mieru.rfind('#');
    if (pos != std::string::npos) {
        remarks = urlDecode(mieru.substr(pos + 1));
        mieru.erase(pos);
    }
    pos = mieru.rfind('?');
    if (pos != std::string::npos) {
        addition = mieru.substr(pos + 1);
        mieru.erase(pos);
    }
    size_t at = mieru.rfind('@');
    if (at == std::string::npos)
        return;
    std::string creds = mieru.substr(0, at);
    std::string host = mieru.substr(at + 1);
    while (!host.empty() && host.back() == '/')
        host.pop_back();
    host = stripHostBrackets(host);
    size_t colon = creds.find(':');
    if (colon == std::string::npos || host.empty())
        return;
    std::string username = urlDecode(creds.substr(0, colon));
    std::string password = urlDecode(creds.substr(colon + 1));
    std::string port_arg = urlDecode(getUrlArg(addition, "port"));
    if (port_arg.empty())
        return;
    std::string ports;
    std::string port = port_arg;
    if (port_arg.find('-') != std::string::npos || port_arg.find(',') != std::string::npos) {
        ports = port_arg;
        port = extractFirstPort(port_arg);
    }
    if (port.empty() || port == "0")
        return;
    std::string transport = getFirstUrlArg(addition, {"protocol", "transport"});
    std::string multiplexing = urlDecode(getUrlArg(addition, "multiplexing"));
    std::string handshake_mode = getFirstUrlArg(addition, {"handshake-mode", "handshake_mode"});
    std::string traffic_pattern = getFirstUrlArg(addition, {"traffic-pattern", "traffic_pattern"});
    if (remarks.empty())
        remarks = urlDecode(getUrlArg(addition, "profile"));
    if (remarks.empty())
        remarks = host + ":" + port_arg;
    tribool udp;
    std::string udp_str = getUrlArg(addition, "udp");
    if (!udp_str.empty())
        udp = (udp_str == "1" || udp_str == "true");
    mieruConstruct(node, MIERU_DEFAULT_GROUP, remarks, host, port, ports, username, password, transport, multiplexing, handshake_mode, traffic_pattern, udp, "");
}

void explodeSSH(std::string ssh, Proxy &node) {
    if (!startsWith(ssh, "ssh://"))
        return;
    ssh.erase(0, 6);
    std::string remarks, addition;
    string_size pos = ssh.rfind('#');
    if (pos != std::string::npos) {
        remarks = urlDecode(ssh.substr(pos + 1));
        ssh.erase(pos);
    }
    pos = ssh.rfind('?');
    if (pos != std::string::npos) {
        addition = ssh.substr(pos + 1);
        ssh.erase(pos);
    }
    std::string userinfo, hostport, host, port;
    size_t at = ssh.rfind('@');
    if (at != std::string::npos) {
        userinfo = ssh.substr(0, at);
        hostport = ssh.substr(at + 1);
    } else {
        hostport = ssh;
    }
    while (!hostport.empty() && hostport.back() == '/')
        hostport.pop_back();
    if (!splitHostPort(hostport, host, port)) {
        if (!hostport.empty() && ((hostport.front() == '[' && hostport.back() == ']') || hostport.find(':') == std::string::npos)) {
            host = stripHostBrackets(hostport);
            port = "22";
        } else {
            return;
        }
    }
    std::string username, password;
    size_t colon = userinfo.find(':');
    if (colon != std::string::npos) {
        username = urlDecode(userinfo.substr(0, colon));
        password = urlDecode(userinfo.substr(colon + 1));
    } else {
        username = urlDecode(userinfo);
    }
    std::string private_key = getFirstUrlArg(addition, {"private_key", "private-key", "pk"});
    std::string passphrase = getFirstUrlArg(addition, {"private_key_passphrase", "private-key-passphrase", "passphrase"});
    std::string host_key_str = getFirstUrlArg(addition, {"host_key", "host-key"});
    std::string host_key_alg_str = getFirstUrlArg(addition, {"host_key_algorithms", "host-key-algorithms"});
    std::string client_version = getFirstUrlArg(addition, {"client_version", "client-version"});
    std::string server_fp = getFirstUrlArg(addition, {"server_fingerprint", "server-fingerprint"});
    StringArray host_key, host_key_alg;
    if (!host_key_str.empty())
        host_key = split(host_key_str, ",");
    if (!host_key_alg_str.empty())
        host_key_alg = split(host_key_alg_str, ",");
    if (remarks.empty())
        remarks = host + ":" + port;
    sshConstruct(node, SSH_DEFAULT_GROUP, remarks, host, port, username, password, private_key, passphrase, host_key, host_key_alg, client_version, server_fp, "");
}

void explodeNaive(std::string naive, Proxy &node) {
    bool default_quic = startsWith(naive, "naive+quic://");
    size_t scheme_end = naive.find("://");
    if (scheme_end == std::string::npos)
        return;
    naive.erase(0, scheme_end + 3);
    std::string remarks, addition;
    string_size pos = naive.rfind('#');
    if (pos != std::string::npos) {
        remarks = urlDecode(naive.substr(pos + 1));
        naive.erase(pos);
    }
    pos = naive.rfind('?');
    if (pos != std::string::npos) {
        addition = naive.substr(pos + 1);
        naive.erase(pos);
    }
    std::string userinfo, hostport, host, port;
    size_t at = naive.rfind('@');
    if (at != std::string::npos) {
        userinfo = naive.substr(0, at);
        hostport = naive.substr(at + 1);
    } else {
        hostport = naive;
    }
    while (!hostport.empty() && hostport.back() == '/')
        hostport.pop_back();
    if (!splitHostPort(hostport, host, port)) {
        if (!hostport.empty() && ((hostport.front() == '[' && hostport.back() == ']') || hostport.find(':') == std::string::npos)) {
            host = stripHostBrackets(hostport);
            port = "443";
        } else {
            return;
        }
    }
    std::string username, password;
    size_t colon = userinfo.find(':');
    if (colon != std::string::npos) {
        username = urlDecode(userinfo.substr(0, colon));
        password = urlDecode(userinfo.substr(colon + 1));
    } else {
        username = urlDecode(userinfo);
    }
    std::string sni = getFirstUrlArg(addition, {"sni", "peer"});
    std::string fp = getFirstUrlArg(addition, {"fp", "client-fingerprint", "fingerprint"});
    std::string alpn_str = urlDecode(getUrlArg(addition, "alpn"));
    StringArray alpn;
    if (!alpn_str.empty())
        alpn = split(alpn_str, ",");
    tribool quic, uot, udp, tfo, scv;
    std::string quic_str = getUrlArg(addition, "quic");
    if (!quic_str.empty())
        quic = (quic_str == "1" || quic_str == "true");
    else if (default_quic)
        quic = true;
    std::string cc = getFirstUrlArg(addition, {"quic_congestion_control", "quic-congestion-control", "congestion_control"});
    uint32_t insecure_concurrency = static_cast<uint32_t>(std::max(0, to_int(getFirstUrlArg(addition, {"insecure_concurrency", "insecure-concurrency"}), 0)));
    std::string uot_str = getFirstUrlArg(addition, {"uot", "udp_over_tcp", "udp-over-tcp"});
    if (!uot_str.empty())
        uot = (uot_str == "1" || uot_str == "true");
    uint32_t uot_version = static_cast<uint32_t>(std::max(0, to_int(getFirstUrlArg(addition, {"uot_version", "udp_over_tcp_version", "udp-over-tcp-version"}), 0)));
    std::string udp_str = getUrlArg(addition, "udp");
    if (!udp_str.empty())
        udp = (udp_str == "1" || udp_str == "true");
    std::string tfo_str = getUrlArg(addition, "tfo");
    if (!tfo_str.empty())
        tfo = (tfo_str == "1" || tfo_str == "true");
    scv = getUrlArg(addition, "insecure");
    if (scv.is_undef())
        scv = getUrlArg(addition, "allowInsecure");
    if (remarks.empty())
        remarks = host + ":" + port;
    naiveConstruct(node, NAIVE_DEFAULT_GROUP, remarks, host, port, username, password, sni, fp, alpn, quic, cc, insecure_concurrency, uot, uot_version, udp, tfo, scv, "");
    std::string extra_headers_str = getFirstUrlArg(addition, {"extra_headers", "extra-headers"});
    if (!extra_headers_str.empty()) {
        for (const auto &entry : split(extra_headers_str, "|")) {
            size_t hdr_colon = entry.find(':');
            if (hdr_colon != std::string::npos && hdr_colon > 0)
                node.ExtraHeaders[trim(entry.substr(0, hdr_colon))] = trim(entry.substr(hdr_colon + 1));
        }
    }
}

void explodeTuic(std::string tuic, Proxy &node) {
    if (startsWith(tuic, "tuic://"))
        tuic.erase(0, 7);

    std::string credentials, server, port, uuid, password, remarks, addition;
    string_size pos = tuic.rfind('#');
    if (pos != std::string::npos) {
        remarks = urlDecode(tuic.substr(pos + 1));
        tuic.erase(pos);
    }
    pos = tuic.rfind('?');
    if (pos != std::string::npos) {
        addition = tuic.substr(pos + 1);
        tuic.erase(pos);
    }

    if (strFind(tuic, "@")) {
        if (!parseUserInfoHostPort(tuic, credentials, server, port))
            return;
    } else {
        if (!splitHostPort(tuic, server, port))
            return;
    }
    if (port == "0" || port.empty())
        return;

    string_size colon = credentials.find(':');
    if (colon != std::string::npos) {
        uuid = urlDecode(credentials.substr(0, colon));
        password = urlDecode(credentials.substr(colon + 1));
    } else {
        uuid = urlDecode(credentials);
        password = urlDecode(getUrlArg(addition, "password"));
        if (password.empty())
            password = urlDecode(getUrlArg(addition, "token"));
    }

    std::string cc = urlDecode(getUrlArg(addition, "congestion_control"));
    if (cc.empty())
        cc = urlDecode(getUrlArg(addition, "congestion-controller"));
    if (cc.empty())
        cc = "bbr";

    std::string alpn = urlDecode(getUrlArg(addition, "alpn"));
    if (alpn.empty())
        alpn = "h3";

    std::string sni = urlDecode(getUrlArg(addition, "sni"));
    if (sni.empty())
        sni = urlDecode(getUrlArg(addition, "peer"));

    std::string udp_relay_mode = urlDecode(getUrlArg(addition, "udp_relay_mode"));
    if (udp_relay_mode.empty())
        udp_relay_mode = urlDecode(getUrlArg(addition, "udp-relay-mode"));
    if (udp_relay_mode.empty())
        udp_relay_mode = "native";

    tribool scv = getUrlArg(addition, "allow_insecure");
    if (scv.is_undef())
        scv = getUrlArg(addition, "insecure");
    if (scv.is_undef())
        scv = getUrlArg(addition, "allowInsecure");

    tribool reduce_rtt = getUrlArg(addition, "zero_rtt_handshake");
    if (reduce_rtt.is_undef())
        reduce_rtt = getUrlArg(addition, "zero-rtt-handshake");
    if (reduce_rtt.is_undef())
        reduce_rtt = getUrlArg(addition, "reduce_rtt");

    tribool disable_sni = getUrlArg(addition, "disable_sni");
    if (disable_sni.is_undef())
        disable_sni = getUrlArg(addition, "disable-sni");

    uint16_t req_timeout = static_cast<uint16_t>(std::max(0, to_int(getUrlArg(addition, "request_timeout"), 0)));
    if (req_timeout == 0)
        req_timeout = static_cast<uint16_t>(std::max(0, to_int(getUrlArg(addition, "request-timeout"), 0)));

    if (remarks.empty())
        remarks = server + ":" + port;

    tuicConstruct(node, TUIC_DEFAULT_GROUP, remarks, server, port, uuid, password, cc, alpn, sni, udp_relay_mode, tribool(true), tribool(), scv, reduce_rtt, disable_sni, req_timeout, "");
}

void explodeWireGuard(std::string wireguard, Proxy &node) {
    if (startsWith(wireguard, "wireguard://") || startsWith(wireguard, "wg://"))
    {
        if (startsWith(wireguard, "wireguard://"))
            wireguard.erase(0, 12);
        else
            wireguard.erase(0, 5);
    }

    std::string priv_key, server, port, remarks, addition;
    string_size pos = wireguard.rfind('#');
    if (pos != std::string::npos) {
        remarks = urlDecode(wireguard.substr(pos + 1));
        wireguard.erase(pos);
    }
    pos = wireguard.rfind('?');
    if (pos != std::string::npos) {
        addition = wireguard.substr(pos + 1);
        wireguard.erase(pos);
    }

    if (strFind(wireguard, "@")) {
        if (regGetMatch(wireguard, R"(^(.*?)@(.*)[:](\d+)$)", 4, 0, &priv_key, &server, &port))
            return;
    } else {
        priv_key = urlDecode(getUrlArg(addition, "private_key"));
        if (priv_key.empty())
            priv_key = urlDecode(getUrlArg(addition, "privatekey"));
        if (regGetMatch(wireguard, R"(^(.*)[:](\d+)$)", 3, 0, &server, &port))
            return;
    }
    if (port == "0" || port.empty())
        return;

    std::string pub_key = urlDecode(getUrlArg(addition, "public_key"));
    if (pub_key.empty())
        pub_key = urlDecode(getUrlArg(addition, "publickey"));
    std::string psk = urlDecode(getUrlArg(addition, "preshared_key"));
    if (psk.empty())
        psk = urlDecode(getUrlArg(addition, "presharedkey"));
    std::string address = urlDecode(getUrlArg(addition, "address"));
    if (address.empty())
        address = urlDecode(getUrlArg(addition, "ip"));
    std::string mtu = getUrlArg(addition, "mtu");
    std::string reserved = getUrlArg(addition, "reserved");
    std::string dns = getUrlArg(addition, "dns");

    std::string self_ip, self_ipv6;
    for (const auto &item : split(address, ",")) {
        std::string trimmed = trim(item);
        if (trimmed.empty())
            continue;
        string_size slash = trimmed.find('/');
        std::string ip_part = (slash == std::string::npos) ? trimmed : trimmed.substr(0, slash);
        if (isIPv4(ip_part)) {
            self_ip = trimmed;
        } else if (isIPv6(ip_part)) {
            self_ipv6 = trimmed;
        }
    }

    string_array dns_servers;
    if (!dns.empty())
        dns_servers = split(dns, ",");

    if (remarks.empty())
        remarks = server + ":" + port;

    wireguardConstruct(node, WG_DEFAULT_GROUP, remarks, server, port, self_ip, self_ipv6, priv_key, pub_key, psk, dns_servers, mtu, "", "", reserved, tribool(true), "");
}

// peer = (public-key = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=, allowed-ips = "0.0.0.0/0, ::/0", endpoint = engage.cloudflareclient.com:2408, client-id = 139/184/125),(public-key = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=, endpoint = engage.cloudflareclient.com:2408)
void parsePeers(Proxy &node, const std::string &data)
{
    auto peers = regGetAllMatch(data, R"(\((.*?)\))", true);
    if(peers.empty())
        return;
    auto peer = peers[0];
    auto peerdata = regGetAllMatch(peer, R"(([a-z-]+) ?= ?([^" ),]+|".*?"),? ?)", true);
    if(peerdata.size() % 2 != 0)
        return;
    for(size_t i = 0; i < peerdata.size(); i += 2)
    {
        auto key = peerdata[i];
        auto val = peerdata[i + 1];
        switch(hash_(key))
        {
        case "public-key"_hash:
            node.PublicKey = val;
            break;
        case "endpoint"_hash:
            node.Hostname = val.substr(0, val.rfind(':'));
            node.Port = to_int(val.substr(val.rfind(':') + 1));
            break;
        case "client-id"_hash:
            node.ClientId = val;
            break;
        case "allowed-ips"_hash:
            node.AllowedIPs = trimOf(val, '"');
            break;
        default:
            break;
        }
    }
}

bool explodeSurge(std::string surge, std::vector<Proxy> &nodes)
{
    std::multimap<std::string, std::string> proxies;
    uint32_t i, index = nodes.size();
    INIReader ini;

    /*
    if(!strFind(surge, "[Proxy]"))
        return false;
    */

    ini.store_isolated_line = true;
    ini.keep_empty_section = false;
    ini.allow_dup_section_titles = true;
    ini.set_isolated_items_section("Proxy");
    ini.add_direct_save_section("Proxy");
    if(surge.find("[Proxy]") != surge.npos)
        surge = regReplace(surge, R"(^[\S\s]*?\[)", "[", false);
    ini.parse(surge);

    if(!ini.section_exist("Proxy"))
        return false;
    ini.enter_section("Proxy");
    ini.get_items(proxies);

    const std::string proxystr = "(.*?)\\s*=\\s*(.*)";

    for(auto &x : proxies)
    {
        std::string remarks, server, port, method, username, password; //common
        std::string plugin, pluginopts, pluginopts_mode, pluginopts_host, mod_url, mod_md5; //ss
        std::string id, net, tls, host, edge, path; //v2
        std::string protocol, protoparam; //ssr
        std::string section, ip, ipv6, private_key, public_key, mtu, test_url, client_id, peer, keepalive; //wireguard
        string_array dns_servers;
        string_multimap wireguard_config;
        std::string version, aead = "1";
        std::string itemName, itemVal, config;
        std::vector<std::string> configs, vArray, headers, header;
        tribool udp, tfo, scv, tls13;
        Proxy node;

        /*
        remarks = regReplace(x.second, proxystr, "$1");
        configs = split(regReplace(x.second, proxystr, "$2"), ",");
        */
        regGetMatch(x.second, proxystr, 3, 0, &remarks, &config);
        configs = split(config, ",");
        if(configs.size() < 3)
            continue;
        switch(hash_(toLower(trim(configs[0]))))
        {
        case "direct"_hash:
        case "reject"_hash:
        case "reject-tinygif"_hash:
            continue;
        case "custom"_hash: //surge 2 style custom proxy
            //remove module detection to speed up parsing and compatible with broken module
            /*
            mod_url = trim(configs[5]);
            if(parsedMD5.count(mod_url) > 0)
            {
                mod_md5 = parsedMD5[mod_url]; //read calculated MD5 from map
            }
            else
            {
                mod_md5 = getMD5(webGet(mod_url)); //retrieve module and calculate MD5
                parsedMD5.insert(std::pair<std::string, std::string>(mod_url, mod_md5)); //save unrecognized module MD5 to map
            }
            */

            //if(mod_md5 == modSSMD5) //is SSEncrypt module
        {
            if(configs.size() < 5)
                continue;
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            method = trim(configs[3]);
            password = trim(configs[4]);

            for(i = 6; i < configs.size(); i++)
            {
                vArray = split(configs[i], "=");
                if(vArray.size() < 2)
                    continue;
                itemName = trim(vArray[0]);
                itemVal = trim(vArray[1]);
                switch(hash_(itemName))
                {
                case "obfs"_hash:
                    plugin = "simple-obfs";
                    pluginopts_mode = itemVal;
                    break;
                case "obfs-host"_hash:
                    pluginopts_host = itemVal;
                    break;
                case "udp-relay"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                    tfo = itemVal;
                    break;
                default:
                    continue;
                }
            }
            if(!plugin.empty())
            {
                pluginopts = "obfs=" + pluginopts_mode;
                pluginopts += pluginopts_host.empty() ? "" : ";obfs-host=" + pluginopts_host;
            }

            ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method, plugin, pluginopts, udp, tfo, scv);
        }
            //else
            //    continue;
        break;
        case "ss"_hash: //surge 3 style ss proxy
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;

            for(i = 3; i < configs.size(); i++)
            {
                vArray = split(configs[i], "=");
                if(vArray.size() < 2)
                    continue;
                itemName = trim(vArray[0]);
                itemVal = trim(vArray[1]);
                switch(hash_(itemName))
                {
                case "encrypt-method"_hash:
                    method = itemVal;
                    break;
                case "password"_hash:
                    password = itemVal;
                    break;
                case "obfs"_hash:
                    plugin = "simple-obfs";
                    pluginopts_mode = itemVal;
                    break;
                case "obfs-host"_hash:
                    pluginopts_host = itemVal;
                    break;
                case "udp-relay"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                    tfo = itemVal;
                    break;
                default:
                    continue;
                }
            }
            if(!plugin.empty())
            {
                pluginopts = "obfs=" + pluginopts_mode;
                pluginopts += pluginopts_host.empty() ? "" : ";obfs-host=" + pluginopts_host;
            }

            ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method, plugin, pluginopts, udp, tfo, scv);
            break;
        case "socks5"_hash: //surge 3 style socks5 proxy
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            if(configs.size() >= 5)
            {
                username = trim(configs[3]);
                password = trim(configs[4]);
            }
            for(i = 5; i < configs.size(); i++)
            {
                vArray = split(configs[i], "=");
                if(vArray.size() < 2)
                    continue;
                itemName = trim(vArray[0]);
                itemVal = trim(vArray[1]);
                switch(hash_(itemName))
                {
                case "udp-relay"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                    tfo = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                    scv = itemVal;
                    break;
                default:
                    continue;
                }
            }
            socksConstruct(node, SOCKS_DEFAULT_GROUP, remarks, server, port, username, password, udp, tfo, scv);
            break;
        case "vmess"_hash: //surge 4 style vmess proxy
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            net = "tcp";
            method = "auto";

            for(i = 3; i < configs.size(); i++)
            {
                if(!parseKV(configs[i], itemName, itemVal))
                    continue;
                switch(hash_(itemName))
                {
                case "username"_hash:
                    id = itemVal;
                    break;
                case "ws"_hash:
                    net = itemVal == "true" ? "ws" : "tcp";
                    break;
                case "tls"_hash:
                    tls = itemVal == "true" ? "tls" : "";
                    break;
                case "ws-path"_hash:
                    path = itemVal;
                    break;
                case "obfs-host"_hash:
                    host = itemVal;
                    break;
                case "ws-headers"_hash:
                    headers = split(itemVal, "|");
                    for(auto &y : headers)
                    {
                        header = split(trim(y), ":");
                        if(header.size() != 2)
                            continue;
                        else if(regMatch(header[0], "(?i)host"))
                            host = trimQuote(header[1]);
                        else if(regMatch(header[0], "(?i)edge"))
                            edge = trimQuote(header[1]);
                    }
                    break;
                case "udp-relay"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                    tfo = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                    scv = itemVal;
                    break;
                case "tls13"_hash:
                    tls13 = itemVal;
                    break;
                case "vmess-aead"_hash:
                    aead = itemVal == "true" ? "0" : "1";
                default:
                    continue;
                }
            }

            vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, server, port, "", id, aead, net, method, path, host, edge, tls, "", udp, tfo, scv, tls13);
            break;
        case "http"_hash: //http proxy
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;
            for(i = 3; i < configs.size(); i++)
            {
                vArray = split(configs[i], "=");
                if(vArray.size() < 2)
                    continue;
                itemName = trim(vArray[0]);
                itemVal = trim(vArray[1]);
                switch(hash_(itemName))
                {
                case "username"_hash:
                    username = itemVal;
                    break;
                case "password"_hash:
                    password = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                    scv = itemVal;
                    break;
                default:
                    continue;
                }
            }
            httpConstruct(node, HTTP_DEFAULT_GROUP, remarks, server, port, username, password, false, tfo, scv);
            break;
        case "trojan"_hash: // surge 4 style trojan proxy
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;

            for(i = 3; i < configs.size(); i++)
            {
                if(i == 3 && configs[i].find('=') == std::string::npos)
                {
                    password = unquoteValue(configs[i]);
                    continue;
                }
                if(!parseKV(configs[i], itemName, itemVal))
                    continue;
                switch(hash_(itemName))
                {
                case "password"_hash:
                    password = itemVal;
                    break;
                case "sni"_hash:
                    host = itemVal;
                    break;
                case "udp-relay"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                    tfo = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                    scv = itemVal;
                    break;
                default:
                    continue;
                }
            }

            trojanConstruct(node, TROJAN_DEFAULT_GROUP, remarks, server, port, password, "", host, "", true, udp, tfo, scv);
            break;
        case "snell"_hash:
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;

            for(i = 3; i < configs.size(); i++)
            {
                if(i == 3 && configs[i].find('=') == std::string::npos)
                {
                    password = unquoteValue(configs[i]);
                    continue;
                }
                if(!parseKV(configs[i], itemName, itemVal))
                    continue;
                switch(hash_(itemName))
                {
                case "psk"_hash:
                    password = itemVal;
                    break;
                case "obfs"_hash:
                    plugin = itemVal;
                    break;
                case "obfs-host"_hash:
                    host = itemVal;
                    break;
                case "udp-relay"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                    tfo = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                    scv = itemVal;
                    break;
                case "version"_hash:
                    version = itemVal;
                    break;
                default:
                    continue;
                }
            }

            snellConstruct(node, SNELL_DEFAULT_GROUP, remarks, server, port, password, plugin, host, to_int(version, 0), udp, tfo, scv);
            break;
        case "wireguard"_hash:
            for (i = 1; i < configs.size(); i++)
            {
                vArray = split(trim(configs[i]), "=");
                if(vArray.size() != 2)
                    continue;
                itemName = trim(vArray[0]);
                itemVal = trim(vArray[1]);
                switch(hash_(itemName))
                {
                case "section-name"_hash:
                    section = itemVal;
                    break;
                case "test-url"_hash:
                    test_url = itemVal;
                    break;
                }
            }
            if(section.empty())
                continue;
            ini.get_items("WireGuard " + section, wireguard_config);
            if(wireguard_config.empty())
                continue;

            for (auto &c : wireguard_config)
            {
                itemName = trim(c.first);
                itemVal = trim(c.second);
                switch(hash_(itemName))
                {
                case "self-ip"_hash:
                    ip = itemVal;
                    break;
                case "self-ip-v6"_hash:
                    ipv6 = itemVal;
                    break;
                case "private-key"_hash:
                    private_key = itemVal;
                    break;
                case "dns-server"_hash:
                    vArray = split(itemVal, ",");
                    for (auto &y : vArray)
                        dns_servers.emplace_back(trim(y));
                    break;
                case "mtu"_hash:
                    mtu = itemVal;
                    break;
                case "peer"_hash:
                    peer = itemVal;
                    break;
                case "keepalive"_hash:
                    keepalive = itemVal;
                    break;
                }
            }

            wireguardConstruct(node, WG_DEFAULT_GROUP, remarks, "", "0", ip, ipv6, private_key, "", "", dns_servers, mtu, keepalive, test_url, "", udp, "");
            parsePeers(node, peer);
            break;
        case "anytls"_hash:
        {
            std::string fp;
            StringArray alpn_list;
            uint32_t idle_check = 0, idle_timeout = 0, min_idle = 0;
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;

            for(i = 3; i < configs.size(); i++)
            {
                if(i == 3 && configs[i].find('=') == std::string::npos)
                {
                    password = unquoteValue(configs[i]);
                    continue;
                }
                if(!parseKV(configs[i], itemName, itemVal))
                    continue;
                switch(hash_(itemName))
                {
                case "password"_hash:
                    password = itemVal;
                    break;
                case "sni"_hash:
                case "tls-name"_hash:
                    host = itemVal;
                    break;
                case "udp"_hash:
                case "udp-relay"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                case "fast-open"_hash:
                    tfo = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                    scv = itemVal;
                    break;
                case "alpn"_hash:
                    if(!itemVal.empty())
                        alpn_list = split(itemVal, ",");
                    break;
                case "tls-fingerprint"_hash:
                case "tls-cert-sha256"_hash:
                case "server-cert-fingerprint-sha256"_hash:
                    fp = itemVal;
                    break;
                case "idle-session-check-interval"_hash:
                    idle_check = static_cast<uint32_t>(std::max(0, to_int(itemVal, 0)));
                    break;
                case "idle-session-timeout"_hash:
                    idle_timeout = static_cast<uint32_t>(std::max(0, to_int(itemVal, 0)));
                    break;
                case "min-idle-session"_hash:
                    min_idle = static_cast<uint32_t>(std::max(0, to_int(itemVal, 0)));
                    break;
                }
            }

            anyTLSConstruct(node, ANYTLS_DEFAULT_GROUP, remarks, server, port, password, host, udp, tfo, scv, "", idle_check, idle_timeout, min_idle);
            if(!fp.empty())
                node.Fingerprint = fp;
            if(!alpn_list.empty())
                node.Alpn = alpn_list;
            break;
        }
        case "hysteria2"_hash:
        {
            std::string ports_str, hop_int, obfs_type, obfs_pass, down_str, fp, alpn_str;
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;

            for(i = 3; i < configs.size(); i++)
            {
                if(i == 3 && configs[i].find('=') == std::string::npos)
                {
                    password = unquoteValue(configs[i]);
                    continue;
                }
                if(!parseKV(configs[i], itemName, itemVal))
                    continue;
                switch(hash_(itemName))
                {
                case "password"_hash:
                    password = itemVal;
                    break;
                case "download-bandwidth"_hash:
                    down_str = itemVal;
                    break;
                case "salamander-password"_hash:
                    obfs_type = "salamander";
                    obfs_pass = itemVal;
                    break;
                case "gecko-password"_hash:
                    obfs_type = "gecko";
                    obfs_pass = itemVal;
                    break;
                case "port-hopping"_hash:
                case "server-ports"_hash:
                    ports_str = replaceAllDistinct(itemVal, ";", ",");
                    break;
                case "port-hopping-interval"_hash:
                case "hop-interval"_hash:
                    hop_int = itemVal;
                    break;
                case "sni"_hash:
                case "tls-name"_hash:
                    host = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                    scv = itemVal;
                    break;
                case "server-cert-fingerprint-sha256"_hash:
                case "tls-cert-sha256"_hash:
                    fp = itemVal;
                    break;
                case "alpn"_hash:
                    alpn_str = itemVal;
                    break;
                case "tfo"_hash:
                case "fast-open"_hash:
                    tfo = itemVal;
                    break;
                case "udp"_hash:
                case "udp-relay"_hash:
                    udp = itemVal;
                    break;
                }
            }
            hysteria2Construct(node, HYSTERIA2_DEFAULT_GROUP, remarks, server, port, ports_str, "", down_str, password, obfs_type, obfs_pass, host, fp, alpn_str, "", "", "", hop_int, tfo, scv, "");
            if(!udp.is_undef())
                node.UDP = udp;
            break;
        }
        case "tuic"_hash:
        case "tuic-v5"_hash:
        {
            std::string cc, udp_mode, alpn_str;
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;

            for(i = 3; i < configs.size(); i++)
            {
                if(!parseKV(configs[i], itemName, itemVal))
                    continue;
                switch(hash_(itemName))
                {
                case "uuid"_hash:
                    id = itemVal;
                    break;
                case "password"_hash:
                case "token"_hash:
                    if(password.empty() || itemName == "password")
                        password = itemVal;
                    break;
                case "sni"_hash:
                    host = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                    scv = itemVal;
                    break;
                case "alpn"_hash:
                    alpn_str = itemVal;
                    break;
                case "udp-relay"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                    tfo = itemVal;
                    break;
                case "congestion-controller"_hash:
                    cc = itemVal;
                    break;
                case "udp-relay-mode"_hash:
                    udp_mode = itemVal;
                    break;
                }
            }
            tuicConstruct(node, TUIC_DEFAULT_GROUP, remarks, server, port, id, password, cc, alpn_str, host, udp_mode, udp, tfo, scv, tribool(), tribool(), 0, "");
            break;
        }
        case "vless"_hash:
        {
            std::string flow, encryption, pbk, sid, xhttp_mode, fp;
            StringArray alpn_list;
            bool tls_flag = false;
            net = "tcp";
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;

            for(i = 3; i < configs.size(); i++)
            {
                if(i == 3 && configs[i].find('=') == std::string::npos)
                {
                    id = unquoteValue(configs[i]);
                    continue;
                }
                if(!parseKV(configs[i], itemName, itemVal))
                    continue;
                switch(hash_(itemName))
                {
                case "username"_hash:
                case "uuid"_hash:
                    id = itemVal;
                    break;
                case "transport"_hash:
                    net = itemVal;
                    break;
                case "ws"_hash:
                    if(itemVal == "true")
                        net = "ws";
                    break;
                case "xhttp"_hash:
                    if(itemVal == "true")
                        net = "xhttp";
                    break;
                case "grpc"_hash:
                    if(itemVal == "true")
                        net = "grpc";
                    break;
                case "ws-path"_hash:
                case "path"_hash:
                case "xhttp-path"_hash:
                case "grpc-service-name"_hash:
                    path = itemVal;
                    break;
                case "host"_hash:
                case "xhttp-host"_hash:
                    host = itemVal;
                    break;
                case "ws-headers"_hash:
                    for(const auto &h_entry : split(itemVal, "|"))
                    {
                        size_t colon = h_entry.find(':');
                        if(colon != std::string::npos && toLower(trim(h_entry.substr(0, colon))) == "host")
                            host = trim(h_entry.substr(colon + 1));
                    }
                    break;
                case "xhttp-mode"_hash:
                    xhttp_mode = itemVal;
                    break;
                case "flow"_hash:
                    flow = itemVal;
                    break;
                case "encryption"_hash:
                    encryption = itemVal;
                    break;
                case "reality-public-key"_hash:
                case "public-key"_hash:
                    pbk = itemVal;
                    break;
                case "reality-short-id"_hash:
                case "short-id"_hash:
                    sid = itemVal;
                    break;
                case "tls"_hash:
                case "over-tls"_hash:
                    tls_flag = (itemVal == "true");
                    break;
                case "sni"_hash:
                case "tls-name"_hash:
                    edge = itemVal;
                    break;
                case "skip-cert-verify"_hash:
                    scv = itemVal;
                    break;
                case "alpn"_hash:
                    if(!itemVal.empty())
                        alpn_list = split(itemVal, ",");
                    break;
                case "server-cert-fingerprint-sha256"_hash:
                case "tls-cert-sha256"_hash:
                case "client-fingerprint"_hash:
                    fp = itemVal;
                    break;
                case "udp"_hash:
                case "udp-relay"_hash:
                    udp = itemVal;
                    break;
                case "tfo"_hash:
                case "fast-open"_hash:
                    tfo = itemVal;
                    break;
                }
            }
            commonConstruct(node, ProxyType::VLESS, VLESS_DEFAULT_GROUP, remarks, server, port, udp, tfo, scv, tribool(), "");
            node.UserId = id;
            node.TransferProtocol = net;
            node.Path = path;
            node.Host = host;
            node.XhttpMode = xhttp_mode;
            node.Flow = flow;
            node.EncryptMethod = encryption;
            node.RealityPublicKey = pbk;
            node.RealityShortId = sid;
            node.TLSSecure = tls_flag || !pbk.empty();
            node.SNI = edge;
            node.ServerName = edge.empty() ? host : edge;
            if(!fp.empty())
                node.Fingerprint = fp;
            if(!alpn_list.empty())
                node.Alpn = alpn_list;
            break;
        }
        case "mieru"_hash:
        {
            std::string transport = "TCP", multiplexing, handshake_mode, traffic_pattern, ports_str;
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;

            for(i = 3; i < configs.size(); i++)
            {
                if(configs[i].find('=') == std::string::npos)
                {
                    if(i == 3)
                        username = unquoteValue(configs[i]);
                    else if(i == 4)
                        password = unquoteValue(configs[i]);
                    continue;
                }
                if(!parseKV(configs[i], itemName, itemVal))
                    continue;
                switch(hash_(itemName))
                {
                case "username"_hash:
                    username = itemVal;
                    break;
                case "password"_hash:
                    password = itemVal;
                    break;
                case "transport"_hash:
                case "protocol"_hash:
                    transport = itemVal;
                    break;
                case "port-range"_hash:
                    ports_str = itemVal;
                    break;
                case "multiplexing"_hash:
                    multiplexing = itemVal;
                    break;
                case "handshake-mode"_hash:
                    handshake_mode = itemVal;
                    break;
                case "traffic-pattern"_hash:
                    traffic_pattern = itemVal;
                    break;
                case "udp"_hash:
                case "udp-relay"_hash:
                    udp = itemVal;
                    break;
                }
            }
            mieruConstruct(node, MIERU_DEFAULT_GROUP, remarks, server, port, ports_str, username, password, transport, multiplexing, handshake_mode, traffic_pattern, udp, "");
            break;
        }
        case "ssh"_hash:
        {
            std::string server_fp, priv_key;
            server = trim(configs[1]);
            port = trim(configs[2]);
            if(port == "0")
                continue;

            for(i = 3; i < configs.size(); i++)
            {
                if(!parseKV(configs[i], itemName, itemVal))
                    continue;
                switch(hash_(itemName))
                {
                case "username"_hash:
                    username = itemVal;
                    break;
                case "password"_hash:
                    password = itemVal;
                    break;
                case "private-key"_hash:
                    priv_key = itemVal;
                    break;
                case "server-fingerprint"_hash:
                    server_fp = itemVal;
                    break;
                }
            }
            sshConstruct(node, SSH_DEFAULT_GROUP, remarks, server, port, username, password, priv_key, "", StringArray{}, StringArray{}, "", server_fp, "");
            break;
        }
        default:
            switch(hash_(toLower(trim(remarks))))
            {
            case "shadowsocks"_hash: //quantumult x style ss/ssr link
                server = trim(configs[0].substr(0, configs[0].rfind(":")));
                port = trim(configs[0].substr(configs[0].rfind(":") + 1));
                if(port == "0")
                    continue;

                for(i = 1; i < configs.size(); i++)
                {
                    vArray = split(trim(configs[i]), "=");
                    if(vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch(hash_(itemName))
                    {
                    case "method"_hash:
                        method = itemVal;
                        break;
                    case "password"_hash:
                        password = itemVal;
                        break;
                    case "tag"_hash:
                        remarks = itemVal;
                        break;
                    case "ssr-protocol"_hash:
                        protocol = itemVal;
                        break;
                    case "ssr-protocol-param"_hash:
                        protoparam = itemVal;
                        break;
                    case "obfs"_hash:
                    {
                        switch(hash_(itemVal))
                        {
                        case "http"_hash:
                        case "tls"_hash:
                            plugin = "simple-obfs";
                            pluginopts_mode = itemVal;
                            break;
                        case "wss"_hash:
                            tls = "tls";
                            [[fallthrough]];
                        case "ws"_hash:
                            pluginopts_mode = "websocket";
                            plugin = "v2ray-plugin";
                            break;
                        default:
                            pluginopts_mode = itemVal;
                        }
                        break;
                    }
                    case "obfs-host"_hash:
                        pluginopts_host = itemVal;
                        break;
                    case "obfs-uri"_hash:
                        path = itemVal;
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    case "tls13"_hash:
                        tls13 = itemVal;
                        break;
                    default:
                        continue;
                    }
                }
                if(remarks.empty())
                    remarks = server + ":" + port;
                switch(hash_(plugin))
                {
                case "simple-obfs"_hash:
                    pluginopts = "obfs=" + pluginopts_mode;
                    if(!pluginopts_host.empty())
                        pluginopts += ";obfs-host=" + pluginopts_host;
                    break;
                case "v2ray-plugin"_hash:
                    if(pluginopts_host.empty() && !isIPv4(server) && !isIPv6(server))
                        pluginopts_host = server;
                    pluginopts = "mode=" + pluginopts_mode;
                    if(!pluginopts_host.empty())
                        pluginopts += ";host=" + pluginopts_host;
                    if(!path.empty())
                        pluginopts += ";path=" + path;
                    pluginopts += ";" + tls;
                    break;
                }

                if(!protocol.empty())
                {
                    ssrConstruct(node, SSR_DEFAULT_GROUP, remarks, server, port, protocol, method, pluginopts_mode, password, pluginopts_host, protoparam, udp, tfo, scv);
                }
                else
                {
                    ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method, plugin, pluginopts, udp, tfo, scv, tls13);
                }
                break;
            case "vmess"_hash: //quantumult x style vmess link
                server = trim(configs[0].substr(0, configs[0].rfind(":")));
                port = trim(configs[0].substr(configs[0].rfind(":") + 1));
                if(port == "0")
                    continue;
                net = "tcp";

                for(i = 1; i < configs.size(); i++)
                {
                    vArray = split(trim(configs[i]), "=");
                    if(vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch(hash_(itemName))
                    {
                    case "method"_hash:
                        method = itemVal;
                        break;
                    case "password"_hash:
                        id = itemVal;
                        break;
                    case "tag"_hash:
                        remarks = itemVal;
                        break;
                    case "obfs"_hash:
                        switch(hash_(itemVal))
                        {
                        case "ws"_hash:
                            net = "ws";
                            break;
                        case "over-tls"_hash:
                            tls = "tls";
                            break;
                        case "wss"_hash:
                            net = "ws";
                            tls = "tls";
                            break;
                        }
                        break;
                    case "obfs-host"_hash:
                        host = itemVal;
                        break;
                    case "obfs-uri"_hash:
                        path = itemVal;
                        break;
                    case "over-tls"_hash:
                        tls = itemVal == "true" ? "tls" : "";
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    case "tls13"_hash:
                        tls13 = itemVal;
                        break;
                    case "aead"_hash:
                        aead = itemVal == "true" ? "0" : "1";
                    default:
                        continue;
                    }
                }
                if(remarks.empty())
                    remarks = server + ":" + port;

                vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, server, port, "", id, aead, net, method, path, host, "", tls, "", udp, tfo, scv, tls13);
                break;
            case "trojan"_hash: //quantumult x style trojan link
                server = trim(configs[0].substr(0, configs[0].rfind(':')));
                port = trim(configs[0].substr(configs[0].rfind(':') + 1));
                if(port == "0")
                    continue;

                for(i = 1; i < configs.size(); i++)
                {
                    vArray = split(trim(configs[i]), "=");
                    if(vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch(hash_(itemName))
                    {
                    case "password"_hash:
                        password = itemVal;
                        break;
                    case "tag"_hash:
                        remarks = itemVal;
                        break;
                    case "over-tls"_hash:
                        tls = itemVal;
                        break;
                    case "tls-host"_hash:
                        host = itemVal;
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    case "tls-verification"_hash:
                        scv = itemVal == "false";
                        break;
                    case "tls13"_hash:
                        tls13 = itemVal;
                        break;
                    default:
                        continue;
                    }
                }
                if(remarks.empty())
                    remarks = server + ":" + port;

                trojanConstruct(node, TROJAN_DEFAULT_GROUP, remarks, server, port, password, "", host, "", tls == "true", udp, tfo, scv, tls13);
                break;
            case "http"_hash: //quantumult x style http links
                server = trim(configs[0].substr(0, configs[0].rfind(':')));
                port = trim(configs[0].substr(configs[0].rfind(':') + 1));
                if(port == "0")
                    continue;

                for(i = 1; i < configs.size(); i++)
                {
                    vArray = split(trim(configs[i]), "=");
                    if(vArray.size() != 2)
                        continue;
                    itemName = trim(vArray[0]);
                    itemVal = trim(vArray[1]);
                    switch(hash_(itemName))
                    {
                    case "username"_hash:
                        username = itemVal;
                        break;
                    case "password"_hash:
                        password = itemVal;
                        break;
                    case "tag"_hash:
                        remarks = itemVal;
                        break;
                    case "over-tls"_hash:
                        tls = itemVal;
                        break;
                    case "tls-verification"_hash:
                        scv = itemVal == "false";
                        break;
                    case "tls13"_hash:
                        tls13 = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    default:
                        continue;
                    }
                }
                if(remarks.empty())
                    remarks = server + ":" + port;

                if(username == "none")
                    username.clear();
                if(password == "none")
                    password.clear();

                httpConstruct(node, HTTP_DEFAULT_GROUP, remarks, server, port, username, password, tls == "true", tfo, scv, tls13);
                break;
            case "anytls"_hash: //quantumult x style anytls link
            {
                if(!splitHostPort(trim(configs[0]), server, port) || port == "0")
                    continue;
                std::string qx_remarks, fp;
                uint32_t idle_check = 0, idle_timeout = 0, min_idle = 0;

                for(i = 1; i < configs.size(); i++)
                {
                    if(!parseKV(configs[i], itemName, itemVal))
                        continue;
                    switch(hash_(itemName))
                    {
                    case "password"_hash:
                        password = itemVal;
                        break;
                    case "tag"_hash:
                        qx_remarks = itemVal;
                        break;
                    case "sni"_hash:
                    case "tls-host"_hash:
                        host = itemVal;
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    case "tls-verification"_hash:
                        scv = itemVal == "false";
                        break;
                    case "tls-cert-sha256"_hash:
                        fp = itemVal;
                        break;
                    case "idle-session-check-interval"_hash:
                        idle_check = static_cast<uint32_t>(std::max(0, to_int(itemVal, 0)));
                        break;
                    case "idle-session-timeout"_hash:
                        idle_timeout = static_cast<uint32_t>(std::max(0, to_int(itemVal, 0)));
                        break;
                    case "min-idle-session"_hash:
                        min_idle = static_cast<uint32_t>(std::max(0, to_int(itemVal, 0)));
                        break;
                    }
                }
                if(qx_remarks.empty())
                    qx_remarks = server + ":" + port;
                anyTLSConstruct(node, ANYTLS_DEFAULT_GROUP, qx_remarks, server, port, password, host, udp, tfo, scv, "", idle_check, idle_timeout, min_idle);
                if(!fp.empty())
                    node.Fingerprint = fp;
                break;
            }
            case "vless"_hash: //quantumult x style vless link
            {
                if(!splitHostPort(trim(configs[0]), server, port) || port == "0")
                    continue;
                std::string qx_remarks, flow, fp, alpn_str;
                net = "tcp";

                for(i = 1; i < configs.size(); i++)
                {
                    if(!parseKV(configs[i], itemName, itemVal))
                        continue;
                    switch(hash_(itemName))
                    {
                    case "password"_hash:
                        id = itemVal;
                        break;
                    case "tag"_hash:
                        qx_remarks = itemVal;
                        break;
                    case "obfs"_hash:
                        switch(hash_(itemVal))
                        {
                        case "ws"_hash:
                            net = "ws";
                            break;
                        case "wss"_hash:
                            net = "ws";
                            tls = "true";
                            break;
                        case "over-tls"_hash:
                            tls = "true";
                            break;
                        }
                        break;
                    case "over-tls"_hash:
                        if(itemVal == "true")
                            tls = "true";
                        break;
                    case "obfs-host"_hash:
                        host = itemVal;
                        break;
                    case "obfs-uri"_hash:
                        path = itemVal;
                        break;
                    case "tls-host"_hash:
                        edge = itemVal;
                        break;
                    case "vless-flow"_hash:
                        flow = itemVal;
                        break;
                    case "tls-verification"_hash:
                        scv = itemVal == "false";
                        break;
                    case "tls-cert-sha256"_hash:
                        fp = itemVal;
                        break;
                    case "tls-alpn"_hash:
                        alpn_str = itemVal;
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    }
                }
                if(qx_remarks.empty())
                    qx_remarks = server + ":" + port;
                commonConstruct(node, ProxyType::VLESS, VLESS_DEFAULT_GROUP, qx_remarks, server, port, udp, tfo, scv, tribool(), "");
                node.UserId = id;
                node.TransferProtocol = net;
                node.Host = host;
                node.Path = path;
                node.Flow = flow;
                node.TLSSecure = (tls == "true");
                node.SNI = edge;
                node.ServerName = edge.empty() ? host : edge;
                if(!fp.empty())
                    node.Fingerprint = fp;
                if(!alpn_str.empty())
                    node.Alpn = split(alpn_str, ",");
                break;
            }
            case "hysteria2"_hash: //quantumult x style hysteria2 link
            {
                if(!splitHostPort(trim(configs[0]), server, port) || port == "0")
                    continue;
                std::string qx_remarks, ports_str, hop_int, obfs_type, obfs_pass, down_str, fp, alpn_str;

                for(i = 1; i < configs.size(); i++)
                {
                    if(!parseKV(configs[i], itemName, itemVal))
                        continue;
                    switch(hash_(itemName))
                    {
                    case "password"_hash:
                        password = itemVal;
                        break;
                    case "tag"_hash:
                        qx_remarks = itemVal;
                        break;
                    case "port-hopping"_hash:
                        ports_str = itemVal;
                        break;
                    case "port-hopping-interval"_hash:
                        hop_int = itemVal;
                        break;
                    case "salamander-password"_hash:
                        obfs_type = "salamander";
                        obfs_pass = itemVal;
                        break;
                    case "gecko-password"_hash:
                        obfs_type = "gecko";
                        obfs_pass = itemVal;
                        break;
                    case "tls-host"_hash:
                        host = itemVal;
                        break;
                    case "tls-verification"_hash:
                        scv = itemVal == "false";
                        break;
                    case "tls-cert-sha256"_hash:
                        fp = itemVal;
                        break;
                    case "tls-alpn"_hash:
                        alpn_str = itemVal;
                        break;
                    case "download-bandwidth"_hash:
                        down_str = itemVal;
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    case "fast-open"_hash:
                        tfo = itemVal;
                        break;
                    }
                }
                if(qx_remarks.empty())
                    qx_remarks = server + ":" + port;
                hysteria2Construct(node, HYSTERIA2_DEFAULT_GROUP, qx_remarks, server, port, ports_str, "", down_str, password, obfs_type, obfs_pass, host, fp, alpn_str, "", "", "", hop_int, tfo, scv, "");
                if(!udp.is_undef())
                    node.UDP = udp;
                break;
            }
            case "mieru"_hash: //quantumult x style mieru link
            {
                if(!splitHostPort(trim(configs[0]), server, port) || port == "0")
                    continue;
                std::string qx_remarks;

                for(i = 1; i < configs.size(); i++)
                {
                    if(!parseKV(configs[i], itemName, itemVal))
                        continue;
                    switch(hash_(itemName))
                    {
                    case "username"_hash:
                        username = itemVal;
                        break;
                    case "password"_hash:
                        password = itemVal;
                        break;
                    case "tag"_hash:
                        qx_remarks = itemVal;
                        break;
                    case "udp-relay"_hash:
                        udp = itemVal;
                        break;
                    }
                }
                if(qx_remarks.empty())
                    qx_remarks = server + ":" + port;
                mieruConstruct(node, MIERU_DEFAULT_GROUP, qx_remarks, server, port, "", username, password, "TCP", "", "", "", udp, "");
                break;
            }
            default:
                continue;
            }
            break;
        }

        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
    return index;
}

void explodeSSTap(std::string sstap, std::vector<Proxy> &nodes)
{
    std::string configType, group, remarks, server, port;
    std::string cipher;
    std::string user, pass;
    std::string protocol, protoparam, obfs, obfsparam;
    Document json;
    uint32_t index = nodes.size();
    json.Parse(sstap.data());
    if(json.HasParseError() || !json.IsObject())
        return;

    for(uint32_t i = 0; i < json["configs"].Size(); i++)
    {
        Proxy node;
        json["configs"][i]["group"] >> group;
        json["configs"][i]["remarks"] >> remarks;
        json["configs"][i]["server"] >> server;
        port = GetMember(json["configs"][i], "server_port");
        if(port == "0")
            continue;

        if(remarks.empty())
            remarks = server + ":" + port;

        json["configs"][i]["password"] >> pass;
        json["configs"][i]["type"] >> configType;
        switch(to_int(configType, 0))
        {
        case 5: //socks 5
            json["configs"][i]["username"] >> user;
            socksConstruct(node, group, remarks, server, port, user, pass);
            break;
        case 6: //ss/ssr
            json["configs"][i]["protocol"] >> protocol;
            json["configs"][i]["obfs"] >> obfs;
            json["configs"][i]["method"] >> cipher;
            if(find(ss_ciphers.begin(), ss_ciphers.end(), cipher) != ss_ciphers.end() && protocol == "origin" && obfs == "plain") //is ss
            {
                ssConstruct(node, group, remarks, server, port, pass, cipher, "", "");
            }
            else //is ssr cipher
            {
                json["configs"][i]["obfsparam"] >> obfsparam;
                json["configs"][i]["protocolparam"] >> protoparam;
                ssrConstruct(node, group, remarks, server, port, protocol, cipher, obfs, pass, obfsparam, protoparam);
            }
            break;
        default:
            continue;
        }

        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

void explodeNetchConf(std::string netch, std::vector<Proxy> &nodes)
{
    Document json;
    uint32_t index = nodes.size();

    json.Parse(netch.data());
    if(json.HasParseError() || !json.IsObject())
        return;

    if(!json.HasMember("Server"))
        return;

    for(uint32_t i = 0; i < json["Server"].Size(); i++)
    {
        Proxy node;
        explodeNetch("Netch://" + base64Encode(json["Server"][i] | SerializeObject()), node);

        node.Id = index;
        nodes.emplace_back(std::move(node));
        index++;
    }
}

int explodeConfContent(const std::string &content, std::vector<Proxy> &nodes)
{
    ConfType filetype = ConfType::Unknow;

    if(strFind(content, "\"version\""))
        filetype = ConfType::SS;
    else if(strFind(content, "\"serverSubscribes\""))
        filetype = ConfType::SSR;
    else if(strFind(content, "\"uiItem\"") || strFind(content, "vnext"))
        filetype = ConfType::V2Ray;
    else if(strFind(content, "\"proxy_apps\""))
        filetype = ConfType::SSConf;
    else if(strFind(content, "\"idInUse\""))
        filetype = ConfType::SSTap;
    else if(strFind(content, "\"local_address\"") && strFind(content, "\"local_port\""))
        filetype = ConfType::SSR; //use ssr config parser
    else if(strFind(content, "\"ModeFileNameType\""))
        filetype = ConfType::Netch;

    switch(filetype)
    {
    case ConfType::SS:
        explodeSSConf(content, nodes);
        break;
    case ConfType::SSR:
        explodeSSRConf(content, nodes);
        break;
    case ConfType::V2Ray:
        explodeVmessConf(content, nodes);
        break;
    case ConfType::SSConf:
        explodeSSAndroid(content, nodes);
        break;
    case ConfType::SSTap:
        explodeSSTap(content, nodes);
        break;
    case ConfType::Netch:
        explodeNetchConf(content, nodes);
        break;
    default:
        //try to parse as a local subscription
        explodeSub(content, nodes);
    }

    return !nodes.empty();
}

void explode(const std::string &link, Proxy &node)
{
    if(startsWith(link, "ssr://"))
        explodeSSR(link, node);
    else if(startsWith(link, "vmess://") || startsWith(link, "vmess1://"))
        explodeVmess(link, node);
    else if(startsWith(link, "ss://"))
        explodeSS(link, node);
    else if(startsWith(link, "socks://") || startsWith(link, "https://t.me/socks") || startsWith(link, "tg://socks"))
        explodeSocks(link, node);
    else if(startsWith(link, "https://t.me/http") || startsWith(link, "tg://http")) //telegram style http link
        explodeHTTP(link, node);
    else if(startsWith(link, "Netch://"))
        explodeNetch(link, node);
    else if(startsWith(link, "trojan://") || startsWith(link, "trojan-go://"))
        explodeTrojan(link, node);
    else if (startsWith(link, "hysteria2://") || startsWith(link, "hy2://"))
        explodeHysteria2(link, node);
    else if (startsWith(link, "hysteria://") || startsWith(link, "hy://"))
        explodeHysteria(link, node);
    else if (startsWith(link, "tuic://"))
        explodeTuic(link, node);
    else if (startsWith(link, "wireguard://") || startsWith(link, "wg://"))
        explodeWireGuard(link, node);
    else if (startsWith(link, "anytls://"))
        explodeAnyTLS(link, node);
    else if(startsWith(link, "vless://"))
        explodeVless(link, node);
    else if(startsWith(link, "onesocks://") || startsWith(link, "os://"))
        explodeOneSocks(link, node);
    else if(startsWith(link, "heysocks://") || startsWith(link, "xhttp://"))
        explodeHeySocks(link, node);
    else if(startsWith(link, "mierus://"))
        explodeMieru(link, node);
    else if(startsWith(link, "ssh://"))
        explodeSSH(link, node);
    else if(startsWith(link, "naive+https://") || startsWith(link, "naive+quic://"))
        explodeNaive(link, node);
    else if(isLink(link))
        explodeHTTPSub(link, node);
}

void explodeSub(std::string sub, std::vector<Proxy> &nodes)
{
    std::stringstream strstream;
    std::string strLink;
    bool processed = false;

    //try to parse as SSD configuration
    if(startsWith(sub, "ssd://"))
    {
        explodeSSD(sub, nodes);
        processed = true;
    }

    //try to parse as clash configuration
    try
    {
        if(!processed && regFind(sub, "\"?(Proxy|proxies)\"?:"))
        {
            regGetMatch(sub, R"(^(?:Proxy|proxies):$\s(?:(?:^ +?.*$| *?-.*$|)\s?)+)", 1, &sub);
            Node yamlnode = Load(sub);
            if(yamlnode.size() && (yamlnode["Proxy"].IsDefined() || yamlnode["proxies"].IsDefined()))
            {
                explodeClash(yamlnode, nodes);
                processed = true;
            }
        }
    }
    catch (std::exception &e)
    {
        writeLog(0, std::string("Clash YAML subscription fallback: ") + e.what(), LOG_LEVEL_DEBUG);
    }

    //try to parse as surge configuration
    if(!processed && explodeSurge(sub, nodes))
    {
        processed = true;
    }

    //try to parse as normal subscription
    if(!processed)
    {
        std::string decoded = urlSafeBase64Decode(sub);
        if(regFind(decoded, "(?:vmess|vless|ss|ssr|trojan|trojan-go|hysteria|hy|hysteria2|hy2|tuic|wireguard|wg|anytls|onesocks|os|heysocks|xhttp|mierus|ssh|naive\\+https|naive\\+quic)://") ||
           regFind(decoded, "(?:vmess|vless|shadowsocks|http|trojan|hysteria2|anytls|mieru)\\s*?="))
        {
            sub = decoded;
        }
        else if(regFind(sub, "(?:vmess|vless|ss|ssr|trojan|trojan-go|hysteria|hy|hysteria2|hy2|tuic|wireguard|wg|anytls|onesocks|os|heysocks|xhttp|mierus|ssh|naive\\+https|naive\\+quic)://"))
        {
            // raw plain text subscription, keep sub
        }
        else
        {
            sub = decoded;
        }
        if(regFind(sub, "(vmess|vless|shadowsocks|http|trojan|hysteria2|anytls|mieru)\\s*?="))
        {
            if(explodeSurge(sub, nodes))
                return;
        }
        strstream << sub;
        char delimiter = count(sub.begin(), sub.end(), '\n') < 1 ? count(sub.begin(), sub.end(), '\r') < 1 ? ' ' : '\r' : '\n';
        while(getline(strstream, strLink, delimiter))
        {
            Proxy node;
            if(strLink.rfind('\r') != std::string::npos)
                strLink.erase(strLink.size() - 1);
            explode(strLink, node);
            if(strLink.empty() || node.Type == ProxyType::Unknown)
            {
                continue;
            }
            nodes.emplace_back(std::move(node));
        }
    }
}
