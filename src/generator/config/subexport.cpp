#include <algorithm>
#include <iostream>
#include <numeric>
#include <cmath>
#include <climits>
#include <cctype>
#include <cstdint>
#include <sstream>
#include <unordered_set>

#include "config/regmatch.h"
#include "generator/config/subexport.h"
#include "generator/template/templates.h"
#include "handler/settings.h"
#include "parser/config/proxy.h"
#include "script/script_quickjs.h"
#include "utils/base64/base64.h"
#include "utils/bitwise.h"
#include "utils/file_extra.h"
#include "utils/ini_reader/ini_reader.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/rapidjson_extra.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"
#include "utils/system.h"
#include "utils/urlencode.h"
#include "utils/yamlcpp_extra.h"
#include "external_rules.h"
#include "nodemanip.h"
#include "ruleconvert.h"

extern string_array ss_ciphers, ssr_ciphers;

const string_array clashr_protocols = {"origin", "auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b"};
const string_array clashr_obfs = {"plain", "http_simple", "http_post", "random_head", "tls1.2_ticket_auth", "tls1.2_ticket_fastauth"};
const string_array clash_ssr_ciphers = {"rc4-md5", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "chacha20-ietf", "xchacha20", "none"};

std::string vmessLinkConstruct(const std::string &remarks, const std::string &add, const std::string &port, const std::string &type, const std::string &id, const std::string &aid, const std::string &net, const std::string &path, const std::string &host, const std::string &tls)
{
    rapidjson::StringBuffer sb;
    rapidjson::Writer<rapidjson::StringBuffer> writer(sb);
    writer.StartObject();
    writer.Key("v");
    writer.String("2");
    writer.Key("ps");
    writer.String(remarks.data());
    writer.Key("add");
    writer.String(add.data());
    writer.Key("port");
    writer.String(port.data());
    writer.Key("type");
    writer.String(type.empty() ? "none" : type.data());
    writer.Key("id");
    writer.String(id.data());
    writer.Key("aid");
    writer.String(aid.data());
    writer.Key("net");
    writer.String(net.empty() ? "tcp" : net.data());
    writer.Key("path");
    writer.String(path.data());
    writer.Key("host");
    writer.String(host.data());
    writer.Key("tls");
    writer.String(tls.data());
    writer.EndObject();
    return sb.GetString();
}

namespace
{
std::string stripHostBrackets(const std::string &host)
{
    std::string trimmed = trim(host);
    if (trimmed.size() >= 2 && trimmed.front() == '[' && trimmed.back() == ']')
        return trimmed.substr(1, trimmed.size() - 2);
    return trimmed;
}

std::string formatHostPort(const std::string &host, const std::string &port)
{
    std::string clean = stripHostBrackets(host);
    if (clean.find(':') != std::string::npos)
        return "[" + clean + "]:" + port;
    return clean + ":" + port;
}

int parseBandwidthMbpsValue(const std::string &bw)
{
    std::string trimmed = trim(bw);
    if (trimmed.empty())
        return 0;
    std::string lower = toLower(trimmed);
    double multiplier = 1.0;
    if (lower.find("gbps") != std::string::npos || (!lower.empty() && lower.back() == 'g'))
        multiplier = 1000.0;
    else if (lower.find("kbps") != std::string::npos || (!lower.empty() && lower.back() == 'k'))
        multiplier = 0.001;

    std::string num_str;
    bool seen_dot = false;
    for (unsigned char ch : trimmed)
    {
        if (std::isdigit(ch))
            num_str.push_back(static_cast<char>(ch));
        else if (ch == '.' && !seen_dot)
        {
            seen_dot = true;
            num_str.push_back('.');
        }
        else if (!num_str.empty())
            break;
    }
    if (num_str.empty())
        return 0;
    double value = std::strtod(num_str.c_str(), nullptr) * multiplier;
    if (value <= 0.0)
        return 0;
    int rounded = static_cast<int>(std::lround(value));
    return rounded > 0 ? rounded : 1;
}

std::vector<uint8_t> parseWireGuardReservedBytes(const std::string &raw)
{
    std::vector<uint8_t> bytes;
    std::string trimmed = trim(raw);
    if (trimmed.empty())
        return bytes;

    // Normalize comma/slash/whitespace delimiters into spaces for numeric list parsing.
    std::string normalized;
    normalized.reserve(trimmed.size());
    for (char ch : trimmed)
    {
        if (ch == ',' || ch == '/' || ch == '\t' || ch == '\r' || ch == '\n')
            normalized.push_back(' ');
        else
            normalized.push_back(ch);
    }

    string_array tokens = split(normalized, " ");
    bool all_numeric = true;
    for (const std::string &tok : tokens)
    {
        std::string item = trim(tok);
        if (item.empty())
            continue;
        if (!std::all_of(item.begin(), item.end(), [](unsigned char ch) { return std::isdigit(ch); }))
        {
            all_numeric = false;
            bytes.clear();
            break;
        }
        int val = to_int(item, -1);
        if (val < 0 || val > 255)
        {
            all_numeric = false;
            bytes.clear();
            break;
        }
        bytes.push_back(static_cast<uint8_t>(val));
    }
    if (all_numeric && !bytes.empty())
        return bytes;

    // Accept base64-encoded 3-byte client-id used by WARP configs.
    std::string decoded = urlSafeBase64Decode(trimmed);
    if (!decoded.empty() && decoded.size() <= 4)
    {
        for (unsigned char ch : decoded)
            bytes.push_back(static_cast<uint8_t>(ch));
    }
    return bytes;
}

std::vector<std::pair<std::string, std::string>> parseFakeNetMap(const std::string &raw)
{
    std::vector<std::pair<std::string, std::string>> pairs;
    std::string trimmed = trim(raw);
    if (trimmed.empty())
        return pairs;

    if (trimmed.front() == '{')
    {
        rapidjson::Document doc;
        doc.Parse(trimmed.c_str());
        if (!doc.HasParseError() && doc.IsObject())
        {
            for (auto it = doc.MemberBegin(); it != doc.MemberEnd(); ++it)
            {
                if (it->value.IsString())
                {
                    std::string key = trim(it->name.GetString());
                    std::string val = trim(it->value.GetString());
                    if (!key.empty() && !val.empty())
                        pairs.emplace_back(key, val);
                }
            }
            return pairs;
        }
    }

    std::string normalized = replaceAllDistinct(trimmed, ";", ",");
    normalized = replaceAllDistinct(normalized, "&", ",");
    for (const std::string &item : split(normalized, ","))
    {
        std::string entry = trim(item);
        if (entry.empty())
            continue;
        string_size sep = entry.find('=');
        if (sep == std::string::npos)
            sep = entry.find(':');
        if (sep == std::string::npos)
            continue;
        std::string key = trim(entry.substr(0, sep));
        std::string val = trim(entry.substr(sep + 1));
        if (!key.empty() && !val.empty())
            pairs.emplace_back(key, val);
    }
    return pairs;
}

void appendYamlAlpn(YAML::Node &node, const string_array &alpn)
{
    if (alpn.empty())
        return;
    YAML::Node alpnNode;
    for (const auto &a : alpn)
        alpnNode.push_back(a);
    node["alpn"] = alpnNode;
}

void recordGenerationOutcome(TargetGenerationStats &stats, ProxyType type, bool emitted)
{
    if (emitted)
    {
        ++stats.emitted_nodes;
        return;
    }
    ++stats.skipped_nodes;
    std::string proto = getProxyTypeName(type);
    if (std::find(stats.skipped_protocols.begin(), stats.skipped_protocols.end(), proto) == stats.skipped_protocols.end())
        stats.skipped_protocols.emplace_back(std::move(proto));
}

YAML::Node buildProviderYamlNode(const std::vector<ProxyProvider> &providers, const extra_settings &ext)
{
    YAML::Node provider_node;
    for (const ProxyProvider &p : providers)
    {
        YAML::Node single;
        single["type"] = "http";
        single["url"] = p.url;
        single["interval"] = static_cast<int>(p.interval);
        if (p.proxy_direct)
            single["proxy"] = "DIRECT";
        if (!p.path.empty())
            single["path"] = p.path;
        if (!p.filter.empty())
            single["filter"] = p.filter;
        if (!p.exclude_filter.empty())
            single["exclude-filter"] = p.exclude_filter;

        YAML::Node health_check;
        health_check["enable"] = true;
        health_check["url"] = "https://www.gstatic.com/generate_204";
        health_check["interval"] = 300;
        single["health-check"] = health_check;

        if (!ext.skip_cert_verify.is_undef() || !ext.udp.is_undef())
        {
            YAML::Node override_node;
            if (!ext.skip_cert_verify.is_undef())
                override_node["skip-cert-verify"] = ext.skip_cert_verify.get();
            if (!ext.udp.is_undef())
                override_node["udp"] = ext.udp.get();
            single["override"] = override_node;
        }
        provider_node[p.name] = single;
    }
    return provider_node;
}

void populateGroupProviderUse(const ProxyGroupConfig &group_cfg,
                              const std::vector<ProxyProvider> &providers,
                              YAML::Node &singlegroup)
{
    if (providers.empty())
        return;

    string_array regex_patterns;
    std::vector<std::string> matched_providers;
    for (const std::string &rule : group_cfg.Proxies)
    {
        if (rule.empty() || startsWith(rule, "[]") || startsWith(rule, "script:"))
            continue;
        if (startsWith(rule, "!!GROUP="))
        {
            std::string target, pattern;
            static const std::string group_regex = R"(^!!GROUP=(.+?)(?:!!(.*))?$)";
            regGetMatch(rule, group_regex, 3, 0, &target, &pattern);
            for (const ProxyProvider &p : providers)
            {
                if (!target.empty() && regFind(p.tag, target) &&
                    std::find(matched_providers.begin(), matched_providers.end(), p.name) == matched_providers.end())
                    matched_providers.push_back(p.name);
            }
            if (!pattern.empty())
                regex_patterns.push_back(pattern);
            continue;
        }
        if (startsWith(rule, "!!"))
            continue;
        regex_patterns.push_back(rule);
    }

    if (matched_providers.empty() && regex_patterns.empty())
        return;

    YAML::Node use_node;
    if (!matched_providers.empty())
    {
        for (const std::string &name : matched_providers)
            use_node.push_back(name);
    }
    else
    {
        for (const ProxyProvider &p : providers)
        {
            if (p.groupId >= 0)
                use_node.push_back(p.name);
        }
    }
    if (use_node.size() > 0)
        singlegroup["use"] = use_node;
    if (!regex_patterns.empty())
        singlegroup["filter"] = join(regex_patterns, "`");
}

void emitClashYamlNode(YAML::Emitter &out, const YAML::Node &node)
{
    switch (node.Type())
    {
    case YAML::NodeType::Null:
        out << YAML::Null;
        break;
    case YAML::NodeType::Scalar:
    {
        const std::string &scalar = node.Scalar();
        if (node.Tag() == "tag:yaml.org,2002:str" || (!scalar.empty() && scalar.front() == ':'))
            out << YAML::DoubleQuoted << scalar;
        else if (!node.Tag().empty() && node.Tag() != "?" && node.Tag() != "!")
            out << YAML::LocalTag(node.Tag()) << scalar;
        else
            out << scalar;
        break;
    }
    case YAML::NodeType::Sequence:
        if (node.Style() == YAML::EmitterStyle::Flow)
            out << YAML::Flow;
        else if (node.Style() == YAML::EmitterStyle::Block)
            out << YAML::Block;
        out << YAML::BeginSeq;
        for (const auto &item : node)
            emitClashYamlNode(out, item);
        out << YAML::EndSeq;
        break;
    case YAML::NodeType::Map:
        if (node.Style() == YAML::EmitterStyle::Flow)
            out << YAML::Flow;
        else if (node.Style() == YAML::EmitterStyle::Block)
            out << YAML::Block;
        out << YAML::BeginMap;
        for (const auto &kv : node)
        {
            out << YAML::Key;
            emitClashYamlNode(out, kv.first);
            out << YAML::Value;
            emitClashYamlNode(out, kv.second);
        }
        out << YAML::EndMap;
        break;
    default:
        break;
    }
}

void insertSectionBeforeKey(std::string &yaml_str,
                            const std::string &section_key,
                            const std::string &section_yaml,
                            const std::string &anchor_key)
{
    std::string content = section_yaml;
    if (startsWith(content, "---"))
    {
        size_t newline_pos = content.find('\n');
        content = (newline_pos != std::string::npos) ? content.substr(newline_pos + 1) : std::string();
    }
    if (content.empty())
        return;

    std::string block = section_key + ":\n";
    std::istringstream stream(content);
    std::string line;
    while (std::getline(stream, line))
    {
        if (!line.empty())
            block += "  " + line + "\n";
        else
            block += "\n";
    }
    if (block.back() != '\n')
        block += "\n";

    size_t pos = yaml_str.find("\n" + anchor_key);
    if (pos != std::string::npos)
        pos += 1;
    else if (startsWith(yaml_str, anchor_key))
        pos = 0;

    if (pos != std::string::npos)
        yaml_str.insert(pos, block);
    else
    {
        if (!yaml_str.empty() && yaml_str.back() != '\n')
            yaml_str.push_back('\n');
        yaml_str += block;
    }
}
} // namespace

std::string dumpClashYaml(const YAML::Node &node)
{
    YAML::Emitter out;
    emitClashYamlNode(out, node);
    return out.good() ? std::string(out.c_str()) + "\n" : YAML::Dump(node);
}

bool matchRange(const std::string &range, int target)
{
    string_array vArray = split(range, ",");
    bool match = false;
    std::string range_begin_str, range_end_str;
    int range_begin, range_end;
    static const std::string reg_num = "-?\\d+", reg_range = "(\\d+)-(\\d+)", reg_not = "\\!-?(\\d+)", reg_not_range = "\\!(\\d+)-(\\d+)", reg_less = "(\\d+)-", reg_more = "(\\d+)\\+";
    for(std::string &x : vArray)
    {
        if(regMatch(x, reg_num))
        {
            if(to_int(x, INT_MAX) == target)
                match = true;
        }
        else if(regMatch(x, reg_range))
        {
            regGetMatch(x, reg_range, 3, 0, &range_begin_str, &range_end_str);
            range_begin = to_int(range_begin_str, INT_MAX);
            range_end = to_int(range_end_str, INT_MIN);
            if(target >= range_begin && target <= range_end)
                match = true;
        }
        else if(regMatch(x, reg_not))
        {
            match = true;
            if(to_int(regReplace(x, reg_not, "$1"), INT_MAX) == target)
                match = false;
        }
        else if(regMatch(x, reg_not_range))
        {
            match = true;
            regGetMatch(x, reg_range, 3, 0, &range_begin_str, &range_end_str);
            range_begin = to_int(range_begin_str, INT_MAX);
            range_end = to_int(range_end_str, INT_MIN);
            if(target >= range_begin && target <= range_end)
                match = false;
        }
        else if(regMatch(x, reg_less))
        {
            if(to_int(regReplace(x, reg_less, "$1"), INT_MAX) >= target)
                match = true;
        }
        else if(regMatch(x, reg_more))
        {
            if(to_int(regReplace(x, reg_more, "$1"), INT_MIN) <= target)
                match = true;
        }
    }
    return match;
}

bool applyMatcher(const std::string &rule, std::string &real_rule, const Proxy &node)
{
    std::string target, ret_real_rule;
    static const std::string groupid_regex = R"(^!!(?:GROUPID|INSERT)=([\d\-+!,]+)(?:!!(.*))?$)", group_regex = R"(^!!(?:GROUP)=(.+?)(?:!!(.*))?$)";
    static const std::string type_regex = R"(^!!(?:TYPE)=(.+?)(?:!!(.*))?$)", port_regex = R"(^!!(?:PORT)=(.+?)(?:!!(.*))?$)", server_regex = R"(^!!(?:SERVER)=(.+?)(?:!!(.*))?$)";
    static const std::map<ProxyType, const char *> types = {
        {ProxyType::Shadowsocks,  "SS"},
        {ProxyType::ShadowsocksR, "SSR"},
        {ProxyType::VMess,        "VMESS"},
        {ProxyType::Trojan,       "TROJAN"},
        {ProxyType::Snell,        "SNELL"},
        {ProxyType::HTTP,         "HTTP"},
        {ProxyType::HTTPS,        "HTTPS"},
        {ProxyType::SOCKS5,       "SOCKS5"},
        {ProxyType::WireGuard,    "WIREGUARD"},
        {ProxyType::Hysteria,     "HYSTERIA"},
        {ProxyType::Hysteria2,    "HYSTERIA2"},
        {ProxyType::AnyTLS,       "ANYTLS"},
        {ProxyType::VLESS,        "VLESS"},
        {ProxyType::OneSocks,     "ONESOCKS"},
        {ProxyType::HeySocks,     "HEYSOCKS"},
        {ProxyType::TUIC,         "TUIC"},
        {ProxyType::Mieru,        "MIERU"},
        {ProxyType::SSH,          "SSH"},
        {ProxyType::Naive,        "NAIVE"}
    };
    if(startsWith(rule, "!!GROUP="))
    {
        regGetMatch(rule, group_regex, 3, 0, &target, &ret_real_rule);
        real_rule = ret_real_rule;
        return regFind(node.Group, target);
    }
    else if(startsWith(rule, "!!GROUPID=") || startsWith(rule, "!!INSERT="))
    {
        int dir = startsWith(rule, "!!INSERT=") ? -1 : 1;
        regGetMatch(rule, groupid_regex, 3, 0, &target, &ret_real_rule);
        real_rule = ret_real_rule;
        return matchRange(target, dir * node.GroupId);
    }
    else if(startsWith(rule, "!!TYPE="))
    {
        regGetMatch(rule, type_regex, 3, 0, &target, &ret_real_rule);
        real_rule = ret_real_rule;
        if(node.Type == ProxyType::Unknown)
            return false;
        return regMatch(types.at(node.Type), target);
    }
    else if(startsWith(rule, "!!PORT="))
    {
        regGetMatch(rule, port_regex, 3, 0, &target, &ret_real_rule);
        real_rule = ret_real_rule;
        return matchRange(target, node.Port);
    }
    else if(startsWith(rule, "!!SERVER="))
    {
        regGetMatch(rule, server_regex, 3, 0, &target, &ret_real_rule);
        real_rule = ret_real_rule;
        return regFind(node.Hostname, target);
    }
    else
        real_rule = rule;
    return true;
}

void processRemark(std::string &remark, const string_array &remarks_list, bool proc_comma = true)
{
    // Replace every '=' with '-' in the remark string to avoid parse errors from the clients.
    //     Surge is tested to yield an error when handling '=' in the remark string, 
    //     not sure if other clients have the same problem.
    std::replace(remark.begin(), remark.end(), '=', '-');

    if(proc_comma)
    {
        if(remark.find(',') != std::string::npos)
        {
            remark.insert(0, "\"");
            remark.append("\"");
        }
    }
    std::string tempRemark = remark;
    int cnt = 2;
    while(std::find(remarks_list.cbegin(), remarks_list.cend(), tempRemark) != remarks_list.cend())
    {
        tempRemark = remark + " " + std::to_string(cnt);
        cnt++;
    }
    remark = tempRemark;
}

void groupGenerate(const std::string &rule, std::vector<Proxy> &nodelist, string_array &filtered_nodelist, bool add_direct, extra_settings &ext)
{
    std::string real_rule;
    if(startsWith(rule, "[]") && add_direct)
    {
        filtered_nodelist.emplace_back(rule.substr(2));
    }
#ifndef NO_JS_RUNTIME
    else if(startsWith(rule, "script:") && ext.authorized)
    {
        script_safe_runner(ext.js_runtime, ext.js_context, [&](qjs::Context &ctx){
            std::string script = fileGet(rule.substr(7), true);
            try
            {
                ctx.eval(script);
                auto filter = (std::function<std::string(const std::vector<Proxy>&)>) ctx.eval("filter");
                std::string result_list = filter(nodelist);
                filtered_nodelist = split(regTrim(result_list), "\n");
            }
            catch (qjs::exception)
            {
                script_print_stack(ctx);
            }
        }, global.scriptCleanContext);
    }
#endif // NO_JS_RUNTIME
    else
    {
        for(Proxy &x : nodelist)
        {
            if(applyMatcher(rule, real_rule, x) && (real_rule.empty() || regFind(x.Remark, real_rule)) && std::find(filtered_nodelist.begin(), filtered_nodelist.end(), x.Remark) == filtered_nodelist.end())
                filtered_nodelist.emplace_back(x.Remark);
        }
    }
}

void proxyToClash(std::vector<Proxy> &nodes, YAML::Node &yamlnode, const ProxyGroupConfigs &extra_proxy_group, bool clashR, extra_settings &ext)
{
    YAML::Node proxies, original_groups;
    std::vector<Proxy> nodelist;
    string_array remarks_list;
    /// proxies style
    bool proxy_block = false, proxy_compact = false, group_block = false, group_compact = false;
    switch(hash_(ext.clash_proxies_style))
    {
    case "block"_hash:
        proxy_block = true;
        break;
    default:
    case "flow"_hash:
        break;
    case "compact"_hash:
        proxy_compact = true;
        break;
    }
    switch(hash_(ext.clash_proxy_groups_style))
    {
        case "block"_hash:
            group_block = true;
            break;
        default:
        case "flow"_hash:
            break;
        case "compact"_hash:
            group_compact = true;
            break;
    }

    for(Proxy &x : nodes)
    {
        YAML::Node singleproxy;

        std::string type = getProxyTypeName(x.Type);
        std::string pluginopts = replaceAllDistinct(x.PluginOption, ";", "&");
        if(ext.append_proxy_type)
            x.Remark = "[" + type + "] " + x.Remark;

        processRemark(x.Remark, remarks_list, false);

        tribool udp = ext.udp, tfo = ext.tfo, scv = ext.skip_cert_verify;
        udp.define(x.UDP);
        tfo.define(x.TCPFastOpen);
        scv.define(x.AllowInsecure);

        singleproxy["name"] = x.Remark;
        singleproxy["server"] = trimOf(trimOf(x.Hostname, '['), ']');
        singleproxy["port"] = x.Port;

        switch(x.Type)
        {
        case ProxyType::Shadowsocks:
            //latest clash core removed support for chacha20 encryption
            if(ext.filter_deprecated && x.EncryptMethod == "chacha20")
                continue;
            singleproxy["type"] = "ss";
            singleproxy["cipher"] = x.EncryptMethod;
            singleproxy["password"] = x.Password;
            if(std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) && !x.Password.empty())
                singleproxy["password"].SetTag("tag:yaml.org,2002:str");
            if(!x.UDPOverTCP.is_undef() && x.UDPOverTCP.get())
            {
                singleproxy["udp-over-tcp"] = true;
                singleproxy["udp-over-tcp-version"] = (x.UDPOverTCPVersion == 0 ? 1 : x.UDPOverTCPVersion);
            }
            switch(hash_(x.Plugin))
            {
            case "simple-obfs"_hash:
            case "obfs-local"_hash:
            case "obfs"_hash:
                singleproxy["plugin"] = "obfs";
                singleproxy["plugin-opts"]["mode"] = urlDecode(getUrlArg(pluginopts, "obfs"));
                singleproxy["plugin-opts"]["host"] = urlDecode(getUrlArg(pluginopts, "obfs-host"));
                break;
            case "v2ray-plugin"_hash:
            {
                singleproxy["plugin"] = "v2ray-plugin";
                std::string p_mode = urlDecode(getUrlArg(pluginopts, "mode"));
                std::string p_host = urlDecode(getUrlArg(pluginopts, "host"));
                std::string p_path = urlDecode(getUrlArg(pluginopts, "path"));
                if(!p_mode.empty())
                    singleproxy["plugin-opts"]["mode"] = p_mode;
                if(!p_host.empty())
                    singleproxy["plugin-opts"]["host"] = p_host;
                if(!p_path.empty())
                    singleproxy["plugin-opts"]["path"] = p_path;
                singleproxy["plugin-opts"]["tls"] = pluginopts.find("tls") != std::string::npos;
                singleproxy["plugin-opts"]["mux"] = pluginopts.find("mux") != std::string::npos;
                if(!scv.is_undef())
                    singleproxy["plugin-opts"]["skip-cert-verify"] = scv.get();
                break;
            }
            }
            break;
        case ProxyType::VMess:
            singleproxy["type"] = "vmess";
            singleproxy["uuid"] = x.UserId;
            singleproxy["alterId"] = x.AlterId;
            singleproxy["cipher"] = x.EncryptMethod;
            singleproxy["tls"] = x.TLSSecure;
            if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if(!x.ServerName.empty())
                singleproxy["servername"] = x.ServerName;
            if(!x.Fingerprint.empty())
                singleproxy["client-fingerprint"] = x.Fingerprint;
            if(!x.Alpn.empty())
            {
                YAML::Node alpnNode;
                for(const auto &a : x.Alpn)
                    alpnNode.push_back(a);
                singleproxy["alpn"] = alpnNode;
            }
            switch(hash_(x.TransferProtocol))
            {
            case "tcp"_hash:
                break;
            case "ws"_hash:
                singleproxy["network"] = x.TransferProtocol;
                if(ext.clash_new_field_name)
                {
                    singleproxy["ws-opts"]["path"] = x.Path;
                    if(!x.Host.empty())
                        singleproxy["ws-opts"]["headers"]["Host"] = x.Host;
                    if(!x.Edge.empty())
                        singleproxy["ws-opts"]["headers"]["Edge"] = x.Edge;
                }
                else
                {
                    singleproxy["ws-path"] = x.Path;
                    if(!x.Host.empty())
                        singleproxy["ws-headers"]["Host"] = x.Host;
                    if(!x.Edge.empty())
                        singleproxy["ws-headers"]["Edge"] = x.Edge;
                }
                break;
            case "http"_hash:
                singleproxy["network"] = x.TransferProtocol;
                singleproxy["http-opts"]["method"] = "GET";
                singleproxy["http-opts"]["path"].push_back(x.Path);
                if(!x.Host.empty())
                    singleproxy["http-opts"]["headers"]["Host"].push_back(x.Host);
                if(!x.Edge.empty())
                    singleproxy["http-opts"]["headers"]["Edge"].push_back(x.Edge);
                break;
            case "h2"_hash:
                singleproxy["network"] = x.TransferProtocol;
                singleproxy["h2-opts"]["path"] = x.Path;
                if(!x.Host.empty())
                    singleproxy["h2-opts"]["host"].push_back(x.Host);
                break;
            case "grpc"_hash:
                singleproxy["network"] = x.TransferProtocol;
                singleproxy["servername"] = x.Host;
                singleproxy["grpc-opts"]["grpc-service-name"] = x.Path;
                break;
            default:
                continue;
            }
            break;
        case ProxyType::ShadowsocksR:
            //ignoring all nodes with unsupported obfs, protocols and encryption
            if(ext.filter_deprecated)
            {
                if(!clashR && std::find(clash_ssr_ciphers.cbegin(), clash_ssr_ciphers.cend(), x.EncryptMethod) == clash_ssr_ciphers.cend())
                    continue;
                if(std::find(clashr_protocols.cbegin(), clashr_protocols.cend(), x.Protocol) == clashr_protocols.cend())
                    continue;
                if(std::find(clashr_obfs.cbegin(), clashr_obfs.cend(), x.OBFS) == clashr_obfs.cend())
                    continue;
            }

            singleproxy["type"] = "ssr";
            singleproxy["cipher"] = x.EncryptMethod == "none" ? "dummy" : x.EncryptMethod;
            singleproxy["password"] = x.Password;
            if(std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) && !x.Password.empty())
                singleproxy["password"].SetTag("tag:yaml.org,2002:str");
            singleproxy["protocol"] = x.Protocol;
            singleproxy["obfs"] = x.OBFS;
            if(clashR)
            {
                singleproxy["protocolparam"] = x.ProtocolParam;
                singleproxy["obfsparam"] = x.OBFSParam;
            }
            else
            {
                singleproxy["protocol-param"] = x.ProtocolParam;
                singleproxy["obfs-param"] = x.OBFSParam;
            }
            break;
        case ProxyType::SOCKS5:
            singleproxy["type"] = "socks5";
            if(!x.Username.empty())
                singleproxy["username"] = x.Username;
            if(!x.Password.empty())
            {
                singleproxy["password"] = x.Password;
                if(std::all_of(x.Password.begin(), x.Password.end(), ::isdigit))
                    singleproxy["password"].SetTag("tag:yaml.org,2002:str");
            }
            if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            break;
        case ProxyType::HTTP:
        case ProxyType::HTTPS:
            singleproxy["type"] = "http";
            if(!x.Username.empty())
                singleproxy["username"] = x.Username;
            if(!x.Password.empty())
            {
                singleproxy["password"] = x.Password;
                if(std::all_of(x.Password.begin(), x.Password.end(), ::isdigit))
                    singleproxy["password"].SetTag("tag:yaml.org,2002:str");
            }
            singleproxy["tls"] = x.TLSSecure;
            if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            break;
        case ProxyType::Trojan:
            singleproxy["type"] = "trojan";
            singleproxy["password"] = x.Password;
            if(!x.SNI.empty())
                singleproxy["sni"] = x.SNI;
            else if(!x.ServerName.empty())
                singleproxy["sni"] = x.ServerName;
            else if(!x.Host.empty())
                singleproxy["sni"] = x.Host;
            if(std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) && !x.Password.empty())
                singleproxy["password"].SetTag("tag:yaml.org,2002:str");
            if(!x.Alpn.empty())
            {
                YAML::Node alpnNode;
                for(const auto &a : x.Alpn)
                    alpnNode.push_back(a);
                singleproxy["alpn"] = alpnNode;
            }
            if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            else if(!x.AllowInsecure.is_undef())
                singleproxy["skip-cert-verify"] = x.AllowInsecure.get();
            if(!x.Fingerprint.empty())
                singleproxy["client-fingerprint"] = x.Fingerprint;
            else if(!x.RealityPublicKey.empty())
                singleproxy["client-fingerprint"] = "chrome";
            if(!x.RealityPublicKey.empty())
                singleproxy["reality-opts"]["public-key"] = x.RealityPublicKey;
            if(!x.RealityShortId.empty())
                singleproxy["reality-opts"]["short-id"] = x.RealityShortId;
            if(!x.RealitySpiderX.empty())
                singleproxy["reality-opts"]["spider-x"] = x.RealitySpiderX;
            if(!x.Flow.empty())
                singleproxy["flow"] = x.Flow;
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            else
                singleproxy["udp"] = true;
            switch(hash_(x.TransferProtocol))
            {
            case "tcp"_hash:
                singleproxy["network"] = "tcp";
                break;
            case "grpc"_hash:
                singleproxy["network"] = x.TransferProtocol;
                if(!x.Path.empty())
                    singleproxy["grpc-opts"]["grpc-service-name"] = x.Path;
                break;
            case "ws"_hash:
                singleproxy["network"] = x.TransferProtocol;
                singleproxy["ws-opts"]["path"] = x.Path.empty() ? "/" : x.Path;
                if(!x.Host.empty())
                    singleproxy["ws-opts"]["headers"]["Host"] = x.Host;
                break;
            }
            break;
        case ProxyType::Snell:
            if (x.SnellVersion >= 4)
                continue;
            singleproxy["type"] = "snell";
            singleproxy["psk"] = x.Password;
            if(x.SnellVersion != 0)
                singleproxy["version"] = x.SnellVersion;
            if(!x.OBFS.empty())
            {
                singleproxy["obfs-opts"]["mode"] = x.OBFS;
                if(!x.Host.empty())
                    singleproxy["obfs-opts"]["host"] = x.Host;
            }
            if(std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) && !x.Password.empty())
                singleproxy["psk"].SetTag("tag:yaml.org,2002:str");
            break;
        case ProxyType::WireGuard:
            singleproxy["type"] = "wireguard";
            singleproxy["public-key"] = x.PublicKey;
            singleproxy["private-key"] = x.PrivateKey;
            singleproxy["ip"] = x.SelfIP;
            if(!x.SelfIPv6.empty())
                singleproxy["ipv6"] = x.SelfIPv6;
            if(!x.PreSharedKey.empty())
                singleproxy["preshared-key"] = x.PreSharedKey;
            if(!x.DnsServers.empty())
                singleproxy["dns"] = x.DnsServers;
            if(!x.AllowedIPs.empty())
            {
                YAML::Node allowed;
                for (const std::string &cidr : split(x.AllowedIPs, ","))
                {
                    std::string trimmed = trim(cidr);
                    if (!trimmed.empty())
                        allowed.push_back(trimmed);
                }
                if (allowed.size() > 0)
                    singleproxy["allowed-ips"] = allowed;
            }
            if(!x.ClientId.empty())
            {
                std::vector<uint8_t> reserved = parseWireGuardReservedBytes(x.ClientId);
                if (!reserved.empty())
                {
                    YAML::Node resNode;
                    for (uint8_t byte_val : reserved)
                        resNode.push_back(static_cast<int>(byte_val));
                    singleproxy["reserved"] = resNode;
                }
            }
            if(x.Mtu > 0)
                singleproxy["mtu"] = x.Mtu;
            break;
        case ProxyType::Hysteria:
            singleproxy["type"] = "hysteria";
            if (!x.Ports.empty())
                singleproxy["ports"] = x.Ports;
            if (!x.Protocol.empty())
                singleproxy["protocol"] = x.Protocol;
            if (!x.OBFSParam.empty())
                singleproxy["obfs-protocol"] = x.OBFSParam;
            if (!x.Up.empty())
                singleproxy["up"] = x.Up;
            if (x.UpSpeed)
                singleproxy["up-speed"] = x.UpSpeed;
            if (!x.Down.empty())
                singleproxy["down"] = x.Down;
            if (x.DownSpeed)
                singleproxy["down-speed"] = x.DownSpeed;
            if (!x.AuthStr.empty())
            {
                singleproxy["auth-str"] = x.AuthStr;
                singleproxy["auth"] = base64Encode(x.AuthStr);
            }
            if (!x.OBFS.empty())
                singleproxy["obfs"] = x.OBFS;
            if (!x.SNI.empty())
                singleproxy["sni"] = x.SNI;
            if (!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if (!x.Fingerprint.empty())
                singleproxy["fingerprint"] = x.Fingerprint;
            if (!x.Alpn.empty())
                singleproxy["alpn"] = x.Alpn;
            if (!x.Ca.empty())
                singleproxy["ca"] = x.Ca;
            if (!x.CaStr.empty())
                singleproxy["ca-str"] = x.CaStr;
            if (x.RecvWindowConn)
                singleproxy["recv-window-conn"] = x.RecvWindowConn;
            if (x.RecvWindow)
                singleproxy["recv-window"] = x.RecvWindow;
            if (!x.DisableMtuDiscovery.is_undef())
                singleproxy["disable-mtu-discovery"] = x.DisableMtuDiscovery.get();
            if (!x.TCPFastOpen.is_undef())
                singleproxy["fast-open"] = x.TCPFastOpen.get();
            if (x.HopInterval)
                singleproxy["hop-interval"] = x.HopInterval;
            break;
        case ProxyType::Hysteria2:
        {
            singleproxy["type"] = "hysteria2";
            if (!x.Ports.empty())
                singleproxy["ports"] = x.Ports;
            int up_mbps = x.UpSpeed > 0 ? x.UpSpeed : parseBandwidthMbpsValue(x.Up);
            int down_mbps = x.DownSpeed > 0 ? x.DownSpeed : parseBandwidthMbpsValue(x.Down);
            if (up_mbps > 0)
                singleproxy["up"] = up_mbps;
            else if (!x.Up.empty())
                singleproxy["up"] = x.Up;
            if (down_mbps > 0)
                singleproxy["down"] = down_mbps;
            else if (!x.Down.empty())
                singleproxy["down"] = x.Down;
            if (!x.Password.empty())
                singleproxy["password"] = x.Password;
            if (!x.OBFS.empty())
                singleproxy["obfs"] = x.OBFS;
            if (!x.OBFSParam.empty())
                singleproxy["obfs-password"] = x.OBFSParam;
            if (!x.SNI.empty())
                singleproxy["sni"] = x.SNI;
            else if (!x.ServerName.empty())
                singleproxy["sni"] = x.ServerName;
            if (!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if (!x.Fingerprint.empty())
                singleproxy["fingerprint"] = x.Fingerprint;
            appendYamlAlpn(singleproxy, x.Alpn);
            if (!x.Ca.empty())
                singleproxy["ca"] = x.Ca;
            if (!x.CaStr.empty())
                singleproxy["ca-str"] = x.CaStr;
            if (x.CWND)
                singleproxy["cwnd"] = x.CWND;
            if (x.HopInterval)
                singleproxy["hop-interval"] = x.HopInterval;
            break;
        }
        case ProxyType::AnyTLS:
            singleproxy["type"] = "anytls";
            singleproxy["password"] = x.Password;
            if (!x.SNI.empty())
                singleproxy["sni"] = x.SNI;
            else if (!x.ServerName.empty())
                singleproxy["sni"] = x.ServerName;
            if (!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if (!x.Fingerprint.empty())
                singleproxy["client-fingerprint"] = x.Fingerprint;
            appendYamlAlpn(singleproxy, x.Alpn);
            if (x.IdleSessionCheckInterval > 0)
                singleproxy["idle-session-check-interval"] = x.IdleSessionCheckInterval;
            if (x.IdleSessionTimeout > 0)
                singleproxy["idle-session-timeout"] = x.IdleSessionTimeout;
            if (x.MinIdleSession > 0)
                singleproxy["min-idle-session"] = x.MinIdleSession;
            if (!udp.is_undef())
                singleproxy["udp"] = udp.get();
            else
                singleproxy["udp"] = true;
            break;
        case ProxyType::VLESS:
            singleproxy["type"] = "vless";
            singleproxy["uuid"] = x.UserId;
            singleproxy["tls"] = x.TLSSecure;
            if(!x.EncryptMethod.empty() && x.EncryptMethod != "none")
                singleproxy["encryption"] = x.EncryptMethod;
            if(!x.Flow.empty())
                singleproxy["flow"] = x.Flow;
            if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            else if(!x.AllowInsecure.is_undef())
                singleproxy["skip-cert-verify"] = x.AllowInsecure.get();
            else
                singleproxy["skip-cert-verify"] = false;
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            else
                singleproxy["udp"] = true;
            if(!x.ServerName.empty())
                singleproxy["servername"] = x.ServerName;
            else if(!x.SNI.empty())
                singleproxy["servername"] = x.SNI;
            appendYamlAlpn(singleproxy, x.Alpn);
            if(!x.Fingerprint.empty())
                singleproxy["client-fingerprint"] = x.Fingerprint;
            else if(!x.RealityPublicKey.empty() || x.Flow == "xtls-rprx-vision")
                singleproxy["client-fingerprint"] = "chrome";
            if(!x.RealityPublicKey.empty())
                singleproxy["reality-opts"]["public-key"] = x.RealityPublicKey;
            if(!x.RealityShortId.empty())
                singleproxy["reality-opts"]["short-id"] = x.RealityShortId;
            if(!x.RealitySpiderX.empty())
                singleproxy["reality-opts"]["spider-x"] = x.RealitySpiderX;
            if(!x.PacketEncoding.empty())
                singleproxy["packet-encoding"] = x.PacketEncoding;
            if(!x.E.is_undef())
                singleproxy["e"] = x.E.get();
            if(!x.H.empty())
                singleproxy["h"] = x.H;
            switch(hash_(x.TransferProtocol))
            {
            case "tcp"_hash:
                singleproxy["network"] = "tcp";
                break;
            case "ws"_hash:
                singleproxy["network"] = x.TransferProtocol;
                singleproxy["ws-opts"]["path"] = x.Path.empty() ? "/" : x.Path;
                if(!x.Host.empty())
                    singleproxy["ws-opts"]["headers"]["Host"] = x.Host;
                break;
            case "h2"_hash:
                singleproxy["network"] = "h2";
                singleproxy["h2-opts"]["path"] = x.Path.empty() ? "/" : x.Path;
                if(!x.Host.empty())
                    singleproxy["h2-opts"]["host"].push_back(x.Host);
                break;
            case "http"_hash:
                singleproxy["network"] = "http";
                singleproxy["http-opts"]["path"].push_back(x.Path.empty() ? "/" : x.Path);
                if(!x.Host.empty())
                    singleproxy["http-opts"]["headers"]["Host"].push_back(x.Host);
                break;
            case "grpc"_hash:
                singleproxy["network"] = x.TransferProtocol;
                if(!x.Path.empty())
                    singleproxy["grpc-opts"]["grpc-service-name"] = x.Path;
                break;
            case "splithttp"_hash:
            case "xhttp"_hash:
                singleproxy["network"] = "xhttp";
                singleproxy["xhttp-opts"]["path"] = x.Path.empty() ? "/" : x.Path;
                if(!x.Host.empty())
                    singleproxy["xhttp-opts"]["headers"]["Host"] = x.Host;
                else if(!x.ServerName.empty())
                    singleproxy["xhttp-opts"]["headers"]["Host"] = x.ServerName;
                if(!x.XhttpMode.empty())
                    singleproxy["xhttp-opts"]["mode"] = x.XhttpMode;
                break;
            case "httpupgrade"_hash:
                singleproxy["network"] = "httpupgrade";
                singleproxy["httpupgrade-opts"]["path"] = x.Path.empty() ? "/" : x.Path;
                if(!x.Host.empty())
                    singleproxy["httpupgrade-opts"]["headers"]["Host"] = x.Host;
                else if(!x.ServerName.empty())
                    singleproxy["httpupgrade-opts"]["headers"]["Host"] = x.ServerName;
                break;
            }
            break;
        case ProxyType::OneSocks:
            singleproxy["type"] = "os";
            singleproxy["cipher"] = x.EncryptMethod.empty() ? "aes-128-ctr" : x.EncryptMethod;
            singleproxy["password"] = x.Password;
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            else
                singleproxy["udp"] = true;
            if(!x.UDPOverTCP.is_undef())
                singleproxy["udp-over-tcp"] = x.UDPOverTCP.get();
            if(x.UDPOverTCPVersion > 0)
                singleproxy["udp-over-tcp-version"] = x.UDPOverTCPVersion;
            if(!x.PaddingLen.empty())
                singleproxy["padding-len"] = x.PaddingLen;
            if(!x.E.is_undef())
                singleproxy["e"] = x.E.get();
            if(!x.H.empty())
                singleproxy["h"] = x.H;
            break;
        case ProxyType::HeySocks:
            singleproxy["type"] = "xhttp";
            singleproxy["cipher"] = x.EncryptMethod.empty() ? "aes-128-ctr" : x.EncryptMethod;
            singleproxy["password"] = x.Password;
            if(!x.UDP.is_undef())
                singleproxy["udp"] = x.UDP.get();
            else
                singleproxy["udp"] = true;
            if(!x.UDPOverTCP.is_undef())
                singleproxy["udp-over-tcp"] = x.UDPOverTCP.get();
            if(x.UDPOverTCPVersion > 0)
                singleproxy["udp-over-tcp-version"] = x.UDPOverTCPVersion;
            if(!x.PaddingLen.empty())
                singleproxy["padding-len"] = x.PaddingLen;
            if(!x.FakeNetTCP.empty() || !x.FakeNetUDP.empty())
            {
                YAML::Node fn;
                if(!x.FakeNetTCP.empty())
                    fn["tcp"] = x.FakeNetTCP;
                if(!x.FakeNetUDP.empty())
                    fn["udp"] = x.FakeNetUDP;
                singleproxy["fake-net"] = fn;
            }
            else if(!x.FakeNet.empty())
            {
                auto fn_pairs = parseFakeNetMap(x.FakeNet);
                if (!fn_pairs.empty())
                {
                    YAML::Node fn;
                    for (const auto &kv : fn_pairs)
                        fn[kv.first] = kv.second;
                    singleproxy["fake-net"] = fn;
                }
                else
                    singleproxy["fake-net"] = x.FakeNet;
            }
            if(!x.Path.empty())
                singleproxy["path"] = x.Path;
            if(!x.E.is_undef())
                singleproxy["e"] = x.E.get();
            if(!x.H.empty())
                singleproxy["h"] = x.H;
            break;
        case ProxyType::TUIC:
            singleproxy["type"] = "tuic";
            singleproxy["uuid"] = x.UserId;
            singleproxy["password"] = x.Password;
            if(!x.SNI.empty())
                singleproxy["sni"] = x.SNI;
            else if(!x.ServerName.empty())
                singleproxy["sni"] = x.ServerName;
            if(!x.Alpn.empty())
            {
                YAML::Node alpnNode;
                for(const auto &a : x.Alpn)
                    alpnNode.push_back(a);
                singleproxy["alpn"] = alpnNode;
            }
            if(!x.CongestionControl.empty())
                singleproxy["congestion-controller"] = x.CongestionControl;
            if(!x.UdpRelayMode.empty())
                singleproxy["udp-relay-mode"] = x.UdpRelayMode;
            if(!x.ReduceRtt.is_undef())
                singleproxy["reduce-rtt"] = x.ReduceRtt.get();
            if(!x.AllowInsecure.is_undef())
                singleproxy["skip-cert-verify"] = x.AllowInsecure.get();
            else if(!scv.is_undef())
                singleproxy["skip-cert-verify"] = scv.get();
            if(!x.DisableSni.is_undef())
                singleproxy["disable-sni"] = x.DisableSni.get();
            if(x.RequestTimeout > 0)
                singleproxy["request-timeout"] = x.RequestTimeout;
            if(!udp.is_undef())
                singleproxy["udp"] = udp.get();
            else
                singleproxy["udp"] = true;
            break;
        case ProxyType::Mieru:
            singleproxy["type"] = "mieru";
            if(!x.Ports.empty())
            {
                singleproxy.remove("port");
                singleproxy["port-range"] = x.Ports;
            }
            singleproxy["transport"] = x.TransferProtocol.empty() ? "TCP" : x.TransferProtocol;
            singleproxy["username"] = x.Username;
            singleproxy["password"] = x.Password;
            if(std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) && !x.Password.empty())
                singleproxy["password"].SetTag("tag:yaml.org,2002:str");
            if(!x.Multiplexing.empty())
                singleproxy["multiplexing"] = x.Multiplexing;
            if(!x.HandshakeMode.empty())
                singleproxy["handshake-mode"] = x.HandshakeMode;
            if(!x.TrafficPattern.empty())
                singleproxy["traffic-pattern"] = x.TrafficPattern;
            break;
        case ProxyType::SSH:
            singleproxy["type"] = "ssh";
            if(!x.Username.empty())
                singleproxy["username"] = x.Username;
            if(!x.Password.empty())
            {
                singleproxy["password"] = x.Password;
                if(std::all_of(x.Password.begin(), x.Password.end(), ::isdigit))
                    singleproxy["password"].SetTag("tag:yaml.org,2002:str");
            }
            if(!x.PrivateKey.empty())
                singleproxy["private-key"] = x.PrivateKey;
            if(!x.PrivateKeyPassphrase.empty())
                singleproxy["private-key-passphrase"] = x.PrivateKeyPassphrase;
            if(!x.HostKey.empty())
                singleproxy["host-key"] = x.HostKey;
            if(!x.HostKeyAlgorithms.empty())
                singleproxy["host-key-algorithms"] = x.HostKeyAlgorithms;
            if(!x.ClientVersion.empty())
                singleproxy["client-version"] = x.ClientVersion;
            if(!x.ServerFingerprint.empty())
                singleproxy["server-fingerprint"] = x.ServerFingerprint;
            break;
        default:
            recordGenerationOutcome(ext.generation_stats, x.Type, false);
            continue;
        }

        // UDP is not supported yet in clash using snell
        // sees in https://dreamacro.github.io/clash/configuration/outbound.html#snell
        if(udp && x.Type != ProxyType::Snell)
            singleproxy["udp"] = true;
        if(!tfo.is_undef())
            singleproxy["tfo"] = tfo.get();
        if(proxy_block)
            singleproxy.SetStyle(YAML::EmitterStyle::Block);
        else
            singleproxy.SetStyle(YAML::EmitterStyle::Flow);
        proxies.push_back(singleproxy);
        remarks_list.emplace_back(x.Remark);
        nodelist.emplace_back(x);
        recordGenerationOutcome(ext.generation_stats, x.Type, true);
    }

    if(proxy_compact)
        proxies.SetStyle(YAML::EmitterStyle::Flow);

    if(ext.nodelist)
    {
        YAML::Node provider;
        provider["proxies"] = proxies;
        yamlnode.reset(provider);
        return;
    }

    const std::string proxies_key = ext.clash_new_field_name ? "proxies" : "Proxy";
    if (!proxies.size() && ext.use_proxy_provider && !ext.providers.empty())
        yamlnode.remove(proxies_key);
    else
        yamlnode[proxies_key] = proxies;

    if (ext.use_proxy_provider && !ext.providers.empty())
        yamlnode["proxy-providers"] = buildProviderYamlNode(ext.providers, ext);


    for(const ProxyGroupConfig &x : extra_proxy_group)
    {
        YAML::Node singlegroup;
        string_array filtered_nodelist;

        singlegroup["name"] = x.Name;
        if (x.Type == ProxyGroupType::Smart)
            singlegroup["type"] = "url-test";
        else
            singlegroup["type"] = x.TypeStr();

        switch(x.Type)
        {
        case ProxyGroupType::Select:
        case ProxyGroupType::Relay:
            break;
        case ProxyGroupType::LoadBalance:
            singlegroup["strategy"] = x.StrategyStr();
            [[fallthrough]];
        case ProxyGroupType::Smart:
            [[fallthrough]];
        case ProxyGroupType::URLTest:
            if(!x.Lazy.is_undef())
                singlegroup["lazy"] = x.Lazy.get();
            [[fallthrough]];
        case ProxyGroupType::Fallback:
            singlegroup["url"] = x.Url;
            if(x.Interval > 0)
                singlegroup["interval"] = x.Interval;
            if(x.Tolerance > 0)
                singlegroup["tolerance"] = x.Tolerance;
            break;
        default:
            continue;
        }
        if(!x.DisableUdp.is_undef())
            singlegroup["disable-udp"] = x.DisableUdp.get();

        for(const auto& y : x.Proxies)
            groupGenerate(y, nodelist, filtered_nodelist, true, ext);

        if(!x.UsingProvider.empty())
            singlegroup["use"] = x.UsingProvider;
        else
        {
            if (ext.use_proxy_provider && !ext.providers.empty())
                populateGroupProviderUse(x, ext.providers, singlegroup);
            if(filtered_nodelist.empty() && !singlegroup["use"].IsDefined())
                filtered_nodelist.emplace_back("DIRECT");
        }
        if(!filtered_nodelist.empty())
            singlegroup["proxies"] = filtered_nodelist;
        if(group_block)
            singlegroup.SetStyle(YAML::EmitterStyle::Block);
        else
            singlegroup.SetStyle(YAML::EmitterStyle::Flow);

        bool replace_flag = false;
        for(auto && original_group : original_groups)
        {
            if(original_group["name"].as<std::string>() == x.Name)
            {
                original_group.reset(singlegroup);
                replace_flag = true;
                break;
            }
        }
        if(!replace_flag)
            original_groups.push_back(singlegroup);
    }

    if(group_compact)
        original_groups.SetStyle(YAML::EmitterStyle::Flow);

    if(ext.clash_new_field_name)
    {
        if (original_groups.size() > 0)
            yamlnode["proxy-groups"] = original_groups;
        else
            yamlnode.remove("proxy-groups");
    }
    else
    {
        if (original_groups.size() > 0)
            yamlnode["Proxy Group"] = original_groups;
        else
            yamlnode.remove("Proxy Group");
    }
}

std::string proxyToClash(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, bool clashR, extra_settings &ext)
{
    YAML::Node yamlnode;

    try
    {
        yamlnode = YAML::Load(base_conf);
    }
    catch (std::exception &e)
    {
        writeLog(0, std::string("Clash base loader failed with error: ") + e.what(), LOG_LEVEL_ERROR);
        return "";
    }

    proxyToClash(nodes, yamlnode, extra_proxy_group, clashR, ext);

    if(ext.nodelist)
        return dumpClashYaml(yamlnode);

    std::string proxy_providers_yaml;
    if (yamlnode["proxy-providers"].IsDefined())
    {
        proxy_providers_yaml = dumpClashYaml(yamlnode["proxy-providers"]);
        yamlnode.remove("proxy-providers");
    }

    const std::string groups_anchor = ext.clash_new_field_name ? "proxy-groups:" : "Proxy Group:";
    const std::string rules_key = ext.clash_new_field_name ? "rules" : "Rule";

    auto finalize_header_yaml = [&]() {
        std::string dumped = dumpClashYaml(yamlnode);
        if (!proxy_providers_yaml.empty())
            insertSectionBeforeKey(dumped, "proxy-providers", proxy_providers_yaml, groups_anchor);
        return dumped;
    };

    const bool has_external_rules = !ext.rule_prepend.empty() || !ext.rule_append.empty();
    string_array original_rules;
    if (has_external_rules && yamlnode[rules_key].IsDefined() && yamlnode[rules_key].IsSequence())
        original_rules = safe_as<string_array>(yamlnode[rules_key]);

    if(!ext.enable_rule_generator)
    {
        if (has_external_rules)
        {
            const string_array kept_original = ext.overwrite_original_rules ? string_array{} : original_rules;
            string_array merged;
            if (!mergeClashRulesWithinLimit(ext.rule_prepend, kept_original, {}, ext.rule_append, global.maxAllowedRules, merged))
            {
                ext.external_rule_error = "Invalid request: final Clash rule count exceeds max_allowed_rules (" + std::to_string(global.maxAllowedRules) + ").";
                return "";
            }
            yamlnode.remove(rules_key);
            std::string rules_str = "\n" + rules_key + ":\n";
            for (const std::string &r : merged)
                rules_str += "  - " + r + "\n";
            return finalize_header_yaml() + rules_str;
        }
        return finalize_header_yaml();
    }

    if(!ext.managed_config_prefix.empty() || ext.clash_script)
    {
        if(yamlnode["mode"].IsDefined())
        {
            if(ext.clash_new_field_name)
                yamlnode["mode"] = ext.clash_script ? "script" : "rule";
            else
                yamlnode["mode"] = ext.clash_script ? "Script" : "Rule";
        }

        renderClashScript(yamlnode, ruleset_content_array, ext.managed_config_prefix, ext.clash_script, has_external_rules ? true : ext.overwrite_original_rules, ext.clash_classical_ruleset);
        if (has_external_rules)
        {
            string_array generated_rules;
            if (yamlnode[rules_key].IsDefined() && yamlnode[rules_key].IsSequence())
                generated_rules = safe_as<string_array>(yamlnode[rules_key]);
            const string_array kept_original = ext.overwrite_original_rules ? string_array{} : original_rules;
            string_array merged;
            if (!mergeClashRulesWithinLimit(ext.rule_prepend, kept_original, generated_rules, ext.rule_append, global.maxAllowedRules, merged))
            {
                ext.external_rule_error = "Invalid request: final Clash rule count exceeds max_allowed_rules (" + std::to_string(global.maxAllowedRules) + ").";
                return "";
            }
            yamlnode.remove(rules_key);
            std::string rules_str = "\n" + rules_key + ":\n";
            for (const std::string &r : merged)
                rules_str += "  - " + r + "\n";
            return finalize_header_yaml() + rules_str;
        }
        return finalize_header_yaml();
    }

    if (has_external_rules)
    {
        yamlnode.remove(rules_key);
        rulesetToClash(yamlnode, ruleset_content_array, true, ext.clash_new_field_name);
        string_array generated_rules;
        if (yamlnode[rules_key].IsDefined() && yamlnode[rules_key].IsSequence())
            generated_rules = safe_as<string_array>(yamlnode[rules_key]);
        yamlnode.remove(rules_key);

        const string_array kept_original = ext.overwrite_original_rules ? string_array{} : original_rules;
        string_array merged;
        if (!mergeClashRulesWithinLimit(ext.rule_prepend, kept_original, generated_rules, ext.rule_append, global.maxAllowedRules, merged))
        {
            ext.external_rule_error = "Invalid request: final Clash rule count exceeds max_allowed_rules (" + std::to_string(global.maxAllowedRules) + ").";
            return "";
        }
        std::string output_content = "\n" + rules_key + ":\n";
        for (const std::string &r : merged)
            output_content += "  - " + r + "\n";
        output_content.insert(0, finalize_header_yaml());
        return output_content;
    }

    std::string output_content = rulesetToClashStr(yamlnode, ruleset_content_array, ext.overwrite_original_rules, ext.clash_new_field_name);
    output_content.insert(0, finalize_header_yaml());
    return output_content;
}

// peer = (public-key = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=, allowed-ips = "0.0.0.0/0, ::/0", endpoint = engage.cloudflareclient.com:2408, client-id = 139/184/125),(public-key = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=, endpoint = engage.cloudflareclient.com:2408)
std::string generatePeer(Proxy &node, bool client_id_as_reserved = false)
{
    std::string result;
    result += "public-key = " + node.PublicKey;
    result += ", endpoint = " + node.Hostname + ":" + std::to_string(node.Port);
    if(!node.PreSharedKey.empty())
        result += ", preshared-key = " + node.PreSharedKey;
    if(!node.AllowedIPs.empty())
        result += ", allowed-ips = \"" + node.AllowedIPs + "\"";
    if(node.KeepAlive > 0)
        result += ", keepalive = " + std::to_string(node.KeepAlive);
    if(!node.ClientId.empty())
    {
        if(client_id_as_reserved)
            result += ", reserved = [" + node.ClientId + "]";
        else
            result += ", client-id = " + node.ClientId;
    }
    return result;
}

std::string proxyToSurge(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, int surge_ver, extra_settings &ext)
{
    INIReader ini;
    std::string output_nodelist;
    std::vector<Proxy> nodelist;
    unsigned short local_port = 1080;
    string_array remarks_list;

    ini.store_any_line = true;
    // filter out sections that requires direct-save
    ini.add_direct_save_section("General");
    ini.add_direct_save_section("Replica");
    ini.add_direct_save_section("Rule");
    ini.add_direct_save_section("MITM");
    ini.add_direct_save_section("Script");
    ini.add_direct_save_section("Host");
    ini.add_direct_save_section("URL Rewrite");
    ini.add_direct_save_section("Header Rewrite");
    if(ini.parse(base_conf) != 0 && !ext.nodelist)
    {
        writeLog(0, "Surge base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
        return "";
    }

    ini.set_current_section("Proxy");
    ini.erase_section();
    ini.set("{NONAME}", "DIRECT = direct");

    for(Proxy &x : nodes)
    {
        if(ext.append_proxy_type)
        {
            std::string type = getProxyTypeName(x.Type);
            x.Remark = "[" + type + "] " + x.Remark;
        }

        processRemark(x.Remark, remarks_list);

        std::string &hostname = x.Hostname, &username = x.Username, &password = x.Password, &method = x.EncryptMethod, &id = x.UserId, &transproto = x.TransferProtocol, &host = x.Host, &edge = x.Edge, &path = x.Path, &protocol = x.Protocol, &protoparam = x.ProtocolParam, &obfs = x.OBFS, &obfsparam = x.OBFSParam, &plugin = x.Plugin, &pluginopts = x.PluginOption, &underlying_proxy = x.UnderlyingProxy;
        std::string port = std::to_string(x.Port);
        bool &tlssecure = x.TLSSecure;

        tribool udp = ext.udp, tfo = ext.tfo, scv = ext.skip_cert_verify, tls13 = ext.tls13;
        udp.define(x.UDP);
        tfo.define(x.TCPFastOpen);
        scv.define(x.AllowInsecure);
        tls13.define(x.TLS13);

        std::string proxy, section, real_section;
        string_array args, headers;

        std::stringstream ss;

        switch (x.Type)
        {
        case ProxyType::Shadowsocks:
            if(surge_ver >= 3 || surge_ver == -3)
            {
                proxy = "ss, " + hostname + ", " + port + ", encrypt-method=" + method + ", password=" + password;
            }
            else
            {
                proxy = "custom, "  + hostname + ", " + port + ", " + method + ", " + password + ", https://github.com/pobizhe/SSEncrypt/raw/master/SSEncrypt.module";
            }
            if(!plugin.empty())
            {
                switch(hash_(plugin))
                {
                case "simple-obfs"_hash:
                case "obfs-local"_hash:
                    if(!pluginopts.empty())
                        proxy += "," + replaceAllDistinct(pluginopts, ";", ",");
                    break;
                default:
                    continue;
                }
            }
            break;
        case ProxyType::VMess:
            if(surge_ver < 4 && surge_ver != -3)
                continue;
            proxy = "vmess, " + hostname + ", " + port + ", username=" + id + ", tls=" + (tlssecure ? "true" : "false") +  ", vmess-aead=" + (x.AlterId == 0 ? "true" : "false");
            if(tlssecure && !tls13.is_undef())
                proxy += ", tls13=" + std::string(tls13 ? "true" : "false");
            switch(hash_(transproto))
            {
            case "tcp"_hash:
                break;
            case "ws"_hash:
                if(host.empty())
                    proxy += ", ws=true, ws-path=" + path + ", sni=" + hostname;
                else
                    proxy += ", ws=true, ws-path=" + path + ", sni=" + host;
                if(!host.empty())
                    headers.push_back("Host:" + host);
                if(!edge.empty())
                    headers.push_back("Edge:" + edge);
                if(!headers.empty())
                    proxy += ", ws-headers=" + join(headers, "|");
                break;
            default:
                continue;
            }
            if(!scv.is_undef())
                proxy += ", skip-cert-verify=" + scv.get_str();
            break;
        case ProxyType::ShadowsocksR:
            if(ext.surge_ssr_path.empty() || surge_ver < 2)
                continue;
            proxy = "external, exec=\"" + ext.surge_ssr_path + "\", args=\"";
            args = {"-l", std::to_string(local_port), "-s", hostname, "-p", port, "-m", method, "-k", password, "-o", obfs, "-O", protocol};
            if(!obfsparam.empty())
            {
                args.emplace_back("-g");
                args.emplace_back(std::move(obfsparam));
            }
            if(!protoparam.empty())
            {
                args.emplace_back("-G");
                args.emplace_back(std::move(protoparam));
            }
            proxy += join(args, "\", args=\"");
            proxy += "\", local-port=" + std::to_string(local_port);
            if(isIPv4(hostname) || isIPv6(hostname))
                proxy += ", addresses=" + hostname;
            else if(global.surgeResolveHostname)
                proxy += ", addresses=" + hostnameToIPAddr(hostname);
            local_port++;
            break;
        case ProxyType::SOCKS5:
            proxy = "socks5, " + hostname + ", " + port;
            if(!username.empty())
                proxy += ", username=" + username;
            if(!password.empty())
                proxy += ", password=" + password;
            if(!scv.is_undef())
                proxy += ", skip-cert-verify=" + scv.get_str();
            break;
        case ProxyType::HTTPS:
            if(surge_ver == -3)
            {
                proxy = "https, " + hostname + ", " + port + ", " + username + ", " + password;
                if(!scv.is_undef())
                    proxy += ", skip-cert-verify=" + scv.get_str();
                break;
            }
            [[fallthrough]];
        case ProxyType::HTTP:
            proxy = "http, " + hostname + ", " + port;
            if(!username.empty())
                proxy += ", username=" + username;
            if(!password.empty())
                proxy += ", password=" + password;
            proxy += std::string(", tls=") + (x.TLSSecure ? "true" : "false");
            if(!scv.is_undef())
                proxy += ", skip-cert-verify=" + scv.get_str();
            break;
        case ProxyType::Trojan:
            if(surge_ver < 4 && surge_ver != -3)
                continue;
            proxy = "trojan, " + hostname + ", " + port + ", password=" + password;
            if(x.SnellVersion != 0)
                proxy += ", version=" + std::to_string(x.SnellVersion);
            if(!host.empty())
                proxy += ", sni=" + host;
            if(!scv.is_undef())
                proxy += ", skip-cert-verify=" + scv.get_str();
            break;
        case ProxyType::Snell:
            proxy = "snell, " + hostname + ", " + port + ", psk=" + password;
            if(!obfs.empty())
            {
                proxy += ", obfs=" + obfs;
                if(!host.empty())
                    proxy += ", obfs-host=" + host;
            }
            if(x.SnellVersion != 0)
                proxy += ", version=" + std::to_string(x.SnellVersion);
            break;
        case ProxyType::WireGuard:
            if(surge_ver < 4 && surge_ver != -3)
                continue;
            ss << std::hex << hash_(x.Remark);
            section = ss.str().substr(0, 5);
            real_section = "WireGuard " + section;
            proxy = "wireguard, section-name=" + section;
            if(!x.TestUrl.empty())
                proxy += ", test-url=" + x.TestUrl;
            ini.set(real_section, "private-key", x.PrivateKey);
            ini.set(real_section, "self-ip", x.SelfIP);
            if(!x.SelfIPv6.empty())
                ini.set(real_section, "self-ip-v6", x.SelfIPv6);
            if(!x.DnsServers.empty())
                ini.set(real_section, "dns-server", join(x.DnsServers, ","));
            if(x.Mtu > 0)
                ini.set(real_section, "mtu", std::to_string(x.Mtu));
            ini.set(real_section, "peer", "(" + generatePeer(x) + ")");
            break;
        case ProxyType::Hysteria2:
            if(surge_ver < 4)
                continue;
            proxy = "hysteria2, " + hostname + ", " + port + ", password=" + password;
            if(!x.Ports.empty())
                proxy += ", port-hopping=\"" + replaceAllDistinct(x.Ports, ",", ";") + "\"";
            if(x.HopInterval)
                proxy += ", port-hopping-interval=" + std::to_string(x.HopInterval);
            if(!x.OBFSParam.empty())
                proxy += std::string(x.OBFS == "gecko" ? ", gecko-password=" : ", salamander-password=") + x.OBFSParam;
            if(x.DownSpeed)
                proxy += ", download-bandwidth=" + std::to_string(x.DownSpeed);

            if(!scv.is_undef())
                proxy += ", skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            if(!x.Fingerprint.empty())
                proxy += ", server-cert-fingerprint-sha256=" + x.Fingerprint;
            if(!x.SNI.empty())
                proxy += ", sni=" + x.SNI;
            else if(!x.ServerName.empty())
                proxy += ", sni=" + x.ServerName;
            if(!x.Alpn.empty())
                proxy += ", alpn=\"" + join(x.Alpn, ",") + "\"";
            break;
        case ProxyType::AnyTLS:
            if(surge_ver < 4 && surge_ver != -3)
                continue;
            proxy = "anytls, " + hostname + ", " + port + ", password=" + password;
            if(!x.SNI.empty())
                proxy += ", sni=" + x.SNI;
            else if(!x.ServerName.empty())
                proxy += ", sni=" + x.ServerName;
            if(!scv.is_undef())
                proxy += ", skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            break;
        case ProxyType::TUIC:
            if(surge_ver < 4 && surge_ver != -3)
                continue;
            if(!x.UserId.empty())
                proxy = "tuic-v5, " + hostname + ", " + port + ", uuid=" + x.UserId + ", password=\"" + password + "\"";
            else
                proxy = "tuic, " + hostname + ", " + port + ", token=" + password;
            if(!x.SNI.empty())
                proxy += ", sni=\"" + x.SNI + "\"";
            else if(!x.ServerName.empty())
                proxy += ", sni=\"" + x.ServerName + "\"";
            if(!x.Alpn.empty())
                proxy += ", alpn=\"" + join(x.Alpn, ",") + "\"";
            if(!scv.is_undef())
                proxy += ", skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            break;
        case ProxyType::VLESS:
        {
            if(surge_ver < 4)
                continue;
            const std::string net = x.TransferProtocol.empty() ? "tcp" : x.TransferProtocol;
            if(net != "tcp" && net != "raw" && net != "none" && net != "ws" && net != "grpc" && net != "xhttp" && net != "splithttp")
                continue;
            proxy = "vless, " + hostname + ", " + port + ", username=" + x.UserId;
            if(net == "ws")
            {
                proxy += ", ws=true";
                if(!x.Path.empty())
                    proxy += ", ws-path=" + x.Path;
                if(!x.Host.empty())
                    proxy += ", ws-headers=\"Host:" + x.Host + "\"";
            }
            else if(net == "grpc")
            {
                proxy += ", grpc=true";
                if(!x.Path.empty())
                    proxy += ", grpc-service-name=" + x.Path;
            }
            else if(net == "xhttp" || net == "splithttp")
            {
                proxy += ", xhttp=true";
                if(!x.Path.empty())
                    proxy += ", xhttp-path=" + x.Path;
                if(!x.Host.empty())
                    proxy += ", xhttp-host=" + x.Host;
                if(!x.XhttpMode.empty())
                    proxy += ", xhttp-mode=" + x.XhttpMode;
            }
            if(!x.Flow.empty())
                proxy += ", flow=" + x.Flow;
            if(!x.EncryptMethod.empty() && x.EncryptMethod != "none")
                proxy += ", encryption=" + x.EncryptMethod;
            if(!x.RealityPublicKey.empty())
            {
                proxy += ", reality-public-key=" + x.RealityPublicKey;
                if(!x.RealityShortId.empty())
                    proxy += ", reality-short-id=" + x.RealityShortId;
            }
            else
            {
                proxy += std::string(", tls=") + (x.TLSSecure ? "true" : "false");
                if(!scv.is_undef())
                    proxy += ", skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            }
            const std::string &sni_val = !x.SNI.empty() ? x.SNI : x.ServerName;
            if(!sni_val.empty())
                proxy += ", sni=\"" + sni_val + "\"";
            if(!x.Alpn.empty())
                proxy += ", alpn=\"" + join(x.Alpn, ",") + "\"";
            break;
        }
        case ProxyType::SSH:
            if(surge_ver < 4)
                continue;
            proxy = "ssh, " + hostname + ", " + port;
            if(!x.Username.empty())
                proxy += ", username=\"" + x.Username + "\"";
            if(!password.empty())
                proxy += ", password=\"" + password + "\"";
            if(!x.PrivateKey.empty() && x.PrivateKey.find("PRIVATE KEY") == std::string::npos)
                proxy += ", private-key=" + x.PrivateKey;
            if(!x.ServerFingerprint.empty())
                proxy += ", server-fingerprint=\"" + x.ServerFingerprint + "\"";
            break;
        default:
            continue;
        }

        if(!tfo.is_undef())
            proxy += ", tfo=" + tfo.get_str();
        if(!udp.is_undef())
            proxy += ", udp-relay=" + udp.get_str();

        if (!underlying_proxy.empty())
            proxy += ", underlying-proxy=" + underlying_proxy;

        if (ext.nodelist)
            output_nodelist += x.Remark + " = " + proxy + "\n";
        else
        {
            ini.set("{NONAME}", x.Remark + " = " + proxy);
            nodelist.emplace_back(x);
        }
        remarks_list.emplace_back(x.Remark);
    }

    if(ext.nodelist)
        return output_nodelist;

    string_multimap original_groups;
    ini.set_current_section("Proxy Group");
    ini.get_items(original_groups);
    ini.erase_section();
    for(const ProxyGroupConfig &x : extra_proxy_group)
    {
        string_array filtered_nodelist;
        std::string group;

        switch(x.Type)
        {
        case ProxyGroupType::Select:
        case ProxyGroupType::Smart:
        case ProxyGroupType::URLTest:
        case ProxyGroupType::Fallback:
            break;
        case ProxyGroupType::LoadBalance:
            if(surge_ver < 1 && surge_ver != -3)
                continue;
            break;
        case ProxyGroupType::SSID:
            group = x.TypeStr() + ",default=" + x.Proxies[0] + ",";
                group += join(x.Proxies.begin() + 1, x.Proxies.end(), ",");
                ini.set("{NONAME}", x.Name + " = " + group); //insert order
            continue;
        default:
            continue;
        }

        for(const auto &y : x.Proxies)
            groupGenerate(y, nodelist, filtered_nodelist, true, ext);

        if(filtered_nodelist.empty())
            filtered_nodelist.emplace_back("DIRECT");

        if(filtered_nodelist.size() == 1)
        {
            group = toLower(filtered_nodelist[0]);
            switch(hash_(group))
            {
            case "direct"_hash:
            case "reject"_hash:
            case "reject-tinygif"_hash:
                ini.set("Proxy", "{NONAME}", x.Name + " = " + group);
                continue;
            }
        }

        group = x.TypeStr() + ",";
        group += join(filtered_nodelist, ",");
        if(x.Type == ProxyGroupType::URLTest || x.Type == ProxyGroupType::Fallback || x.Type == ProxyGroupType::LoadBalance)
        {
            group += ",url=" + x.Url + ",interval=" + std::to_string(x.Interval);
            if(x.Tolerance > 0)
                group += ",tolerance=" + std::to_string(x.Tolerance);
            if(x.Timeout > 0)
                group += ",timeout=" + std::to_string(x.Timeout);
            if(!x.Persistent.is_undef())
                group += ",persistent=" + x.Persistent.get_str();
            if(!x.EvaluateBeforeUse.is_undef())
                group += ",evaluate-before-use=" + x.EvaluateBeforeUse.get_str();
        }

        auto iter = original_groups.find(x.Name);
        if(iter != original_groups.end())
        {
            string_array vArray = split(iter->second, ",");
            if(vArray.size() > 1)
            {
                std::string content = trim(vArray[vArray.size() - 1]);
                if(content.find("icon-url") == 0)
                    group += "," + content;
            }
        }

        ini.set("{NONAME}", x.Name + " = " + group); //insert order
    }

    if(ext.enable_rule_generator)
        rulesetToSurge(ini, ruleset_content_array, surge_ver, ext.overwrite_original_rules, ext.managed_config_prefix);

    return ini.to_string();
}

std::string proxyToSingle(std::vector<Proxy> &nodes, int types, extra_settings &ext)
{
    /// types: SS=1 SSR=2 VMess=4 Trojan=8 VLESS=16 Hysteria/Hy2=32 TUIC=64 WireGuard=128 AnyTLS=256 OneSocks=512 HeySocks=1024
    std::string proxyStr, allLinks;
    bool ss = GETBIT(types, 1), ssr = GETBIT(types, 2), vmess = GETBIT(types, 3), trojan = GETBIT(types, 4);
    bool vless = GETBIT(types, 5), hy = GETBIT(types, 6), tuic = GETBIT(types, 7), wg = GETBIT(types, 8), anytls = GETBIT(types, 9);
    bool os = GETBIT(types, 10), hs = GETBIT(types, 11), mieru = GETBIT(types, 12), ssh = GETBIT(types, 13), naive = GETBIT(types, 14);
    if ((types & 15) == 15 || types >= 0xFF)
    {
        ss = true;
        ssr = true;
        vmess = true;
        trojan = true;
        vless = true;
        hy = true;
        tuic = true;
        wg = true;
        anytls = true;
        os = true;
        hs = true;
        mieru = true;
        ssh = true;
        naive = true;
    }

    for(Proxy &x : nodes)
    {
        std::string remark = x.Remark;
        std::string &hostname = x.Hostname, &password = x.Password, &method = x.EncryptMethod, &plugin = x.Plugin, &pluginopts = x.PluginOption, &protocol = x.Protocol, &protoparam = x.ProtocolParam, &obfs = x.OBFS, &obfsparam = x.OBFSParam, &id = x.UserId, &transproto = x.TransferProtocol, &host = x.Host, &path = x.Path, &faketype = x.FakeType;
        bool &tlssecure = x.TLSSecure;
        std::string port = std::to_string(x.Port);
        std::string aid = std::to_string(x.AlterId);
        std::string clean_host = stripHostBrackets(hostname);
        std::string hostport = formatHostPort(hostname, port);

        switch(x.Type)
        {
        case ProxyType::Shadowsocks:
            if(ss)
            {
                proxyStr = "ss://" + urlSafeBase64Encode(method + ":" + password) + "@" + hostport;
                if(!plugin.empty() && !pluginopts.empty())
                {
                    proxyStr += "/?plugin=" + urlEncode(plugin + ";" + pluginopts);
                }
                proxyStr += "#" + urlEncode(remark);
            }
            else if(ssr)
            {
                if(std::find(ssr_ciphers.begin(), ssr_ciphers.end(), method) != ssr_ciphers.end() && plugin.empty())
                    proxyStr = "ssr://" + urlSafeBase64Encode(clean_host + ":" + port + ":origin:" + method + ":plain:" + urlSafeBase64Encode(password) \
                               + "/?group=" + urlSafeBase64Encode(x.Group) + "&remarks=" + urlSafeBase64Encode(remark));
            }
            else
                continue;
            break;
        case ProxyType::ShadowsocksR:
            if(ssr)
            {
                proxyStr = "ssr://" + urlSafeBase64Encode(clean_host + ":" + port + ":" + protocol + ":" + method + ":" + obfs + ":" + urlSafeBase64Encode(password) \
                           + "/?group=" + urlSafeBase64Encode(x.Group) + "&remarks=" + urlSafeBase64Encode(remark) \
                           + "&obfsparam=" + urlSafeBase64Encode(obfsparam) + "&protoparam=" + urlSafeBase64Encode(protoparam));
            }
            else if(ss)
            {
                if(std::find(ss_ciphers.begin(), ss_ciphers.end(), method) != ss_ciphers.end() && protocol == "origin" && obfs == "plain")
                    proxyStr = "ss://" + urlSafeBase64Encode(method + ":" + password) + "@" + hostport + "#" + urlEncode(remark);
            }
            else
                continue;
            break;
        case ProxyType::VMess:
            if(!vmess)
                continue;
            proxyStr = "vmess://" + base64Encode(vmessLinkConstruct(remark, clean_host, port, faketype, id, aid, transproto, path, host, tlssecure ? "tls" : ""));
            break;
        case ProxyType::Trojan:
            if(!trojan)
                continue;
            proxyStr = "trojan://" + urlEncode(password) + "@" + hostport + "?allowInsecure=" + ((!x.AllowInsecure.is_undef() && x.AllowInsecure.get()) ? "1" : "0");
            if(!x.SNI.empty())
                proxyStr += "&sni=" + urlEncode(x.SNI);
            else if(!x.ServerName.empty())
                proxyStr += "&sni=" + urlEncode(x.ServerName);
            else if(!host.empty())
                proxyStr += "&sni=" + urlEncode(host);
            if(!x.Alpn.empty())
                proxyStr += "&alpn=" + urlEncode(join(x.Alpn, ","));
            if(!x.Fingerprint.empty())
                proxyStr += "&fp=" + urlEncode(x.Fingerprint);
            if(!x.RealityPublicKey.empty())
            {
                proxyStr += "&security=reality&pbk=" + urlEncode(x.RealityPublicKey);
                if(!x.RealityShortId.empty())
                    proxyStr += "&sid=" + urlEncode(x.RealityShortId);
                if(!x.RealitySpiderX.empty())
                    proxyStr += "&spx=" + urlEncode(x.RealitySpiderX);
            }
            if(!x.Flow.empty())
                proxyStr += "&flow=" + urlEncode(x.Flow);
            if(transproto == "ws")
            {
                proxyStr += "&ws=1";
                if(!path.empty())
                    proxyStr += "&wspath=" + urlEncode(path) + "&path=" + urlEncode(path);
                if(!host.empty())
                    proxyStr += "&host=" + urlEncode(host);
                proxyStr += "&plugin=" + urlEncode("websocket;path=" + (path.empty() ? "/" : path) + (!host.empty() ? ";host=" + host : ""));
            }
            else if(transproto == "grpc" && !path.empty())
            {
                proxyStr += "&type=grpc&serviceName=" + urlEncode(path);
            }
            proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::VLESS:
            if(!vless || x.UserId.empty())
                continue;
            {
                std::string q;
                if(x.TLSSecure)
                {
                    if(!x.RealityPublicKey.empty())
                        q += "security=reality&";
                    else
                        q += "security=tls&";
                }
                else
                {
                    q += "security=none&";
                }
                if(!x.EncryptMethod.empty())
                    q += "encryption=" + urlEncode(x.EncryptMethod) + "&";
                else
                    q += "encryption=none&";
                if(!x.Flow.empty())
                    q += "flow=" + urlEncode(x.Flow) + "&";
                if(!x.TransferProtocol.empty())
                    q += "type=" + urlEncode(x.TransferProtocol) + "&";
                else
                    q += "type=tcp&";
                if(x.TransferProtocol == "grpc" && !x.Path.empty())
                    q += "serviceName=" + urlEncode(x.Path) + "&path=" + urlEncode(x.Path) + "&";
                else if(!x.Path.empty())
                    q += "path=" + urlEncode(x.Path) + "&";
                if((x.TransferProtocol == "xhttp" || x.TransferProtocol == "splithttp") && !x.XhttpMode.empty())
                    q += "mode=" + urlEncode(x.XhttpMode) + "&";
                if(!host.empty())
                    q += "host=" + urlEncode(host) + "&";
                if(!x.SNI.empty())
                    q += "sni=" + urlEncode(x.SNI) + "&";
                else if(!x.ServerName.empty())
                    q += "sni=" + urlEncode(x.ServerName) + "&";
                else if(!host.empty())
                    q += "sni=" + urlEncode(host) + "&";
                if(!x.Fingerprint.empty())
                    q += "fp=" + urlEncode(x.Fingerprint) + "&";
                if(!x.RealityPublicKey.empty())
                    q += "pbk=" + urlEncode(x.RealityPublicKey) + "&";
                if(!x.RealityShortId.empty())
                    q += "sid=" + urlEncode(x.RealityShortId) + "&";
                if(!x.RealitySpiderX.empty())
                    q += "spx=" + urlEncode(x.RealitySpiderX) + "&";
                if(!x.Alpn.empty())
                    q += "alpn=" + urlEncode(join(x.Alpn, ",")) + "&";
                if(!x.PacketEncoding.empty())
                    q += "packetEncoding=" + urlEncode(x.PacketEncoding) + "&";
                if(!x.AllowInsecure.is_undef() && x.AllowInsecure.get())
                    q += "allowInsecure=1&";
                if(!q.empty() && q.back() == '&')
                    q.pop_back();
                proxyStr = "vless://" + urlEncode(x.UserId) + "@" + hostport + "?" + q + "#" + urlEncode(remark);
            }
            break;
        case ProxyType::TUIC:
            if(!tuic || x.UserId.empty())
                continue;
            {
                proxyStr = "tuic://" + urlEncode(x.UserId) + ":" + urlEncode(password) + "@" + hostport + "?";
                std::string q;
                if(!x.CongestionControl.empty()) q += "congestion_control=" + urlEncode(x.CongestionControl) + "&";
                if(!x.Alpn.empty()) q += "alpn=" + urlEncode(join(x.Alpn, ",")) + "&";
                if(!x.SNI.empty()) q += "sni=" + urlEncode(x.SNI) + "&";
                else if(!x.ServerName.empty()) q += "sni=" + urlEncode(x.ServerName) + "&";
                else if(!host.empty()) q += "sni=" + urlEncode(host) + "&";
                if(!x.UdpRelayMode.empty()) q += "udp_relay_mode=" + urlEncode(x.UdpRelayMode) + "&";
                if(!x.AllowInsecure.is_undef() && x.AllowInsecure.get()) q += "allow_insecure=1&";
                if(!x.DisableSni.is_undef() && x.DisableSni.get()) q += "disable_sni=1&";
                if(!x.ReduceRtt.is_undef() && x.ReduceRtt.get()) q += "zero_rtt_handshake=1&";
                if(!q.empty() && q.back() == '&') q.pop_back();
                proxyStr += q + "#" + urlEncode(remark);
            }
            break;
        case ProxyType::Hysteria:
            if(!hy)
                continue;
            {
                std::string q;
                if(!protocol.empty()) q += "protocol=" + urlEncode(protocol) + "&";
                if(!x.AuthStr.empty()) q += "auth=" + urlEncode(x.AuthStr) + "&";
                if(!x.SNI.empty()) q += "peer=" + urlEncode(x.SNI) + "&";
                else if(!host.empty()) q += "peer=" + urlEncode(host) + "&";
                if(!x.AllowInsecure.is_undef() && x.AllowInsecure.get()) q += "insecure=1&";
                int up_mbps = x.UpSpeed > 0 ? x.UpSpeed : parseBandwidthMbpsValue(x.Up);
                int down_mbps = x.DownSpeed > 0 ? x.DownSpeed : parseBandwidthMbpsValue(x.Down);
                if(up_mbps > 0) q += "upmbps=" + std::to_string(up_mbps) + "&";
                if(down_mbps > 0) q += "downmbps=" + std::to_string(down_mbps) + "&";
                if(!x.Alpn.empty()) q += "alpn=" + urlEncode(join(x.Alpn, ",")) + "&";
                if(!x.OBFS.empty()) q += "obfs=" + urlEncode(x.OBFS) + "&";
                if(!q.empty() && q.back() == '&') q.pop_back();
                proxyStr = "hysteria://" + hostport + (q.empty() ? "" : "?" + q) + "#" + urlEncode(remark);
            }
            break;
        case ProxyType::Hysteria2:
            if(!hy)
                continue;
            proxyStr = "hy2://" + urlEncode(password) + "@" + hostport + "?";
            {
                std::string q;
                if(!x.SNI.empty()) q += "sni=" + urlEncode(x.SNI) + "&";
                else if(!x.ServerName.empty()) q += "sni=" + urlEncode(x.ServerName) + "&";
                else if(!host.empty()) q += "sni=" + urlEncode(host) + "&";
                if(!x.Ports.empty() && x.Ports != port) q += "mport=" + urlEncode(x.Ports) + "&";
                if(!x.OBFS.empty()) q += "obfs=" + urlEncode(x.OBFS) + "&";
                if(!x.OBFSParam.empty()) q += "obfs-password=" + urlEncode(x.OBFSParam) + "&";
                if(!x.Alpn.empty()) q += "alpn=" + urlEncode(join(x.Alpn, ",")) + "&";
                if(!x.AllowInsecure.is_undef() && x.AllowInsecure.get()) q += "insecure=1&";
                if(!q.empty() && q.back() == '&') q.pop_back();
                proxyStr += q;
                if(!proxyStr.empty() && proxyStr.back() == '?') proxyStr.pop_back();
                proxyStr += "#" + urlEncode(remark);
            }
            break;
        case ProxyType::WireGuard:
            if(!wg || x.PrivateKey.empty())
                continue;
            {
                std::string q;
                if(!x.PublicKey.empty()) q += "publickey=" + urlEncode(x.PublicKey) + "&";
                if(!x.PreSharedKey.empty()) q += "presharedkey=" + urlEncode(x.PreSharedKey) + "&";
                std::string addrs;
                if(!x.SelfIP.empty()) addrs += x.SelfIP;
                if(!x.SelfIPv6.empty())
                {
                    if(!addrs.empty()) addrs += ",";
                    addrs += x.SelfIPv6;
                }
                if(!addrs.empty()) q += "address=" + urlEncode(addrs) + "&";
                if(x.Mtu) q += "mtu=" + std::to_string(x.Mtu) + "&";
                if(!x.ClientId.empty()) q += "reserved=" + urlEncode(x.ClientId) + "&";
                if(!q.empty() && q.back() == '&') q.pop_back();
                proxyStr = "wireguard://" + urlEncode(x.PrivateKey) + "@" + hostport + (q.empty() ? "" : "?" + q) + "#" + urlEncode(remark);
            }
            break;
        case ProxyType::AnyTLS:
            if(!anytls)
                continue;
            proxyStr = "anytls://" + urlEncode(password) + "@" + hostport + "?";
            if(!x.SNI.empty())
                proxyStr += "sni=" + urlEncode(x.SNI) + "&";
            else if(!x.ServerName.empty())
                proxyStr += "sni=" + urlEncode(x.ServerName) + "&";
            else if(!host.empty())
                proxyStr += "sni=" + urlEncode(host) + "&";
            if(!x.Fingerprint.empty())
                proxyStr += "fp=" + urlEncode(x.Fingerprint) + "&";
            if(!x.Alpn.empty())
                proxyStr += "alpn=" + urlEncode(join(x.Alpn, ",")) + "&";
            if(!x.UDP.is_undef())
                proxyStr += std::string("udp=") + (x.UDP.get() ? "1" : "0") + "&";
            if(!x.AllowInsecure.is_undef() && x.AllowInsecure.get())
                proxyStr += "insecure=1&";
            if(x.IdleSessionCheckInterval > 0)
                proxyStr += "idle_session_check_interval=" + std::to_string(x.IdleSessionCheckInterval) + "&";
            if(x.IdleSessionTimeout > 0)
                proxyStr += "idle_session_timeout=" + std::to_string(x.IdleSessionTimeout) + "&";
            if(x.MinIdleSession > 0)
                proxyStr += "min_idle_session=" + std::to_string(x.MinIdleSession) + "&";
            if(proxyStr.back() == '&' || proxyStr.back() == '?')
                proxyStr.pop_back();
            proxyStr += "#" + urlEncode(remark);
            break;
        case ProxyType::OneSocks:
            if(!os)
                continue;
            {
                std::string q;
                if(!method.empty()) q += "cipher=" + urlEncode(method) + "&";
                if(!x.PaddingLen.empty()) q += "padding_len=" + urlEncode(x.PaddingLen) + "&";
                if(!x.UDPOverTCP.is_undef()) q += std::string("uot=") + (x.UDPOverTCP.get() ? "1" : "0") + "&";
                if(x.UDPOverTCPVersion > 0) q += "uot-version=" + std::to_string(x.UDPOverTCPVersion) + "&";
                if(!x.UDP.is_undef()) q += std::string("udp=") + (x.UDP.get() ? "1" : "0") + "&";
                if(!x.E.is_undef()) q += std::string("e=") + (x.E.get() ? "1" : "0") + "&";
                if(!x.H.empty()) q += "h=" + urlEncode(x.H) + "&";
                if(!q.empty() && q.back() == '&') q.pop_back();
                proxyStr = "os://" + urlEncode(password) + "@" + hostport + (q.empty() ? "" : "?" + q) + "#" + urlEncode(remark);
            }
            break;
        case ProxyType::HeySocks:
            if(!hs)
                continue;
            {
                std::string q;
                if(!method.empty()) q += "cipher=" + urlEncode(method) + "&";
                if(!x.PaddingLen.empty()) q += "padding_len=" + urlEncode(x.PaddingLen) + "&";
                if(!x.FakeNetTCP.empty()) q += "fake-tcp=" + urlEncode(x.FakeNetTCP) + "&";
                if(!x.FakeNetUDP.empty()) q += "fake-udp=" + urlEncode(x.FakeNetUDP) + "&";
                if(!x.FakeNet.empty()) q += "fake_net=" + urlEncode(x.FakeNet) + "&";
                if(!x.Path.empty()) q += "path=" + urlEncode(x.Path) + "&";
                if(!x.UDPOverTCP.is_undef()) q += std::string("uot=") + (x.UDPOverTCP.get() ? "1" : "0") + "&";
                if(x.UDPOverTCPVersion > 0) q += "uot-version=" + std::to_string(x.UDPOverTCPVersion) + "&";
                if(!x.UDP.is_undef()) q += std::string("udp=") + (x.UDP.get() ? "1" : "0") + "&";
                if(!x.E.is_undef()) q += std::string("e=") + (x.E.get() ? "1" : "0") + "&";
                if(!x.H.empty()) q += "h=" + urlEncode(x.H) + "&";
                if(!q.empty() && q.back() == '&') q.pop_back();
                proxyStr = "heysocks://" + urlEncode(password) + "@" + hostport + (q.empty() ? "" : "?" + q) + "#" + urlEncode(remark);
            }
            break;
        case ProxyType::Mieru:
            if(!mieru)
                continue;
            {
                std::string effective_port = !x.Ports.empty() ? x.Ports : port;
                std::string host_fmt = isIPv6(clean_host) ? ("[" + clean_host + "]") : clean_host;
                std::string q = "port=" + urlEncode(effective_port)
                    + "&protocol=" + urlEncode(x.TransferProtocol.empty() ? "TCP" : x.TransferProtocol)
                    + "&profile=" + urlEncode(remark.empty() ? clean_host : remark);
                if(!x.Multiplexing.empty())
                    q += "&multiplexing=" + urlEncode(x.Multiplexing);
                if(!x.HandshakeMode.empty())
                    q += "&handshake-mode=" + urlEncode(x.HandshakeMode);
                if(!x.TrafficPattern.empty())
                    q += "&traffic-pattern=" + urlEncode(x.TrafficPattern);
                if(!x.UDP.is_undef())
                    q += std::string("&udp=") + (x.UDP.get() ? "1" : "0");
                proxyStr = "mierus://" + urlEncode(x.Username) + ":" + urlEncode(password) + "@" + host_fmt + "?" + q + "#" + urlEncode(remark);
            }
            break;
        case ProxyType::SSH:
            if(!ssh)
                continue;
            {
                std::string auth;
                if(!x.Username.empty() || !password.empty())
                {
                    auth = urlEncode(x.Username);
                    if(!password.empty())
                        auth += ":" + urlEncode(password);
                    auth += "@";
                }
                std::string q;
                if(!x.PrivateKey.empty()) q += "private_key=" + urlEncode(x.PrivateKey) + "&";
                if(!x.PrivateKeyPassphrase.empty()) q += "private_key_passphrase=" + urlEncode(x.PrivateKeyPassphrase) + "&";
                if(!x.HostKey.empty()) q += "host_key=" + urlEncode(join(x.HostKey, ",")) + "&";
                if(!x.HostKeyAlgorithms.empty()) q += "host_key_algorithms=" + urlEncode(join(x.HostKeyAlgorithms, ",")) + "&";
                if(!x.ClientVersion.empty()) q += "client_version=" + urlEncode(x.ClientVersion) + "&";
                if(!x.ServerFingerprint.empty()) q += "server_fingerprint=" + urlEncode(x.ServerFingerprint) + "&";
                if(!q.empty() && q.back() == '&') q.pop_back();
                proxyStr = "ssh://" + auth + hostport + (q.empty() ? "" : "?" + q) + "#" + urlEncode(remark);
            }
            break;
        case ProxyType::Naive:
            if(!naive)
                continue;
            {
                const bool is_quic = !x.QUIC.is_undef() && x.QUIC.get();
                std::string auth;
                if(!x.Username.empty() || !password.empty())
                {
                    auth = urlEncode(x.Username);
                    if(!password.empty())
                        auth += ":" + urlEncode(password);
                    auth += "@";
                }
                std::string q;
                if(!x.SNI.empty()) q += "sni=" + urlEncode(x.SNI) + "&";
                else if(!x.ServerName.empty()) q += "sni=" + urlEncode(x.ServerName) + "&";
                if(!x.Fingerprint.empty()) q += "fp=" + urlEncode(x.Fingerprint) + "&";
                if(!x.Alpn.empty()) q += "alpn=" + urlEncode(join(x.Alpn, ",")) + "&";
                if(!x.QUIC.is_undef()) q += std::string("quic=") + (x.QUIC.get() ? "1" : "0") + "&";
                if(!x.CongestionControl.empty()) q += "quic_congestion_control=" + urlEncode(x.CongestionControl) + "&";
                if(x.InsecureConcurrency > 0) q += "insecure_concurrency=" + std::to_string(x.InsecureConcurrency) + "&";
                if(!x.UDPOverTCP.is_undef()) q += std::string("uot=") + (x.UDPOverTCP.get() ? "1" : "0") + "&";
                if(x.UDPOverTCPVersion > 0) q += "uot_version=" + std::to_string(x.UDPOverTCPVersion) + "&";
                if(!x.AllowInsecure.is_undef() && x.AllowInsecure.get()) q += "insecure=1&";
                if(!x.UDP.is_undef()) q += std::string("udp=") + (x.UDP.get() ? "1" : "0") + "&";
                if(!x.TCPFastOpen.is_undef()) q += std::string("tfo=") + (x.TCPFastOpen.get() ? "1" : "0") + "&";
                if(!q.empty() && q.back() == '&') q.pop_back();
                proxyStr = std::string(is_quic ? "naive+quic://" : "naive+https://") + auth + hostport + (q.empty() ? "" : "?" + q) + "#" + urlEncode(remark);
            }
            break;
        default:
            recordGenerationOutcome(ext.generation_stats, x.Type, false);
            continue;
        }
        recordGenerationOutcome(ext.generation_stats, x.Type, true);
        allLinks += proxyStr + "\n";
    }

    if(ext.nodelist)
        return allLinks;
    else
        return base64Encode(allLinks);
}

std::string proxyToSSSub(std::string base_conf, std::vector<Proxy> &nodes, extra_settings &ext)
{
    using namespace rapidjson_ext;
    rapidjson::Document base;

    auto &alloc = base.GetAllocator();

    base_conf = trimWhitespace(base_conf);
    if(base_conf.empty())
        base_conf = "{}";
    rapidjson::ParseResult result = base.Parse(base_conf.data());
    if (!result)
        writeLog(0, std::string("SIP008 base loader failed with error: ") + rapidjson::GetParseError_En(result.Code()) + " (" + std::to_string(result.Offset()) + ")", LOG_LEVEL_ERROR);

    rapidjson::Value proxies(rapidjson::kArrayType);
    for(Proxy &x : nodes)
    {
        std::string &remark = x.Remark;
        std::string &hostname = x.Hostname;
        std::string &password = x.Password;
        std::string &method = x.EncryptMethod;
        std::string &plugin = x.Plugin;
        std::string &pluginopts = x.PluginOption;
        std::string &protocol = x.Protocol;
        std::string &obfs = x.OBFS;

        switch(x.Type)
        {
        case ProxyType::Shadowsocks:
            if(plugin == "simple-obfs")
                plugin = "obfs-local";
            break;
        case ProxyType::ShadowsocksR:
            if(std::find(ss_ciphers.begin(), ss_ciphers.end(), method) == ss_ciphers.end() || protocol != "origin" || obfs != "plain")
                continue;
            break;
        default:
            continue;
        }
        rapidjson::Value proxy(rapidjson::kObjectType);
        proxy.CopyFrom(base, alloc)
        | AddMemberOrReplace("remarks", rapidjson::Value(remark.c_str(), remark.size()), alloc)
        | AddMemberOrReplace("server", rapidjson::Value(hostname.c_str(), hostname.size()), alloc)
        | AddMemberOrReplace("server_port", rapidjson::Value(x.Port), alloc)
        | AddMemberOrReplace("method", rapidjson::Value(method.c_str(), method.size()), alloc)
        | AddMemberOrReplace("password", rapidjson::Value(password.c_str(), password.size()), alloc)
        | AddMemberOrReplace("plugin", rapidjson::Value(plugin.c_str(), plugin.size()), alloc)
        | AddMemberOrReplace("plugin_opts", rapidjson::Value(pluginopts.c_str(), pluginopts.size()), alloc);
        proxies.PushBack(proxy, alloc);
    }
    return proxies | SerializeObject();
}

std::string proxyToQuan(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    INIReader ini;
    ini.store_any_line = true;
    if(!ext.nodelist && ini.parse(base_conf) != 0)
    {
        writeLog(0, "Quantumult base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
        return "";
    }

    proxyToQuan(nodes, ini, ruleset_content_array, extra_proxy_group, ext);

    if(ext.nodelist)
    {
        string_array allnodes;
        std::string allLinks;
        ini.get_all("SERVER", "{NONAME}", allnodes);
        if(!allnodes.empty())
            allLinks = join(allnodes, "\n");
        return base64Encode(allLinks);
    }
    return ini.to_string();
}

void proxyToQuan(std::vector<Proxy> &nodes, INIReader &ini, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    std::string proxyStr;
    std::vector<Proxy> nodelist;
    string_array remarks_list;

    ini.set_current_section("SERVER");
    ini.erase_section();
    for(Proxy &x : nodes)
    {
        if(ext.append_proxy_type)
        {
            std::string type = getProxyTypeName(x.Type);
            x.Remark = "[" + type + "] " + x.Remark;
        }

        processRemark(x.Remark, remarks_list);

        std::string &hostname = x.Hostname, &method = x.EncryptMethod, &password = x.Password, &id = x.UserId, &transproto = x.TransferProtocol, &host = x.Host, &path = x.Path, &edge = x.Edge, &protocol = x.Protocol, &protoparam = x.ProtocolParam, &obfs = x.OBFS, &obfsparam = x.OBFSParam, &plugin = x.Plugin, &pluginopts = x.PluginOption, &username = x.Username;
        std::string port = std::to_string(x.Port);
        bool &tlssecure = x.TLSSecure;
        tribool scv;

        switch(x.Type)
        {
        case ProxyType::VMess:
            scv = ext.skip_cert_verify;
            scv.define(x.AllowInsecure);

            if(method == "auto")
                method = "chacha20-ietf-poly1305";
            proxyStr = x.Remark + " = vmess, " + hostname + ", " + port + ", " + method + ", \"" + id + "\", group=" + x.Group;
            if(tlssecure)
            {
                proxyStr += ", over-tls=true, tls-host=" + host;
                if(!scv.is_undef())
                    proxyStr += ", certificate=" + std::string(scv.get() ? "0" : "1");
            }
            if(transproto == "ws")
            {
                proxyStr += ", obfs=ws, obfs-path=\"" + path + "\", obfs-header=\"Host: " + host;
                if(!edge.empty())
                    proxyStr += "[Rr][Nn]Edge: " + edge;
                proxyStr += "\"";
            }

            if(ext.nodelist)
                proxyStr = "vmess://" + urlSafeBase64Encode(proxyStr);
            break;
        case ProxyType::ShadowsocksR:
            if(ext.nodelist)
            {
                proxyStr = "ssr://" + urlSafeBase64Encode(hostname + ":" + port + ":" + protocol + ":" + method + ":" + obfs + ":" + urlSafeBase64Encode(password) \
                           + "/?group=" + urlSafeBase64Encode(x.Group) + "&remarks=" + urlSafeBase64Encode(x.Remark) \
                           + "&obfsparam=" + urlSafeBase64Encode(obfsparam) + "&protoparam=" + urlSafeBase64Encode(protoparam));
            }
            else
            {
                proxyStr = x.Remark + " = shadowsocksr, " + hostname + ", " + port + ", " + method + ", \"" + password + "\", group=" + x.Group + ", protocol=" + protocol + ", obfs=" + obfs;
                if(!protoparam.empty())
                    proxyStr += ", protocol_param=" + protoparam;
                if(!obfsparam.empty())
                    proxyStr += ", obfs_param=" + obfsparam;
            }
            break;
        case ProxyType::Shadowsocks:
            if(ext.nodelist)
            {
                proxyStr = "ss://" + urlSafeBase64Encode(method + ":" + password) + "@" + hostname + ":" + port;
                if(!plugin.empty() && !pluginopts.empty())
                {
                    proxyStr += "/?plugin=" + urlEncode(plugin + ";" + pluginopts);
                }
                proxyStr += "&group=" + urlSafeBase64Encode(x.Group) + "#" + urlEncode(x.Remark);
            }
            else
            {
                proxyStr = x.Remark + " = shadowsocks, " + hostname + ", " + port + ", " + method + ", \"" + password + "\", group=" + x.Group;
                if(plugin == "obfs-local" && !pluginopts.empty())
                {
                    proxyStr += ", " + replaceAllDistinct(pluginopts, ";", ", ");
                }
            }
            break;
        case ProxyType::HTTP:
        case ProxyType::HTTPS:
            proxyStr = x.Remark + " = http, upstream-proxy-address=" + hostname + ", upstream-proxy-port=" + port + ", group=" + x.Group;
            if(!username.empty() && !password.empty())
                proxyStr += ", upstream-proxy-auth=true, upstream-proxy-username=" + username + ", upstream-proxy-password=" + password;
            else
                proxyStr += ", upstream-proxy-auth=false";

            if(tlssecure)
            {
                proxyStr += ", over-tls=true";
                if(!host.empty())
                    proxyStr += ", tls-host=" + host;
                if(!scv.is_undef())
                    proxyStr += ", certificate=" + std::string(scv.get() ? "0" : "1");
            }

            if(ext.nodelist)
                proxyStr = "http://" + urlSafeBase64Encode(proxyStr);
            break;
        case ProxyType::SOCKS5:
            proxyStr = x.Remark + " = socks, upstream-proxy-address=" + hostname + ", upstream-proxy-port=" + port + ", group=" + x.Group;
            if(!username.empty() && !password.empty())
                proxyStr += ", upstream-proxy-auth=true, upstream-proxy-username=" + username + ", upstream-proxy-password=" + password;
            else
                proxyStr += ", upstream-proxy-auth=false";

            if(tlssecure)
            {
                proxyStr += ", over-tls=true";
                if(!host.empty())
                    proxyStr += ", tls-host=" + host;
                if(!scv.is_undef())
                    proxyStr += ", certificate=" + std::string(scv.get() ? "0" : "1");
            }

            if(ext.nodelist)
                proxyStr = "socks://" + urlSafeBase64Encode(proxyStr);
            break;
        default:
            continue;
        }

        ini.set("{NONAME}", proxyStr);
        remarks_list.emplace_back(x.Remark);
        nodelist.emplace_back(x);
    }

    if(ext.nodelist)
        return;

    ini.set_current_section("POLICY");
    ini.erase_section();

    for(const ProxyGroupConfig &x : extra_proxy_group)
    {
        string_array filtered_nodelist;
        std::string type;
        std::string singlegroup;
        std::string name, proxies;

        switch(x.Type)
        {
        case ProxyGroupType::Select:
        case ProxyGroupType::Fallback:
            type = "static";
            break;
        case ProxyGroupType::URLTest:
            type = "auto";
            break;
        case ProxyGroupType::LoadBalance:
            type = "balance, round-robin";
            break;
        case ProxyGroupType::SSID:
            {
                singlegroup = x.Name + " : wifi = " + x.Proxies[0];
                std::string content, celluar, celluar_matcher = R"(^(.*?),?celluar\s?=\s?(.*?)(,.*)$)", rem_a, rem_b;
                for(auto iter = x.Proxies.begin() + 1; iter != x.Proxies.end(); iter++)
                {
                    if(regGetMatch(*iter, celluar_matcher, 4, 0, &rem_a, &celluar, &rem_b))
                    {
                        content += *iter + "\n";
                        continue;
                    }
                    content += rem_a + rem_b + "\n";
                }
                if(!celluar.empty())
                    singlegroup += ", celluar = " + celluar;
                singlegroup += "\n" + replaceAllDistinct(trimOf(content, ','), ",", "\n");
                ini.set("{NONAME}", base64Encode(singlegroup)); //insert order
            }
            continue;
        default:
            continue;
        }

        for(const auto &y : x.Proxies)
            groupGenerate(y, nodelist, filtered_nodelist, true, ext);

        if(filtered_nodelist.empty())
            filtered_nodelist.emplace_back("direct");

        if(filtered_nodelist.size() < 2) // force groups with 1 node to be static
            type = "static";

        proxies = join(filtered_nodelist, "\n");

        singlegroup = x.Name + " : " + type;
        if(type == "static")
            singlegroup += ", " + filtered_nodelist[0];
        singlegroup += "\n" + proxies + "\n";
        ini.set("{NONAME}", base64Encode(singlegroup));
    }

    if(ext.enable_rule_generator)
        rulesetToSurge(ini, ruleset_content_array, -2, ext.overwrite_original_rules, "");
}

std::string proxyToQuanX(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    INIReader ini;
    ini.store_any_line = true;
    ini.add_direct_save_section("general");
    ini.add_direct_save_section("dns");
    ini.add_direct_save_section("rewrite_remote");
    ini.add_direct_save_section("rewrite_local");
    ini.add_direct_save_section("task_local");
    ini.add_direct_save_section("mitm");
    ini.add_direct_save_section("server_remote");
    if(!ext.nodelist && ini.parse(base_conf) != 0)
    {
        writeLog(0, "QuantumultX base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
        return "";
    }

    proxyToQuanX(nodes, ini, ruleset_content_array, extra_proxy_group, ext);

    if(ext.nodelist)
    {
        string_array allnodes;
        std::string allLinks;
        ini.get_all("server_local", "{NONAME}", allnodes);
        if(!allnodes.empty())
            allLinks = join(allnodes, "\n");
        return allLinks;
    }
    return ini.to_string();
}

void proxyToQuanX(std::vector<Proxy> &nodes, INIReader &ini, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    std::string proxyStr;
    tribool udp, tfo, scv, tls13;
    std::vector<Proxy> nodelist;
    string_array remarks_list;

    ini.set_current_section("server_local");
    ini.erase_section();
    for(Proxy &x : nodes)
    {
        if(ext.append_proxy_type)
        {
            std::string type = getProxyTypeName(x.Type);
            x.Remark = "[" + type + "] " + x.Remark;
        }

        processRemark(x.Remark, remarks_list);

        std::string &hostname = x.Hostname, &method = x.EncryptMethod, &id = x.UserId, &transproto = x.TransferProtocol, &host = x.Host, &path = x.Path, &password = x.Password, &plugin = x.Plugin, &pluginopts = x.PluginOption, &protocol = x.Protocol, &protoparam = x.ProtocolParam, &obfs = x.OBFS, &obfsparam = x.OBFSParam, &username = x.Username;
        std::string port = std::to_string(x.Port);
        bool &tlssecure = x.TLSSecure;

        udp = ext.udp;
        tfo = ext.tfo;
        scv = ext.skip_cert_verify;
        tls13 = ext.tls13;
        udp.define(x.UDP);
        tfo.define(x.TCPFastOpen);
        scv.define(x.AllowInsecure);
        tls13.define(x.TLS13);

        switch(x.Type)
        {
        case ProxyType::VMess:
            if(method == "auto")
                method = "chacha20-ietf-poly1305";
            proxyStr = "vmess = " + hostname + ":" + port + ", method=" + method + ", password=" + id;
            if (x.AlterId != 0)
                proxyStr += ", aead=false";
            if(tlssecure && !tls13.is_undef())
                proxyStr += ", tls13=" + std::string(tls13 ? "true" : "false");
            if(transproto == "ws")
            {
                if(tlssecure)
                    proxyStr += ", obfs=wss";
                else
                    proxyStr += ", obfs=ws";
                proxyStr += ", obfs-host=" + host + ", obfs-uri=" + path;
            }
            else if(tlssecure)
                proxyStr += ", obfs=over-tls, obfs-host=" + host;
            break;
        case ProxyType::Shadowsocks:
            proxyStr = "shadowsocks = " + hostname + ":" + port + ", method=" + method + ", password=" + password;
            if(!plugin.empty())
            {
                switch(hash_(plugin))
                {
                    case "simple-obfs"_hash:
                    case "obfs-local"_hash:
                        if(!pluginopts.empty())
                            proxyStr += ", " + replaceAllDistinct(pluginopts, ";", ", ");
                        break;
                    case "v2ray-plugin"_hash:
                        pluginopts = replaceAllDistinct(pluginopts, ";", "&");
                        plugin = getUrlArg(pluginopts, "mode") == "websocket" ? "ws" : "";
                        host = getUrlArg(pluginopts, "host");
                        path = getUrlArg(pluginopts, "path");
                        tlssecure = pluginopts.find("tls") != std::string::npos;
                        if(tlssecure && plugin == "ws")
                        {
                            plugin += 's';
                            if(!tls13.is_undef())
                                proxyStr += ", tls13=" + std::string(tls13 ? "true" : "false");
                        }
                        proxyStr += ", obfs=" + plugin;
                        if(!host.empty())
                            proxyStr += ", obfs-host=" + host;
                        if(!path.empty())
                            proxyStr += ", obfs-uri=" + path;
                        break;
                    default: continue;
                }
            }

            break;
        case ProxyType::ShadowsocksR:
            proxyStr = "shadowsocks = " + hostname + ":" + port + ", method=" + method + ", password=" + password + ", ssr-protocol=" + protocol;
            if(!protoparam.empty())
                proxyStr += ", ssr-protocol-param=" + protoparam;
            proxyStr += ", obfs=" + obfs;
            if(!obfsparam.empty())
                proxyStr += ", obfs-host=" + obfsparam;
            break;
        case ProxyType::HTTP:
        case ProxyType::HTTPS:
            proxyStr = "http = " + hostname + ":" + port + ", username=" + (username.empty() ? "none" : username) + ", password=" + (password.empty() ? "none" : password);
            if(tlssecure)
            {
                proxyStr += ", over-tls=true";
                if(!tls13.is_undef())
                    proxyStr += ", tls13=" + std::string(tls13 ? "true" : "false");
            }
            else
            {
                proxyStr += ", over-tls=false";
            }
            break;
        case ProxyType::Trojan:
            proxyStr = "trojan = " + hostname + ":" + port + ", password=" + password;
            if(tlssecure)
            {
                proxyStr += ", over-tls=true, tls-host=" + host;
                if(!tls13.is_undef())
                    proxyStr += ", tls13=" + std::string(tls13 ? "true" : "false");
            }
            else
            {
                proxyStr += ", over-tls=false";
            }
            break;
        case ProxyType::SOCKS5:
            proxyStr = "socks5 = " + hostname + ":" + port;
            if(!username.empty() && !password.empty())
            {
                proxyStr += ", username=" + username + ", password=" + password;
                if(tlssecure)
                {
                    proxyStr += ", over-tls=true, tls-host=" + host;
                    if(!tls13.is_undef())
                        proxyStr += ", tls13=" + std::string(tls13 ? "true" : "false");
                }
                else
                {
                    proxyStr += ", over-tls=false";
                }
            }
            break;
        case ProxyType::AnyTLS:
            proxyStr = "anytls = " + hostname + ":" + port + ", password=" + password + ", over-tls=true";
            if (!x.SNI.empty())
                proxyStr += ", tls-host=" + x.SNI;
            else if (!x.ServerName.empty())
                proxyStr += ", tls-host=" + x.ServerName;
            if (!x.Fingerprint.empty())
                proxyStr += ", tls-cert-sha256=" + x.Fingerprint;
            if (!x.Alpn.empty())
                proxyStr += ", tls-alpn=" + join(x.Alpn, ",");
            break;
        case ProxyType::VLESS:
        {
            const std::string net = x.TransferProtocol.empty() ? "tcp" : x.TransferProtocol;
            if(!x.RealityPublicKey.empty() || (!x.EncryptMethod.empty() && x.EncryptMethod != "none") || (net != "tcp" && net != "ws"))
                continue;
            proxyStr = "vless = " + hostname + ":" + port + ", method=none, password=" + x.UserId;
            if(net == "ws")
            {
                proxyStr += std::string(", obfs=") + (tlssecure ? "wss" : "ws");
                if(!host.empty())
                    proxyStr += ", obfs-host=" + host;
                if(!path.empty())
                    proxyStr += ", obfs-uri=" + path;
            }
            else if(tlssecure)
            {
                proxyStr += ", obfs=over-tls";
            }
            if(tlssecure)
            {
                if(!x.SNI.empty())
                    proxyStr += ", tls-host=" + x.SNI;
                else if(!x.ServerName.empty())
                    proxyStr += ", tls-host=" + x.ServerName;
                if(!x.Fingerprint.empty())
                    proxyStr += ", tls-cert-sha256=" + x.Fingerprint;
                if(!x.Alpn.empty())
                    proxyStr += ", tls-alpn=" + join(x.Alpn, ",");
            }
            if(!x.Flow.empty())
                proxyStr += ", vless-flow=" + x.Flow;
            break;
        }
        case ProxyType::Hysteria2:
        {
            proxyStr = "hysteria2 = " + hostname + ":" + port;
            if(!password.empty())
                proxyStr += ", password=" + password;
            if(!x.Ports.empty())
                proxyStr += ", port-hopping=" + replaceAllDistinct(x.Ports, ";", ",");
            if(x.HopInterval)
                proxyStr += ", port-hopping-interval=" + std::to_string(x.HopInterval);
            if(!x.OBFSParam.empty())
                proxyStr += std::string(x.OBFS == "gecko" ? ", gecko-password=" : ", salamander-password=") + x.OBFSParam;
            if(!x.SNI.empty())
                proxyStr += ", tls-host=" + x.SNI;
            else if(!x.ServerName.empty())
                proxyStr += ", tls-host=" + x.ServerName;
            if(!x.Fingerprint.empty())
                proxyStr += ", tls-cert-sha256=" + x.Fingerprint;
            if(!x.Alpn.empty())
                proxyStr += ", tls-alpn=" + join(x.Alpn, ",");
            int down_mbps = x.DownSpeed > 0 ? x.DownSpeed : parseBandwidthMbpsValue(x.Down);
            if(down_mbps > 0)
                proxyStr += ", download-bandwidth=" + std::to_string(down_mbps);
            break;
        }
        case ProxyType::Mieru:
            if((!x.TransferProtocol.empty() && toUpper(x.TransferProtocol) != "TCP") || x.Username.empty() || password.empty())
                continue;
            proxyStr = "mieru = " + hostname + ":" + port + ", username=" + x.Username + ", password=" + password + ", over-tls=false";
            break;
        default:
            continue;
        }
        if(!tfo.is_undef())
            proxyStr += ", fast-open=" + tfo.get_str();
        if(!udp.is_undef())
            proxyStr += ", udp-relay=" + udp.get_str();
        if(tlssecure && !scv.is_undef() && (x.Type != ProxyType::Shadowsocks && x.Type != ProxyType::ShadowsocksR))
            proxyStr += ", tls-verification=" + scv.reverse().get_str();
        proxyStr += ", tag=" + x.Remark;

        ini.set("{NONAME}", proxyStr);
        remarks_list.emplace_back(x.Remark);
        nodelist.emplace_back(x);
    }

    if(ext.nodelist)
        return;

    string_multimap original_groups;
    ini.set_current_section("policy");
    ini.get_items(original_groups);
    ini.erase_section();

    for(const ProxyGroupConfig &x : extra_proxy_group)
    {
        std::string type;
        string_array filtered_nodelist;

        switch(x.Type)
        {
        case ProxyGroupType::Select:
            type = "static";
            break;
        case ProxyGroupType::URLTest:
            type = "url-latency-benchmark";
            break;
        case ProxyGroupType::Fallback:
            type = "available";
            break;
        case ProxyGroupType::LoadBalance:
            type = "round-robin";
            break;
        case ProxyGroupType::SSID:
            type = "ssid";
            for(const auto & proxy : x.Proxies)
                filtered_nodelist.emplace_back(replaceAllDistinct(proxy, "=", ":"));
            break;
        default:
            continue;
        }

        if(x.Type != ProxyGroupType::SSID)
        {
            for(const auto &y : x.Proxies)
                groupGenerate(y, nodelist, filtered_nodelist, true, ext);

            if(filtered_nodelist.empty())
                filtered_nodelist.emplace_back("direct");

            if(filtered_nodelist.size() < 2) // force groups with 1 node to be static
                type = "static";
        }

        auto iter = std::find_if(original_groups.begin(), original_groups.end(), [&](const string_multimap::value_type &n)
        {
            std::string groupdata = n.second;
            std::string::size_type cpos = groupdata.find(',');
            if(cpos != std::string::npos)
                return trim(groupdata.substr(0, cpos)) == x.Name;
            else
                return false;
        });
        if(iter != original_groups.end())
        {
            string_array vArray = split(iter->second, ",");
            if(vArray.size() > 1)
            {
                if(trim(vArray[vArray.size() - 1]).find("img-url") == 0)
                    filtered_nodelist.emplace_back(trim(vArray[vArray.size() - 1]));
            }
        }

        std::string proxies = join(filtered_nodelist, ", ");

        std::string singlegroup = type + "=" + x.Name + ", " + proxies;
        if(x.Type != ProxyGroupType::Select && x.Type != ProxyGroupType::SSID)
        {
            singlegroup += ", check-interval=" + std::to_string(x.Interval);
            if(x.Tolerance > 0)
                singlegroup += ", tolerance=" + std::to_string(x.Tolerance);
        }
        ini.set("{NONAME}", singlegroup);
    }

    if(ext.enable_rule_generator)
        rulesetToSurge(ini, ruleset_content_array, -1, ext.overwrite_original_rules, ext.managed_config_prefix);
}

std::string proxyToSSD(std::vector<Proxy> &nodes, std::string &group, std::string &userinfo, extra_settings &ext)
{
    rapidjson::StringBuffer sb;
    rapidjson::Writer<rapidjson::StringBuffer> writer(sb);
    int index = 0;

    if(group.empty())
        group = "SSD";

    writer.StartObject();
    writer.Key("airport");
    writer.String(group.data());
    writer.Key("port");
    writer.Int(1);
    writer.Key("encryption");
    writer.String("aes-128-gcm");
    writer.Key("password");
    writer.String("password");
    if(!userinfo.empty())
    {
        std::string data = replaceAllDistinct(userinfo, "; ", "&");
        std::string upload = getUrlArg(data, "upload"), download = getUrlArg(data, "download"), total = getUrlArg(data, "total"), expiry = getUrlArg(data, "expire");
        double used = (to_number(upload, 0.0) + to_number(download, 0.0)) / std::pow(1024, 3) * 1.0, tot = to_number(total, 0.0) / std::pow(1024, 3) * 1.0;
        writer.Key("traffic_used");
        writer.Double(used);
        writer.Key("traffic_total");
        writer.Double(tot);
        if(!expiry.empty())
        {
            const time_t rawtime = to_number<time_t>(expiry, 0);
            char buffer[30];
            std::tm dt {};
            if(rawtime != 0 && safeLocaltime(rawtime, dt))
            {
                strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M", &dt);
                writer.Key("expiry");
                writer.String(buffer);
            }
        }
    }
    writer.Key("servers");
    writer.StartArray();

    for(Proxy &x : nodes)
    {
        std::string &hostname = x.Hostname, &password = x.Password, &method = x.EncryptMethod, &plugin = x.Plugin, &pluginopts = x.PluginOption, &protocol = x.Protocol, &obfs = x.OBFS;

        switch(x.Type)
        {
        case ProxyType::Shadowsocks:
            if(plugin == "obfs-local")
                plugin = "simple-obfs";
            writer.StartObject();
            writer.Key("server");
            writer.String(hostname.data());
            writer.Key("port");
            writer.Int(x.Port);
            writer.Key("encryption");
            writer.String(method.data());
            writer.Key("password");
            writer.String(password.data());
            writer.Key("plugin");
            writer.String(plugin.data());
            writer.Key("plugin_options");
            writer.String(pluginopts.data());
            writer.Key("remarks");
            writer.String(x.Remark.data());
            writer.Key("id");
            writer.Int(index);
            writer.EndObject();
            break;
        case ProxyType::ShadowsocksR:
            if(std::count(ss_ciphers.begin(), ss_ciphers.end(), method) > 0 && protocol == "origin" && obfs == "plain")
            {
                writer.StartObject();
                writer.Key("server");
                writer.String(hostname.data());
                writer.Key("port");
                writer.Int(x.Port);
                writer.Key("encryption");
                writer.String(method.data());
                writer.Key("password");
                writer.String(password.data());
                writer.Key("remarks");
                writer.String(x.Remark.data());
                writer.Key("id");
                writer.Int(index);
                writer.EndObject();
                break;
            }
            else
                continue;
        default:
            continue;
        }
        index++;
    }
    writer.EndArray();
    writer.EndObject();
    return "ssd://" + base64Encode(sb.GetString());
}

std::string proxyToMellow(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    INIReader ini;
    ini.store_any_line = true;
    if(ini.parse(base_conf) != 0)
    {
        writeLog(0, "Mellow base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
        return "";
    }

    proxyToMellow(nodes, ini, ruleset_content_array, extra_proxy_group, ext);

    return ini.to_string();
}

void proxyToMellow(std::vector<Proxy> &nodes, INIReader &ini, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    std::string proxy;
    std::string username, password, method;
    std::string plugin, pluginopts;
    std::string id, aid, transproto, faketype, host, path, quicsecure, quicsecret, tlssecure;
    std::string url;
    tribool tfo, scv;
    std::vector<Proxy> nodelist;
    string_array vArray, remarks_list;

    ini.set_current_section("Endpoint");

    for(Proxy &x : nodes)
    {
        if(ext.append_proxy_type)
        {
            std::string type = getProxyTypeName(x.Type);
            x.Remark = "[" + type + "] " + x.Remark;
        }

        processRemark(x.Remark, remarks_list);

        std::string &hostname = x.Hostname, port = std::to_string(x.Port);

        tfo = ext.tfo;
        scv = ext.skip_cert_verify;
        tfo.define(x.TCPFastOpen);
        scv.define(x.AllowInsecure);

        switch(x.Type)
        {
        case ProxyType::Shadowsocks:
            if(!x.Plugin.empty())
                continue;
            proxy = x.Remark + ", ss, ss://" + urlSafeBase64Encode(method + ":" + password) + "@" + hostname + ":" + port;
            break;
        case ProxyType::VMess:
            proxy = x.Remark + ", vmess1, vmess1://" + id + "@" + hostname + ":" + port;
            if(!path.empty())
                proxy += path;
            proxy += "?network=" + transproto;
            switch(hash_(transproto))
            {
            case "ws"_hash:
                proxy += "&ws.host=" + urlEncode(host);
                break;
            case "http"_hash:
                if(!host.empty())
                    proxy += "&http.host=" + urlEncode(host);
                break;
            case "quic"_hash:
                if(!quicsecure.empty())
                    proxy += "&quic.security=" + quicsecure + "&quic.key=" + quicsecret;
                break;
            case "kcp"_hash:
            case "tcp"_hash:
                break;
            }
            proxy += "&tls=" + tlssecure;
            if(tlssecure == "true")
            {
                if(!host.empty())
                    proxy += "&tls.servername=" + urlEncode(host);
            }
            if(!scv.is_undef())
                proxy += "&tls.allowinsecure=" + scv.get_str();
            if(!tfo.is_undef())
                proxy += "&sockopt.tcpfastopen=" + tfo.get_str();
            break;
        case ProxyType::SOCKS5:
            proxy = x.Remark + ", builtin, socks, address=" + hostname + ", port=" + port + ", user=" + username + ", pass=" + password;
            break;
        case ProxyType::HTTP:
            proxy = x.Remark + ", builtin, http, address=" + hostname + ", port=" + port + ", user=" + username + ", pass=" + password;
            break;
        default:
            continue;
        }

        ini.set("{NONAME}", proxy);
        remarks_list.emplace_back(x.Remark);
        nodelist.emplace_back(x);
    }

    ini.set_current_section("EndpointGroup");

    for(const ProxyGroupConfig &x : extra_proxy_group)
    {
        string_array filtered_nodelist;
        url.clear();
        proxy.clear();

        switch(x.Type)
        {
        case ProxyGroupType::Select:
        case ProxyGroupType::URLTest:
        case ProxyGroupType::Fallback:
        case ProxyGroupType::LoadBalance:
            break;
        default:
            continue;
        }

        for(const auto &y : x.Proxies)
            groupGenerate(y, nodelist, filtered_nodelist, false, ext);

        if(filtered_nodelist.empty())
        {
            if(remarks_list.empty())
                filtered_nodelist.emplace_back("DIRECT");
            else
                filtered_nodelist = remarks_list;
        }

        //don't process these for now
        /*
        proxy = vArray[1];
        for(std::string &x : filtered_nodelist)
            proxy += "," + x;
        if(vArray[1] == "url-test" || vArray[1] == "fallback" || vArray[1] == "load-balance")
            proxy += ",url=" + url;
        */

        proxy = x.Name + ", ";
        /*
        for(std::string &y : filtered_nodelist)
            proxy += y + ":";
        proxy = proxy.substr(0, proxy.size() - 1);
        */
        proxy += join(filtered_nodelist, ":");
        proxy += ", latency, interval=300, timeout=6"; //use hard-coded values for now

        ini.set("{NONAME}", proxy); //insert order
    }

    if(ext.enable_rule_generator)
        rulesetToSurge(ini, ruleset_content_array, 0, ext.overwrite_original_rules, "");
}

std::string proxyToLoon(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    INIReader ini;
    std::string output_nodelist;
    std::vector<Proxy> nodelist;

    string_array remarks_list;

    ini.store_any_line = true;
    ini.add_direct_save_section("Plugin");
    if(ini.parse(base_conf) != INIREADER_EXCEPTION_NONE && !ext.nodelist)
    {
        writeLog(0, "Loon base loader failed with error: " + ini.get_last_error(), LOG_LEVEL_ERROR);
        return "";
    }

    ini.set_current_section("Proxy");
    ini.erase_section();

    for(Proxy &x : nodes)
    {
        if(ext.append_proxy_type)
        {
            std::string type = getProxyTypeName(x.Type);
            x.Remark = "[" + type + "] " + x.Remark;
        }
        processRemark(x.Remark, remarks_list);

        std::string &hostname = x.Hostname, &username = x.Username, &password = x.Password, &method = x.EncryptMethod, &plugin = x.Plugin, &pluginopts = x.PluginOption, &id = x.UserId, &transproto = x.TransferProtocol, &host = x.Host, &path = x.Path, &protocol = x.Protocol, &protoparam = x.ProtocolParam, &obfs = x.OBFS, &obfsparam = x.OBFSParam;
        std::string port = std::to_string(x.Port), aid = std::to_string(x.AlterId);
        bool &tlssecure = x.TLSSecure;

        tribool scv = ext.skip_cert_verify;
        scv.define(x.AllowInsecure);

        std::string proxy;

        switch(x.Type)
        {
        case ProxyType::Shadowsocks:
            proxy = "Shadowsocks," + hostname + "," + port + "," + method + ",\"" + password + "\"";
            if(plugin == "simple-obfs" || plugin == "obfs-local")
            {
                if(!pluginopts.empty())
                    proxy += "," + replaceAllDistinct(replaceAllDistinct(pluginopts, ";obfs-host=", ","), "obfs=", "");
            }
            else if(!plugin.empty())
                continue;
            break;
        case ProxyType::VMess:
            if(method == "auto")
                method = "chacha20-ietf-poly1305";

            proxy = "vmess," + hostname + "," + port + "," + method + ",\"" + id + "\",over-tls=" + (tlssecure ? "true" : "false");
            if(tlssecure)
                proxy += ",tls-name=" + host;
            switch(hash_(transproto))
            {
            case "tcp"_hash:
                proxy += ",transport=tcp";
                break;
            case "ws"_hash:
                proxy += ",transport=ws,path=" + path + ",host=" + host;
                break;
            default:
                continue;
            }
            if(!scv.is_undef())
                proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            break;
        case ProxyType::ShadowsocksR:
            proxy = "ShadowsocksR," + hostname + "," + port + "," + method + ",\"" + password + "\",protocol=" + protocol + ",protocol-param=" + protoparam + ",obfs=" + obfs + ",obfs-param=" + obfsparam;
            break;
        case ProxyType::HTTP:
            proxy = "http," + hostname + "," + port + "," + username + ",\"" + password + "\"";
            break;
        case ProxyType::HTTPS:
            proxy = "https," + hostname + "," + port + "," + username + ",\"" + password + "\"";
            if(!host.empty())
                proxy += ",tls-name=" + host;
            if(!scv.is_undef())
                proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            break;
        case ProxyType::Trojan:
            proxy = "trojan," + hostname + "," + port + ",\"" + password + "\"";
            if(!host.empty())
                proxy += ",tls-name=" + host;
            if(!scv.is_undef())
                proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            break;
        case ProxyType::SOCKS5:
            proxy = "socks5," + hostname + "," + port;
            if (!username.empty() && !password.empty())
                proxy += "," + username + ",\"" + password + "\"";
            proxy += ",over-tls=" + std::string(tlssecure ? "true" : "false");
            if (tlssecure)
            {
                if(!host.empty())
                    proxy += ",tls-name=" + host;
                if(!scv.is_undef())
                    proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            }
            break;
        case ProxyType::WireGuard:
            proxy = "wireguard, interface-ip=" + x.SelfIP;
            if(!x.SelfIPv6.empty())
                proxy += ", interface-ipv6=" + x.SelfIPv6;
            proxy += ", private-key=" + x.PrivateKey;
            for(const auto &y : x.DnsServers)
            {
                if(isIPv4(y))
                    proxy += ", dns=" + y;
                else if(isIPv6(y))
                    proxy += ", dnsv6=" + y;
            }
            if(x.Mtu > 0)
                proxy += ", mtu=" + std::to_string(x.Mtu);
            if(x.KeepAlive > 0)
                proxy += ", keepalive=" + std::to_string(x.KeepAlive);
            proxy += ", peers=[{" + generatePeer(x, true) + "}]";
            break;
        case ProxyType::Hysteria2:
        {
            proxy = "hysteria2," + hostname + "," + port + ",\"" + password + "\"";
            if(!x.Ports.empty())
                proxy += ",server-ports=\"" + x.Ports + "\"";
            if(x.HopInterval)
                proxy += ",hop-interval=" + std::to_string(x.HopInterval);
            if(!scv.is_undef())
                proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            if(!x.Fingerprint.empty())
                proxy += ",tls-cert-sha256=" + x.Fingerprint;
            if(!x.SNI.empty())
                proxy += ",tls-name=" + x.SNI;
            else if(!x.ServerName.empty())
                proxy += ",tls-name=" + x.ServerName;
            if(!x.Alpn.empty())
                proxy += ",alpn=\"" + join(x.Alpn, ",") + "\"";
            if(!x.OBFSParam.empty() && x.OBFS == "salamander")
                proxy += ",salamander-password=" + x.OBFSParam;
            int down_mbps = x.DownSpeed > 0 ? x.DownSpeed : parseBandwidthMbpsValue(x.Down);
            if(down_mbps > 0)
                proxy += ",download-bandwidth=" + std::to_string(down_mbps);
            break;
        }
        case ProxyType::AnyTLS:
            proxy = "anytls," + hostname + "," + port + ",\"" + password + "\"";
            if (x.IdleSessionTimeout > 0)
                proxy += ",idle-session-timeout=" + std::to_string(x.IdleSessionTimeout);
            if (!x.SNI.empty())
                proxy += ",tls-name=" + x.SNI;
            else if (!x.ServerName.empty())
                proxy += ",tls-name=" + x.ServerName;
            if (!x.Alpn.empty())
                proxy += ",alpn=\"" + join(x.Alpn, ",") + "\"";
            if (!scv.is_undef())
                proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            break;
        case ProxyType::Snell:
            if(x.SnellVersion != 4 && x.SnellVersion != 5)
                continue;
            proxy = "snell," + hostname + "," + port + ",\"" + password + "\",version=" + std::to_string(x.SnellVersion);
            if(x.OBFS == "http")
            {
                proxy += ",obfs=http";
                if(!host.empty())
                    proxy += ",obfs-host=" + host;
            }
            else if(!x.OBFS.empty() && x.OBFS != "none")
                continue;
            break;
        case ProxyType::Mieru:
            if((!x.TransferProtocol.empty() && toUpper(x.TransferProtocol) != "TCP") || x.Username.empty() || password.empty())
                continue;
            proxy = "mieru," + hostname + "," + port + ",\"" + x.Username + "\",\"" + password + "\"";
            break;
        case ProxyType::VLESS:
        {
            const std::string net = x.TransferProtocol.empty() ? "tcp" : x.TransferProtocol;
            if(net != "tcp" && net != "raw" && net != "none" && net != "ws" && net != "http" && net != "xhttp" && net != "splithttp")
                continue;
            proxy = "vless," + hostname + "," + port + ",\"" + x.UserId + "\"";
            if(net == "ws")
            {
                proxy += ",transport=ws";
                if(!x.Path.empty()) proxy += ",path=" + x.Path;
                if(!x.Host.empty()) proxy += ",host=" + x.Host;
            }
            else if(net == "http")
            {
                proxy += ",transport=http";
                if(!x.Path.empty()) proxy += ",path=" + x.Path;
                if(!x.Host.empty()) proxy += ",host=" + x.Host;
            }
            else if(net == "xhttp" || net == "splithttp")
            {
                proxy += ",transport=xhttp";
                if(!x.Path.empty()) proxy += ",path=" + x.Path;
                if(!x.Host.empty()) proxy += ",host=" + x.Host;
                if(!x.XhttpMode.empty()) proxy += ",xhttp-mode=" + x.XhttpMode;
            }
            else
            {
                proxy += ",transport=tcp";
            }
            proxy += std::string(",over-tls=") + (tlssecure ? "true" : "false");
            if(!scv.is_undef())
                proxy += ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
            if(!x.Alpn.empty())
                proxy += ",alpn=\"" + join(x.Alpn, ",") + "\"";
            if(!x.Flow.empty())
                proxy += ",flow=" + x.Flow;
            const std::string &sni_val = !x.SNI.empty() ? x.SNI : x.ServerName;
            if(!x.RealityPublicKey.empty())
            {
                if(!sni_val.empty())
                    proxy += ",sni=" + sni_val;
                proxy += ",public-key=\"" + x.RealityPublicKey + "\"";
                if(!x.RealityShortId.empty())
                    proxy += ",short-id=" + x.RealityShortId;
            }
            else if(!sni_val.empty())
            {
                proxy += ((net == "xhttp" || net == "splithttp") ? ",sni=" : ",tls-name=") + sni_val;
            }
            break;
        }
        default:
            continue;
        }

        if(ext.tfo)
            proxy += ",fast-open=true";
        if(ext.udp)
            proxy += ",udp=true";


        if(ext.nodelist)
            output_nodelist += x.Remark + " = " + proxy + "\n";
        else
        {
            ini.set("{NONAME}", x.Remark + " = " + proxy);
            nodelist.emplace_back(x);
            remarks_list.emplace_back(x.Remark);
        }
    }

    if(ext.nodelist)
        return output_nodelist;

    string_multimap original_groups;
    ini.set_current_section("Proxy Group");
    ini.get_items(original_groups);
    ini.erase_section();

    for(const ProxyGroupConfig &x : extra_proxy_group)
    {
        string_array filtered_nodelist;
        std::string group, group_extra;

        switch(x.Type)
        {
        case ProxyGroupType::Select:
        case ProxyGroupType::LoadBalance:
        case ProxyGroupType::URLTest:
        case ProxyGroupType::Fallback:
            break;
        case ProxyGroupType::SSID:
            if(x.Proxies.size() < 2)
                continue;
            group = x.TypeStr() + ",default=" + x.Proxies[0] + ",";
            group += join(x.Proxies.begin() + 1, x.Proxies.end(), ",");
                ini.set("{NONAME}", x.Name + " = " + group); //insert order
            continue;
        default:
            continue;
        }

        for(const auto &y : x.Proxies)
            groupGenerate(y, nodelist, filtered_nodelist, true, ext);

        if(filtered_nodelist.empty())
            filtered_nodelist.emplace_back("DIRECT");

        auto iter = std::find_if(original_groups.begin(), original_groups.end(), [&](const string_multimap::value_type &n)
        {
            return trim(n.first) == x.Name;
        });

        if(iter != original_groups.end())
        {
            string_array vArray = split(iter->second, ",");
            if(vArray.size() > 1)
            {
                if(trim(vArray[vArray.size() - 1]).find("img-url") == 0)
                    filtered_nodelist.emplace_back(trim(vArray[vArray.size() - 1]));
            }
        }

        group = x.TypeStr() + ",";
        /*
        for(std::string &y : filtered_nodelist)
            group += "," + y;
        */
        group += join(filtered_nodelist, ",");
        if(x.Type != ProxyGroupType::Select)
        {
            group += ",url=" + x.Url + ",interval=" + std::to_string(x.Interval);
            if(x.Type == ProxyGroupType::LoadBalance)
            {
                group += ",algorithm=" + std::string(x.Strategy == BalanceStrategy::RoundRobin ? "round-robin" : "pcc");
                if(x.Timeout > 0)
                    group += ",max-timeout=" + std::to_string(x.Timeout);
            }
            if(x.Type == ProxyGroupType::URLTest)
            {
                if(x.Tolerance > 0)
                    group += ",tolerance=" + std::to_string(x.Tolerance);
            }
            if(x.Type == ProxyGroupType::Fallback)
                group += ",max-timeout=" + std::to_string(x.Timeout);
        }

        ini.set("{NONAME}", x.Name + " = " + group); //insert order
    }

    if(ext.enable_rule_generator)
        rulesetToSurge(ini, ruleset_content_array, -4, ext.overwrite_original_rules, ext.managed_config_prefix);

    return ini.to_string();
}

static std::string formatSingBoxInterval(Integer interval)
{
    std::string result;
    if(interval >= 3600)
    {
        result += std::to_string(interval / 3600) + "h";
        interval %= 3600;
    }
    if(interval >= 60)
    {
        result += std::to_string(interval / 60) + "m";
        interval %= 60;
    }
    if(interval > 0)
        result += std::to_string(interval) + "s";
    return result;
}

static rapidjson::Value buildSingBoxTransport(const Proxy& proxy, rapidjson::MemoryPoolAllocator<>& allocator)
{
    rapidjson::Value transport(rapidjson::kObjectType);
    switch (hash_(proxy.TransferProtocol))
    {
        case "http"_hash:
        {
            if (!proxy.Host.empty())
                transport.AddMember("host", rapidjson::StringRef(proxy.Host.c_str()), allocator);
            [[fallthrough]];
        }
        case "ws"_hash:
        {
            transport.AddMember("type", rapidjson::StringRef(proxy.TransferProtocol.c_str()), allocator);
            if (proxy.Path.empty())
                transport.AddMember("path", "/", allocator);
            else
                transport.AddMember("path", rapidjson::StringRef(proxy.Path.c_str()), allocator);

            rapidjson::Value headers(rapidjson::kObjectType);
            if (!proxy.Host.empty())
                headers.AddMember("Host", rapidjson::StringRef(proxy.Host.c_str()), allocator);
            if (!proxy.Edge.empty())
                headers.AddMember("Edge", rapidjson::StringRef(proxy.Edge.c_str()), allocator);
            if (!headers.ObjectEmpty())
                transport.AddMember("headers", headers, allocator);
            break;
        }
        case "grpc"_hash:
        {
            transport.AddMember("type", "grpc", allocator);
            if (!proxy.Path.empty())
                transport.AddMember("service_name", rapidjson::StringRef(proxy.Path.c_str()), allocator);
            break;
        }
        case "httpupgrade"_hash:
        {
            transport.AddMember("type", "httpupgrade", allocator);
            if (proxy.Path.empty())
                transport.AddMember("path", "/", allocator);
            else
                transport.AddMember("path", rapidjson::StringRef(proxy.Path.c_str()), allocator);
            if (!proxy.Host.empty())
                transport.AddMember("host", rapidjson::StringRef(proxy.Host.c_str()), allocator);
            else if (!proxy.ServerName.empty())
                transport.AddMember("host", rapidjson::StringRef(proxy.ServerName.c_str()), allocator);

            rapidjson::Value headers(rapidjson::kObjectType);
            if (!proxy.Host.empty())
                headers.AddMember("Host", rapidjson::StringRef(proxy.Host.c_str()), allocator);
            else if (!proxy.ServerName.empty())
                headers.AddMember("Host", rapidjson::StringRef(proxy.ServerName.c_str()), allocator);
            if (!headers.ObjectEmpty())
                transport.AddMember("headers", headers, allocator);
            break;
        }
        default:
            break;
    }
    return transport;
}

static void addSingBoxCommonMembers(rapidjson::Value &proxy, const Proxy &x, const rapidjson::GenericStringRef<rapidjson::Value::Ch> &type, rapidjson::MemoryPoolAllocator<> &allocator)
{
    std::string clean_host = stripHostBrackets(x.Hostname);
    proxy.AddMember("type", type, allocator);
    proxy.AddMember("tag", rapidjson::Value(x.Remark.c_str(), allocator), allocator);
    proxy.AddMember("server", rapidjson::Value(clean_host.c_str(), allocator), allocator);
    proxy.AddMember("server_port", x.Port, allocator);
}

static void emitSingBoxUoT(rapidjson::Value &proxy, const Proxy &x, rapidjson::MemoryPoolAllocator<> &allocator)
{
    if (x.UDPOverTCP.is_undef() || !x.UDPOverTCP.get())
        return;
    if (x.UDPOverTCPVersion > 0)
    {
        rapidjson::Value uot(rapidjson::kObjectType);
        uot.AddMember("enabled", true, allocator);
        uot.AddMember("version", x.UDPOverTCPVersion, allocator);
        proxy.AddMember("udp_over_tcp", uot, allocator);
    }
    else
    {
        proxy.AddMember("udp_over_tcp", true, allocator);
    }
}

static bool isSingBoxSupportedProxy(const Proxy &x)
{
    switch (x.Type)
    {
    case ProxyType::Shadowsocks:
    case ProxyType::VMess:
    case ProxyType::Trojan:
    case ProxyType::Hysteria:
    case ProxyType::Hysteria2:
    case ProxyType::HTTP:
    case ProxyType::HTTPS:
    case ProxyType::SOCKS5:
    case ProxyType::AnyTLS:
    case ProxyType::OneSocks:
    case ProxyType::HeySocks:
    case ProxyType::TUIC:
    case ProxyType::SSH:
    case ProxyType::Naive:
        return true;
    case ProxyType::VLESS:
        return x.TransferProtocol != "xhttp" && x.TransferProtocol != "splithttp";
    case ProxyType::WireGuard:
        return !x.PrivateKey.empty() && !x.PublicKey.empty() && (!x.SelfIP.empty() || !x.SelfIPv6.empty());
    default:
        return false;
    }
}

static rapidjson::Value stringArrayToJsonArray(const string_array &array, rapidjson::MemoryPoolAllocator<> &allocator)
{
    rapidjson::Value result(rapidjson::kArrayType);
    for (const auto &x : array)
        result.PushBack(rapidjson::Value(trim(x).c_str(), allocator), allocator);
    return result;
}

static rapidjson::Value buildSingBoxHysteria2ServerPorts(const std::string &ports, rapidjson::MemoryPoolAllocator<> &allocator)
{
    rapidjson::Value result(rapidjson::kArrayType);
    std::string normalized = replaceAllDistinct(ports, "/", ",");
    normalized = replaceAllDistinct(normalized, ";", ",");
    string_array port_list = split(normalized, ",");
    for (const auto &raw_port : port_list)
    {
        std::string port_entry = trim(raw_port);
        if (port_entry.empty())
            continue;

        std::replace(port_entry.begin(), port_entry.end(), '-', ':');
        const bool is_single_port = std::all_of(port_entry.begin(), port_entry.end(), [](unsigned char ch) { return std::isdigit(ch); });
        if (is_single_port)
            port_entry = port_entry + ":" + port_entry;

        if (port_entry.find(':') == std::string::npos)
            continue;
        result.PushBack(rapidjson::Value(port_entry.c_str(), allocator), allocator);
    }
    return result;
}

void proxyToSingBox(std::vector<Proxy> &nodes, rapidjson::Document &json, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext) {
    using namespace rapidjson_ext;
    rapidjson::Document::AllocatorType &allocator = json.GetAllocator();
    rapidjson::Value outbounds(rapidjson::kArrayType), route(rapidjson::kArrayType), endpoints(rapidjson::kArrayType);
    std::vector<Proxy> nodelist;
    string_array remarks_list;

    if (!ext.nodelist)
    {
        auto direct = buildObject(allocator, "type", "direct", "tag", "DIRECT");
        outbounds.PushBack(direct, allocator);
        auto reject = buildObject(allocator, "type", "block", "tag", "REJECT");
        outbounds.PushBack(reject, allocator);
    }

    for (Proxy &x : nodes)
    {
        if (!isSingBoxSupportedProxy(x))
        {
            recordGenerationOutcome(ext.generation_stats, x.Type, false);
            continue;
        }

        std::string type = getProxyTypeName(x.Type);
        if (ext.append_proxy_type)
            x.Remark = "[" + type + "] " + x.Remark;

        processRemark(x.Remark, remarks_list, false);

        tribool udp = ext.udp, tfo = ext.tfo, scv = ext.skip_cert_verify;
        udp.define(x.UDP);
        tfo.define(x.TCPFastOpen);
        scv.define(x.AllowInsecure);
        rapidjson::Value proxy(rapidjson::kObjectType);
        switch (x.Type)
        {
            case ProxyType::Shadowsocks:
            {
                addSingBoxCommonMembers(proxy, x, "shadowsocks", allocator);
                proxy.AddMember("method", rapidjson::StringRef(x.EncryptMethod.c_str()), allocator);
                proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                emitSingBoxUoT(proxy, x, allocator);
                if(!x.Plugin.empty() && !x.PluginOption.empty())
                {
                    if (x.Plugin == "simple-obfs" || x.Plugin == "obfs")
                        x.Plugin = "obfs-local";
                    proxy.AddMember("plugin", rapidjson::StringRef(x.Plugin.c_str()), allocator);
                    proxy.AddMember("plugin_opts", rapidjson::StringRef(x.PluginOption.c_str()), allocator);
                }
                break;
            }
            case ProxyType::VMess:
            {
                addSingBoxCommonMembers(proxy, x, "vmess", allocator);
                proxy.AddMember("uuid", rapidjson::StringRef(x.UserId.c_str()), allocator);
                proxy.AddMember("alter_id", x.AlterId, allocator);
                proxy.AddMember("security", rapidjson::StringRef(x.EncryptMethod.c_str()), allocator);

                auto transport = buildSingBoxTransport(x, allocator);
                if (!transport.ObjectEmpty())
                    proxy.AddMember("transport", transport, allocator);
                break;
            }
            case ProxyType::Trojan:
            {
                addSingBoxCommonMembers(proxy, x, "trojan", allocator);
                proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);

                auto transport = buildSingBoxTransport(x, allocator);
                if (!transport.ObjectEmpty())
                    proxy.AddMember("transport", transport, allocator);
                break;
            }
            case ProxyType::WireGuard:
            {
                proxy.AddMember("type", "wireguard", allocator);
                proxy.AddMember("tag", rapidjson::StringRef(x.Remark.c_str()), allocator);
                rapidjson::Value addresses(rapidjson::kArrayType);
                if (!x.SelfIP.empty())
                {
                    std::string ip = x.SelfIP;
                    if (ip.find('/') == std::string::npos)
                        ip += (ip.find(':') != std::string::npos ? "/128" : "/32");
                    addresses.PushBack(rapidjson::Value(ip.c_str(), allocator), allocator);
                }
                if (!x.SelfIPv6.empty())
                {
                    std::string ipv6 = x.SelfIPv6;
                    if (ipv6.find('/') == std::string::npos)
                        ipv6 += "/128";
                    addresses.PushBack(rapidjson::Value(ipv6.c_str(), allocator), allocator);
                }
                proxy.AddMember("address", addresses, allocator);
                proxy.AddMember("private_key", rapidjson::StringRef(x.PrivateKey.c_str()), allocator);

                rapidjson::Value peer(rapidjson::kObjectType);
                std::string clean_host = stripHostBrackets(x.Hostname);
                peer.AddMember("address", rapidjson::Value(clean_host.c_str(), allocator), allocator);
                peer.AddMember("port", x.Port, allocator);
                peer.AddMember("public_key", rapidjson::StringRef(x.PublicKey.c_str()), allocator);
                if (!x.PreSharedKey.empty())
                    peer.AddMember("pre_shared_key", rapidjson::StringRef(x.PreSharedKey.c_str()), allocator);

                if (!x.AllowedIPs.empty())
                {
                    rapidjson::Value allowed_ips(rapidjson::kArrayType);
                    for (const std::string &cidr : split(x.AllowedIPs, ","))
                    {
                        std::string trimmed = trim(cidr);
                        if (!trimmed.empty())
                            allowed_ips.PushBack(rapidjson::Value(trimmed.c_str(), allocator), allocator);
                    }
                    if (allowed_ips.Empty())
                    {
                        allowed_ips.PushBack("0.0.0.0/0", allocator);
                        allowed_ips.PushBack("::/0", allocator);
                    }
                    peer.AddMember("allowed_ips", allowed_ips, allocator);
                }
                else
                {
                    rapidjson::Value allowed_ips(rapidjson::kArrayType);
                    allowed_ips.PushBack("0.0.0.0/0", allocator);
                    allowed_ips.PushBack("::/0", allocator);
                    peer.AddMember("allowed_ips", allowed_ips, allocator);
                }

                if (!x.ClientId.empty())
                {
                    std::vector<uint8_t> reserved_bytes = parseWireGuardReservedBytes(x.ClientId);
                    if (!reserved_bytes.empty())
                    {
                        rapidjson::Value reserved(rapidjson::kArrayType);
                        for (uint8_t byte_val : reserved_bytes)
                            reserved.PushBack(static_cast<unsigned int>(byte_val), allocator);
                        peer.AddMember("reserved", reserved, allocator);
                    }
                }

                rapidjson::Value peers(rapidjson::kArrayType);
                peers.PushBack(peer, allocator);
                proxy.AddMember("peers", peers, allocator);
                if (x.Mtu > 0)
                    proxy.AddMember("mtu", x.Mtu, allocator);
                break;
            }
            case ProxyType::Hysteria:
            {
                addSingBoxCommonMembers(proxy, x, "hysteria", allocator);
                if (!x.Ports.empty())
                    proxy.AddMember("server_ports", buildSingBoxHysteria2ServerPorts(x.Ports, allocator), allocator);
                int up_mbps = x.UpSpeed > 0 ? x.UpSpeed : parseBandwidthMbpsValue(x.Up);
                int down_mbps = x.DownSpeed > 0 ? x.DownSpeed : parseBandwidthMbpsValue(x.Down);
                if (up_mbps > 0)
                    proxy.AddMember("up_mbps", up_mbps, allocator);
                if (down_mbps > 0)
                    proxy.AddMember("down_mbps", down_mbps, allocator);
                if (!x.OBFS.empty())
                {
                    proxy.AddMember("obfs", rapidjson::StringRef(x.OBFS.c_str()), allocator);
                }
                if (!x.AuthStr.empty())
                {
                    proxy.AddMember("auth_str", rapidjson::StringRef(x.AuthStr.c_str()), allocator);
                    rapidjson::Value auth_str;
                    auth_str.SetString(base64Encode(x.AuthStr).c_str(), allocator);
                    proxy.AddMember("auth", auth_str, allocator);
                }
                if (x.RecvWindowConn)
                    proxy.AddMember("recv_window_conn", x.RecvWindowConn, allocator);
                if (x.RecvWindow)
                    proxy.AddMember("recv_window", x.RecvWindow, allocator);
                if (!x.DisableMtuDiscovery.is_undef())
                    proxy.AddMember("disable_mtu_discovery", x.DisableMtuDiscovery.get(), allocator);
                if (x.HopInterval)
                    proxy.AddMember("hop_interval", rapidjson::Value(formatSingBoxInterval(x.HopInterval).c_str(), allocator), allocator);
                break;
            }
            case ProxyType::Hysteria2:
            {
                addSingBoxCommonMembers(proxy, x, "hysteria2", allocator);
                if (!x.Ports.empty())
                    proxy.AddMember("server_ports", buildSingBoxHysteria2ServerPorts(x.Ports, allocator), allocator);
                int up_mbps = x.UpSpeed > 0 ? x.UpSpeed : parseBandwidthMbpsValue(x.Up);
                int down_mbps = x.DownSpeed > 0 ? x.DownSpeed : parseBandwidthMbpsValue(x.Down);
                if (up_mbps > 0)
                    proxy.AddMember("up_mbps", up_mbps, allocator);
                if (down_mbps > 0)
                    proxy.AddMember("down_mbps", down_mbps, allocator);
                if (!x.OBFS.empty())
                {
                    rapidjson::Value obfs(rapidjson::kObjectType);
                    obfs.AddMember("type", rapidjson::StringRef(x.OBFS.c_str()), allocator);
                    if (!x.OBFSParam.empty())
                        obfs.AddMember("password", rapidjson::StringRef(x.OBFSParam.c_str()), allocator);
                    proxy.AddMember("obfs", obfs, allocator);
                }
                if (!x.Password.empty())
                    proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                if (x.HopInterval)
                    proxy.AddMember("hop_interval", rapidjson::Value(formatSingBoxInterval(x.HopInterval).c_str(), allocator), allocator);
                break;
            }
            case ProxyType::HTTP:
            case ProxyType::HTTPS:
            {
                addSingBoxCommonMembers(proxy, x, "http", allocator);
                if (!x.Username.empty())
                    proxy.AddMember("username", rapidjson::StringRef(x.Username.c_str()), allocator);
                if (!x.Password.empty())
                    proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                break;
            }
            case ProxyType::SOCKS5:
            {
                addSingBoxCommonMembers(proxy, x, "socks", allocator);
                proxy.AddMember("version", "5", allocator);
                if (!x.Username.empty())
                    proxy.AddMember("username", rapidjson::StringRef(x.Username.c_str()), allocator);
                if (!x.Password.empty())
                    proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                break;
            }
            case ProxyType::AnyTLS:
            {
                addSingBoxCommonMembers(proxy, x, "anytls", allocator);
                if (!x.Password.empty())
                    proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                if (x.IdleSessionCheckInterval > 0)
                {
                    rapidjson::Value interval(formatSingBoxInterval(x.IdleSessionCheckInterval).c_str(), allocator);
                    proxy.AddMember("idle_session_check_interval", interval, allocator);
                }
                if (x.IdleSessionTimeout > 0)
                {
                    rapidjson::Value timeout(formatSingBoxInterval(x.IdleSessionTimeout).c_str(), allocator);
                    proxy.AddMember("idle_session_timeout", timeout, allocator);
                }
                if (x.MinIdleSession > 0)
                    proxy.AddMember("min_idle_session", x.MinIdleSession, allocator);
                break;
            }
            case ProxyType::VLESS:
            {
                addSingBoxCommonMembers(proxy, x, "vless", allocator);
                proxy.AddMember("uuid", rapidjson::StringRef(x.UserId.c_str()), allocator);
                if (!x.Flow.empty())
                    proxy.AddMember("flow", rapidjson::StringRef(x.Flow.c_str()), allocator);
                if (!x.E.is_undef())
                    proxy.AddMember("e", x.E.get(), allocator);
                if (!x.H.empty())
                    proxy.AddMember("h", rapidjson::StringRef(x.H.c_str()), allocator);
                if (!x.PacketEncoding.empty())
                    proxy.AddMember("packet_encoding", rapidjson::StringRef(x.PacketEncoding.c_str()), allocator);

                auto transport = buildSingBoxTransport(x, allocator);
                if (!transport.ObjectEmpty())
                    proxy.AddMember("transport", transport, allocator);
                break;
            }
            case ProxyType::OneSocks:
            {
                addSingBoxCommonMembers(proxy, x, "onesocks", allocator);
                if (!x.EncryptMethod.empty())
                    proxy.AddMember("cipher", rapidjson::StringRef(x.EncryptMethod.c_str()), allocator);
                proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                emitSingBoxUoT(proxy, x, allocator);
                if (!x.PaddingLen.empty())
                    proxy.AddMember("padding_len", rapidjson::StringRef(x.PaddingLen.c_str()), allocator);
                if (!x.E.is_undef())
                    proxy.AddMember("e", x.E.get(), allocator);
                if (!x.H.empty())
                    proxy.AddMember("h", rapidjson::StringRef(x.H.c_str()), allocator);
                break;
            }
            case ProxyType::HeySocks:
            {
                addSingBoxCommonMembers(proxy, x, "heysocks-xhttp", allocator);
                if (!x.EncryptMethod.empty())
                    proxy.AddMember("cipher", rapidjson::StringRef(x.EncryptMethod.c_str()), allocator);
                proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                emitSingBoxUoT(proxy, x, allocator);
                if (!x.PaddingLen.empty())
                    proxy.AddMember("padding_len", rapidjson::StringRef(x.PaddingLen.c_str()), allocator);
                if (!x.FakeNetTCP.empty() || !x.FakeNetUDP.empty())
                {
                    rapidjson::Value fn(rapidjson::kObjectType);
                    if (!x.FakeNetTCP.empty())
                        fn.AddMember("tcp", rapidjson::StringRef(x.FakeNetTCP.c_str()), allocator);
                    if (!x.FakeNetUDP.empty())
                        fn.AddMember("udp", rapidjson::StringRef(x.FakeNetUDP.c_str()), allocator);
                    proxy.AddMember("fake_net", fn, allocator);
                }
                else if (!x.FakeNet.empty())
                {
                    auto fn_pairs = parseFakeNetMap(x.FakeNet);
                    if (!fn_pairs.empty())
                    {
                        rapidjson::Value fn(rapidjson::kObjectType);
                        for (const auto &kv : fn_pairs)
                            fn.AddMember(rapidjson::Value(kv.first.c_str(), allocator), rapidjson::Value(kv.second.c_str(), allocator), allocator);
                        proxy.AddMember("fake_net", fn, allocator);
                    }
                }
                if (!x.E.is_undef())
                    proxy.AddMember("e", x.E.get(), allocator);
                if (!x.H.empty())
                    proxy.AddMember("h", rapidjson::StringRef(x.H.c_str()), allocator);
                break;
            }
            case ProxyType::TUIC:
            {
                addSingBoxCommonMembers(proxy, x, "tuic", allocator);
                proxy.AddMember("uuid", rapidjson::StringRef(x.UserId.c_str()), allocator);
                proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                if (!x.CongestionControl.empty())
                    proxy.AddMember("congestion_control", rapidjson::StringRef(x.CongestionControl.c_str()), allocator);
                if (!x.UdpRelayMode.empty())
                    proxy.AddMember("udp_relay_mode", rapidjson::StringRef(x.UdpRelayMode.c_str()), allocator);
                if (!x.ReduceRtt.is_undef() && x.ReduceRtt.get())
                    proxy.AddMember("zero_rtt_handshake", true, allocator);
                break;
            }
            case ProxyType::SSH:
            {
                addSingBoxCommonMembers(proxy, x, "ssh", allocator);
                if (!x.Username.empty())
                    proxy.AddMember("user", rapidjson::StringRef(x.Username.c_str()), allocator);
                if (!x.Password.empty())
                    proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                if (!x.PrivateKey.empty())
                {
                    if (x.PrivateKey.find("PRIVATE KEY") != std::string::npos)
                        proxy.AddMember("private_key", rapidjson::StringRef(x.PrivateKey.c_str()), allocator);
                    else
                        proxy.AddMember("private_key_path", rapidjson::StringRef(x.PrivateKey.c_str()), allocator);
                }
                if (!x.PrivateKeyPassphrase.empty())
                    proxy.AddMember("private_key_passphrase", rapidjson::StringRef(x.PrivateKeyPassphrase.c_str()), allocator);
                if (!x.HostKey.empty())
                {
                    rapidjson::Value hk = stringArrayToJsonArray(x.HostKey, allocator);
                    proxy.AddMember("host_key", hk, allocator);
                }
                if (!x.HostKeyAlgorithms.empty())
                {
                    rapidjson::Value hka = stringArrayToJsonArray(x.HostKeyAlgorithms, allocator);
                    proxy.AddMember("host_key_algorithms", hka, allocator);
                }
                if (!x.ClientVersion.empty())
                    proxy.AddMember("client_version", rapidjson::StringRef(x.ClientVersion.c_str()), allocator);
                break;
            }
            case ProxyType::Naive:
            {
                addSingBoxCommonMembers(proxy, x, "naive", allocator);
                if (!x.Username.empty())
                    proxy.AddMember("username", rapidjson::StringRef(x.Username.c_str()), allocator);
                if (!x.Password.empty())
                    proxy.AddMember("password", rapidjson::StringRef(x.Password.c_str()), allocator);
                emitSingBoxUoT(proxy, x, allocator);
                if (x.InsecureConcurrency > 0)
                    proxy.AddMember("insecure_concurrency", x.InsecureConcurrency, allocator);
                if (!x.QUIC.is_undef())
                    proxy.AddMember("quic", x.QUIC.get(), allocator);
                if (!x.CongestionControl.empty())
                    proxy.AddMember("quic_congestion_control", rapidjson::StringRef(x.CongestionControl.c_str()), allocator);
                if (!x.ExtraHeaders.empty())
                {
                    rapidjson::Value hdrs(rapidjson::kObjectType);
                    for (const auto &kv : x.ExtraHeaders)
                        hdrs.AddMember(rapidjson::Value(kv.first.c_str(), allocator), rapidjson::Value(kv.second.c_str(), allocator), allocator);
                    proxy.AddMember("extra_headers", hdrs, allocator);
                }
                break;
            }
            default:
                continue;
        }
        const bool needs_tls = x.TLSSecure || x.Type == ProxyType::HTTPS || x.Type == ProxyType::AnyTLS || x.Type == ProxyType::Hysteria || x.Type == ProxyType::Hysteria2 || x.Type == ProxyType::TUIC || x.Type == ProxyType::Naive;
        if (needs_tls)
        {
            rapidjson::Value tls(rapidjson::kObjectType);
            tls.AddMember("enabled", true, allocator);
            if (!x.ServerName.empty())
                tls.AddMember("server_name", rapidjson::StringRef(x.ServerName.c_str()), allocator);
            else if (!x.Host.empty())
                tls.AddMember("server_name", rapidjson::StringRef(x.Host.c_str()), allocator);
            else if (!x.SNI.empty())
                tls.AddMember("server_name", rapidjson::StringRef(x.SNI.c_str()), allocator);
            if (x.Type != ProxyType::Naive)
                tls.AddMember("insecure", buildBooleanValue(scv), allocator);
            if (!x.Alpn.empty())
            {
                rapidjson::Value alpn = stringArrayToJsonArray(x.Alpn, allocator);
                tls.AddMember("alpn", alpn, allocator);
            }
            if (!x.DisableSni.is_undef() && x.DisableSni.get())
            {
                tls.AddMember("disable_sni", true, allocator);
            }
            if (!x.Ca.empty())
            {
                rapidjson::Value ca_str(rapidjson::kStringType);
                ca_str.SetString(x.Ca.c_str(), allocator);
                tls.AddMember("certificate", ca_str, allocator);
            }
            if (!x.CaStr.empty())
                tls.AddMember("certificate", rapidjson::StringRef(x.CaStr.c_str()), allocator);

            if (!x.RealityPublicKey.empty())
            {
                rapidjson::Value reality(rapidjson::kObjectType);
                reality.AddMember("enabled", true, allocator);
                reality.AddMember("public_key", rapidjson::StringRef(x.RealityPublicKey.c_str()), allocator);
                if (!x.RealityShortId.empty())
                    reality.AddMember("short_id", rapidjson::StringRef(x.RealityShortId.c_str()), allocator);
                if (!x.RealitySpiderX.empty())
                    reality.AddMember("spider_x", rapidjson::StringRef(x.RealitySpiderX.c_str()), allocator);
                tls.AddMember("reality", reality, allocator);

                rapidjson::Value utls(rapidjson::kObjectType);
                utls.AddMember("enabled", true, allocator);
                utls.AddMember("fingerprint", rapidjson::StringRef(x.Fingerprint.empty() ? "chrome" : x.Fingerprint.c_str()), allocator);
                tls.AddMember("utls", utls, allocator);
            }
            else if (!x.Fingerprint.empty())
            {
                rapidjson::Value utls(rapidjson::kObjectType);
                utls.AddMember("enabled", true, allocator);
                utls.AddMember("fingerprint", rapidjson::StringRef(x.Fingerprint.c_str()), allocator);
                tls.AddMember("utls", utls, allocator);
            }

            proxy.AddMember("tls", tls, allocator);
        }
        if (!udp.is_undef() && !udp)
        {
            proxy.AddMember("network", "tcp", allocator);
        }
        if (!tfo.is_undef())
        {
            proxy.AddMember("tcp_fast_open", buildBooleanValue(tfo), allocator);
        }
        nodelist.push_back(x);
        remarks_list.emplace_back(x.Remark);
        recordGenerationOutcome(ext.generation_stats, x.Type, true);
        if (x.Type == ProxyType::WireGuard)
            endpoints.PushBack(proxy, allocator);
        else
            outbounds.PushBack(proxy, allocator);
    }

    if (ext.nodelist)
    {
        json | AddMemberOrReplace("outbounds", outbounds, allocator);
        if (endpoints.Size() > 0)
            json | AddMemberOrReplace("endpoints", endpoints, allocator);
        return;
    }

    for (const ProxyGroupConfig &x: extra_proxy_group)
    {
        string_array filtered_nodelist;
        std::string type;
        switch (x.Type)
        {
            case ProxyGroupType::Select:
            {
                type = "selector";
                break;
            }
            case ProxyGroupType::URLTest:
            case ProxyGroupType::Fallback:
            case ProxyGroupType::LoadBalance:
            case ProxyGroupType::Smart:
            {
                type = "urltest";
                break;
            }
            default:
                continue;
        }
        for (const auto &y : x.Proxies)
            groupGenerate(y, nodelist, filtered_nodelist, true, ext);

        if (filtered_nodelist.empty())
            filtered_nodelist.emplace_back("DIRECT");

        rapidjson::Value group(rapidjson::kObjectType);

        group.AddMember("type", rapidjson::Value(type.c_str(), allocator), allocator);
        group.AddMember("tag", rapidjson::Value(x.Name.c_str(), allocator), allocator);

        rapidjson::Value group_outbounds(rapidjson::kArrayType);
        for (const std::string& y: filtered_nodelist)
        {
            group_outbounds.PushBack(rapidjson::Value(y.c_str(), allocator), allocator);
        }
        group.AddMember("outbounds", group_outbounds, allocator);

        if (type == "urltest")
        {
            if (!x.Url.empty())
                group.AddMember("url", rapidjson::Value(x.Url.c_str(), allocator), allocator);
            if (x.Interval > 0)
                group.AddMember("interval", rapidjson::Value(formatSingBoxInterval(x.Interval).c_str(), allocator), allocator);
            if (x.Tolerance > 0)
                group.AddMember("tolerance", x.Tolerance, allocator);
        }
        outbounds.PushBack(group, allocator);
    }

    if (global.singBoxAddClashModes)
    {
        auto global_group = rapidjson::Value(rapidjson::kObjectType);
        global_group.AddMember("type", "selector", allocator);
        global_group.AddMember("tag", "GLOBAL", allocator);
        global_group.AddMember("outbounds", rapidjson::Value(rapidjson::kArrayType), allocator);
        global_group["outbounds"].PushBack("DIRECT", allocator);
        for (auto &x: remarks_list)
        {
            global_group["outbounds"].PushBack(rapidjson::Value(x.c_str(), allocator), allocator);
        }
        outbounds.PushBack(global_group, allocator);
    }

    json | AddMemberOrReplace("outbounds", outbounds, allocator);
    if (endpoints.Size() > 0)
        json | AddMemberOrReplace("endpoints", endpoints, allocator);
}

std::string proxyToSingBox(std::vector<Proxy> &nodes, const std::string &base_conf, std::vector<RulesetContent> &ruleset_content_array, const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext)
{
    using namespace rapidjson_ext;
    rapidjson::Document json;

    if (!ext.nodelist)
    {
        json.Parse(base_conf.data());
        if (json.HasParseError())
        {
            writeLog(0, "sing-box base loader failed with error: " +
                        std::string(rapidjson::GetParseError_En(json.GetParseError())), LOG_LEVEL_ERROR);
            return "";
        }
    }
    else
    {
        json.SetObject();
    }

    proxyToSingBox(nodes, json, ruleset_content_array, extra_proxy_group, ext);

    if(ext.nodelist || !ext.enable_rule_generator)
        return json | PrettySerializeObject();

    rulesetToSingBox(json, ruleset_content_array, ext.overwrite_original_rules);

    return json | PrettySerializeObject();
}
