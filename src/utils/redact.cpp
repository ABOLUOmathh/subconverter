#include "utils/redact.h"

#include <algorithm>
#include <array>
#include <cctype>

#include "utils/string.h"

namespace {

constexpr const char *kRedacted = "<redacted>";

bool isSensitiveParamName(const std::string &name)
{
    std::string lower = toLower(name);
    std::replace(lower.begin(), lower.end(), '-', '_');
    static const std::array<const char *, 15> exact_keys = {
        "token", "access_token", "api_key", "apikey", "secret",
        "password", "pass", "authorization", "cookie", "set_cookie",
        "url", "config", "profile_data", "upload_path", "filter_script"
    };
    for(const char *key : exact_keys)
    {
        if(lower == key)
            return true;
    }
    return endsWith(lower, "_token") || endsWith(lower, "_secret") ||
           endsWith(lower, "_password") || endsWith(lower, "_key");
}

bool isOpaqueNodeScheme(const std::string &scheme_lower)
{
    static const std::array<const char *, 18> schemes = {
        "data", "ss", "ssr", "ssd", "vmess", "vmess1", "vless", "trojan",
        "trojan-go", "hysteria", "hy", "hysteria2", "hy2", "tuic",
        "wireguard", "wg", "anytls", "onesocks"
    };
    for(const char *s : schemes)
    {
        if(scheme_lower == s)
            return true;
    }
    return scheme_lower == "os" || scheme_lower == "heysocks" || scheme_lower == "xhttp";
}

bool isSafeAuthorityChar(unsigned char ch)
{
    return std::isalnum(ch) || ch == '.' || ch == '-' || ch == ':' || ch == '[' || ch == ']';
}

void redactHeaderLines(std::string &text)
{
    static const std::array<const char *, 3> headers = {"authorization:", "cookie:", "set-cookie:"};
    std::string lower = toLower(text);
    for(const char *hdr : headers)
    {
        const size_t hlen = std::string(hdr).size();
        size_t pos = 0;
        while((pos = lower.find(hdr, pos)) != std::string::npos)
        {
            if(pos > 0 && std::isalnum(static_cast<unsigned char>(lower[pos - 1])))
            {
                pos += hlen;
                continue;
            }
            size_t val_start = pos + hlen;
            while(val_start < text.size() && (text[val_start] == ' ' || text[val_start] == '\t'))
                ++val_start;
            size_t val_end = text.find_first_of("\r\n|", val_start);
            if(val_end == std::string::npos)
                val_end = text.size();
            text.replace(val_start, val_end - val_start, kRedacted);
            lower.replace(val_start, val_end - val_start, kRedacted);
            pos = val_start + std::string(kRedacted).size();
        }
    }
}

void redactQueryParams(std::string &text)
{
    size_t pos = 0;
    while(pos < text.size())
    {
        size_t eq = text.find('=', pos);
        if(eq == std::string::npos)
            break;
        size_t kstart = eq;
        while(kstart > 0)
        {
            unsigned char ch = static_cast<unsigned char>(text[kstart - 1]);
            if(std::isalnum(ch) || ch == '_' || ch == '-' || ch == '.')
                --kstart;
            else
                break;
        }
        bool preceded_by_query_delim = (kstart == 0) || text[kstart - 1] == '?' || text[kstart - 1] == '&';
        std::string key = text.substr(kstart, eq - kstart);
        if(!preceded_by_query_delim || key.empty() || !isSensitiveParamName(key))
        {
            pos = eq + 1;
            continue;
        }
        size_t vstart = eq + 1;
        size_t vend = text.find_first_of("&#\r\n\t '\"<>", vstart);
        if(vend == std::string::npos)
            vend = text.size();
        text.replace(vstart, vend - vstart, kRedacted);
        pos = vstart + std::string(kRedacted).size();
    }
}

void redactUserInfoInUrls(std::string &text)
{
    size_t pos = 0;
    while((pos = text.find("://", pos)) != std::string::npos)
    {
        size_t auth_start = pos + 3;
        size_t auth_end = text.find_first_of("/?#\r\n\t '\"<>", auth_start);
        if(auth_end == std::string::npos)
            auth_end = text.size();
        size_t at_pos = text.find('@', auth_start);
        if(at_pos != std::string::npos && at_pos < auth_end)
        {
            text.replace(auth_start, at_pos - auth_start, kRedacted);
            pos = auth_start + std::string(kRedacted).size() + 1;
        }
        else
        {
            pos = auth_start;
        }
    }
}

} // namespace

std::string redactSensitiveLogText(const std::string &text)
{
    if(text.empty())
        return text;
    std::string out = text;
    redactHeaderLines(out);
    redactUserInfoInUrls(out);
    redactQueryParams(out);
    return out;
}

std::string summarizeUrlForLog(const std::string &url)
{
    std::string trimmed = trimWhitespace(url, true, true);
    if(trimmed.empty())
        return "<empty>";
    size_t colon = trimmed.find(':');
    if(colon != std::string::npos && colon > 0)
    {
        std::string scheme = toLower(trimmed.substr(0, colon));
        if(isOpaqueNodeScheme(scheme))
            return scheme + "://<redacted:" + std::to_string(trimmed.size()) + "B>";
        if((scheme == "http" || scheme == "https" || scheme == "socks5" || scheme == "socks4" || scheme == "socks4a") &&
           trimmed.compare(colon, 3, "://") == 0)
        {
            size_t auth_start = colon + 3;
            size_t path_start = trimmed.find_first_of("/?#", auth_start);
            std::string authority = path_start == std::string::npos
                                        ? trimmed.substr(auth_start)
                                        : trimmed.substr(auth_start, path_start - auth_start);
            size_t at_pos = authority.rfind('@');
            if(at_pos != std::string::npos)
                authority = authority.substr(at_pos + 1);
            if(!authority.empty() && std::all_of(authority.begin(), authority.end(), isSafeAuthorityChar))
            {
                if(path_start != std::string::npos && trimmed[path_start] == '/')
                {
                    size_t query_pos = trimmed.find_first_of("?#", path_start);
                    std::string path = query_pos == std::string::npos
                                           ? trimmed.substr(path_start)
                                           : trimmed.substr(path_start, query_pos - path_start);
                    if(path.size() > 64)
                        path = path.substr(0, 64) + "...";
                    return scheme + "://" + authority + path + (query_pos != std::string::npos ? "?<redacted>" : "");
                }
                return scheme + "://" + authority + (path_start != std::string::npos ? "?<redacted>" : "");
            }
            return scheme + "://<redacted:" + std::to_string(trimmed.size()) + "B>";
        }
    }
    if(trimmed.find('|') != std::string::npos)
        return "<pipe-delimited-list:" + std::to_string(trimmed.size()) + "B>";
    return redactSensitiveLogText(trimmed);
}

std::string sanitizeLogLine(const std::string &text)
{
    std::string redacted = redactSensitiveLogText(text);
    std::string sanitized;
    sanitized.reserve(redacted.size());
    for(unsigned char ch : redacted)
    {
        if(ch == '\r')
            sanitized += "\\r";
        else if(ch == '\n')
            sanitized += "\\n";
        else if(ch < 0x20 && ch != '\t')
            sanitized += ' ';
        else
            sanitized.push_back(static_cast<char>(ch));
    }
    return sanitized;
}
