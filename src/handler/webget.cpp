#include <iostream>
#include <unistd.h>
#include <sys/stat.h>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <ctime>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include <curl/curl.h>

#include "handler/curl_handle_pool.h"
#include "handler/settings.h"
#include "utils/base64/base64.h"
#include "utils/defer.h"
#include "utils/file_extra.h"
#include "utils/lock.h"
#include "utils/logger.h"
#include "utils/md5/md5_interface.h"
#include "utils/redact.h"
#include "utils/urlencode.h"
#include "version.h"
#include "webget.h"

#ifdef _WIN32
#ifndef _stat
#define _stat stat
#endif // _stat
#endif // _WIN32

/*
using guarded_mutex = std::lock_guard<std::mutex>;
std::mutex cache_rw_lock;
*/

RWLock cache_rw_lock;

//std::string user_agent_str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/74.0.3729.169 Safari/537.36";
static auto user_agent_str = "subconverter/" VERSION " cURL/" LIBCURL_VERSION;

struct curl_progress_data
{
    long size_limit = 0L;
};

static inline void curl_init()
{
    static std::once_flag init_once;
    std::call_once(init_once, []() {
        curl_global_init(CURL_GLOBAL_ALL);
    });
}

namespace {

struct InFlightFetch
{
    std::mutex mutex;
    std::condition_variable cv;
    bool completed = false;
    int status_code = 0;
    std::string content;
    std::string response_headers;
};

std::mutex gInflightFetchMutex;
std::map<std::string, std::shared_ptr<InFlightFetch>> gInflightFetches;

size_t effectiveCurlPoolCapacity()
{
    const int threads = global.maxConcurThreads > 0 ? global.maxConcurThreads : 4;
    return static_cast<size_t>(std::clamp(threads * 4, 8, 64));
}

struct CacheEntryMeta
{
    std::string key;
    bool has_body = false;
    bool has_header = false;
    std::time_t mtime = 0;
    uint64_t mtime_ns = 0;
};

uint64_t extractStatMtimeNs(const struct stat &st)
{
#if defined(__APPLE__)
    return static_cast<uint64_t>(st.st_mtimespec.tv_sec) * 1000000000ULL + static_cast<uint64_t>(st.st_mtimespec.tv_nsec);
#elif defined(__linux__)
    return static_cast<uint64_t>(st.st_mtim.tv_sec) * 1000000000ULL + static_cast<uint64_t>(st.st_mtim.tv_nsec);
#else
    return static_cast<uint64_t>(st.st_mtime) * 1000000000ULL;
#endif
}

std::atomic<uint64_t> gCacheWrites {0};
std::atomic<std::time_t> gLastPruneTime {0};

void removeCachePair(const std::string &key)
{
    std::remove(("cache/" + key).c_str());
    std::remove(("cache/" + key + "_header").c_str());
}

void pruneCacheLocked(const std::string &keep_key)
{
    const size_t max_entries = global.cacheMaxEntries;
    const int configured_max_age = global.cacheMaxAge;
    if(max_entries == 0 && configured_max_age <= 0)
        return;

    std::map<std::string, CacheEntryMeta> entries;
    operateFiles("cache", [&](const std::string &file) {
        if(endsWith(file, "_header") && file.size() > 7)
        {
            const std::string base = file.substr(0, file.size() - 7);
            auto &meta = entries[base];
            meta.key = base;
            meta.has_header = true;
            return 0;
        }
        struct stat st {};
        if(stat(("cache/" + file).c_str(), &st) == 0 && S_ISREG(st.st_mode))
        {
            auto &meta = entries[file];
            meta.key = file;
            meta.has_body = true;
            meta.mtime = st.st_mtime;
            meta.mtime_ns = extractStatMtimeNs(st);
        }
        return 0;
    });

    const std::time_t now = std::time(nullptr);
    const long max_ttl = std::max({global.cacheSubscription, global.cacheConfig, global.cacheRuleset, 0});
    const long effective_max_age = configured_max_age > 0 ? std::max<long>(configured_max_age, max_ttl) : 0;

    std::vector<CacheEntryMeta> survivors;
    survivors.reserve(entries.size());
    for(const auto &kv : entries)
    {
        const CacheEntryMeta &meta = kv.second;
        if(!meta.has_body)
        {
            std::remove(("cache/" + meta.key + "_header").c_str());
            continue;
        }
        if(meta.key == keep_key)
            continue;
        if(effective_max_age > 0 && difftime(now, meta.mtime) > static_cast<double>(effective_max_age))
        {
            removeCachePair(meta.key);
            continue;
        }
        survivors.push_back(meta);
    }

    auto keep_it = entries.find(keep_key);
    const size_t protected_count = (keep_it != entries.end() && keep_it->second.has_body) ? 1 : 0;
    if(max_entries > 0 && survivors.size() + protected_count > max_entries)
    {
        const size_t allowed_survivors = max_entries > protected_count ? (max_entries - protected_count) : 0;
        const size_t excess = survivors.size() - allowed_survivors;
        std::sort(survivors.begin(), survivors.end(), [](const CacheEntryMeta &a, const CacheEntryMeta &b) {
            if(a.mtime_ns != b.mtime_ns)
                return a.mtime_ns < b.mtime_ns;
            return a.key < b.key;
        });
        for(size_t i = 0; i < excess; ++i)
            removeCachePair(survivors[i].key);
    }
}

void maybePruneCacheLocked(const std::string &keep_key)
{
    const size_t max_entries = global.cacheMaxEntries;
    if(max_entries == 0 && global.cacheMaxAge <= 0)
        return;

    const uint64_t writes = gCacheWrites.fetch_add(1, std::memory_order_relaxed) + 1;
    const size_t stride = (max_entries > 0 && max_entries <= 32) ? 1 : 64;
    const std::time_t now = std::time(nullptr);
    const std::time_t prev_prune = gLastPruneTime.load(std::memory_order_relaxed);
    if(writes % stride == 0 || (writes >= 16 && (now - prev_prune) >= 300))
    {
        gLastPruneTime.store(now, std::memory_order_relaxed);
        pruneCacheLocked(keep_key);
    }
}

} // namespace

static int writer(char *data, size_t size, size_t nmemb, std::string *writerData)
{
    if(writerData == nullptr)
        return 0;

    writerData->append(data, size*nmemb);

    return static_cast<int>(size * nmemb);
}

static int dummy_writer(char *, size_t size, size_t nmemb, void *)
{
    /// dummy writer, do not save anything
    return static_cast<int>(size * nmemb);
}

//static int size_checker(void *clientp, curl_off_t dltotal, curl_off_t dlnow, curl_off_t ultotal, curl_off_t ulnow)
static int size_checker(void *clientp, curl_off_t, curl_off_t dlnow, curl_off_t, curl_off_t)
{
    if(clientp)
    {
        auto *data = reinterpret_cast<curl_progress_data*>(clientp);
        if(data->size_limit)
        {
            if(dlnow > data->size_limit)
                return 1;
        }
    }
    return 0;
}

static int logger(CURL *handle, curl_infotype type, char *data, size_t size, void *userptr)
{
    (void)handle;
    (void)userptr;
    std::string prefix;
    switch(type)
    {
    case CURLINFO_TEXT:
        prefix = "CURL_INFO: ";
        break;
    case CURLINFO_HEADER_IN:
        prefix = "CURL_HEADER: < ";
        break;
    case CURLINFO_HEADER_OUT:
        prefix = "CURL_HEADER: > ";
        break;
    case CURLINFO_DATA_IN:
    case CURLINFO_DATA_OUT:
    default:
        return 0;
    }
    std::string content(data, size);
    if(content.find("\r\n") != std::string::npos)
    {
        string_array lines = split(content, "\r\n");
        for(auto &x : lines)
        {
            std::string log_content = prefix;
            log_content += x;
            writeLog(0, log_content, LOG_LEVEL_VERBOSE);
        }
    }
    else
    {
        std::string log_content = prefix;
        log_content += trimWhitespace(content);
        writeLog(0, log_content, LOG_LEVEL_VERBOSE);
    }
    return 0;
}

static inline void curl_set_common_options(CURL *curl_handle, const char *url, curl_progress_data *data)
{
    curl_easy_setopt(curl_handle, CURLOPT_URL, url);
    curl_easy_setopt(curl_handle, CURLOPT_VERBOSE, global.logLevel == LOG_LEVEL_VERBOSE ? 1L : 0L);
    curl_easy_setopt(curl_handle, CURLOPT_DEBUGFUNCTION, logger);
    curl_easy_setopt(curl_handle, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(curl_handle, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl_handle, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl_handle, CURLOPT_MAXREDIRS, 20L);
    curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYHOST, 0L);
    curl_easy_setopt(curl_handle, CURLOPT_TIMEOUT, 15L);
    curl_easy_setopt(curl_handle, CURLOPT_COOKIEFILE, "");
    if(data)
    {
        if(data->size_limit)
            curl_easy_setopt(curl_handle, CURLOPT_MAXFILESIZE, data->size_limit);
        curl_easy_setopt(curl_handle, CURLOPT_XFERINFOFUNCTION, size_checker);
        curl_easy_setopt(curl_handle, CURLOPT_XFERINFODATA, data);
    }
}

//static std::string curlGet(const std::string &url, const std::string &proxy, std::string &response_headers, CURLcode &return_code, const string_map &request_headers)
static int curlGet(const FetchArgument &argument, FetchResult &result)
{
    std::string *data = result.content, new_url = argument.url;
    curl_slist *header_list = nullptr;
    defer(curl_slist_free_all(header_list);)
    long retVal = CURLE_FAILED_INIT;

    curl_init();

    CurlHandleLease lease = globalCurlHandlePool(effectiveCurlPoolCapacity()).acquire();
    CURL *curl_handle = lease.get();
    if(!curl_handle)
    {
        if(result.status_code)
            *result.status_code = 0;
        return 0;
    }
    if(!argument.proxy.empty())
    {
        if(startsWith(argument.proxy, "cors:"))
        {
            header_list = curl_slist_append(header_list, "X-Requested-With: subconverter " VERSION);
            new_url = argument.proxy.substr(5) + argument.url;
        }
        else
            curl_easy_setopt(curl_handle, CURLOPT_PROXY, argument.proxy.data());
    }
    curl_progress_data limit;
    limit.size_limit = global.maxAllowedDownloadSize;
    curl_set_common_options(curl_handle, new_url.data(), &limit);
    header_list = curl_slist_append(header_list, "Content-Type: application/json;charset=utf-8");
    if(argument.request_headers)
    {
        for(auto &x : *argument.request_headers)
        {
            auto header = x.first + ": " + x.second;
            header_list = curl_slist_append(header_list, header.data());
        }
        if(!argument.request_headers->contains("User-Agent"))
            curl_easy_setopt(curl_handle, CURLOPT_USERAGENT, user_agent_str);
    }
    else
    {
        curl_easy_setopt(curl_handle, CURLOPT_USERAGENT, user_agent_str);
    }
    header_list = curl_slist_append(header_list, "SubConverter-Request: 1");
    header_list = curl_slist_append(header_list, "SubConverter-Version: " VERSION);
    if(header_list)
        curl_easy_setopt(curl_handle, CURLOPT_HTTPHEADER, header_list);

    if(result.content)
    {
        curl_easy_setopt(curl_handle, CURLOPT_WRITEFUNCTION, writer);
        curl_easy_setopt(curl_handle, CURLOPT_WRITEDATA, result.content);
    }
    else
        curl_easy_setopt(curl_handle, CURLOPT_WRITEFUNCTION, dummy_writer);
    if(result.response_headers)
    {
        curl_easy_setopt(curl_handle, CURLOPT_HEADERFUNCTION, writer);
        curl_easy_setopt(curl_handle, CURLOPT_HEADERDATA, result.response_headers);
    }
    else
        curl_easy_setopt(curl_handle, CURLOPT_HEADERFUNCTION, dummy_writer);

    if(argument.cookies)
    {
        string_array cookies = split(*argument.cookies, "\r\n");
        for(auto &x : cookies)
            curl_easy_setopt(curl_handle, CURLOPT_COOKIELIST, x.c_str());
    }

    switch(argument.method)
    {
    case HTTP_POST:
        curl_easy_setopt(curl_handle, CURLOPT_POST, 1L);
        if(argument.post_data)
        {
            curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDS, argument.post_data->data());
            curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDSIZE, argument.post_data->size());
        }
        break;
    case HTTP_PATCH:
        curl_easy_setopt(curl_handle, CURLOPT_CUSTOMREQUEST, "PATCH");
        if(argument.post_data)
        {
            curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDS, argument.post_data->data());
            curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDSIZE, argument.post_data->size());
        }
        break;
    case HTTP_HEAD:
        curl_easy_setopt(curl_handle, CURLOPT_NOBODY, 1L);
        break;
    case HTTP_GET:
        break;
    }

    unsigned int fail_count = 0, max_fails = 1;
    while(true)
    {
        retVal = curl_easy_perform(curl_handle);
        if(retVal == CURLE_OK || max_fails <= fail_count || global.APIMode)
            break;
        else
            fail_count++;
    }

    long code = 0;
    curl_easy_getinfo(curl_handle, CURLINFO_HTTP_CODE, &code);
    *result.status_code = code;

    if(result.cookies)
    {
        curl_slist *cookies = nullptr;
        curl_easy_getinfo(curl_handle, CURLINFO_COOKIELIST, &cookies);
        if(cookies)
        {
            auto each = cookies;
            while(each)
            {
                result.cookies->append(each->data);
                *result.cookies += "\r\n";
                each = each->next;
            }
        }
        curl_slist_free_all(cookies);
    }

    if(data && !argument.keep_resp_on_fail)
    {
        if(retVal != CURLE_OK || *result.status_code != 200)
            data->clear();
        data->shrink_to_fit();
    }

    return *result.status_code;
}

// data:[<mediatype>][;base64],<data>
static std::string dataGet(const std::string &url)
{
    if (!startsWith(url, "data:"))
        return "";
    std::string::size_type comma = url.find(',');
    if (comma == std::string::npos || comma == url.size() - 1)
        return "";

    std::string data = urlDecode(url.substr(comma + 1));
    if (endsWith(url.substr(0, comma), ";base64")) {
        return urlSafeBase64Decode(data);
    } else {
        return data;
    }
}

std::string buildSocks5ProxyString(const std::string &addr, int port, const std::string &username, const std::string &password)
{
    std::string authstr = username.size() && password.size() ? username + ":" + password + "@" : "";
    std::string proxystr = "socks5://" + authstr + addr + ":" + std::to_string(port);
    return proxystr;
}

std::string webGet(const std::string &url, const std::string &proxy, unsigned int cache_ttl, std::string *response_headers, string_icase_map *request_headers)
{
    int return_code = 0;
    std::string content;

    FetchArgument argument {HTTP_GET, url, proxy, nullptr, request_headers, nullptr, cache_ttl};
    FetchResult fetch_res {&return_code, &content, response_headers, nullptr};

    if (startsWith(url, "data:"))
        return dataGet(url);
    // cache system with lock-protected reads and in-flight request coalescing
    if(cache_ttl > 0)
    {
        md("cache");
        const std::string cache_key = proxy.empty() ? url : (url + "\n" + proxy);
        const std::string url_md5 = getMD5(cache_key);
        const std::string legacy_md5 = proxy.empty() ? url_md5 : getMD5(url);
        const std::string path = "cache/" + url_md5, path_header = path + "_header";
        const std::string safe_url = summarizeUrlForLog(url);

        auto tryReadFreshCache = [&](const std::string &body_p, const std::string &hdr_p) -> bool {
            cache_rw_lock.readLock();
            defer(cache_rw_lock.readUnlock();)
            struct stat result {};
            if(stat(body_p.data(), &result) == 0)
            {
                time_t mtime = result.st_mtime, now = time(nullptr);
                if(difftime(now, mtime) <= cache_ttl)
                {
                    if(response_headers)
                        *response_headers = fileGet(hdr_p, true);
                    content = fileGet(body_p, true);
                    return true;
                }
            }
            return false;
        };

        if(tryReadFreshCache(path, path_header))
        {
            writeLog(0, "CACHE HIT: '" + safe_url + "', using local cache.");
            return content;
        }
        if(legacy_md5 != url_md5 && tryReadFreshCache("cache/" + legacy_md5, "cache/" + legacy_md5 + "_header"))
        {
            writeLog(0, "CACHE HIT: '" + safe_url + "', using local cache.");
            return content;
        }

        // Coalesce concurrent upstream fetches for identical cache keys and effective request headers.
        auto buildCoalesceKey = [&]() -> std::string {
            if(!request_headers || request_headers->empty())
                return url_md5;
            std::string acc;
            for(const auto &kv : *request_headers)
            {
                std::string lk = toLower(kv.first);
                if(lk == "connection" || lk == "accept-encoding" || lk == "content-length" || lk == "keep-alive")
                    continue;
                acc.append(lk);
                acc.push_back(':');
                acc.append(kv.second);
                acc.push_back('\n');
            }
            return acc.empty() ? url_md5 : (url_md5 + ":" + getMD5(acc));
        };
        const std::string coalesce_key = buildCoalesceKey();
        std::shared_ptr<InFlightFetch> leader_entry;
        std::shared_ptr<InFlightFetch> follower_entry;
        {
            std::lock_guard<std::mutex> lock(gInflightFetchMutex);
            auto it = gInflightFetches.find(coalesce_key);
            if(it != gInflightFetches.end())
            {
                follower_entry = it->second;
            }
            else
            {
                leader_entry = std::make_shared<InFlightFetch>();
                gInflightFetches.emplace(coalesce_key, leader_entry);
            }
        }

        if(follower_entry)
        {
            std::unique_lock<std::mutex> lock(follower_entry->mutex);
            follower_entry->cv.wait(lock, [&]() { return follower_entry->completed; });
            if(follower_entry->status_code == 200 || (global.serveCacheOnFetchFail && !follower_entry->content.empty()))
            {
                if(response_headers)
                    *response_headers = follower_entry->response_headers;
                return follower_entry->content;
            }
            return "";
        }

        bool leader_finished = false;
        auto finishLeader = [&](int code, const std::string &body, const std::string &hdrs) {
            if(!leader_entry || leader_finished)
                return;
            leader_finished = true;
            {
                std::lock_guard<std::mutex> lock(leader_entry->mutex);
                leader_entry->status_code = code;
                leader_entry->content = body;
                leader_entry->response_headers = hdrs;
                leader_entry->completed = true;
            }
            {
                std::lock_guard<std::mutex> lock(gInflightFetchMutex);
                gInflightFetches.erase(coalesce_key);
            }
            leader_entry->cv.notify_all();
        };
        defer(if(!leader_finished && leader_entry) finishLeader(0, "", "");)

        writeLog(0, "CACHE MISS: '" + safe_url + "', fetching upstream data.");
        curlGet(argument, fetch_res);
        if(return_code == 200)
        {
            cache_rw_lock.writeLock();
            defer(cache_rw_lock.writeUnlock();)
            fileWrite(path, content, true);
            if(response_headers)
                fileWrite(path_header, *response_headers, true);
            maybePruneCacheLocked(url_md5);
            finishLeader(return_code, content, response_headers ? *response_headers : std::string());
        }
        else
        {
            std::string stale_headers;
            cache_rw_lock.readLock();
            bool has_stale = fileExist(path, true);
            if(has_stale && global.serveCacheOnFetchFail)
            {
                content = fileGet(path, true);
                stale_headers = fileGet(path_header, true);
            }
            cache_rw_lock.readUnlock();

            if(has_stale && global.serveCacheOnFetchFail)
            {
                writeLog(0, "Fetch failed for '" + safe_url + "'. Serving stale cached content.", LOG_LEVEL_WARNING);
                if(response_headers)
                    *response_headers = stale_headers;
                finishLeader(return_code, content, stale_headers);
            }
            else
            {
                writeLog(0, "Fetch failed for '" + safe_url + "'. No local cache available.", LOG_LEVEL_WARNING);
                finishLeader(return_code, "", "");
            }
        }
        return content;
    }
    curlGet(argument, fetch_res);
    return content;
}

void shutdownWebGet()
{
    shutdownGlobalCurlHandlePool();
}

void flushCache()
{
    //guarded_mutex guard(cache_rw_lock);
    cache_rw_lock.writeLock();
    defer(cache_rw_lock.writeUnlock();)
    operateFiles("cache", [](const std::string &file){ remove(("cache/" + file).data()); return 0; });
}

int webPost(const std::string &url, const std::string &data, const std::string &proxy, const string_icase_map &request_headers, std::string *retData)
{
    //return curlPost(url, data, proxy, request_headers, retData);
    int return_code = 0;
    FetchArgument argument {HTTP_POST, url, proxy, &data, &request_headers, nullptr, 0, true};
    FetchResult fetch_res {&return_code, retData, nullptr, nullptr};
    return webGet(argument, fetch_res);
}

int webPatch(const std::string &url, const std::string &data, const std::string &proxy, const string_icase_map &request_headers, std::string *retData)
{
    //return curlPatch(url, data, proxy, request_headers, retData);
    int return_code = 0;
    FetchArgument argument {HTTP_PATCH, url, proxy, &data, &request_headers, nullptr, 0, true};
    FetchResult fetch_res {&return_code, retData, nullptr, nullptr};
    return webGet(argument, fetch_res);
}

int webHead(const std::string &url, const std::string &proxy, const string_icase_map &request_headers, std::string &response_headers)
{
    //return curlHead(url, proxy, request_headers, response_headers);
    int return_code = 0;
    FetchArgument argument {HTTP_HEAD, url, proxy, nullptr, &request_headers, nullptr, 0};
    FetchResult fetch_res {&return_code, nullptr, &response_headers, nullptr};
    return webGet(argument, fetch_res);
}

string_array headers_map_to_array(const string_map &headers)
{
    string_array result;
    for(auto &kv : headers)
        result.push_back(kv.first + ": " + kv.second);
    return result;
}

int webGet(const FetchArgument& argument, FetchResult &result)
{
    return curlGet(argument, result);
}
