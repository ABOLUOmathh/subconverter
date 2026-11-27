#ifndef REDACT_H_INCLUDED
#define REDACT_H_INCLUDED

#include <string>

/// Redacts sensitive query parameters, HTTP auth credentials, and opaque node/sub URIs in log text.
std::string redactSensitiveLogText(const std::string &text);

/// Summarizes a URL for diagnostic logging without exposing query secrets, credentials, or node payloads.
std::string summarizeUrlForLog(const std::string &url);

/// Redacts secrets and escapes CR/LF control characters so each log event stays single-line safe.
std::string sanitizeLogLine(const std::string &text);

#endif // REDACT_H_INCLUDED
