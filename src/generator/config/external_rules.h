#ifndef EXTERNAL_RULES_H_INCLUDED
#define EXTERNAL_RULES_H_INCLUDED

#include <cstddef>
#include <string>
#include <vector>

#include "utils/string.h"

struct ExternalRuleParseResult
{
    bool ok = false;
    string_array rules;
    std::string error;
};

/**
 * Parse and validate external Clash rules from YAML (`rules: [...]`) or plain text lines.
 */
ExternalRuleParseResult parseExternalClashRules(const std::string &content,
                                                const std::string &source_identifier,
                                                const string_array &allowed_rule_types);

/**
 * Merge prepend, original, generated, and append Clash rules while keeping MATCH/FINAL last.
 */
string_array mergeClashRules(const string_array &prepend,
                             const string_array &original,
                             const string_array &generated,
                             const string_array &append);

/**
 * Merge Clash rules and verify total rule count does not exceed max_rules (when non-zero).
 */
bool mergeClashRulesWithinLimit(const string_array &prepend,
                                const string_array &original,
                                const string_array &generated,
                                const string_array &append,
                                std::size_t max_rules,
                                string_array &result);

#endif // EXTERNAL_RULES_H_INCLUDED
