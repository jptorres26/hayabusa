use nested::Nested;
use regex::Regex;
use std::path::Path;
use yaml_rust2::Yaml;

use super::LeafMatcher;
use crate::detections::{detection::EvtxRecordInfo, utils};

/// Class that checks whether the value has at least the specified number of characters.
pub struct MinlengthMatcher {
    pub(super) min_len: i64,
}

impl MinlengthMatcher {
    pub fn new() -> MinlengthMatcher {
        MinlengthMatcher { min_len: 0 }
    }
}

impl LeafMatcher for MinlengthMatcher {
    fn is_target_key(&self, key_list: &Nested<String>) -> bool {
        if key_list.len() != 2 {
            return false;
        }

        key_list.get(1).unwrap() == "min_length"
    }

    fn init(
        &mut self,
        key_list: &Nested<String>,
        select_value: &Yaml,
        _config_root: &Path,
    ) -> Result<(), Vec<String>> {
        let min_length = select_value.as_i64();
        if min_length.is_none() {
            let errmsg = format!(
                "min_length value should be an integer. [key:{}]",
                utils::concat_selection_key(key_list)
            );
            return Err(vec![errmsg]);
        }

        self.min_len = min_length.unwrap();
        Ok(())
    }

    fn is_match(&self, event_value: Option<&String>, _recinfo: &EvtxRecordInfo) -> bool {
        match event_value {
            Some(s) => s.len() as i64 >= self.min_len,
            None => false,
        }
    }
}

/// Class representing the logic of reading a file containing a list of regular expressions and comparing.
/// Similar processing was implemented in part of the check_cmd method of DeepBlueCLI.
pub struct RegexesFileMatcher {
    pub(super) regexes: Vec<Regex>,
}

impl RegexesFileMatcher {
    pub fn new() -> RegexesFileMatcher {
        RegexesFileMatcher { regexes: vec![] }
    }
}

impl LeafMatcher for RegexesFileMatcher {
    fn is_target_key(&self, key_list: &Nested<String>) -> bool {
        if key_list.len() != 2 {
            return false;
        }

        key_list.get(1).unwrap() == "regexes"
    }

    fn init(
        &mut self,
        key_list: &Nested<String>,
        select_value: &Yaml,
        config_root: &Path,
    ) -> Result<(), Vec<String>> {
        let value = match select_value {
            Yaml::String(_) | Yaml::Integer(_) | Yaml::Real(_) => select_value.as_str(),
            _ => None,
        };
        if value.is_none() {
            let errmsg = format!(
                "regexes value should be a string. [key:{}]",
                utils::concat_selection_key(key_list)
            );
            return Err(vec![errmsg]);
        }

        let regexes_strs = match utils::read_rule_pattern_file(config_root, value.unwrap()) {
            Ok(v) => v,
            Err(e) => return Err(vec![e]),
        };
        self.regexes = compile_regexes(&regexes_strs, key_list)?;

        Ok(())
    }

    fn is_match(&self, event_value: Option<&String>, _recinfo: &EvtxRecordInfo) -> bool {
        match event_value {
            Some(s) => utils::check_regex(s, &self.regexes),
            None => false,
        }
    }
}

/// Represents the logic to detect when the value matches a string enumerated in a file.
/// Similar processing was implemented in part of the check_cmd method of DeepBlueCLI.
pub struct AllowlistFileMatcher {
    pub(super) regexes: Vec<Regex>,
}

impl AllowlistFileMatcher {
    pub fn new() -> AllowlistFileMatcher {
        AllowlistFileMatcher { regexes: vec![] }
    }
}

impl LeafMatcher for AllowlistFileMatcher {
    fn is_target_key(&self, key_list: &Nested<String>) -> bool {
        if key_list.len() != 2 {
            return false;
        }

        key_list.get(1).unwrap() == "allowlist"
    }

    fn init(
        &mut self,
        key_list: &Nested<String>,
        select_value: &Yaml,
        config_root: &Path,
    ) -> Result<(), Vec<String>> {
        let value = match select_value {
            Yaml::String(s) => Some(s.to_owned()),
            Yaml::Integer(i) => Some(i.to_string()),
            Yaml::Real(r) => Some(r.to_owned()),
            _ => None,
        };
        if value.is_none() {
            let errmsg = format!(
                "allowlist value should be a string. [key:{}]",
                utils::concat_selection_key(key_list)
            );
            return Err(vec![errmsg]);
        }

        let regexes_strs = match utils::read_rule_pattern_file(config_root, &value.unwrap()) {
            Ok(v) => v,
            Err(e) => return Err(vec![e]),
        };
        self.regexes = compile_regexes(&regexes_strs, key_list)?;

        Ok(())
    }

    fn is_match(&self, event_value: Option<&String>, _recinfo: &EvtxRecordInfo) -> bool {
        match event_value {
            Some(s) => !utils::check_allowlist(s, &self.regexes),
            None => true,
        }
    }
}

fn compile_regexes(
    patterns: &Nested<String>,
    key_list: &Nested<String>,
) -> Result<Vec<Regex>, Vec<String>> {
    patterns
        .iter()
        .enumerate()
        .map(|(index, pattern)| {
            Regex::new(pattern).map_err(|_| {
                format!(
                    "Invalid regular expression in rule pattern file at line {}. [key:{}]",
                    index + 1,
                    utils::concat_selection_key(key_list)
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| vec![error])
}

#[cfg(test)]
mod tests {
    use nested::Nested;

    #[test]
    fn invalid_file_regex_returns_parse_error() {
        let patterns = Nested::from_iter(["[".to_string()]);
        let keys = Nested::from_iter(["ImagePath".to_string(), "regexes".to_string()]);

        let error = super::compile_regexes(&patterns, &keys).unwrap_err();
        assert_eq!(
            error,
            vec![
                "Invalid regular expression in rule pattern file at line 1. [key:detection -> selection -> ImagePath -> regexes]"
                    .to_string()
            ]
        );
    }
}
