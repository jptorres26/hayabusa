use lazy_static::lazy_static;
use regex::Regex;

use self::selectionnodes::{NarySelectionNode, NotSelectionNode, RefSelectionNode, SelectionNode};
use super::selectionnodes;
use hashbrown::HashMap;
use std::{sync::Arc, vec::IntoIter};

const MAX_CONDITION_BYTES: usize = 16 * 1024;
const MAX_CONDITION_TOKENS: usize = 2048;
const MAX_CONDITION_NESTING: usize = 64;

lazy_static! {
    // Token patterns tried in order during lexing: "(", ")", a space, and a selection name or
    // keyword (and/or/not).
    pub static ref CONDITION_REGEXMAP: Vec<Regex> = vec![
        Regex::new(r"^\(").unwrap(),
        Regex::new(r"^\)").unwrap(),
        Regex::new(r"^ ").unwrap(),
        Regex::new(r"^[\w+]+").unwrap(),
    ];
    // Matches the pipe character and everything after it (the aggregation part of a condition).
    pub static ref RE_PIPE: Regex = Regex::new(r"\|.*").unwrap();
    // Regular expression matching "all of selection*" and "1 of selection*".
    pub static ref OF_SELECTION: Regex = Regex::new(r"(all|1) of ([^*]+)\*").unwrap();
}

#[derive(Debug, Clone)]
/// Tokens appearing during lexical analysis of a condition expression.
pub enum ConditionToken {
    LeftParenthesis,
    RightParenthesis,
    Space,
    Not,
    And,
    Or,
    SelectionReference(String),

    // Pseudo tokens created to facilitate processing during parsing.
    ParenthesisContainer(Box<ConditionToken>), // Token representing a parenthesized subexpression.
    AndContainer(IntoIter<ConditionToken>),    // Token to group conditions connected by AND.
    OrContainer(IntoIter<ConditionToken>),     // Token to group conditions connected by OR.
    NotContainer(Box<ConditionToken>), // Token grouping a NOT and the expression it negates.
}

impl ConditionToken {
    /// Converts this ConditionToken into a SelectionNode. `name_to_node` maps the selection names
    /// defined in the rule's detection section to their parsed selection nodes.
    pub fn into_selection_node(
        self,
        name_to_node: &HashMap<String, Arc<Box<dyn SelectionNode>>>,
    ) -> Result<Box<dyn SelectionNode>, String> {
        enum ConversionStep {
            Convert(ConditionToken),
            FinishAnd(usize),
            FinishOr(usize),
            FinishNot,
        }

        let mut steps = vec![ConversionStep::Convert(self)];
        let mut converted_nodes: Vec<Box<dyn SelectionNode>> = vec![];
        while let Some(step) = steps.pop() {
            match step {
                ConversionStep::Convert(ConditionToken::SelectionReference(selection_name)) => {
                    let Some(selection_node) = name_to_node.get(&selection_name) else {
                        return Result::Err(format!("{selection_name} is not defined."));
                    };
                    let ref_node = RefSelectionNode::new(Arc::clone(selection_node));
                    converted_nodes.push(Box::new(ref_node));
                }
                ConversionStep::Convert(ConditionToken::ParenthesisContainer(sub_token)) => {
                    steps.push(ConversionStep::Convert(*sub_token));
                }
                ConversionStep::Convert(ConditionToken::AndContainer(sub_tokens)) => {
                    let sub_tokens = sub_tokens.collect::<Vec<_>>();
                    steps.push(ConversionStep::FinishAnd(sub_tokens.len()));
                    steps.extend(
                        sub_tokens
                            .into_iter()
                            .rev()
                            .map(ConversionStep::Convert),
                    );
                }
                ConversionStep::Convert(ConditionToken::OrContainer(sub_tokens)) => {
                    let sub_tokens = sub_tokens.collect::<Vec<_>>();
                    steps.push(ConversionStep::FinishOr(sub_tokens.len()));
                    steps.extend(
                        sub_tokens
                            .into_iter()
                            .rev()
                            .map(ConversionStep::Convert),
                    );
                }
                ConversionStep::Convert(ConditionToken::NotContainer(sub_token)) => {
                    steps.push(ConversionStep::FinishNot);
                    steps.push(ConversionStep::Convert(*sub_token));
                }
                ConversionStep::FinishAnd(child_count) => {
                    let Some(first_child) = converted_nodes.len().checked_sub(child_count) else {
                        return Result::Err("Unknown error".to_string());
                    };
                    let mut select_and_node = NarySelectionNode::and();
                    select_and_node.child_nodes = converted_nodes.split_off(first_child);
                    converted_nodes.push(Box::new(select_and_node));
                }
                ConversionStep::FinishOr(child_count) => {
                    let Some(first_child) = converted_nodes.len().checked_sub(child_count) else {
                        return Result::Err("Unknown error".to_string());
                    };
                    let mut select_or_node = NarySelectionNode::or();
                    select_or_node.child_nodes = converted_nodes.split_off(first_child);
                    converted_nodes.push(Box::new(select_or_node));
                }
                ConversionStep::FinishNot => {
                    let Some(select_sub_node) = converted_nodes.pop() else {
                        return Result::Err("Unknown error".to_string());
                    };
                    converted_nodes.push(Box::new(NotSelectionNode::new(select_sub_node)));
                }
                // Raw lexer tokens should all have been consumed while parsing.
                ConversionStep::Convert(
                    ConditionToken::LeftParenthesis
                    | ConditionToken::RightParenthesis
                    | ConditionToken::Space
                    | ConditionToken::Not
                    | ConditionToken::And
                    | ConditionToken::Or,
                ) => return Result::Err("Unknown error".to_string()),
            }
        }

        if converted_nodes.len() == 1 {
            Result::Ok(converted_nodes.pop().unwrap())
        } else {
            Result::Err("Unknown error".to_string())
        }
    }

    /// Converts a lexed string into its ConditionToken. Anything that is not an operator,
    /// a parenthesis or a space is treated as a selection name reference.
    pub fn to_condition_token(token: &str) -> ConditionToken {
        if token == "(" {
            ConditionToken::LeftParenthesis
        } else if token == ")" {
            ConditionToken::RightParenthesis
        } else if token == " " {
            ConditionToken::Space
        } else if token == "not" {
            ConditionToken::Not
        } else if token == "and" {
            ConditionToken::And
        } else if token == "or" {
            ConditionToken::Or
        } else {
            ConditionToken::SelectionReference(token.to_string())
        }
    }
}

/// Compiles the condition expression of a rule's detection section into a SelectionNode tree.
#[derive(Debug)]
pub struct ConditionCompiler {}

impl ConditionCompiler {
    pub fn new() -> Self {
        ConditionCompiler {}
    }

    /// Compiles a condition string into a SelectionNode tree. `name_to_node` maps the selection
    /// names defined in the rule's detection section to their parsed selection nodes.
    pub fn compile_condition(
        &self,
        condition_str: &str,
        name_to_node: &HashMap<String, Arc<Box<dyn SelectionNode>>>,
    ) -> Result<Box<dyn SelectionNode>, String> {
        let result = self.compile_condition_inner(condition_str, name_to_node);
        if let Result::Err(msg) = result {
            Result::Err(format!("A condition parse error has occurred. {msg}"))
        } else {
            result
        }
    }

    fn compile_condition_inner(
        &self,
        condition_str: &str,
        name_to_node: &HashMap<String, Arc<Box<dyn SelectionNode>>>,
    ) -> Result<Box<dyn SelectionNode>, String> {
        let node_keys: Vec<String> = name_to_node.keys().cloned().collect();
        let condition_str = Self::convert_condition(condition_str, &node_keys)?;
        // The aggregation part after a pipe (e.g. "| count() >= 1") is parsed elsewhere
        // (see aggregation_parser.rs), so strip it here.
        let captured = self::RE_PIPE.captures(condition_str.as_str());
        let replaced_condition = if let Some(cap) = captured {
            let captured = cap.get(0).unwrap().as_str();
            condition_str.replace(captured, "")
        } else {
            condition_str.to_string()
        };

        self.compile_condition_body(&replaced_condition, name_to_node)
    }

    /// Expands the Sigma "all of selection*" and "1 of selection*" syntax into plain and/or
    /// expressions over every selection name starting with the given prefix, e.g.
    /// "all of selection*" becomes "(selection1 and selection2 and ...)".
    pub fn convert_condition(
        condition_str: &str,
        node_keys: &[String],
    ) -> Result<String, String> {
        Self::check_condition_length(condition_str)?;
        let mut converted_str = condition_str.to_string();
        for matched in OF_SELECTION.find_iter(condition_str) {
            let match_str: &str = matched.as_str();
            let sep = if match_str.starts_with("all") {
                " and "
            } else {
                " or "
            };
            let target_node_key_prefix = match_str
                .replace('*', "")
                .replace("all of ", "")
                .replace("1 of ", "");
            let mut replaced_condition = "(".to_string();
            for node_key in node_keys
                .iter()
                .filter(|node_key| node_key.starts_with(target_node_key_prefix.as_str()))
            {
                if replaced_condition.len() > 1 {
                    Self::push_condition_fragment(&mut replaced_condition, sep)?;
                }
                Self::push_condition_fragment(&mut replaced_condition, node_key)?;
            }
            Self::push_condition_fragment(&mut replaced_condition, ")")?;

            let occurrence_count = converted_str.matches(match_str).count();
            let converted_len = match_str
                .len()
                .checked_mul(occurrence_count)
                .and_then(|removed_len| converted_str.len().checked_sub(removed_len))
                .and_then(|retained_len| {
                    replaced_condition
                        .len()
                        .checked_mul(occurrence_count)
                        .and_then(|added_len| retained_len.checked_add(added_len))
                })
                .ok_or_else(Self::condition_length_error)?;
            if converted_len > MAX_CONDITION_BYTES {
                return Result::Err(Self::condition_length_error());
            }

            converted_str = converted_str.replace(match_str, &replaced_condition);
        }
        Result::Ok(converted_str)
    }

    fn check_condition_length(condition_str: &str) -> Result<(), String> {
        if condition_str.len() > MAX_CONDITION_BYTES {
            Result::Err(Self::condition_length_error())
        } else {
            Result::Ok(())
        }
    }

    fn push_condition_fragment(condition: &mut String, fragment: &str) -> Result<(), String> {
        let new_len = condition
            .len()
            .checked_add(fragment.len())
            .ok_or_else(Self::condition_length_error)?;
        if new_len > MAX_CONDITION_BYTES {
            return Result::Err(Self::condition_length_error());
        }
        condition.push_str(fragment);
        Result::Ok(())
    }

    fn condition_length_error() -> String {
        format!("Condition exceeds the maximum length of {MAX_CONDITION_BYTES} bytes.")
    }

    /// Creates a SelectionNode from the given Condition.
    fn compile_condition_body(
        &self,
        condition_str: &str,
        name_to_node: &HashMap<String, Arc<Box<dyn SelectionNode>>>,
    ) -> Result<Box<dyn SelectionNode>, String> {
        let tokens = self.tokenize(condition_str)?;

        let parsed = self.parse(tokens.into_iter())?;

        parsed.into_selection_node(name_to_node)
    }

    /// Executes syntactic analysis.
    fn parse(&self, tokens: IntoIter<ConditionToken>) -> Result<ConditionToken, String> {
        let tokens = tokens.collect::<Vec<_>>();
        let mut parenthesis_depth = 0;
        let mut has_unmatched_right = false;
        for token in &tokens {
            match token {
                ConditionToken::LeftParenthesis => parenthesis_depth += 1,
                ConditionToken::RightParenthesis if parenthesis_depth == 0 => {
                    has_unmatched_right = true;
                }
                ConditionToken::RightParenthesis => parenthesis_depth -= 1,
                _ => {}
            }
        }
        // Preserve the existing error precedence when both directions are unmatched.
        if parenthesis_depth != 0 {
            return Result::Err("')' was expected but not found.".to_string());
        }
        if has_unmatched_right {
            return Result::Err("'(' was expected but not found.".to_string());
        }

        // Parse nested sections bottom-up using heap-backed frames instead of recursive calls.
        let mut parenthesis_frames: Vec<Vec<ConditionToken>> = vec![vec![]];
        for token in tokens {
            match token {
                ConditionToken::LeftParenthesis => parenthesis_frames.push(vec![]),
                ConditionToken::RightParenthesis => {
                    let sub_tokens = parenthesis_frames.pop().unwrap();
                    let parsed_sub_token = self.parse_and_or_operator(sub_tokens)?;
                    parenthesis_frames
                        .last_mut()
                        .unwrap()
                        .push(ConditionToken::ParenthesisContainer(Box::new(
                            parsed_sub_token,
                        )));
                }
                token => parenthesis_frames.last_mut().unwrap().push(token),
            }
        }

        self.parse_and_or_operator(parenthesis_frames.pop().unwrap())
    }

    /// Performs lexical analysis.
    fn tokenize(&self, condition_str: &str) -> Result<Vec<ConditionToken>, String> {
        let mut cur_condition_str = condition_str;

        let mut tokens = Vec::new();
        let mut parenthesis_depth = 0;
        while !cur_condition_str.is_empty() {
            let captured = self::CONDITION_REGEXMAP
                .iter()
                .find_map(|regex| regex.captures(cur_condition_str));
            if captured.is_none() {
                // Every character of a valid condition must match one of the token regexes, so
                // failing to match means the condition contains an unusable character.
                return Result::Err("An unusable character was found.".to_string());
            }

            let matched_str = captured.unwrap().get(0).unwrap().as_str();
            let token = ConditionToken::to_condition_token(matched_str);
            if let ConditionToken::Space = token {
                // Whitespace has no special meaning, so skip it.
                cur_condition_str = &cur_condition_str[matched_str.len()..];
                continue;
            }

            match token {
                ConditionToken::LeftParenthesis => {
                    parenthesis_depth += 1;
                    if parenthesis_depth > MAX_CONDITION_NESTING {
                        return Result::Err(format!(
                            "Condition nesting exceeds the maximum depth of {MAX_CONDITION_NESTING}."
                        ));
                    }
                }
                ConditionToken::RightParenthesis => {
                    parenthesis_depth = parenthesis_depth.saturating_sub(1);
                }
                _ => {}
            }
            if tokens.len() >= MAX_CONDITION_TOKENS {
                return Result::Err(format!(
                    "Condition contains more than {MAX_CONDITION_TOKENS} tokens."
                ));
            }
            tokens.push(token);
            cur_condition_str = &cur_condition_str[matched_str.len()..];
        }

        Result::Ok(tokens)
    }

    /// Parses AND and OR operators. AND binds tighter than OR: runs of AND-connected operands
    /// are grouped into AndContainers first, and the resulting groups are then combined with an
    /// OrContainer.
    fn parse_and_or_operator(&self, tokens: Vec<ConditionToken>) -> Result<ConditionToken, String> {
        if tokens.is_empty() {
            // Must not be called with length 0.
            return Result::Err("Unknown error.".to_string());
        }

        // First, collapse each operand between the logical operators into a single token; e.g. in
        // "selection1 and not selection2", both "selection1" and "not selection2" become one
        // token each.
        let tokens = self.to_operand_container(tokens)?;

        // AND/OR at the beginning or end is invalid.
        if self.is_logical(&tokens[0]) || self.is_logical(&tokens[tokens.len() - 1]) {
            return Result::Err("An illegal logical operator(and, or) was found.".to_string());
        }

        // Operands and logical operators (And/Or) must alternate, so split them into their
        // respective lists while verifying the alternation.
        let mut operand_list = vec![];
        let mut operator_list = vec![];
        for (i, token) in tokens.into_iter().enumerate() {
            if (i % 2 == 1) != self.is_logical(&token) {
                // Operands must sit at even indices and logical operators at odd indices.
                return Result::Err(
                    "The use of a logical operator(and, or) was wrong.".to_string(),
                );
            }

            if i % 2 == 0 {
                operand_list.push(token);
            } else {
                operator_list.push(token);
            }
        }

        // First, group all parts connected by AND.
        let mut operand_ite = operand_list.into_iter();
        let mut operands = vec![];
        let mut and_groups = vec![];
        operator_list.push(ConditionToken::Or); // sentinel Or to flush the final AND group
        for token in operator_list.iter() {
            if let ConditionToken::Or = token {
                if and_groups.is_empty() {
                    operands.push(operand_ite.next().unwrap());
                } else {
                    and_groups.push(operand_ite.next().unwrap());
                    operands.push(ConditionToken::AndContainer(and_groups.into_iter()));
                }
                and_groups = vec![];
            } else {
                and_groups.push(operand_ite.next().unwrap());
            }
        }

        if operands.len() == 1 {
            return Result::Ok(operands.into_iter().next().unwrap());
        }
        // Next, group parts connected by OR.
        Result::Ok(ConditionToken::OrContainer(operands.into_iter()))
    }

    /// Parses one operand group (the tokens between two logical operators). Currently this only
    /// needs to handle an optional leading Not.
    fn parse_operand_container(sub_tokens: Vec<ConditionToken>) -> Result<ConditionToken, String> {
        // Currently, in the NOT case, there should be two items: "not" and "the name of the
        // selection node negated by not".
        // If there is no NOT, there should be only one item: "the name of the selection node".

        // As stated above, there should never be three or more items.
        if sub_tokens.len() >= 3 {
            return Result::Err(
                "Unknown error. Maybe it is because there are multiple names of selection nodes."
                    .to_string(),
            );
        }

        // An empty group should be impossible.
        if sub_tokens.is_empty() {
            return Result::Err("Unknown error.".to_string());
        }

        // With only one token, it must not be a Not (a lone "not" has nothing to negate).
        if sub_tokens.len() == 1 {
            let operand_subtoken = sub_tokens.into_iter().next().unwrap();
            if let ConditionToken::Not = operand_subtoken {
                return Result::Err("An illegal not was found.".to_string());
            }

            return Result::Ok(operand_subtoken);
        }

        // If there are two items, the first should be Not and the next should be something that
        // is not Not.
        let mut sub_ite = sub_tokens.into_iter();
        let first_token = sub_ite.next().unwrap();
        let second_token = sub_ite.next().unwrap();
        if let ConditionToken::Not = first_token {
            if let ConditionToken::Not = second_token {
                Result::Err("Not is continuous.".to_string())
            } else {
                let not_container = ConditionToken::NotContainer(Box::new(second_token));
                Result::Ok(not_container)
            }
        } else {
            Result::Err(
                "Unknown error. Maybe it is because there are multiple names of selection nodes."
                    .to_string(),
            )
        }
    }

    /// Returns true if the ConditionToken is an And or Or token.
    fn is_logical(&self, token: &ConditionToken) -> bool {
        matches!(token, ConditionToken::And | ConditionToken::Or)
    }

    /// Collapses each run of consecutive non-operator tokens into a single operand token, so the
    /// result alternates between operands and logical operators (And/Or).
    fn to_operand_container(
        &self,
        tokens: Vec<ConditionToken>,
    ) -> Result<Vec<ConditionToken>, String> {
        let mut ret = vec![];
        // Tokens between two logical operators, i.e. one operand when And/Or are viewed as
        // operators.
        let mut grouped_operands = vec![];
        for token in tokens.into_iter() {
            if self.is_logical(&token) {
                // A logical operator with no preceding operand is really an error, but
                // parse_and_or_operator reports it later, so just pass the token through here.
                if grouped_operands.is_empty() {
                    ret.push(token);
                    continue;
                }

                ret.push(ConditionCompiler::parse_operand_container(
                    grouped_operands,
                )?);
                ret.push(token);
                grouped_operands = vec![];
                continue;
            }

            grouped_operands.push(token);
        }
        if !grouped_operands.is_empty() {
            ret.push(ConditionCompiler::parse_operand_container(
                grouped_operands,
            )?);
        }

        Result::Ok(ret)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ConditionCompiler, MAX_CONDITION_BYTES, MAX_CONDITION_NESTING, MAX_CONDITION_TOKENS,
    };
    use crate::detections::configs::{
        Action, Config, DfirTimelineOption, OutputOption, StoredStatic,
    };
    use crate::detections::rule::create_rule;
    use crate::detections::rule::selectionnodes::{NarySelectionNode, SelectionNode};
    use crate::detections::rule::tests::parse_rule_from_str;
    use crate::detections::{self, utils};
    use hashbrown::HashMap;
    use std::sync::Arc;
    use yaml_rust2::YamlLoader;

    // Minimal event record shared by most of the tests in this module.
    const SIMPLE_RECORD_STR: &str = r#"
    {
      "Event": {
        "System": {
          "EventID": 7040,
          "Channel": "System"
        },
        "EventData": {
          "param1": "Windows Event Log",
          "param2": "auto start"
        }
      },
      "Event_attributes": {
        "xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"
      }
    }"#;

    fn create_dummy_stored_static() -> StoredStatic {
        StoredStatic::create_static_data(Config {
            action: Some(Action::DfirTimeline(DfirTimelineOption {
                output_options: OutputOption {
                    min_level: "informational".to_string(),
                    no_wizard: true,
                    ..Default::default()
                },
                ..Default::default()
            })),
            ..Default::default()
        })
    }

    fn check_rule_parse_error(rule_str: &str, errmsgs: Vec<String>) {
        let mut rule_yaml = YamlLoader::load_from_str(rule_str).unwrap().into_iter();
        let mut rule_node = create_rule("testpath".to_string(), rule_yaml.next().unwrap());

        assert_eq!(rule_node.init(&create_dummy_stored_static()), Err(errmsgs));
    }

    fn compile_test_condition(condition: &str, selection_name: &str) -> Result<(), String> {
        let mut name_to_node: HashMap<String, Arc<Box<dyn SelectionNode>>> = HashMap::new();
        let selection_node: Arc<Box<dyn SelectionNode>> =
            Arc::new(Box::new(NarySelectionNode::and()));
        name_to_node.insert(selection_name.to_string(), selection_node);
        ConditionCompiler::new()
            .compile_condition(condition, &name_to_node)
            .map(|_| ())
    }

    fn check_select(rule_str: &str, record_str: &str, expect_select: bool) {
        let mut rule_node = parse_rule_from_str(rule_str);
        let dummy_stored_static = create_dummy_stored_static();
        match serde_json::from_str(record_str) {
            Ok(record) => {
                let keys = detections::rule::get_detection_keys(&rule_node);
                let recinfo = utils::create_rec_info(
                    record,
                    "testpath".to_owned(),
                    &keys,
                    &false,
                    &false,
                    &dummy_stored_static.eventkey_alias,
                );
                assert_eq!(
                    rule_node.select(
                        &recinfo,
                        dummy_stored_static.verbose_flag,
                        dummy_stored_static.quiet_errors_flag,
                        dummy_stored_static.json_input_flag,
                        &dummy_stored_static.eventkey_alias,
                        &dummy_stored_static.error_log_stack
                    ),
                    expect_select
                );
            }
            Err(_rec) => {
                panic!("Failed to parse json record.");
            }
        }
    }

    #[test]
    fn test_condition_byte_limit() {
        let at_limit = "s".repeat(MAX_CONDITION_BYTES);
        assert_eq!(
            compile_test_condition(&at_limit, &at_limit),
            Result::Ok(())
        );

        let above_limit = "s".repeat(MAX_CONDITION_BYTES + 1);
        assert_eq!(
            compile_test_condition(&above_limit, &above_limit),
            Result::Err(format!(
                "A condition parse error has occurred. Condition exceeds the maximum length of {MAX_CONDITION_BYTES} bytes."
            ))
        );
    }

    #[test]
    fn test_condition_expansion_limit() {
        let oversized_key = format!("selection{}", "s".repeat(MAX_CONDITION_BYTES));
        assert_eq!(
            ConditionCompiler::convert_condition("all of selection*", &[oversized_key]),
            Result::Err(format!(
                "Condition exceeds the maximum length of {MAX_CONDITION_BYTES} bytes."
            ))
        );
    }

    #[test]
    fn test_condition_token_limit() {
        let at_limit = format!(
            "not selection{}",
            " or selection".repeat((MAX_CONDITION_TOKENS - 2) / 2)
        );
        assert_eq!(
            compile_test_condition(&at_limit, "selection"),
            Result::Ok(())
        );

        let above_limit = format!("{at_limit} or");
        assert_eq!(
            compile_test_condition(&above_limit, "selection"),
            Result::Err(format!(
                "A condition parse error has occurred. Condition contains more than {MAX_CONDITION_TOKENS} tokens."
            ))
        );
    }

    #[test]
    fn test_condition_nesting_limit() {
        let at_limit = format!(
            "{}selection{}",
            "(".repeat(MAX_CONDITION_NESTING),
            ")".repeat(MAX_CONDITION_NESTING)
        );
        assert_eq!(
            compile_test_condition(&at_limit, "selection"),
            Result::Ok(())
        );

        let above_limit = format!(
            "{}selection{}",
            "(".repeat(MAX_CONDITION_NESTING + 1),
            ")".repeat(MAX_CONDITION_NESTING + 1)
        );
        assert_eq!(
            compile_test_condition(&above_limit, "selection"),
            Result::Err(format!(
                "A condition parse error has occurred. Condition nesting exceeds the maximum depth of {MAX_CONDITION_NESTING}."
            ))
        );
    }

    #[test]
    fn test_no_condition() {
        // Verify that parsing succeeds when there is only one selection even without a condition expression.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel: 'System'
                EventID: 7040
                param1: 'Windows Event Log'
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        let record_json_str = r#"
        {
          "Event": {
            "System": {
              "EventID": 7040,
              "Channel": "System"
            },
            "EventData": {
              "param1": "Windows Event Log",
              "param2": "auto start"
            }
          },
          "Event_attributes": {
            "xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"
          }
        }"#;

        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_no_condition_notdetect() {
        // Verify that parsing succeeds when there is only one selection even without a condition expression.
        // This is a non-detection pattern.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel: 'System'
                EventID: 7041
                param1: 'Windows Event Log'
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        let record_json_str = r#"
        {
          "Event": {
            "System": {
              "EventID": 7040,
              "Channel": "System"
            },
            "EventData": {
              "param1": "Windows Event Log",
              "param2": "auto start"
            }
          },
          "Event_attributes": {
            "xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"
          }
        }"#;

        check_select(rule_str, record_json_str, false);
    }

    #[test]
    fn test_condition_and_detect() {
        // Test for patterns using and in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Log'
            condition: selection1 and selection2 and selection3
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_and_notdetect() {
        // Test for patterns using and in condition.
        // This is a non-hit pattern.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'Systemn'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Log'
            condition: selection1 and selection2 and selection3
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_condition_and_notdetect2() {
        // Test for patterns using and in condition.
        // This is a non-hit pattern.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7041
            selection3:
                param1: 'Windows Event Log'
            condition: selection1 and selection2 and selection3
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_condition_and_detect3() {
        // Test for patterns using and in condition.
        // This is a non-hit pattern.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            condition: selection1 and selection2 and selection3
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_condition_and_notdetect4() {
        // Test for patterns using and in condition.
        // This is a non-hit pattern.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'Systemn'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            condition: selection1 and selection2 and selection3
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_condition_and_notdetect5() {
        // Test for patterns using and in condition.
        // This is a non-hit pattern.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'Systemn'
            selection2:
                EventID: 7041
            selection3:
                param1: 'Windows Event Logn'
            condition: selection1 and selection2 and selection3
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_condition_or_detect() {
        // Test for patterns using or in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Log'
            condition: selection1 or selection2 or selection3
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_or_detect2() {
        // Test for patterns using or in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'Systemn'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Log'
            condition: selection1 or selection2 or selection3
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_or_detect3() {
        // Test for patterns using or in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7041
            selection3:
                param1: 'Windows Event Log'
            condition: selection1 or selection2 or selection3
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_or_detect4() {
        // Test for patterns using or in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            condition: selection1 or selection2 or selection3
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_or_detect5() {
        // Test for patterns using or in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'Systemn'
            selection2:
                EventID: 7041
            selection3:
                param1: 'Windows Event Log'
            condition: selection1 or selection2 or selection3
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_or_detect6() {
        // Test for patterns using or in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7041
            selection3:
                param1: 'Windows Event Logn'
            condition: selection1 or selection2 or selection3
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_or_detect7() {
        // Test for patterns using or in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'Systemn'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            condition: selection1 or selection2 or selection3
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_or_notdetect() {
        // Test for patterns using or in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'Systemn'
            selection2:
                EventID: 7041
            selection3:
                param1: 'Windows Event Logn'
            condition: selection1 or selection2 or selection3
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_condition_not_detect() {
        // Test for patterns using not in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'Systemn'
            condition: not selection1
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_not_notdetect() {
        // Test for patterns using not in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            condition: not selection1
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_condition_parenthesis_detect() {
        // Test using parentheses in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            condition: selection2 and (selection2 or selection3)
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_parenthesis_not_detect() {
        // Test using parentheses in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            condition: selection2 and (selection2 and selection3)
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_condition_many_parenthesis_detect() {
        // Test using many parentheses in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            condition: selection2 and (((selection2 or selection3)))
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_manyparenthesis_not_detect() {
        // Test using many parentheses in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            condition: selection2 and ((((selection2 and selection3))))
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_condition_notparenthesis_detect() {
        // Test combining parentheses and not in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            condition: (selection2 and selection1) and not ((selection2 and selection3))
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_notparenthesis_notdetect() {
        // Test combining parentheses and not in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            condition: (selection2 and selection1) and not (not(selection2 and selection3))
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_condition_manyparenthesis_detect2() {
        // Cases using various parentheses.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            condition: (selection2 and selection1) and (selection2 or selection3)
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_manyparenthesis_notdetect2() {
        // Cases using various parentheses.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            condition: (selection2 and selection1) and (selection2 and selection3)
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_condition_manyparenthesis_detect3() {
        // Cases using various parentheses.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Log'
            selection4:
                param2: 'auto start'
            condition: (selection1 and (selection2 and ( selection3 and selection4 )))
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_manyparenthesis_notdetect3() {
        // Cases using various parentheses.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            selection4:
                param2: 'auto start'
            condition: (selection1 and (selection2 and ( selection3 and selection4 )))
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_condition_manyparenthesis_detect4() {
        // Cases using various parentheses.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            selection4:
                param2: 'auto start'
            condition: (selection1 and (selection2 and ( selection3 or selection4 )))
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_manyparenthesis_notdetect4() {
        // Cases using various parentheses.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Logn'
            selection4:
                param2: 'auto startn'
            condition: (selection1 and (selection2 and ( selection3 or selection4 )))
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_rule_parseerror_no_condition() {
        // Having multiple selections without a condition is an error.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel: 'System'
                EventID: 7041
            selection2:
                param1: 'Windows Event Log'
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        let mut rule_yaml = YamlLoader::load_from_str(rule_str).unwrap().into_iter();
        let mut rule_node = create_rule("testpath".to_string(), rule_yaml.next().unwrap());

        assert_eq!(
            rule_node.init(&create_dummy_stored_static()),
            Err(vec![
                "There is no condition node under detection.".to_string()
            ])
        );
    }

    #[test]
    fn test_condition_err_condition_forbid_character() {
        // The condition contains a character that cannot be tokenized (the hyphen in
        // "selection-1").
        let rule_str = r#"
        enabled: true
        detection:
            selection-1:
                Channel: 'System'
                EventID: 7041
            selection2:
                param1: 'Windows Event Log'
            condition: selection-1 and selection2
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_rule_parse_error(
            rule_str,
            vec![
                "A condition parse error has occurred. An unusable character was found."
                    .to_string(),
            ],
        );
    }

    #[test]
    fn test_condition_err_leftparenthesis_over() {
        // Too many left parentheses.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
                EventID: 7041
            selection2:
                param1: 'Windows Event Log'
            condition: selection1 and ((selection2)
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_rule_parse_error(
            rule_str,
            vec![
                "A condition parse error has occurred. ')' was expected but not found.".to_string(),
            ],
        );
    }

    #[test]
    fn test_condition_err_rightparenthesis_over() {
        // Too many right parentheses.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
                EventID: 7041
            selection2:
                param1: 'Windows Event Log'
            condition: selection1 and (selection2))
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_rule_parse_error(
            rule_str,
            vec![
                "A condition parse error has occurred. '(' was expected but not found.".to_string(),
            ],
        );
    }

    #[test]
    fn test_condition_err_parenthesis_direction_wrong() {
        // Wrong direction of parentheses.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
                EventID: 7041
            selection2:
                param1: 'Windows Event Log'
            condition: selection1 and )selection2(
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_rule_parse_error(
            rule_str,
            vec![
                "A condition parse error has occurred. ')' was expected but not found.".to_string(),
            ],
        );
    }

    #[test]
    fn test_condition_err_no_logical() {
        // Using two selection names not connected by AND or OR is an error.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
                EventID: 7041
            selection2:
                param1: 'Windows Event Log'
            condition: selection1 selection2
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_rule_parse_error(rule_str,vec!["A condition parse error has occurred. Unknown error. Maybe it is because there are multiple names of selection nodes.".to_string()]);
    }

    #[test]
    fn test_condition_err_first_logical() {
        // A logical operator at the beginning of the condition is an error.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
                EventID: 7041
            selection2:
                param1: 'Windows Event Log'
            condition: and selection1 or selection2
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_rule_parse_error(
            rule_str,
            vec![
                "A condition parse error has occurred. An illegal logical operator(and, or) was found."
                    .to_string(),
            ],
        );
    }

    #[test]
    fn test_condition_err_last_logical() {
        // A logical operator at the end of the condition is an error.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
                EventID: 7041
            selection2:
                param1: 'Windows Event Log'
            condition: selection1 or selection2 or
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_rule_parse_error(
            rule_str,
            vec![
                "A condition parse error has occurred. An illegal logical operator(and, or) was found."
                    .to_string(),
            ],
        );
    }

    #[test]
    fn test_condition_err_consecutive_logical() {
        // Consecutive logical operators are an error.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
                EventID: 7041
            selection2:
                param1: 'Windows Event Log'
            condition: selection1 or or selection2
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_rule_parse_error(rule_str,vec!["A condition parse error has occurred. The use of a logical operator(and, or) was wrong.".to_string()]);
    }

    #[test]
    fn test_condition_err_only_not() {
        // A not without an operand is an error.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
                EventID: 7041
            selection2:
                param1: 'Windows Event Log'
            condition: selection1 or ( not )
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_rule_parse_error(
            rule_str,
            vec!["A condition parse error has occurred. An illegal not was found.".to_string()],
        );
    }

    #[test]
    fn test_condition_err_not_not() {
        // Consecutive nots are not allowed.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
                EventID: 7041
            selection2:
                param1: 'Windows Event Log'
            condition: selection1 or ( not not )
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_rule_parse_error(
            rule_str,
            vec!["A condition parse error has occurred. Not is continuous.".to_string()],
        );
    }

    #[test]
    fn test_convert_condition_all_of_selection() {
        let condition = "all of selection*";

        let keys = vec!["selection1".to_string(), "selection2".to_string()];
        let result = ConditionCompiler::convert_condition(condition, &keys).unwrap();
        let expected = "(selection1 and selection2)".to_string();
        assert_eq!(result, expected);

        let keys = vec![
            "selection1".to_string(),
            "selection2".to_string(),
            "selection3".to_string(),
        ];
        let result = ConditionCompiler::convert_condition(condition, &keys).unwrap();
        let expected = "(selection1 and selection2 and selection3)".to_string();
        assert_eq!(result, expected);
    }

    #[test]
    fn test_convert_condition_multiple_all_of_selection() {
        let condition = "all of selection* and all of filter*";

        let keys = vec![
            "selection1".to_string(),
            "selection2".to_string(),
            "filter1".to_string(),
            "filter2".to_string(),
        ];
        let result = ConditionCompiler::convert_condition(condition, &keys).unwrap();
        let expected = "(selection1 and selection2) and (filter1 and filter2)".to_string();
        assert_eq!(result, expected);
    }

    #[test]
    fn test_convert_condition_one_of_selection() {
        let condition = "1 of selection*";

        let keys = vec!["selection1".to_string(), "selection2".to_string()];
        let result = ConditionCompiler::convert_condition(condition, &keys).unwrap();
        let expected = "(selection1 or selection2)".to_string();
        assert_eq!(result, expected);

        let keys = vec![
            "selection1".to_string(),
            "selection2".to_string(),
            "selection3".to_string(),
        ];
        let result = ConditionCompiler::convert_condition(condition, &keys).unwrap();
        let expected = "(selection1 or selection2 or selection3)".to_string();
        assert_eq!(result, expected);
    }

    #[test]
    fn test_convert_condition_multiple_one_of_selection() {
        let condition = "1 of selection* and 1 of filter*";
        let keys = vec![
            "selection1".to_string(),
            "selection2".to_string(),
            "filter1".to_string(),
            "filter2".to_string(),
        ];
        let result = ConditionCompiler::convert_condition(condition, &keys).unwrap();
        let expected = "(selection1 or selection2) and (filter1 or filter2)".to_string();
        assert_eq!(result, expected);
    }

    #[test]
    fn test_convert_condition_convert_complex_condition() {
        let condition = "all of selection* and test1 or test2 or 1 of filter*";
        let keys = vec![
            "selection1".to_string(),
            "selection2".to_string(),
            "test".to_string(),
            "filter1".to_string(),
            "filter2".to_string(),
        ];
        let result = ConditionCompiler::convert_condition(condition, &keys).unwrap();
        let expected =
            "(selection1 and selection2) and test1 or test2 or (filter1 or filter2)".to_string();
        assert_eq!(result, expected);
    }

    #[test]
    fn test_convert_condition_not_convert() {
        let condition = "selection1 and selection2";
        let keys = vec!["selection1".to_string(), "selection2".to_string()];
        let result = ConditionCompiler::convert_condition(condition, &keys).unwrap();
        assert_eq!(result, condition);
    }

    #[test]
    fn test_condition_1_of_select_detect() {
        // Test for patterns using "1 of selection*" in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Log'
            condition: 1 of selection*
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_1_of_select_not_detect() {
        // Test for patterns using "1 of selection*" in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'NODETECT'
            selection2:
                EventID: 9999
            selection3:
                param1: 'NODETECT'
            condition: 1 of selection*
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_condition_all_of_select_detect() {
        // Test for patterns using "all of selection*" in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Log'
            condition: all of selection*
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, true);
    }

    #[test]
    fn test_condition_all_of_select_not_detect() {
        // Test for patterns using "all of selection*" in condition.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'NOTDETECT'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Log'
            condition: all of selection*
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        check_select(rule_str, SIMPLE_RECORD_STR, false);
    }

    #[test]
    fn test_condition_complex_of_selection() {
        let rule_str = |condition: &str| {
            format!(
                r#"
        enabled: true
        detection:
            selection:
                Channel: 'System'
                EventID: 7045
            suspicious1:
                ImagePath|contains:
                    - 'A'
                    - 'B'
            suspicious2a:
                ImagePath|contains: 'C'
            suspicious2b:
                ImagePath|contains:
                    - 'D'
                    - 'E'
            filter_thor_remote:
                ImagePath|startswith: 'F'
            filter_defender_def_updates:
                ImagePath|startswith: 'G'
            condition:
                {condition}
        "#
            )
        };

        let record_json_str = r#"
        {
          "Event": {
            "System": {
              "EventID": 7045,
              "Channel": "System"
            },
            "EventData": {
              "ImagePath": "A B C D E F G"
            }
          },
          "Event_attributes": {
            "xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"
          }
        }"#;
        let case0 = "selection and all of suspicious2* and not 1 of filter_*";
        let case1 = "selection and ( suspicious1 or all of suspicious2* ) and not 1 of filter_*";
        let case2 = "selection and ( suspicious1 or all of suspicious2* ) and 1 of filter_*";
        let case3 =
            "selection and not ( suspicious1 or all of suspicious2* ) and not 1 of filter_*";
        let case4 = "selection and not ( suspicious1 or all of suspicious2* ) and 1 of filter_*";
        let case5 = "selection and ( suspicious1 and not all of suspicious2* ) and 1 of filter_*";

        check_select(rule_str(case0).as_str(), record_json_str, true);
        check_select(rule_str(case1).as_str(), record_json_str, true);
        check_select(rule_str(case2).as_str(), record_json_str, false);
        check_select(rule_str(case3).as_str(), record_json_str, false);
        check_select(rule_str(case4).as_str(), record_json_str, false);
        check_select(rule_str(case5).as_str(), record_json_str, false);
    }
}
