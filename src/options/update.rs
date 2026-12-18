use crate::detections::configs::StoredStatic;
use crate::detections::message::AlertMessage;
use crate::detections::utils::{get_writable_color, write_color_buffer};
use crate::filter;
use crate::yaml::ParseYaml;
use git2::{ErrorCode, Repository, Submodule};
use serde_json::Value;
use std::env::current_exe;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use hashbrown::HashMap;

use termcolor::{BufferWriter, Color, ColorChoice};

pub struct Update {}

const DEFAULT_RULE_PATH: &str = "./rules";
const RULES_SUBMODULE_NAME: &str = "rules";
const RULES_SUBMODULE_PATH: &str = "rules";
const RULES_REPOSITORY_URL: &str =
    "https://github.com/Yamato-Security/hayabusa-rules.git";

impl Update {
    /// Gets the latest Hayabusa version number (release tag name) from the GitHub Releases API.
    /// Note that the returned tag name keeps its JSON string quotes (Value::to_string), which the
    /// caller strips.
    pub fn get_latest_hayabusa_version() -> Result<Option<String>, Box<dyn std::error::Error>> {
        let text =
            ureq::get("https://api.github.com/repos/Yamato-Security/hayabusa/releases/latest")
                .header("User-Agent", "HayabusaUpdateChecker")
                .header("Accept", "application/vnd.github.v3+json")
                .call()?
                .body_mut()
                .read_to_string()?;
        let json_res: Value = serde_json::from_str(&text)?;

        if json_res["tag_name"].is_null() {
            Ok(None)
        } else {
            Ok(Some(json_res["tag_name"].to_string()))
        }
    }

    /// Updates the detection rules (the hayabusa-rules repository, checked out in the rules
    /// folder or referenced as a git submodule), then prints which rule files changed.
    pub fn update_rules(
        rule_path: &str,
        stored_static: &StoredStatic,
    ) -> Result<String, git2::Error> {
        let mut result;
        let mut prev_modified_rules: HashMap<String, String> = HashMap::default();
        let is_default_rule_path = rule_path == DEFAULT_RULE_PATH;
        let (rules_path, hayabusa_repo) = if is_default_rule_path {
            Update::default_rules_location()?
        } else {
            (PathBuf::from(rule_path), None)
        };
        let rules_path_str = rules_path
            .to_str()
            .ok_or_else(|| git2::Error::from_str("Rules path is not valid UTF-8"))?;
        let hayabusa_rule_repo = Repository::open(&rules_path);

        if let Ok(hayabusa_rule_repo) = hayabusa_rule_repo {
            // The default rules repository is security-sensitive because its origin is fetched
            // without an explicit URL. Custom --rules repositories intentionally retain their
            // existing caller-selected origin behavior.
            if is_default_rule_path {
                Update::validate_rules_repository(&hayabusa_rule_repo)?;
            }
            // The hayabusa-rules repository already exists: hard reset it to local main, then
            // pull. If fetching origin/main fails here, no git clone fallback is attempted, so a
            // failure most likely means a network error.
            Update::_repo_main_reset_hard(&hayabusa_rule_repo)?;
            prev_modified_rules = Update::get_updated_rules(rules_path_str, stored_static);
            result = Update::pull_repository(&hayabusa_rule_repo);
        } else if is_default_rule_path && hayabusa_repo.is_some() {
            // Resolve only the rules submodule from the repository containing the executable.
            // Additional submodules are never initialized, opened, fetched, or checked out.
            let hayabusa_repo = hayabusa_repo.unwrap();
            match Update::rules_submodule(&hayabusa_repo) {
                Ok(mut submodule) => {
                    submodule.update(true, None)?;
                    let submodule_repo = submodule.open()?;
                    Update::validate_rules_repository(&submodule_repo)?;
                    if let Err(e) = Update::pull_repository(&submodule_repo) {
                        AlertMessage::alert(&format!("Failed submodule update. {e}")).ok();
                        result = Err(git2::Error::from_str(&String::default()));
                    } else {
                        result = Ok("Submodule update succeeded".to_string());
                    }
                }
                Err(e) if e.code() == ErrorCode::NotFound => {
                    write_color_buffer(
                        &BufferWriter::stdout(ColorChoice::Always),
                        None,
                        "Attempting to git clone the hayabusa-rules repository into the rules folder.",
                        true,
                    )
                    .ok();
                    result = Update::clone_rules(&rules_path);
                }
                Err(e) => return Err(e),
            }
        } else {
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                None,
                "Attempting to git clone the hayabusa-rules repository into the rules folder.",
                true,
            )
            .ok();
            result = Update::clone_rules(&rules_path);
        }
        if result.is_ok() {
            let updated_modified_rules = Update::get_updated_rules(rules_path_str, stored_static);
            result = Update::print_diff_modified_rule_dates(
                prev_modified_rules,
                updated_modified_rules,
                stored_static.common_options.no_color,
            );
        }
        result
    }

    /// Resolves the default rules folder relative to the executable, never the ambient current
    /// directory. Source builds use the worktree containing the executable; packaged builds use
    /// the executable's directory.
    fn default_rules_location() -> Result<(PathBuf, Option<Repository>), git2::Error> {
        let executable = current_exe().map_err(|e| {
            git2::Error::from_str(&format!("Failed to locate the Hayabusa executable: {e}"))
        })?;
        let executable_dir = executable.parent().ok_or_else(|| {
            git2::Error::from_str("Failed to locate the Hayabusa executable directory")
        })?;

        match Repository::discover(executable_dir) {
            Ok(repository) => {
                let worktree = repository.workdir().ok_or_else(|| {
                    git2::Error::from_str("The Hayabusa repository has no worktree")
                })?;
                let rules_path = Update::rules_path_in(worktree)?;
                Ok((rules_path, Some(repository)))
            }
            Err(e) if e.code() == ErrorCode::NotFound => {
                Ok((Update::rules_path_in(executable_dir)?, None))
            }
            Err(e) => Err(e),
        }
    }

    /// Constructs the literal rules child path and rejects a symlink before repository open,
    /// reset, submodule initialization, or clone can mutate a different canonical location.
    fn rules_path_in(base_path: &Path) -> Result<PathBuf, git2::Error> {
        let rules_path = base_path.join(RULES_SUBMODULE_PATH);
        match fs::symlink_metadata(&rules_path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                Err(git2::Error::from_str("The default rules path is a symlink"))
            }
            Ok(_) => Ok(rules_path),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(rules_path),
            Err(e) => Err(git2::Error::from_str(&format!(
                "Failed to inspect the default rules path: {e}"
            ))),
        }
    }

    /// Selects and validates only the intended rules submodule before initialization can perform
    /// network access. A local submodule URL override is validated because libgit2 may use it in
    /// preference to the checked-in .gitmodules URL.
    fn rules_submodule<'repo>(
        hayabusa_repo: &'repo Repository,
    ) -> Result<Submodule<'repo>, git2::Error> {
        let submodule = hayabusa_repo.find_submodule(RULES_SUBMODULE_NAME)?;
        Update::validate_rules_source(submodule.name(), submodule.path(), submodule.url())?;

        let config = hayabusa_repo.config()?;
        match config.get_string("submodule.rules.url") {
            Ok(url) => Update::validate_rules_url(Some(&url))?,
            Err(e) if e.code() == ErrorCode::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(submodule)
    }

    fn validate_rules_source(
        name: Option<&str>,
        path: &Path,
        url: Option<&str>,
    ) -> Result<(), git2::Error> {
        if name != Some(RULES_SUBMODULE_NAME) {
            return Err(git2::Error::from_str("Unexpected rules submodule name"));
        }
        if path != Path::new(RULES_SUBMODULE_PATH) {
            return Err(git2::Error::from_str("Unexpected rules submodule path"));
        }
        Update::validate_rules_url(url)
    }

    fn validate_rules_url(url: Option<&str>) -> Result<(), git2::Error> {
        if url != Some(RULES_REPOSITORY_URL) {
            return Err(git2::Error::from_str("Unexpected rules repository URL"));
        }
        Ok(())
    }

    fn validate_rules_repository(input_repo: &Repository) -> Result<(), git2::Error> {
        let origin = input_repo.find_remote("origin")?;
        Update::validate_rules_url(origin.url())
    }

    /// Hard resets the repository to the head of its local main branch, discarding any local
    /// changes.
    fn _repo_main_reset_hard(input_repo: &Repository) -> Result<(), git2::Error> {
        let branch = input_repo
            .find_branch("main", git2::BranchType::Local)
            .unwrap();
        let local_head = branch.get().target().unwrap();
        let object = input_repo.find_object(local_head, None).unwrap();
        match input_repo.reset(&object, git2::ResetType::Hard, None) {
            Ok(()) => Ok(()),
            _ => Err(git2::Error::from_str("Failed reset main branch in rules")),
        }
    }

    /// Pulls (fetches and fast-forward merges) the remote main branch into input_repo. Only
    /// fast-forward merges are supported; any other merge state is reported as an error.
    fn pull_repository(input_repo: &Repository) -> Result<String, git2::Error> {
        match input_repo
            .find_remote("origin")?
            .fetch(&["main"], None, None)
        {
            Ok(it) => it,
            Err(e) => {
                AlertMessage::alert(&format!("Failed git fetch to rules folder. {e}")).ok();
                return Err(git2::Error::from_str(&String::default()));
            }
        };
        let fetch_head = input_repo.find_reference("FETCH_HEAD")?;
        let fetch_commit = input_repo.reference_to_annotated_commit(&fetch_head)?;
        let analysis = input_repo.merge_analysis(&[&fetch_commit])?;
        if analysis.0.is_up_to_date() {
            Ok("Already up to date".to_string())
        } else if analysis.0.is_fast_forward() {
            let mut reference = input_repo.find_reference("refs/heads/main")?;
            reference.set_target(fetch_commit.id(), "Fast-Forward")?;
            input_repo.set_head("refs/heads/main")?;
            input_repo.checkout_head(Some(git2::build::CheckoutBuilder::default().force()))?;
            Ok("Finished fast forward merge.".to_string())
        } else if analysis.0.is_normal() {
            AlertMessage::alert(
            "update-rules option is git Fast-Forward merge only. please check your rules folder."
                ,
            ).ok();
            Err(git2::Error::from_str(&String::default()))
        } else {
            Err(git2::Error::from_str(&String::default()))
        }
    }

    /// Function that git clones the hayabusa-rules repository into the rules folder.
    fn clone_rules(rules_path: &Path) -> Result<String, git2::Error> {
        match Repository::clone(RULES_REPOSITORY_URL, rules_path) {
            Ok(_repo) => {
                println!("Finished cloning the hayabusa-rules repository.");
                Ok("Finished clone".to_string())
            }
            Err(e) => {
                if e.code() == ErrorCode::Exists {
                    AlertMessage::alert(
                        "You need to update the rules as the user that you downloaded Hayabusa with.\n        You can also move or delete the current rules folder to sync to the latest rules."
                    )
                        .ok();
                } else {
                    AlertMessage::alert(
                        "Failed to git clone into the rules folder. Please rename your rules folder name." )
                        .ok();
                }
                Err(e)
            }
        }
    }

    /// Collects the current rule files into a map of file path ->
    /// "[title]|[modified field, falling back to the date field]|[file path]|[rule type]|[parsed yaml]", used to diff
    /// the rule set before and after an update. The full parsed YAML is included so that any
    /// content change is detected even when the modified date stays the same.
    fn get_updated_rules(
        rule_folder_path: &str,
        stored_static: &StoredStatic,
    ) -> HashMap<String, String> {
        let mut rulefile_loader = ParseYaml::new(stored_static);
        // The level passed to read_dir is hardcoded to INFORMATIONAL so that every rule is
        // loaded.
        rulefile_loader
            .read_dir(
                rule_folder_path,
                "INFORMATIONAL",
                "",
                &filter::RuleExclude::new(),
                stored_static,
            )
            .ok();

        HashMap::from_iter(rulefile_loader.files.into_iter().map(|(filepath, yaml)| {
            let yaml_date = yaml["date"].as_str().unwrap_or("-");
            (
                filepath.clone(),
                format!(
                    "{}|{}|{}|{}|{:?}",
                    yaml["title"].as_str().unwrap_or(&String::default()),
                    yaml["modified"].as_str().unwrap_or(yaml_date),
                    filepath,
                    yaml["ruletype"].as_str().unwrap_or("Other"),
                    yaml
                ),
            )
        }))
    }

    /// Prints the rule files that were added or changed by the update, followed by per-rule-type
    /// update counts. Returns a message describing whether anything was updated.
    fn print_diff_modified_rule_dates(
        prev_sets: HashMap<String, String>,
        updated_sets: HashMap<String, String>,
        no_color: bool,
    ) -> Result<String, git2::Error> {
        let diff = updated_sets.iter().filter_map(|(filepath, updated_val)| {
            if let Some(prev_val) = prev_sets.get(filepath) {
                if prev_val != updated_val {
                    Some(updated_val)
                } else {
                    None
                }
            } else {
                Some(updated_val)
            }
        });
        let mut update_count_by_rule_type: HashMap<String, u128> = HashMap::new();
        for diff_key in diff {
            let tmp: Vec<&str> = diff_key.split('|').collect();
            *update_count_by_rule_type
                .entry(tmp[3].to_string())
                .or_insert(0b0) += 1;
            let path_str: &str = if tmp[2].starts_with("./") {
                tmp[2].strip_prefix("./").unwrap()
            } else {
                tmp[2]
            };
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                None,
                &format!(" - {} (Modified: {} | Path: {})", tmp[0], tmp[1], path_str),
                true,
            )
            .ok();
        }
        if !update_count_by_rule_type.is_empty() {
            println!();
        }
        for (key, value) in &update_count_by_rule_type {
            let msg = format!("Updated {key} rules: ");
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                get_writable_color(Some(Color::Rgb(0, 255, 0)), no_color),
                msg.as_str(),
                false,
            )
            .ok();
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                None,
                value.to_string().as_str(),
                true,
            )
            .ok();
        }
        if !&update_count_by_rule_type.is_empty() {
            println!();
            Ok("Rule updated".to_string())
        } else {
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                get_writable_color(Some(Color::Rgb(255, 175, 0)), no_color),
                "You currently have the latest rules.",
                true,
            )
            .ok();
            Ok("You currently have the latest rules.".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        detections::configs::{Action, CommonOptions, Config, StoredStatic, UpdateOption},
        options::update::{
            RULES_REPOSITORY_URL, RULES_SUBMODULE_NAME, RULES_SUBMODULE_PATH, Update,
        },
    };
    use git2::Repository;
    use std::fs::read_to_string;
    use std::path::Path;

    #[test]
    fn test_rules_submodule_selects_only_rules() {
        let directory = tempfile::tempdir().unwrap();
        let repository = Repository::init(directory.path()).unwrap();
        repository
            .submodule(
                "https://attacker.invalid/unrelated.git",
                Path::new("unrelated"),
                true,
            )
            .unwrap();
        repository
            .submodule(
                RULES_REPOSITORY_URL,
                Path::new(RULES_SUBMODULE_PATH),
                true,
            )
            .unwrap();

        let selected = Update::rules_submodule(&repository).unwrap();

        assert_eq!(selected.name(), Some(RULES_SUBMODULE_NAME));
        assert_eq!(selected.path(), Path::new(RULES_SUBMODULE_PATH));
        assert_eq!(selected.url(), Some(RULES_REPOSITORY_URL));
    }

    #[test]
    fn test_validate_rules_source_allows_only_expected_values() {
        assert!(
            Update::validate_rules_source(
                Some(RULES_SUBMODULE_NAME),
                Path::new(RULES_SUBMODULE_PATH),
                Some(RULES_REPOSITORY_URL),
            )
            .is_ok()
        );
        assert!(
            Update::validate_rules_source(
                Some(RULES_SUBMODULE_NAME),
                Path::new("unrelated"),
                Some(RULES_REPOSITORY_URL),
            )
            .is_err()
        );
        assert!(
            Update::validate_rules_source(
                Some(RULES_SUBMODULE_NAME),
                Path::new(RULES_SUBMODULE_PATH),
                Some("https://attacker.invalid/rules.git"),
            )
            .is_err()
        );
    }

    #[test]
    fn test_validate_rules_repository_rejects_untrusted_origin() {
        let directory = tempfile::tempdir().unwrap();
        let repository = Repository::init(directory.path()).unwrap();
        repository
            .remote("origin", "https://attacker.invalid/rules.git")
            .unwrap();

        assert!(Update::validate_rules_repository(&repository).is_err());
    }

    #[test]
    fn test_get_updated_rules() {
        let mut dummy_stored_static = StoredStatic::create_static_data(Config {
            action: Some(Action::UpdateRules(UpdateOption {
                rules: Path::new("./rules").to_path_buf(),
                common_options: CommonOptions {
                    no_color: false,
                    quiet: false,
                    help: None,
                },
            })),
            debug: false,
        });
        dummy_stored_static.include_status.insert("*".into());
        let prev_modified_rules =
            Update::get_updated_rules("test_files/rules/level_yaml", &dummy_stored_static);
        assert_eq!(prev_modified_rules.len(), 5);

        let prev_modified_rules2 =
            Update::get_updated_rules("test_files/rules/level_yaml", &dummy_stored_static);
        assert_eq!(prev_modified_rules2.len(), 5);
    }

    #[test]
    fn test_no_diff_print_diff_modified_rule_dates() {
        let dummy_stored_static = StoredStatic::create_static_data(Config {
            action: Some(Action::UpdateRules(UpdateOption {
                rules: Path::new("./rules").to_path_buf(),
                common_options: CommonOptions {
                    no_color: false,
                    quiet: false,
                    help: None,
                },
            })),
            debug: false,
        });
        let prev_modified_rules =
            Update::get_updated_rules("test_files/rules/level_yaml", &dummy_stored_static);
        let dummy_after_updated_rules = prev_modified_rules.clone();

        let actual = Update::print_diff_modified_rule_dates(
            prev_modified_rules,
            dummy_after_updated_rules,
            false,
        );
        assert!(actual.is_ok());
        assert_eq!(
            actual.unwrap(),
            "You currently have the latest rules.".to_string()
        );
    }

    #[test]
    fn test_diff_print_diff_modified_rule_dates() {
        let dummy_stored_static = StoredStatic::create_static_data(Config {
            action: Some(Action::UpdateRules(UpdateOption {
                rules: Path::new("./rules").to_path_buf(),
                common_options: CommonOptions {
                    no_color: false,
                    quiet: false,
                    help: None,
                },
            })),
            debug: false,
        });
        let prev_modified_rules =
            Update::get_updated_rules("test_files/rules/level_yaml", &dummy_stored_static);
        let mut dummy_after_updated_rules = prev_modified_rules.clone();
        dummy_after_updated_rules.insert(
            "test_files/rules/yaml/1.yml".to_string(),
            format!(
                "Dummy New|-|{}|Other|{}",
                Path::new("test_files/rules/yaml/1.yml").to_str().unwrap(),
                read_to_string(Path::new("test_files/rules/yaml/1.yml").to_str().unwrap())
                    .unwrap_or_default()
            ),
        );
        let actual = Update::print_diff_modified_rule_dates(
            prev_modified_rules,
            dummy_after_updated_rules,
            false,
        );
        assert!(actual.is_ok());
        assert_eq!(actual.unwrap(), "Rule updated".to_string());
    }
}
