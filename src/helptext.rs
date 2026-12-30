//! Verbatim `--help` texts and usage lines (argparse wording from v0.1.0).

pub const TOP_USAGE: &str =
    "usage: shell-risk-lint [-h] [--version] {scan,cmd,rules,version} ...\n";

pub const TOP_HELP: &str = r#"usage: shell-risk-lint [-h] [--version] {scan,cmd,rules,version} ...

Offline linter for risky patterns in shell scripts and AI-agent command
strings.

positional arguments:
  {scan,cmd,rules,version}
    scan                scan shell files or directories
    cmd                 check a single command string, e.g. one an AI agent
                        wants to run
    rules               list every rule with severity, description and
                        suggestion
    version             print the version

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit
"#;

pub const SCAN_USAGE: &str = r#"usage: shell-risk-lint scan [-h] [--format {text,json,markdown}]
                            [--output FILE] [--ignore RULE]
                            [--fail-on {high,medium,low}]
                            FILE_OR_DIR [FILE_OR_DIR ...]
"#;

pub const SCAN_HELP: &str = r#"usage: shell-risk-lint scan [-h] [--format {text,json,markdown}]
                            [--output FILE] [--ignore RULE]
                            [--fail-on {high,medium,low}]
                            FILE_OR_DIR [FILE_OR_DIR ...]

positional arguments:
  FILE_OR_DIR           shell file(s) or directories to scan

options:
  -h, --help            show this help message and exit
  --format {text,json,markdown}
                        report format (default: text)
  --output FILE         write the report to FILE instead of stdout
  --ignore RULE         ignore a rule id (repeatable, comma-separated allowed)
  --fail-on {high,medium,low}
                        lowest severity that makes the run exit 1 (default:
                        high)
"#;

pub const CMD_USAGE: &str = r#"usage: shell-risk-lint cmd [-h] [--format {text,json,markdown}]
                           [--output FILE] [--ignore RULE]
                           [--fail-on {high,medium,low}]
                           COMMAND
"#;

pub const CMD_HELP: &str = r#"usage: shell-risk-lint cmd [-h] [--format {text,json,markdown}]
                           [--output FILE] [--ignore RULE]
                           [--fail-on {high,medium,low}]
                           COMMAND

positional arguments:
  COMMAND               command string to analyze

options:
  -h, --help            show this help message and exit
  --format {text,json,markdown}
                        report format (default: text)
  --output FILE         write the report to FILE instead of stdout
  --ignore RULE         ignore a rule id (repeatable, comma-separated allowed)
  --fail-on {high,medium,low}
                        lowest severity that makes the run exit 1 (default:
                        high)
"#;

pub const RULES_USAGE: &str = r#"usage: shell-risk-lint rules [-h] [--format {text,json,markdown}]
                             [--output FILE]
"#;

pub const RULES_HELP: &str = r#"usage: shell-risk-lint rules [-h] [--format {text,json,markdown}]
                             [--output FILE]

options:
  -h, --help            show this help message and exit
  --format {text,json,markdown}
                        report format (default: text)
  --output FILE         write the report to FILE instead of stdout
"#;

pub const VERSION_USAGE: &str = "usage: shell-risk-lint version [-h]\n";

pub const VERSION_HELP: &str = r#"usage: shell-risk-lint version [-h]

options:
  -h, --help  show this help message and exit
"#;
