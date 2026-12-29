//! Conservative checks on query candidates, not a general shell parser.
use super::{PolicyEngine, Risk, RuleAction};
use regex::Regex;
use std::sync::LazyLock;

// The scheduler's two fixed cross-distro fallbacks use shell control flow.
// Share the exact literals rather than allowing arbitrary if/then scripts.
pub const DETECT: &str = "if command -v apt >/dev/null; then apt list --upgradable; elif command -v dnf >/dev/null; then dnf list --updates; elif command -v yum >/dev/null; then yum list updates; elif command -v zypper >/dev/null; then zypper list-updates; elif command -v apk >/dev/null; then apk list --upgradable; elif command -v pacman >/dev/null; then pacman -Qu; else echo 'No supported package manager' >&2; exit 1; fi";
pub const ALTERNATE: &str = "if command -v apt-get >/dev/null; then apt-get --simulate upgrade; elif command -v dnf >/dev/null; then dnf check-update || test $? -eq 100; elif command -v yum >/dev/null; then yum check-update || test $? -eq 100; elif command -v zypper >/dev/null; then zypper list-patches; elif command -v apk >/dev/null; then apk version -l '<'; else echo 'No alternate update source' >&2; exit 1; fi";

impl PolicyEngine {
    pub(super) fn is_query(&self, cmd: &str, rule: &str) -> bool {
        if matches!(
            cmd,
            DETECT
                | ALTERNATE
                | "apk version -l '<'"
                | "dnf check-update || test $? -eq 100"
                | "yum check-update || test $? -eq 100"
        ) {
            return true;
        }
        if cmd.contains(['\n', '\r', '\0', '>', '<', ';', '`', '^', '%', '!']) {
            return false;
        }
        let tool = cmd
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if matches!(
            tool.as_str(),
            "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe"
        ) {
            return matches!(
                rule,
                "classify-powershell-readonly"
                    | "classify-windows-program-inventory"
                    | "classify-windows-update-query"
            ) && !cmd.contains('&')
                && powershell_query(cmd);
        }
        if cmd.contains(['$', '(', ')', '{', '}', '#']) {
            return false;
        }

        // Every pipeline component must itself start with a recognized query.
        // In particular, never accept a match in another program's arguments.
        cmd.split("&&")
            .flat_map(|chain| chain.split('|'))
            .all(|segment| {
                let segment = segment.trim();
                if segment.contains('&')
                    || !segment.matches('"').count().is_multiple_of(2)
                    || !segment.matches('\'').count().is_multiple_of(2)
                {
                    return false;
                }
                self.rules
                    .iter()
                    .find(|r| r.action == RuleAction::Classify && r.regex.is_match(segment))
                    .is_some_and(|r| {
                        matches!(r.risk, Some(Risk::ReadOnly | Risk::PkgQuery))
                            && r.regex.find(segment).is_some_and(|m| m.start() == 0)
                    })
                    && query_arguments(segment)
            })
    }
}

// Permit only plain arguments and data transformations. In particular a
// Where-Object script block must be a single property-to-literal comparison.
fn powershell_query(cmd: &str) -> bool {
    static WRAPPER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)^(?:powershell|pwsh)(?:\.exe)?\s+(?:-NoProfile\s+|-NonInteractive\s+)*-Command\s+"([^"]+)"$"#).unwrap()
    });
    static FILTER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^where-object\s+\{\s*\$_\.[a-z_]\w*\s+-(?:eq|ne|like|notlike|gt|lt|ge|le)\s+(?:'[-a-z0-9_ .+*?/:]+'|\d+)\s*\}$").unwrap()
    });
    static STAGE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^(?:Where-Object|Select-Object|Select-String|Sort-Object|Group-Object|Measure-Object|Format-List|Format-Table|ConvertTo-Csv|ConvertTo-Json|Out-String)(?:\s|$)").unwrap()
    });
    let Some(captures) = WRAPPER.captures(cmd) else {
        return false;
    };
    let script = &captures[1];
    if script.eq_ignore_ascii_case(
        "[System.Environment]::OSVersion.Version.ToString() + ' | ' + $env:PROCESSOR_ARCHITECTURE",
    ) {
        return true;
    }
    script.split('|').enumerate().all(|(i, part)| {
        let part = part.trim();
        if i > 0 && FILTER.is_match(part) {
            return true;
        }
        // No nested commands, method calls, arbitrary providers, remote resources,
        // dynamic expressions or unmatched quotes spanning stages.
        let lower = part.replace('\'', "").to_ascii_lowercase();
        if matches!(
            lower.split_whitespace().next(),
            Some("get-content" | "select-string" | "get-filehash")
        ) && lower.contains(['*', '?'])
        {
            return false;
        }
        (i == 0 || STAGE.is_match(part))
            && !part.is_empty()
            && !part.contains(['$', '(', ')', '{', '}', '@', '=', '[', ']', '#'])
            && ![r"\\", "//", "::"].iter().any(|s| lower.contains(s))
            && part.matches('\'').count().is_multiple_of(2)
            && !lower.contains("env:")
            && !lower.contains("..")
            && !lower.contains("variable:")
            && !lower.contains("function:")
            && !lower.contains("cert:")
            && !lower.contains("-computername")
            && !lower.contains("-asjob")
            && !lower.contains("-outfile")
            && !lower.contains("-outvariable")
            && !lower.contains("-pipelinevariable")
            && !lower.contains("-passthru")
    })
}

fn query_arguments(segment: &str) -> bool {
    let unquoted = segment.replace(['\'', '"'], "");
    let mut words = unquoted.split_whitespace();
    let Some(tool) = words.next() else {
        return false;
    };
    let name = tool.to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    if matches!(
        name,
        "reg" | "systeminfo" | "tasklist" | "ipconfig" | "whoami" | "driverquery"
    ) {
        return words.all(|arg| {
            let arg = arg.to_ascii_lowercase();
            match name {
                "ipconfig" => matches!(arg.as_str(), "/all" | "/displaydns" | "/allcompartments"),
                "systeminfo" | "tasklist" | "driverquery" => {
                    !matches!(arg.as_str(), "/s" | "/u" | "/p")
                }
                _ => true,
            }
        });
    }
    if matches!(name, "powershell" | "pwsh")
        || segment.contains('\\')
        || segment.contains("..")
        || segment.contains(['*', '?', '['])
    {
        return false;
    }
    // Some familiar information utilities also take modifying subcommands
    // or output filenames. Do not assign those the read-only risk.
    match tool {
        "mount" => words.all(|arg| matches!(arg, "-l" | "-v")),
        "hostname" | "ifconfig" => words.all(|arg| arg.starts_with('-') && !arg.starts_with("-F")),
        "hostnamectl" | "timedatectl" => words.all(|arg| {
            matches!(
                arg,
                "status" | "show" | "--static" | "--pretty" | "--no-pager"
            )
        }),
        "ip" => words
            .skip(1)
            .all(|arg| matches!(arg, "show" | "list" | "get" | "up")),
        "find" => !words.any(|arg| {
            arg.starts_with("-exec")
                || arg.starts_with("-ok")
                || arg.starts_with("-fprint")
                || matches!(arg, "-delete" | "-fls")
        }),
        "sort" | "tree" => !words.any(|arg| {
            arg.starts_with("--output")
                || arg.starts_with("--compress-program")
                || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains('o'))
        }),
        "uniq" => words.all(|arg| arg.starts_with('-')),
        "date" => !words.any(|arg| {
            arg.starts_with("-s")
                || arg.starts_with("--set")
                || arg.chars().next().is_some_and(|c| c.is_ascii_digit())
        }),
        "journalctl" => !words.any(|arg| {
            arg.starts_with("--vacuum")
                || matches!(arg, "--rotate" | "--flush" | "--sync" | "--setup-keys")
        }),
        "dmesg" => !words.any(|arg| {
            matches!(
                arg,
                "-c" | "-C" | "--clear" | "--read-clear" | "-n" | "-D" | "-E"
            )
        }),
        "ss" => !words.any(|arg| {
            arg.starts_with("--kill")
                || arg.starts_with("--diag")
                || (arg.starts_with('-') && arg.contains(['K', 'D']))
        }),
        "winget" => !matches!(words.next(), Some("source")) || matches!(words.next(), Some("list")),
        "getent" => !words.any(|arg| matches!(arg, "shadow" | "gshadow")),
        "lastlog" => !words.any(|arg| matches!(arg, "-C" | "--clear" | "-S" | "--set")),
        "ps" => !words.any(|arg| matches!(arg, "e" | "eww" | "auxe" | "-eww")),
        _ => true,
    }
}
