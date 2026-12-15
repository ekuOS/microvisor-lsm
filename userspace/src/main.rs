use serde::Deserialize;
use std::collections::BTreeSet;
use std::error::Error;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

const CONFIG_PATH: &str = "/etc/microvisor.yml";
const MAX_CONFIG_BYTES: usize = 256 * 1024;
const LABEL: &str = "security.microvisor";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema_version: u32,
    profiles: Vec<Profile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    id: i32,
    executable: String,
    data_directories: Vec<String>,
}

fn validate_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/')
        || path.chars().any(char::is_control)
        || path[1..]
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(format!(
            "expected a normalized absolute path other than /: {path:?}"
        ));
    }
    Ok(())
}

fn validate(config: &Config) -> Result<(), String> {
    if config.schema_version != 1 {
        return Err(format!(
            "unsupported schema_version: {}",
            config.schema_version
        ));
    }

    let mut ids = BTreeSet::new();
    let mut targets: BTreeSet<&Path> = BTreeSet::new();
    for profile in &config.profiles {
        if profile.id <= 0 || !ids.insert(profile.id) {
            return Err(format!(
                "profile ID must be positive and unique: {}",
                profile.id
            ));
        }
        if profile.data_directories.is_empty() {
            return Err(format!("profile {} has no data directories", profile.id));
        }
        for path in std::iter::once(&profile.executable).chain(&profile.data_directories) {
            validate_path(path)?;
            let target = Path::new(path);
            if !targets.insert(target) {
                return Err(format!("duplicate label target: {path:?}"));
            }
        }
    }
    for target in &targets {
        if let Some(ancestor) = target.ancestors().skip(1).find(|p| targets.contains(*p)) {
            return Err(format!(
                "overlapping label targets: {ancestor:?} and {target:?}"
            ));
        }
    }
    Ok(())
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn write_executable_rule(profile: &Profile, output: &mut impl Write) -> io::Result<()> {
    let id = profile.id;
    let executable = shell_quote(&profile.executable);
    let label = format!("exec:{id}");
    writeln!(output, "\n# Profile {id} executable")?;
    writeln!(
        output,
        "[ -f {executable} ] && [ ! -L {executable} ] || {{ printf '%s\\n' {executable} >&2; exit 1; }}"
    )?;
    writeln!(
        output,
        "if [ \"$(getfattr -h --only-values -n {LABEL} -- {executable} 2>/dev/null || :)\" != '{label}' ]; then"
    )?;
    writeln!(
        output,
        "    setfattr -h -n {LABEL} -v {label} -- {executable}"
    )?;
    writeln!(output, "fi")
}

fn render(mut config: Config, mut output: impl Write) -> Result<(), Box<dyn Error>> {
    validate(&config)?;
    config.profiles.sort_by_key(|profile| profile.id);

    writeln!(output, "#!/bin/sh")?;
    writeln!(
        output,
        "# Apply as root with browsers stopped."
    )?;
    writeln!(output, "set -eu")?;
    // Label entry points first: a package-update hook must restore them even
    // when a configured data directory is unavailable or is changing.
    for profile in &config.profiles {
        write_executable_rule(profile, &mut output)?;
    }
    for mut profile in config.profiles {
        let id = profile.id;
        profile.data_directories.sort();
        writeln!(output, "\n# Profile {id} data")?;
        for directory in profile.data_directories {
            let directory = shell_quote(&directory);
            writeln!(
                output,
                "[ -d {directory} ] && [ ! -L {directory} ] || {{ printf '%s\\n' {directory} >&2; exit 1; }}"
            )?;
            writeln!(
                output,
                "find -P {directory} -xdev -exec setfattr -h -n {LABEL} -v data:{id} -- {{}} +"
            )?;
        }
    }
    Ok(())
}

fn render_exec(mut config: Config, mut output: impl Write) -> Result<(), Box<dyn Error>> {
    validate(&config)?;
    config.profiles.sort_by_key(|profile| profile.id);

    writeln!(output, "#!/bin/sh")?;
    writeln!(output, "# Restore executable labels as root.")?;
    writeln!(output, "set -eu")?;
    for profile in &config.profiles {
        write_executable_rule(profile, &mut output)?;
    }
    Ok(())
}

fn apply(script: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut child = Command::new("/bin/sh")
        .arg("-s")
        .stdin(Stdio::piped())
        .spawn()?;
    let write = child.stdin.take().unwrap().write_all(script);
    let status = child.wait()?;
    if !status.success() {
        return Err(format!("label script failed: {status}").into());
    }
    write?;
    Ok(())
}

enum Mode {
    Print,
    Apply,
    RestoreExec,
}

fn run(mode: Mode) -> Result<(), Box<dyn Error>> {
    let mut input = String::new();
    File::open(CONFIG_PATH)?
        .take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_string(&mut input)?;
    if input.len() > MAX_CONFIG_BYTES {
        return Err("configuration exceeds 256 KiB".into());
    }
    let config = serde_saphyr::from_str(&input)?;
    match mode {
        Mode::Print => render(config, io::stdout().lock()),
        Mode::Apply => {
            let mut script = Vec::new();
            render(config, &mut script)?;
            apply(&script)
        }
        Mode::RestoreExec => {
            let mut script = Vec::new();
            render_exec(config, &mut script)?;
            apply(&script)
        }
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let mode = match (args.next(), args.next()) {
        (None, None) => Mode::Print,
        (Some(command), None) if command == "apply" => Mode::Apply,
        (Some(command), None) if command == "restore-exec" => Mode::RestoreExec,
        _ => {
            eprintln!("usage: microvisor-rules [apply|restore-exec] (reads {CONFIG_PATH})");
            return ExitCode::FAILURE;
        }
    };
    match run(mode) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("microvisor-rules: {CONFIG_PATH}: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_sorted_and_quoted_rules() {
        let config = serde_saphyr::from_str(
            "schema_version: 1\nprofiles:\n\
             - {id: 2, executable: /bin/other, data_directories: [/var/other]}\n\
             - {id: 1, executable: /bin/browser, data_directories: [\"/home/alice/Bob's $(data)\"]}\n",
        )
        .unwrap();
        let mut output = Vec::new();
        render(config, &mut output).unwrap();
        let script = String::from_utf8(output).unwrap();
        assert!(script.find("# Profile 1").unwrap() < script.find("# Profile 2").unwrap());
        let find = script
            .find(
                "find -P '/home/alice/Bob'\\''s $(data)' -xdev -exec setfattr -h -n security.microvisor -v data:1 -- {} +",
            )
            .unwrap();
        let exec_other = script
            .find("setfattr -h -n security.microvisor -v exec:2 -- '/bin/other'")
            .unwrap();
        assert!(exec_other < find);
        assert!(script.contains(
            "find -P '/home/alice/Bob'\\''s $(data)' -xdev -exec setfattr -h -n security.microvisor -v data:1 -- {} +"
        ));
        assert!(script.contains("setfattr -h -n security.microvisor -v exec:2 -- '/bin/other'"));
    }

    #[test]
    fn restore_exec_only_relabels_executables_when_needed() {
        let config = serde_saphyr::from_str(
            "schema_version: 1\nprofiles:\n\
             - {id: 1, executable: \"/bin/browser's\", data_directories: [/var/data]}\n",
        )
        .unwrap();
        let mut output = Vec::new();
        render_exec(config, &mut output).unwrap();
        let script = String::from_utf8(output).unwrap();
        assert!(script.contains(
            "if [ \"$(getfattr -h --only-values -n security.microvisor -- '/bin/browser'\\''s' 2>/dev/null || :)\" != 'exec:1' ]; then"
        ));
        assert!(script.contains(
            "    setfattr -h -n security.microvisor -v exec:1 -- '/bin/browser'\\''s'"
        ));
        assert!(!script.contains("data:"));
        assert!(!script.contains("find -P"));
        assert!(!script.contains("/var/data"));
    }

    #[test]
    fn invalid_policy_produces_no_rules() {
        for config in [
            "schema_version: 2\nprofiles: []",
            "schema_version: 1\nprofiles: [{id: 0, executable: /bin/browser, data_directories: [/var/data]}]",
            "schema_version: 1\nprofiles: [{id: 1, executable: /bin/browser, data_directories: [/]}]",
            "schema_version: 1\nprofiles: [{id: 1, executable: /bin/browser, data_directories: [/bin]}]",
            "schema_version: 1\nprofiles: [{id: 1, executable: /bin/browser, data_directories: [/var/../data]}]",
            "schema_version: 1\nprofiles: [{id: 1, executable: /bin/one, data_directories: [/var/one]}, {id: 1, executable: /bin/two, data_directories: [/var/two]}]",
        ] {
            let mut output = Vec::new();
            assert!(render(serde_saphyr::from_str(config).unwrap(), &mut output).is_err());
            assert!(output.is_empty());
            let mut exec_output = Vec::new();
            assert!(render_exec(serde_saphyr::from_str(config).unwrap(), &mut exec_output).is_err());
            assert!(exec_output.is_empty());
        }
    }

    #[test]
    fn apply_runs_the_label_script_and_reports_failure() {
        assert!(apply(b"exit 0\n").is_ok());
        let error = apply(b"exit 7\n").unwrap_err();
        assert_eq!(error.to_string(), "label script failed: exit status: 7");
    }
}
