use serde::Deserialize;
use std::collections::BTreeSet;
use std::error::Error;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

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

fn render(mut config: Config, mut output: impl Write) -> Result<(), Box<dyn Error>> {
    validate(&config)?;
    config.profiles.sort_by_key(|profile| profile.id);

    writeln!(output, "#!/bin/sh")?;
    writeln!(
        output,
        "# Apply while Microvisor is inactive, with browsers stopped."
    )?;
    writeln!(output, "set -eu")?;
    for mut profile in config.profiles {
        let id = profile.id;
        profile.data_directories.sort();
        writeln!(output, "\n# Profile {id}")?;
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
        let executable = shell_quote(&profile.executable);
        writeln!(
            output,
            "[ -f {executable} ] && [ ! -L {executable} ] || {{ printf '%s\\n' {executable} >&2; exit 1; }}"
        )?;
        writeln!(
            output,
            "setfattr -h -n {LABEL} -v exec:{id} -- {executable}"
        )?;
    }
    Ok(())
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut input = String::new();
    File::open(CONFIG_PATH)?
        .take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_string(&mut input)?;
    if input.len() > MAX_CONFIG_BYTES {
        return Err("configuration exceeds 256 KiB".into());
    }
    let config = serde_saphyr::from_str(&input)?;
    render(config, io::stdout().lock())
}

fn main() -> ExitCode {
    if std::env::args_os().len() != 1 {
        eprintln!("usage: microvisor-rules (reads {CONFIG_PATH})");
        return ExitCode::FAILURE;
    }
    match run() {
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
        assert!(script.contains(
            "find -P '/home/alice/Bob'\\''s $(data)' -xdev -exec setfattr -h -n security.microvisor -v data:1 -- {} +"
        ));
        assert!(script.contains("setfattr -h -n security.microvisor -v exec:2 -- '/bin/other'"));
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
        }
    }
}
