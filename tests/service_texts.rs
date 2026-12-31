//! The service speaks English and the window has its own table for Portuguese. The two are
//! separate programs, so these tests read the source and the table and compare them. They also
//! keep names of internal work steps out of the project.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const TABLE: &str = "gui/src/service_text_pt.tsv";

/// Source whose texts the window does not show: the command line, `join-session` of the command
/// line, the texts of the tests and the decoders of messages and packets. An error of a decoder
/// shows a defect of a message and stays in English.
const NOT_SHOWN: [&str; 7] = [
    "src/cli",
    "src/client/network_session.rs",
    "src/contract_tests.rs",
    "src/ethernet.rs",
    "src/main.rs",
    "src/nat",
    "src/protocol",
];

/// The part of the window that writes errors of the same kind.
const WINDOW: [&str; 2] = ["gui/src/backend/client.rs", "gui/src/backend/wire.rs"];

/// Texts of the simulated interface, which only tests use, and of hidden values.
const NEVER_SHOWN: [&str; 4] = [
    "<peer secret redacted>",
    "Mock TAP channel closed",
    "Mock TAP closed",
    "the simulated interface is disconnected",
];

/// Texts inside these calls go to the log, to the terminal or to a failed test.
const NOT_ANSWERS: [&str; 13] = [
    "trace!",
    "debug!",
    "info!",
    "warn!",
    "error!",
    "println!",
    "eprintln!",
    "panic!",
    "unreachable!",
    "assert!",
    "debug_assert!",
    "expect",
    "debug_struct",
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A string literal with the names of the calls around it. Variable parts are written as `{}`.
struct Literal {
    text: String,
    calls: Vec<String>,
}

/// The source without the items under `#[cfg(test)]`. `rustfmt` ends an item on the first line
/// that has the indentation of the attribute and closes something.
fn without_tests(source: &str) -> String {
    let mut output = String::new();
    let mut lines = source.lines();
    while let Some(line) = lines.next() {
        if line.trim_start() != "#[cfg(test)]" {
            output.push_str(line);
            output.push('\n');
            continue;
        }
        let item = indentation(line);
        lines
            .by_ref()
            .find(|line| indentation(line) == item && line.ends_with(['}', ';', ',']));
    }
    output
}

fn indentation(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

#[test]
fn only_the_items_of_the_tests_are_left_out() {
    let source =
        "a\n#[cfg(test)]\nmod x;\nb\n#[cfg(test)]\nfn y(\n    z: u8,\n) {\n    1;\n\n}\nc\n    \
                  #[cfg(test)]\n    fn noop() {}\n    d\n    #[cfg(test)]\n    field: u8,\n    e\n";
    assert_eq!(without_tests(source), "a\nb\nc\n    d\n    e\n");
}

fn literals(source: &str) -> Vec<Literal> {
    let chars: Vec<char> = without_tests(source).chars().collect();
    let mut found = Vec::new();
    let mut calls: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut at = 0;
    while at < chars.len() {
        match chars[at] {
            '/' if chars.get(at + 1) == Some(&'/') => {
                while at < chars.len() && chars[at] != '\n' {
                    at += 1;
                }
                continue;
            }
            // A character literal, not a lifetime.
            '\'' if chars.get(at + 1) == Some(&'\\') => {
                at += 3;
                while at < chars.len() && chars[at] != '\'' {
                    at += 1;
                }
            }
            '\'' if chars.get(at + 2) == Some(&'\'') => at += 2,
            '"' => {
                let mut text = String::new();
                at += 1;
                while at < chars.len() && chars[at] != '"' {
                    if chars[at] == '\\' && chars.get(at + 1) == Some(&'\n') {
                        at += 1;
                        while chars.get(at).is_some_and(|c| c.is_whitespace()) {
                            at += 1;
                        }
                        continue;
                    }
                    if chars[at] == '\\' {
                        at += 1;
                    }
                    text.extend(chars.get(at));
                    at += 1;
                }
                found.push(Literal {
                    text: without_names(&text),
                    calls: calls.clone(),
                });
            }
            '(' => calls.push(std::mem::take(&mut word)),
            ')' => {
                calls.pop();
                word.clear();
            }
            c if c.is_alphanumeric() || c == '_' || c == '!' => {
                word.push(c);
                at += 1;
                continue;
            }
            _ => {}
        }
        word.clear();
        at += 1;
    }
    assert!(calls.is_empty(), "the search lost its place: {calls:?}");
    found
}

/// `{rid}` and `{0:?}` become `{}`, as in the table.
fn without_names(text: &str) -> String {
    let mut output = String::new();
    let mut inside = false;
    for c in text.chars() {
        match c {
            '{' => {
                inside = true;
                output.push('{');
            }
            '}' => {
                inside = false;
                output.push('}');
            }
            _ if !inside => output.push(c),
            _ => {}
        }
    }
    output
}

fn sources(path: &Path, files: &mut Vec<PathBuf>) {
    if path.is_dir() {
        for entry in std::fs::read_dir(path).expect("source folder") {
            sources(&entry.expect("entry").path(), files);
        }
    } else if path.extension().is_some_and(|e| e == "rs")
        && !path.to_string_lossy().ends_with("_tests.rs")
        && !path.to_string_lossy().contains("/tests_")
    {
        files.push(path.to_path_buf());
    }
}

fn texts_of(path: &Path) -> Vec<Literal> {
    literals(&std::fs::read_to_string(path).expect("source"))
}

fn table() -> BTreeSet<String> {
    let text = std::fs::read_to_string(root().join(TABLE)).expect("table of the window");
    text.lines()
        .map(|line| line.split_once('\t').expect("two columns").0.to_string())
        .collect()
}

#[test]
fn every_text_of_the_table_exists_in_the_service() {
    let mut files = Vec::new();
    sources(&root().join("src"), &mut files);
    sources(&root().join("gui/src"), &mut files);
    let known: BTreeSet<String> = files
        .iter()
        .flat_map(|path| texts_of(path))
        .map(|literal| literal.text)
        .collect();
    let stale: Vec<_> = table().difference(&known).cloned().collect();
    assert!(
        stale.is_empty(),
        "{TABLE} has texts that no longer exist: {stale:#?}"
    );
}

#[test]
fn every_answer_and_error_has_a_portuguese_text() {
    let table = table();
    let mut files = Vec::new();
    sources(&root().join("src"), &mut files);
    files.retain(|path| {
        !NOT_SHOWN
            .iter()
            .any(|part| path.starts_with(root().join(part)))
    });
    files.extend(WINDOW.iter().map(|path| root().join(path)));

    let mut missing = BTreeSet::new();
    let mut checked = 0;
    for file in &files {
        for literal in texts_of(file) {
            let logged = literal
                .calls
                .iter()
                .any(|call| NOT_ANSWERS.contains(&call.as_str()));
            let words = literal
                .text
                .split(' ')
                .filter(|word| word.chars().filter(|c| c.is_ascii_lowercase()).count() >= 3)
                .count();
            // `read_timeout: {}` only names a step. The window keeps such a part.
            let step = literal
                .text
                .strip_suffix(": {}")
                .is_some_and(|name| !name.contains(' '));
            if logged
                || step
                || words == 0
                || !literal.text.contains(' ')
                || NEVER_SHOWN.contains(&literal.text.as_str())
            {
                continue;
            }
            checked += 1;
            if !table.contains(&literal.text) {
                let file = file.strip_prefix(root()).expect("inside the project");
                missing.insert(format!("{}: {}", file.display(), literal.text));
            }
        }
    }
    assert!(checked > 300, "the search found only {checked} texts");
    assert!(missing.is_empty(), "no text in {TABLE}: {missing:#?}");
}

/// The window finds the reason of a frequent failure through a part of the text. A part that the
/// service does not say any more would stay there without use, and nobody would notice.
#[test]
fn every_part_that_gives_a_reason_is_said_by_the_service() {
    let read = |path: &str| std::fs::read_to_string(root().join(path)).expect("a source file");
    let window = read("gui/src/service_text.rs");
    let start = window.find("const KNOWN").expect("the list of the parts");
    let end = start + window[start..].find("];").expect("the end of the list");
    let codes = read("src/protocol/control.rs");
    let table = table();
    let mut checked = 0;
    for part in literals(&window[start..end]) {
        let part = part.text;
        checked += 1;
        // The server names its codes, and the service writes such a name into a message.
        let code = part
            .split(|c: char| !c.is_ascii_alphanumeric())
            .find(|word| codes.contains(&format!("    {word} = ")));
        assert!(
            code.is_some()
                || codes.contains(&part)
                || table.iter().any(|text| text.contains(&part)),
            "the service does not say {part:?}"
        );
    }
    assert!(checked > 20, "the search found only {checked} parts");
}

/// Words that a Portuguese text or name would have, without accents. A letter with an accent is
/// refused in every text. The names of the socket protocol stand in `serde` attributes and are left
/// out.
const PORTUGUESE: [&str; 40] = [
    "canal",
    "chave",
    "conectado",
    "conexao",
    "credencial",
    "destino",
    "direto",
    "encerrado",
    "entrada",
    "enviado",
    "erro",
    "esperado",
    "falha",
    "falhou",
    "fechado",
    "invalido",
    "modo",
    "motivo",
    "nao",
    "nenhum",
    "nome",
    "oferta",
    "origem",
    "par",
    "pares",
    "porta",
    "prazo",
    "quadro",
    "recebido",
    "recuperacao",
    "recusado",
    "rede",
    "redes",
    "resposta",
    "rota",
    "saida",
    "sem",
    "senha",
    "sessao",
    "transporte",
];

/// These two files hold the names of the lines of the identity file, which exists on computers.
const IDENTITY_FILE: [&str; 2] = ["src/client/control_flow.rs", "src/client/identity.rs"];

fn portuguese_words(text: &str) -> Vec<&str> {
    text.split(|c: char| !c.is_alphabetic())
        .filter(|word| !word.is_ascii() || PORTUGUESE.contains(&word.to_lowercase().as_str()))
        .collect()
}

/// The names in the code, such as a field of a line of the log. The texts are taken out.
fn names(source: &str) -> String {
    let mut output = String::new();
    for line in without_tests(source).lines() {
        let code = line
            .replace(r"\\", "")
            .replace(r#"\""#, "")
            .replace(r#"'"'"#, "");
        // The comment starts at the first `//` that is not inside a text.
        let comment = code
            .match_indices("//")
            .find(|(at, _)| code[..*at].matches('"').count() % 2 == 0);
        let code = &code[..comment.map_or(code.len(), |(at, _)| at)];
        // In a text over several lines the names and the text would change places.
        assert!(
            code.matches('"').count() % 2 == 0,
            "the search lost its place: {line}"
        );
        for (at, part) in code.split('"').enumerate() {
            if at % 2 == 0 {
                output.push_str(part);
                output.push(' ');
            }
        }
        output.push('\n');
    }
    output
}

#[test]
fn the_service_writes_no_portuguese_words() {
    assert_eq!(
        portuguese_words("rid={rid} origem=rust transporte={}"),
        ["origem", "transporte"]
    );
    assert_eq!(portuguese_words("the conexão is lost"), ["conexão"]);
    assert_eq!(
        portuguese_words(&names("info!(origem = %x, \"the rede\"); // rota")),
        ["origem"]
    );
    assert_eq!(
        portuguese_words(&names(r#"f("http://x", '"', "\\", rota)"#)),
        ["rota"]
    );
    let mut files = Vec::new();
    sources(&root().join("src"), &mut files);
    // The other files of the window hold its translations.
    sources(&root().join("gui/src/backend"), &mut files);
    sources(&root().join("gui/src/single_instance.rs"), &mut files);
    let mut found = Vec::new();
    let mut checked = 0;
    for file in &files {
        let name = file.strip_prefix(root()).expect("inside the project");
        if IDENTITY_FILE.iter().any(|path| name == Path::new(path)) {
            continue;
        }
        let source = std::fs::read_to_string(file).expect("source");
        for word in portuguese_words(&names(&source)) {
            found.push(format!("{}: the name {word}", name.display()));
        }
        for literal in literals(&source) {
            checked += 1;
            if !literal.calls.iter().any(|call| call == "serde")
                && !portuguese_words(&literal.text).is_empty()
            {
                found.push(format!("{}: {}", name.display(), literal.text));
            }
        }
    }
    assert!(checked > 1000, "the search found only {checked} texts");
    assert!(found.is_empty(), "Portuguese in the service: {found:#?}");
}

/// The name of an internal work step: the word with a number, or a short prefix with the number
/// of a step as a part of a longer name.
fn step_name(line: &str) -> Option<&str> {
    let lower = line.to_ascii_lowercase();
    for word in ["phase", "fase"] {
        for (at, _) in lower.match_indices(word) {
            let rest = lower[at + word.len()..].trim_start_matches([' ', '-', '_']);
            if rest.starts_with(|c: char| c.is_ascii_digit()) {
                return Some(&line[at..]);
            }
        }
    }
    line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .filter(|name| !name.starts_with("0x"))
        .find(|name| {
            let joined = name.contains(['_', '-']) || name.starts_with(['F', 'P']);
            name.to_ascii_lowercase()
                .split(['_', '-'])
                .any(|part| is_step(part, joined))
        })
}

fn is_step(part: &str, in_longer_name: bool) -> bool {
    ["f", "p", "ph", "nat", "tap", "enet", "udp"]
        .iter()
        .filter_map(|prefix| part.strip_prefix(prefix))
        .any(|rest| {
            let digits = rest.chars().take_while(char::is_ascii_digit).count();
            let (number, end) = rest.split_at(digits);
            digits == 2
                && number.parse::<u8>().is_ok_and(|n| (18..=49).contains(&n))
                && part != "f32"
                && end.chars().all(|c| c.is_ascii_alphabetic())
                && (in_longer_name || !end.is_empty())
        })
}

#[test]
fn no_file_names_an_internal_work_step() {
    let number = 34;
    for sample in [
        format!("F{number}_TAP_PEER_OK rid=1"),
        format!("fn p{number}_power_off()"),
        format!("target/phase{number}/log"),
        format!("Phase {number} client"),
        format!("run_broker_f{number}()"),
        format!("ip link add nat{number}cli type veth"),
        format!("tap{number}a_ping.log"),
        format!("p{number}-stop.sock"),
        format!("the fix of F{number}"),
    ] {
        assert!(step_name(&sample).is_some(), "{sample}");
    }
    for sample in ["let x_f32: f32;", "Key.F10", "control phase", "0xf3_4000"] {
        assert!(step_name(sample).is_none(), "{sample}");
    }

    let mut files = Vec::new();
    for part in [
        ".github",
        "docs",
        "fuzz/fuzz_targets",
        "gui/src",
        "gui/tests",
        "gui/ui",
        "packaging",
        "scripts",
        "src",
        "tests",
        "AGENTS.md",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "README.md",
        "SECURITY.md",
        "SUPPORT.md",
        "Cargo.toml",
        "gui/Cargo.toml",
        "gui/README.md",
        "gui/build.rs",
        "gui/lang",
    ] {
        all_files(&root().join(part), &mut files);
    }
    assert!(
        files.len() > 200,
        "the search found only {} files",
        files.len()
    );
    let mut found = Vec::new();
    for file in &files {
        // A picture or another file that is not text has no lines to read.
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        let name = file.strip_prefix(root()).expect("inside the project");
        for (number, line) in text.lines().enumerate() {
            if step_name(line).is_some() || step_name(&name.to_string_lossy()).is_some() {
                found.push(format!("{}:{}", name.display(), number + 1));
            }
        }
    }
    assert!(found.is_empty(), "names of work steps: {found:#?}");
}

fn all_files(path: &Path, files: &mut Vec<PathBuf>) {
    if path.is_dir() {
        for entry in std::fs::read_dir(path).expect("project folder") {
            let entry = entry.expect("entry").path();
            // What Python leaves next to a script.
            if !entry.ends_with("__pycache__") {
                all_files(&entry, files);
            }
        }
    } else {
        files.push(path.to_path_buf());
    }
}
