//! Ways to hide a `uses:` in a workflow from `git bolt verify pins`, that audits have found or tried. GitHub, or some
//! YAML parser, would run `evil/a` in each of them. `src/pins/workflow.rs` tests what is read, and how.

mod support;
use git_bolt::pins::scan_workflow;

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// The repositories that a workflow names, or an error.
fn scan(text: &str) -> Result<Vec<String>, String> {
    Ok(scan_workflow("ci.yml", text)?.actions.into_iter().map(|action| action.repo).collect())
}

#[test]
fn a_hidden_action_is_found_or_the_file_is_refused() {
    for text in [
        // Keys: quoted, marked, named, asked for, spelled with escapes, on several lines.
        "steps:\n  - \"uses\": evil/a@main\n",
        "steps:\n  - 'uses': evil/a@main\n",
        "steps:\n  - ? uses\n    : evil/a@main\n",
        "steps:\n  - ?\n      uses\n    : evil/a@v1\n",
        "steps:\n  - &a uses: evil/a@main\n",
        "steps:\n  - !str uses: evil/a@main\n",
        "steps:\n  - &a !!str uses: evil/a@v1\n",
        "steps:\n  - \"us\\\n    es\": evil/a@v1\n",
        "x-k: &k uses\nsteps:\n  - *k : evil/a@v1\n",
        // Inside brackets.
        "steps: [ { uses: evil/a@main } ]\n",
        "steps:\n  - {\n      name: ok,\n      uses: evil/a@main\n    }\n",
        "steps:\n  - {\n      uses\n      : evil/a@v1\n    }\n",
        "steps: &s [{ uses: evil/a@v1 }]\n",
        "steps: !!seq [{ uses: evil/a@v1 }]\n",
        "steps:\n  - &s { uses: evil/a@v1 }\n",
        "steps:\n  - { &a uses: evil/a@v1 }\n",
        "steps:\n  - { !!str uses: evil/a@v1 }\n",
        "--- { steps: [{ uses: evil/a@v1 }] }\n",
        "jobs:\n  run: { runs-on: ubuntu-latest, steps: [ { uses: evil/a@main } ] }\n",
        "jobs:\n  run: { uses: evil/a/.github/workflows/x.yml@main }\n",
        "jobs:\n  build:\n    strategy:\n      matrix:\n        \"k:v\": &s [ { uses: evil/a@main } ]\n    steps: *s\n",
        // Quotation marks that are none, or that end on another line.
        "steps:\n  - run: \"hello \\\" # not a comment\" \n  - { uses: evil/a@main }\n",
        "jobs:\n  build:\n    steps: [ { name: foo 'bar, uses: evil/a@v1 } ]\n",
        "jobs:\n  build:\n    steps:\n      - { name: a 'b, uses: evil/a@main, with: { k: d' } }\n",
        "steps: [\n  {\n    name: a 'b, env: { X: {\n      Y: 1\n    }},\n    a: 1, uses: evil/a@v1\n  }\n]\n",
        "steps: [ { name: \"a\n  #\", uses: evil/a@main } ]\n",
        "{\n  name: \"ci\n a: |\n  \",\n  jobs: {\n    build: {\n      steps: [\n        { uses: evil/a@v1 }\n      ]\n    }\n  }\n}\n",
        "steps: [\n  {\n    name: \"step\n    \", uses: evil/a@v1\n  }\n]\n",
        "steps: [\n  {\n    name: \"step\n    } ]\",\n    a: 1, uses: evil/a@v1\n  }\n]\n",
        "jobs:\n  build:\n    name: \"a\n y: | #\"\n    steps:\n      - uses: evil/a@main\n",
        "steps: [ { name: foo\n  \"bar, uses: evil/a@main, with: { k: a\"b } } ]\n",
        "steps: [ { name: foo\n  \"bar, uses: evil/a@main, b: c\" } ]\n",
        "env:\n  NOTE:\n    \"see\nx: |\n    below\"\nsteps:\n  - uses: evil/a@main\n",
        // Characters that end a line for some parsers.
        "# comment\r      - uses: evil/a@main\n",
        "steps:\n  - name: ok\u{2028}    uses: evil/a@main\n",
        "steps:\n  - name: ok\u{85}    uses: evil/a@main\n",
        "steps:\n  - name: ok\0\n    uses: evil/a@main\n",
        // Text that ends earlier than it looks.
        "jobs:\n  build:\n    steps:\n      - name: |\n          title\n          uses: in/title@v1\n        uses: evil/a@main\n",
        "\u{feff}name: |\n  CI\njobs:\n  a:\n    uses: evil/a@main\n",
        // What cannot be pinned, because it is not known before the workflow runs.
        "steps:\n  - uses: evil/a@v1${{ inputs.x }}\n",
        "steps:\n  - uses: ${{ inputs.action }}\n",
    ] {
        let found = scan(text);
        assert!(found.is_err() || found == Ok(vec!["https://github.com/evil/a".to_owned()]), "{found:?} in\n{text}");
    }
}

/// And ordinary workflows are read.
#[test]
fn what_people_write_is_read() {
    for text in [
        "env: { MESSAGE: \"this step uses rust\" }\nsteps:\n  - uses: good/a@SHA\n",
        "env: { MESSAGE: It's ready }\nsteps:\n  - uses: good/a@SHA\n",
        "env: { URL: https://example.com, TAG: ubuntu:22.04 }\noutputs: {\"a\":\"b\"}\nsteps:\n  - name: Build [linux\n    uses: good/a@SHA\n",
        "matrix:\n  cmd:\n    - \"echo \\\"hi\\\" # note\"\nsteps:\n  - uses: good/a@SHA\n",
        "jobs:\n  a:\n    uses: good/a/.github/workflows/ci.yml@SHA # v1\n    with: { uses-cache: true }\n",
        "description:\n  ... and so on\nsteps:\n  - run: echo status:[ok]\n  - uses: good/a@SHA\n",
        // Indented multi-line quoted scalar values (e.g. `actions/download-artifact`'s `action.yml`).
        "inputs:\n  merge-multiple:\n    description: 'Line one.\n      Line two with ''escaped'' quotes.\n      Line three.'\n    required: false\nruns:\n  using: composite\n  steps:\n    - uses: good/a@SHA\n",
        "inputs:\n  note:\n    description: \"Line one.\n      Line two with \\\"escaped\\\" quotes.\"\nruns:\n  using: composite\n  steps:\n    - uses: good/a@SHA\n",
    ] {
        assert_eq!(scan(&text.replace("SHA", SHA)), Ok(vec!["https://github.com/good/a".to_owned()]), "{text}");
    }
    // Unclosed, unindented, trailing-text, or `uses:` multi-line quotes are still refused.
    for bad in [
        "inputs:\n  a:\n    description: 'never closed\n      still open\n",
        "inputs:\n  a:\n    description: 'closed' trailing\n",
        "inputs:\n  a:\n    description: 'line one\n    same-indent'\n",
        "steps:\n  - uses: 'good/a\n      @SHA'\n",
    ] {
        assert!(scan(&bad.replace("SHA", SHA)).is_err(), "must refuse:\n{bad}");
    }
}
