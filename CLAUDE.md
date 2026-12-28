# justvnc

## Comments

A comment is one of: a license header; behaviour forced by an outside dependency, platform, vendor or protocol we cannot reshape (Rust's `SAFETY:` on `unsafe` is one); a tool directive; a doc comment on a public API; an issue or RFC link for a constraint the code cannot express; in a test, what the protocol bytes written out there mean. Nothing else: a surprise in our own code is fixed, not explained.

A measured value, an outside constraint and the reason behind a design judgement go to the territory note under `docs/map/`. Where none seems to hold it, search the folder and the code symbol first; only then start a new note, named for what the system does there, not for the file. A workaround's reason goes nowhere: the workaround is fixed. History goes to the commit message. Comments written before this rule may still carry what the map keeps: never delete one whose content the map does not yet hold — move it there first.

The refactoring standard is `docs/agents/refactoring.md`; `check-it`'s refactoring reviewer reads it.

## Development

Before committing, run the gates in `docs/development.md`. Read it too before running interop tests, fuzzing or an example. Before recording a fixture or probing a server, read `docs/recording-fixtures.md`.

## Agent skills

### Issue tracker

Before reading or changing a GitHub issue, read `docs/agents/issue-tracker.md`.

### Triage labels

Before applying a triage label, read `docs/agents/triage-labels.md`.

### Domain docs

Before exploring the code or naming a concept, read `docs/agents/domain.md`: it says how to use `GLOSSARY.md` and `docs/adr/`.
