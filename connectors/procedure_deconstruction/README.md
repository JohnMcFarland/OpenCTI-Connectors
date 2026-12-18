# Procedure Deconstruction connector

Breaks the command lines of the Process observables in a Report into their parts. For each
Process in the Report, it splits the command line into tokens, decides the role of each
token (executable, subcommand, flag or argument), creates an observable for each token, links
it to the Process, and writes a Note on the Report that lays out the breakdown.

- Source: the Report itself (no external service).
- Connector type: `INTERNAL_ENRICHMENT`, scope `Report`. Runs when an analyst triggers it on
  a Report (manual by default).
- Output: Software, Text, File, Directory, IPv4-Addr and Domain-Name observables,
  `related-to` relationships to the Process, and one Note per run.

## Expected utility

- **Coverage:** any Report that holds Process observables with a `command_line`, for example
  Reports built from incident write-ups or red-team procedures.
- **Analyst use:**
  - see at a glance which executable, subcommands, flags and arguments a procedure uses;
  - pivot from a tool or flag to every procedure that uses it, because the same token becomes
    the same observable across Reports;
  - pull the file paths, directories, IPs and domains out of a command line as separate
    observables.
- **What it is not:** no detection logic, no ATT&CK mapping and no judgment on whether a
  command is malicious. It is a mechanical breakdown of the text.

## Design philosophy

- **The command line is the unit.** A procedure is described by its command line, so the
  connector works from that field and nothing else.
- **Position and shape decide the role.** The first token is the executable. A token
  starting with `-` is a flag (an "include set" flag when it carries `:` or `=`, otherwise an
  "interaction mode" flag). A token shaped like a path, an IP or a domain is an argument
  ("Variable"). Everything else is a subcommand. These simple rules need no tool-specific
  knowledge.
- **Each part becomes an observable.** Tokens are stored as observables so they can be
  searched and pivoted on. Arguments get the most specific type their shape allows (File,
  Directory, IPv4-Addr, Domain-Name); other tokens are Text, and the executable is Software.
- **Everything stays in the Report.** Every created observable and relationship is added to
  the triggering Report.
- **The Note is the record of the run.** It lists each Process, its PID and command line,
  and each component with its role, type, value and created id, so the run can be checked
  without opening every object.
- **One bad component never stops the run.** Each token is created in isolation; a failure
  is marked in the Note.

## What it does

When triggered on a Report, the connector:

1. Lists up to `MAX_FIRST` (500) objects of the Report and keeps the Process observables.
2. If there are none, writes a Note saying "No Process objects found in this report" and
   stops.
3. For each Process:
   - skips it (noted in the Note) when it has no `command_line`;
   - splits the command line into tokens (shell-style, Windows quoting kept, surrounding
     quotes stripped; on a parse error, plain whitespace splitting);
   - assigns each token a role and an observable type (see below);
   - creates the observable, adds it to the Report, creates a `related-to` relationship from
     the observable to the Process and adds that to the Report too.
4. Writes one Note on the Report, titled `Procedure_Deconstruction: <report name>`, with the
   whole breakdown and the total number of components created.

Token rules:

| Token | Role | Observable |
|---|---|---|
| The first token | Command/Executable | Software (name) |
| Starts with `-`, contains `:` or `=` | Flag/IncludeSet | Text |
| Starts with `-` | Flag/InteractionMode | Text |
| Windows file path with an extension | Variable | File (name = the full path) |
| Windows directory or UNC path | Variable | Directory |
| Unix path | Variable | File, or Directory when it ends in `/` |
| IPv4 address | Variable | IPv4-Addr |
| Domain-like (labels and a 2+ letter suffix) | Variable | Domain-Name |
| Anything else | Subcommand | Text |

## What it creates in OpenCTI

| Object | Details |
|---|---|
| Observables | One per token, typed as above, value = the token. Created through the API, so an existing observable with the same value is reused. |
| Relationships | Observable `related-to` Process, one per token |
| Note | Abstract `Procedure_Deconstruction: <report name>`, note type `Procedure_Deconstruction`, attached to the Report. Markdown content: version, time, Report name, number of Processes, then per Process a table of components (index, role, type, value, created id or FAILED) |
| Report contents | Every created observable and relationship is added to the Report |

No author, marking or confidence is set on the created objects.

## Errors and retries

| Situation | What happens |
|---|---|
| Message without an entity id or type | Logged; the job is skipped. |
| Triggered on something other than a Report | Logged; the job is skipped. |
| The Report's objects cannot be listed | The job fails with the error. |
| A token's observable cannot be created | Logged; the Note marks that component FAILED; the run continues. |
| A relationship cannot be created | Logged; the observable is kept without it. |
| An object cannot be added to the Report | Logged as a warning (it may already be there). |
| The Note cannot be created | The job fails with the error; the observables already created stay. |

There are no retries.

## Settings

All settings come from the environment.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_TYPE` | `INTERNAL_ENRICHMENT` | |
| `CONNECTOR_NAME` | `Procedure_Deconstruction` | |
| `CONNECTOR_SCOPE` | `Report` | The entity type it is triggered on |
| `CONNECTOR_CONFIDENCE_LEVEL` | `0` | Passed to the connector helper |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `MAX_FIRST` | `500` | How many Report objects are read |

The connector does not read `CONNECTOR_AUTO`, so it registers with the helper's default
(manual trigger only).

## Deploying

1. Build the image from the folder (`docker build`). There is no `docker-compose.yml` or
   `config.yml`; add a service to your compose project with the variables above, keeping the
   token in an uncommitted override or `.env`.
2. Start it, then open a Report that holds Process observables with command lines and run
   Procedure_Deconstruction from its enrichment menu.
3. The connector's account needs the rights to create observables, relationships and Notes,
   and to edit the Report.

## Expected volume

- **Per trigger:** for each Process, one observable, one relationship and two Report adds per
  token.
- **Plus:** one Note per run.
- **Nothing runs** unless an analyst triggers it.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Procedure_Deconstruction.
   - *Expect:* active, type internal enrichment, scope Report.
2. **Trigger.** Run it on a test Report with one Process whose command line is, for example,
   `cmd.exe /c whoami`.
   - *Expect:* a completed work and the log line "Found 1 Process object(s) in report".

### The data is right

3. **Note.** Open the Report's notes.
   - *Expect:* a `Procedure_Deconstruction: <report name>` Note with one table per Process,
     every component marked with a created id.
4. **Components.** Open the Report's observables.
   - *Expect:* a Software observable for the executable and one observable per other token,
     each linked `related-to` the Process.
5. **Typing.** Use a command line with a full path, an IP and a domain.
   - *Expect:* File (or Directory), IPv4-Addr and Domain-Name observables for them.
6. **No Processes.** Run it on a Report with no Process.
   - *Expect:* a Note saying there was nothing to deconstruct.

### Nothing is duplicated

7. **Re-run.** Run it again on the same Report.
   - *Expect:* the same observables are reused (same values), but a second Note is added.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Work skipped, "unsupported entity_type" | Triggered on something other than a Report |
| Note shows many FAILED components | The account cannot create that observable type, or the platform rejects the value |
| Some Processes never appear in the Note | The Report has more than `MAX_FIRST` objects |
| Bare file names such as `payload.dll` become Domain-Name observables | The domain rule matches any `name.ext` token (see Known limitations) |

## Known limitations

- **The domain rule is too broad.** Any token after the first that looks like `name.ext`
  with a letters-only extension, such as `payload.dll` or `notes.txt`, is typed Domain-Name.
  (`script.ps1` escapes only because its extension has a digit.)
- Windows switches that start with `/` (`/c`, `/s`) match the Unix path rule and become File
  observables, not flags.
- The executable is stored as Software with the full token as its name, so `cmd.exe` and
  `C:\Windows\System32\cmd.exe` become two different Software objects.
- File observables store the full path as the file name.
- Flags and subcommands become shared Text observables. Common values such as `-h` or `/c`
  end up linked to many unrelated Processes.
- Only Processes among the first `MAX_FIRST` objects of the Report are seen.
- Each run adds a new Note; earlier Notes are kept.
- No author, marking or confidence is set on created objects, so they carry no TLP.
- The Note uses emoji as role markers in its tables.
- There are no tests.

## Tests

There are no tests in this folder. To check a deployment, use a test Report with one or two
known command lines and follow the Analyst checks.
