# Procedure Deconstruction connector

Breaks the command lines of the Process observables in a Report into their parts. For each
Process in the Report, it splits the command line into tokens, decides the role of each
token (executable, subcommand, flag or argument), creates an observable for each token, links
it to the Process, and writes a Note on the Report that lays out the breakdown.

- Source: the Report itself (no external service).
- Connector type: `INTERNAL_ENRICHMENT`, scope `Report`. Runs when an analyst triggers it on
  a Report (manual by default).
- Output: Software, Text, File, Directory, IPv4-Addr and Domain-Name observables,
  `related-to` relationships to the Process, and one Note per Report, updated on each run.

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
  starting with `-`, or a Windows switch such as `/c` or `/user:admin`, is a flag (an
  "include set" flag when it carries `:` or `=`, otherwise an "interaction mode" flag). A
  token shaped like a path, an IP, a domain or a file name is an argument ("Variable").
  Everything else is a subcommand. These simple rules need no tool-specific knowledge.
- **Each part becomes an observable.** Tokens are stored as observables so they can be
  searched and pivoted on. Arguments get the most specific type their shape allows (File,
  Directory, IPv4-Addr, Domain-Name); other tokens are Text, and the executable is Software.
- **The connector signs and marks what it writes.** Every observable, relationship and Note
  it creates is authored by an Organization named after the connector (`CONNECTOR_NAME`).
- **Derived objects keep the Report's handling level.** By default they carry the source
  Report's own markings, so nothing derived from a Report is marked lower than that Report.
  An unmarked Report gives unmarked objects. `CONNECTOR_TLP`, when set, applies that marking
  instead.
- **Everything stays in the Report.** Every created observable and relationship is added to
  the triggering Report.
- **The Note is the record of the latest run.** It lists each Process, its PID and command
  line, and each component with its role, type, value and created id, so the run can be
  checked without opening every object. A re-run rewrites this Note instead of adding one.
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
4. Writes the Note on the Report, titled `Procedure_Deconstruction: <report name>`, with the
   whole breakdown and the total number of components created. If the Report already has a
   Note of type `Procedure_Deconstruction`, the newest one is updated in place (title,
   content, author, marking); otherwise a new Note is created.

Token rules:

| Token | Role | Observable |
|---|---|---|
| The first token | Command/Executable | Software (name) |
| Starts with `-`, contains `:` or `=` | Flag/IncludeSet | Text |
| Starts with `-` | Flag/InteractionMode | Text |
| Windows switch: `/` and one word, optionally `:` or `=` and a value (`/c`, `/create`, `/user:x`). Taken as a switch when the executable looks like a Windows one (drive letter, backslash, or `.exe`, `.bat`, `.cmd`, `.ps1` and similar), or when the word is one or two characters, or carries `:`/`=` | Flag/IncludeSet or Flag/InteractionMode, as for `-` | Text |
| Windows file path with an extension | Variable | File (name = the full path) |
| Windows directory or UNC path | Variable | Directory |
| Unix path | Variable | File, or Directory when it ends in `/` |
| IPv4 address | Variable | IPv4-Addr |
| Bare file name: no path separator, ending in a known file extension (`payload.dll`, `notes.txt`, `run.ps1`) | Variable | File (name = the token) |
| Domain-like (labels and a 2+ letter suffix) | Variable | Domain-Name |
| Anything else | Subcommand | Text |

## What it creates in OpenCTI

| Object | Details |
|---|---|
| Observables | One per token, typed as above, value = the token. Author and marking as below. Created through the API, so an existing observable with the same value is reused (and keeps its own author and marking). |
| Relationships | Observable `related-to` Process, one per token. Author and marking as below. |
| Note | Abstract `Procedure_Deconstruction: <report name>`, note type `Procedure_Deconstruction`, attached to the Report, one per Report (updated on re-run). Markdown content: version, time, Report name, number of Processes, then per Process a table of components (index, role, type, value, created id or FAILED) |
| Identity | Organization named `CONNECTOR_NAME` (default `Procedure_Deconstruction`), author of everything above |
| Report contents | Every created observable and relationship is added to the Report |

Every created object carries the source Report's markings, or the `CONNECTOR_TLP` marking when
that override is set. No confidence is set.

## Errors and retries

| Situation | What happens |
|---|---|
| Message without an entity id or type | Logged; the job is skipped. |
| Triggered on something other than a Report | Logged; the job is skipped. |
| The Report's objects cannot be listed | The job fails with the error. |
| A token's observable cannot be created | Logged; the Note marks that component FAILED; the run continues. |
| A relationship cannot be created | Logged; the observable is kept without it. |
| An object cannot be added to the Report | Logged as a warning (it may already be there). |
| The Report's Notes cannot be listed | Logged as a warning; a new Note is created. |
| The Note cannot be created or updated | The job fails with the error; the observables already created stay. |
| `CONNECTOR_TLP` is set to a marking that is not found at startup | The connector refuses to start. |

There are no retries.

## Settings

All settings come from the environment.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_TYPE` | `INTERNAL_ENRICHMENT` | |
| `CONNECTOR_NAME` | `Procedure_Deconstruction` | Also the name of the author identity |
| `CONNECTOR_SCOPE` | `Report` | The entity type it is triggered on |
| `CONNECTOR_AUTO` | `false` | `true` runs it automatically on new Reports |
| `CONNECTOR_TLP` | empty | Optional override. Empty: created observables, relationships and the Note copy the source Report's markings (none if the Report is unmarked). Set (for example `TLP:GREEN`): that marking is applied instead |
| `CONNECTOR_CONFIDENCE_LEVEL` | `0` | Passed to the connector helper |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `MAX_FIRST` | `500` | How many Report objects are read |

The connector helper reads every `CONNECTOR_*` variable straight from the environment, so
`CONNECTOR_AUTO` takes effect when set; unset, it is manual trigger only.

## Deploying

1. Build and start with the folder's `docker-compose.yml` template. It holds no credentials;
   put the token, the connector id and the platform URL in an uncommitted
   `docker-compose.override.yml`. There is no `config.yml`.
2. Start it, then open a Report that holds Process observables with command lines and run
   Procedure_Deconstruction from its enrichment menu.
3. The connector's account needs the rights to create observables, relationships, Notes and
   identities, to edit Notes, and to edit the Report.

## Expected volume

- **Per trigger:** for each Process, one observable, one relationship and two Report adds per
  token.
- **Plus:** one Note per Report, created on the first run and updated on later runs.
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
   - *Expect:* File (or Directory), IPv4-Addr and Domain-Name observables for them. A bare
     file name such as `payload.dll` is a File, and `cmd.exe /c` makes `/c` a flag.
6. **No Processes.** Run it on a Report with no Process.
   - *Expect:* a Note saying there was nothing to deconstruct.

### Nothing is duplicated

7. **Re-run.** Run it again on the same Report.
   - *Expect:* the same observables are reused (same values), and the existing Note is
     updated (new "Generated" time); no second Note is added.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Work skipped, "unsupported entity_type" | Triggered on something other than a Report |
| Note shows many FAILED components | The account cannot create that observable type, or the platform rejects the value |
| Some Processes never appear in the Note | The Report has more than `MAX_FIRST` objects |
| A file name became a Domain-Name observable | Its extension is not in the file-extension list (see Known limitations) |
| The connector does not start, "Marking ... not found" | `CONNECTOR_TLP` names a marking that does not exist |
| Created observables carry no marking | The Report itself is unmarked and `CONNECTOR_TLP` is empty |

## Known limitations

- File names are told from domains by a fixed list of file extensions. A file whose
  extension is not listed is typed Domain-Name, and extensions that are also common
  top-level domains (`com`, `pl`, `md`, `rs`) are left out on purpose. `.zip` and `.sh`
  are listed, so a real domain under those TLDs is typed File.
- A one-segment Unix path of three or more characters (`/tmp`) after a Windows executable
  is taken as a switch; a one- or two-character one (`/c`) is always a switch.
- The executable is stored as Software with the full token as its name, so `cmd.exe` and
  `C:\Windows\System32\cmd.exe` become two different Software objects.
- File observables store the full path as the file name.
- Flags and subcommands become shared Text observables. Common values such as `-h` or `/c`
  end up linked to many unrelated Processes.
- Only Processes among the first `MAX_FIRST` objects of the Report are seen.
- Only the newest `Procedure_Deconstruction` Note on a Report is updated; Notes left by
  older versions of the connector are kept as they are.
- An observable that already existed keeps its own author and marking.
- No confidence is set on created objects.
- The Note uses emoji as role markers in its tables.

## Tests

Offline unit tests (mocked OpenCTI, no network) are in `tests/`:

```
PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider tests
```

They cover file-name and domain typing, Windows switches, the author on created objects,
copying the Report's markings (and none for an unmarked Report), the `CONNECTOR_TLP`
override, Note reuse on re-run, and how `CONNECTOR_AUTO` is read.
To check a deployment, use a test Report with one or two known command lines and follow the
Analyst checks.
