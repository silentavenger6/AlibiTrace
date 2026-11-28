# Graph Report - AlibiTrace  (2026-11-28)

## Corpus Check
- 184 files · ~210,862 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 595 file(s) not represented in the graph (top: .mkape 290, .tkape 275, (none) 6)
- WARNING: 595 of 779 files seen (76%) have no supported extractor and are missing from this graph entirely. It may look complete while representing only part of the codebase.

## Summary
- 2655 nodes · 6638 edges · 110 communities (86 shown, 24 thin omitted)
- Extraction: 96% EXTRACTED · 4% INFERRED · 0% AMBIGUOUS · INFERRED: 273 edges (avg confidence: 0.87)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- UI App Shell JS
- Windows Exec Check
- Journal Log Parser
- Ollama Collector
- LM Studio Bionic
- Overview Page JS
- Foundation & Validation
- Evidence Sources
- Linux Exec Attribution
- Prompt-Response Linking
- Design Principles & Tiers
- FTS5 Recovery
- Prompt Dataset Build
- Exec Check UI
- Hermes Logs
- UAC Input & HTTP
- KAPE Modules
- Case Store
- File Check Engine
- SQLite B-tree Pages
- SQLite Record Decoding
- Test Base & Run Modules
- Audit Log Parser
- Exe Identity & Packages
- UI Core JS
- NTFS Parsing
- CLI Entry
- Transformer Training
- Attribution Basis
- Coverage Assessment
- Hermes Test Fixtures
- Parse Context
- Live System Collection
- Hermes Common Helpers
- Render JS
- Hermes Agent Docs
- Correlation
- Eval Driver
- Model Identification
- Sessions UI JS
- Pipeline Tests
- Log Carving
- SQLite Freelist Recovery
- Ollama Tests
- Bodyfile Index
- FTS5 Doclists
- Linux Exec UI
- Eval Scoring
- Hermes Formats
- Carver
- WAL Versions
- Windows Path & CSV
- Keyword Search
- Check Files Tests
- Windows Hermes & NTFS Docs
- Conservative Attribution
- Prompt Risk
- Mini YAML
- Disk Check UI
- Execution Correlation UI
- Parser Packaging Docs
- UAC Artifact Tests
- Shell UI JS
- OpenClaw Tests
- Hermes Collector
- Windows Exec Docs
- Hermes State DB
- Case1 & Attribution Docs
- Teacher Labelling
- Journal Changes
- Gap Finding
- Journal Verdict Tests
- UI Server Tests
- Hermes Exec UAC Profile
- Hermes UAC Profile
- HTTP Handler
- Ollama Metadata Target
- FTS5 Message Recovery
- FTS5 Word Matching
- Login Records
- Recycle Bin & MFT Fixtures
- Transformer Model
- Transformer Input
- Shipped Model Tests
- Ollama Docs
- LM Studio Tests
- Linux UAC Extension Docs
- OpenClaw Docs
- Progress Reporting
- LM Studio Bionic Tests
- LM Studio & Ollama DB Docs
- System Context UAC
- KAPE Source
- Report Writer
- WAL Parsing
- Model Dir Tests
- Progress View UI
- Pipeline Logging Tests
- DeBERTa Model Results
- Command Tests
- Injected Notes
- Drawer UI
- Theme UI
- Eval Scenarios
- Install Script
- Package Root

## God Nodes (most connected - your core abstractions)
1. `Record` - 99 edges
2. `run()` - 72 edges
3. `ParseContext` - 41 edges
4. `check_linux_execution()` - 41 edges
5. `h()` - 40 edges
6. `epoch_to_iso()` - 35 edges
7. `EvidenceSource` - 34 edges
8. `check_files()` - 33 edges
9. `OllamaTests` - 30 edges
10. `LocalTime` - 28 edges

## Surprising Connections (you probably didn't know these)
- `records.jsonl / records.csv / summary.json` --part_of--> `AlibiTrace platform (parser)`  [INFERRED]
  parser/case1/CASE1_README.md → docs/CONSTITUTION.md
- `build()` --uses--> `StateDb`  [INFERRED]
  Windows Solution/tests/fixtures/build_windows_fixture.py → parser/tests/fixtures/build_fixtures.py
- `OllamaTests` --uses--> `Models`  [INFERRED]
  Windows Solution/tests/test_ollama.py → parser/alibitrace/apps/ollama_runtime.py
- `OllamaTests` --uses--> `ParseContext`  [INFERRED]
  Windows Solution/tests/test_ollama.py → parser/alibitrace/context.py
- `OllamaTests` --uses--> `KapeSource`  [INFERRED]
  Windows Solution/tests/test_ollama.py → parser/alibitrace/inputs/kape.py

## Import Cycles
- 2-file cycle: `parser/alibitrace/apps/lmstudio.py -> parser/alibitrace/apps/registry.py -> parser/alibitrace/apps/lmstudio.py`
- 2-file cycle: `parser/alibitrace/apps/ollama.py -> parser/alibitrace/apps/registry.py -> parser/alibitrace/apps/ollama.py`
- 2-file cycle: `parser/alibitrace/apps/openclaw.py -> parser/alibitrace/apps/registry.py -> parser/alibitrace/apps/openclaw.py`
- 2-file cycle: `parser/alibitrace/linuxlogs/__init__.py -> parser/alibitrace/linuxlogs/carve_logs.py -> parser/alibitrace/linuxlogs/__init__.py`
- 2-file cycle: `parser/alibitrace/linuxlogs/__init__.py -> parser/alibitrace/linuxlogs/linexec.py -> parser/alibitrace/linuxlogs/__init__.py`
- 3-file cycle: `parser/alibitrace/apps/ollama.py -> parser/alibitrace/apps/registry.py -> parser/alibitrace/apps/openclaw.py -> parser/alibitrace/apps/ollama.py`

## Communities (110 total, 24 thin omitted)

### Community 0 - "UI App Shell JS"
Cohesion: 0.08
Nodes (90): actionSummary(), add(), agentLabel(), api(), APP_NAMES, applyTheme(), appName(), argPrimary() (+82 more)

### Community 1 - "Windows Exec Check"
Cohesion: 0.06
Nodes (39): basename(), _call_ref(), _Calls, _chat_spans(), check_execution(), make(), named(), _csv_sha256() (+31 more)

### Community 2 - "Journal Log Parser"
Cohesion: 0.05
Nodes (27): JournalError, JournalFile, open_journal(), audit_exec(), build_linux_uac(), _c(), rfc(), trad() (+19 more)

### Community 3 - "Ollama Collector"
Cohesion: 0.09
Nodes (30): clean(), collect(), _chat_ok(), Desktop, _identifier(), _message_ok(), timestamp(), _tool_ok() (+22 more)

### Community 4 - "LM Studio Bionic"
Cohesion: 0.07
Nodes (28): BionicDatabase, chain_root(), depth(), get(), walk(), _entry_ok(), find(), _ident() (+20 more)

### Community 5 - "Overview Page JS"
Cohesion: 0.11
Nodes (55): OV_APP_COLOR, OV_CMD_TOOLS, OV_ICON, OV_MON, OV_RISK_LABEL, OV_WD, OV_WRITE_OPS, ovBurstLabel() (+47 more)

### Community 6 - "Foundation & Validation"
Cohesion: 0.10
Nodes (10): guess_hermes_original_root(), tool_call(), build(), build(), desktop(), snapshot(), write_blob(), build_database() (+2 more)

### Community 7 - "Evidence Sources"
Cohesion: 0.06
Nodes (4): EvidenceSource, looks_like_hermes_home(), RawDirSource, UacSource

### Community 8 - "Linux Exec Attribution"
Cohesion: 0.08
Nodes (28): stronger(), desktop_entries(), _agent_of(), AgentProcs, _all_sudo(), _args(), _brief(), call_commands() (+20 more)

### Community 9 - "Prompt-Response Linking"
Cohesion: 0.07
Nodes (23): link_records(), link_records(), link_records(), adapters(), discover(), discover_images(), inventory(), open_input() (+15 more)

### Community 10 - "Design Principles & Tiers"
Cohesion: 0.06
Nodes (46): Execution vs agent attribution separate, AmcacheParser equivalent (executable identity), Ask the user before committing fixtures/changing UAC/enums, atime is not proof of execution, auditd audit.log (tier 2), UAC bodyfile (MACB), Presence/access/execution as separate claims, ctime is not creation time (+38 more)

### Community 11 - "FTS5 Recovery"
Cohesion: 0.07
Nodes (13): _Carry, _decode_token(), fts5_tables(), Fts5Recovery, Fts5Table, recover_fts5_text(), RowidFilter, RowText (+5 more)

### Community 12 - "Prompt Dataset Build"
Cohesion: 0.09
Nodes (27): Third-party datasets (HarmBench, AdvBench, Aegis...), aegis_label(), _csv(), dedupe(), english(), fetch(), from_pool(), is_ack() (+19 more)

### Community 13 - "Exec Check UI"
Cohesion: 0.11
Nodes (43): AGENT_LABEL, basenameOf(), callContext(), callRefLink(), callsInContext(), chatButton(), chatContext(), chatRecordNear() (+35 more)

### Community 14 - "Hermes Logs"
Cohesion: 0.08
Nodes (10): LogsMixin, format_offset(), iso(), LocalTime, majority_offset(), parse_offset(), round_offset(), tz_from_rfc2822() (+2 more)

### Community 15 - "UAC Input & HTTP"
Cohesion: 0.07
Nodes (12): _safe_component(), accepted(), expected_duration(), extract_zip(), make_server(), parse_duration(), _parser_command(), _safe_filename() (+4 more)

### Community 16 - "KAPE Modules"
Cohesion: 0.08
Nodes (19): _copy_with_logs(), _csvs_of(), default_locations(), _default_runner(), _drive_of(), existing_csvs(), find_kape(), _kape_dir() (+11 more)

### Community 17 - "Case Store"
Cohesion: 0.12
Nodes (7): CaseStore, unpacking(), failure_message(), _now(), ParseStopped, unsupported_message(), StopParseTests

### Community 18 - "File Check Engine"
Cohesion: 0.09
Nodes (18): collapse(), _command_ops(), _const_path(), _dotted(), home_of(), home_of_windows(), _options_and_args(), parse_python() (+10 more)

### Community 19 - "SQLite B-tree Pages"
Cohesion: 0.12
Nodes (18): Cell, DbHeader, freeblocks(), freelist(), interior_children(), iter_table_leaf_cells(), local_payload_size(), PageHeader (+10 more)

### Community 20 - "SQLite Record Decoding"
Cohesion: 0.09
Nodes (17): affinity_of(), decode_record(), decode_value(), DecodedRecord, encode_varint(), is_blob(), is_text(), normalise_row() (+9 more)

### Community 21 - "Test Base & Run Modules"
Cohesion: 0.14
Nodes (6): Base, Decide, FakeTools, make_kape(), Pipeline, touch()

### Community 22 - "Audit Log Parser"
Cohesion: 0.10
Nodes (18): fields(), from_journal(), group_lines(), _int(), read_audit(), to_event(), unhex(), _bounded() (+10 more)

### Community 23 - "Exe Identity & Packages"
Cohesion: 0.09
Nodes (11): _build_id(), capabilities(), identify(), mode_flags(), PackageDb, parse_elf(), parse_script(), _downloads() (+3 more)

### Community 24 - "UI Core JS"
Cohesion: 0.08
Nodes (22): add(), api(), ATTR, attrBadge(), copy(), extBadge(), fmtTs(), GAP_LABEL (+14 more)

### Community 25 - "NTFS Parsing"
Cohesion: 0.10
Nodes (17): drive_of_source(), _entry(), _floor(), _int(), iso(), join_volume_path(), load(), drive_for() (+9 more)

### Community 26 - "CLI Entry"
Cohesion: 0.10
Nodes (14): main(), _main(), _print_summary(), _setup_logging(), require_separate_paths(), _cell(), ensure_dir(), write_csv() (+6 more)

### Community 27 - "Transformer Training"
Cohesion: 0.12
Nodes (19): batches(), binary(), compare(), encode(), export_onnx(), final(), fit_temperature(), install() (+11 more)

### Community 28 - "Attribution Basis"
Cohesion: 0.11
Nodes (21): attribution_basis values, Attribution values (user_requested/autonomous/scheduled/unattributed), normalise_for_preview(), preview_prefix(), adopt_carved_prompts(), _assign_history(), attribute(), _attribute_call() (+13 more)

### Community 29 - "Coverage Assessment"
Cohesion: 0.11
Nodes (18): iso(), _absent(), _activity_cover(), assess(), atime_policy(), _audit_scope(), _bodyfile_has(), _collection_text() (+10 more)

### Community 30 - "Hermes Test Fixtures"
Cohesion: 0.08
Nodes (8): build_hermes_home(), _l(), _local(), StateDb, ScoreTests, build(), Fts5PipelineTests, turn()

### Community 31 - "Parse Context"
Cohesion: 0.15
Nodes (10): ParseContext, collect(), prepass(), collect(), _read(), _rotated(), collect(), collect() (+2 more)

### Community 32 - "Live System Collection"
Cohesion: 0.15
Nodes (18): event(), read_all(), collection_time(), _local(), _net_dev(), _proc_counters(), _ps(), read_live() (+10 more)

### Community 33 - "Hermes Common Helpers"
Cohesion: 0.13
Nodes (5): channel_for(), _json(), _tool_status(), ConfigMixin, iso_from_aware_string()

### Community 34 - "Render JS"
Cohesion: 0.11
Nodes (20): actionSummary(), agentLabel(), APP_NAMES, appName(), argPrimary(), buildIndex(), cmpRecords(), codeHeadline() (+12 more)

### Community 35 - "Hermes Agent Docs"
Cohesion: 0.10
Nodes (26): AlibiTrace project, Warning: no Hermes home found, Custom HERMES_HOME requires scoped target, Hermes Agent, AlibiTrace_Hermes target, state.db-wal deleted-message evidence, KAPE collector, LangurTrace (+18 more)

### Community 36 - "Correlation"
Cohesion: 0.12
Nodes (10): _epoch(), _profile(), runtime_candidates(), parse_epoch_iso(), _activity_spans(), Evidence, journal_event(), _num() (+2 more)

### Community 37 - "Eval Driver"
Cohesion: 0.14
Nodes (12): apply_deletion(), apply_setup(), db_snapshot(), executed(), facts_between(), logging_state(), main(), run_step() (+4 more)

### Community 38 - "Model Identification"
Cohesion: 0.13
Nodes (11): identify_models(), _label(), _label_from_name(), norm_name(), _pretty_family(), _ts(), Record, FilesystemTests (+3 more)

### Community 39 - "Sessions UI JS"
Cohesion: 0.14
Nodes (24): argsView(), callItem(), eventItem(), lostValue(), matches(), messageItem(), orphanResult(), PAYLOAD_ARGS (+16 more)

### Community 40 - "Pipeline Tests"
Cohesion: 0.12
Nodes (4): calls(), load(), OtherMachineTests, PipelineTests

### Community 41 - "Log Carving"
Cohesion: 0.14
Nodes (12): carve(), carve_images(), _from_segment(), parse_rfc3339(), YearlessClock, classify(), _duration(), parse_consumed() (+4 more)

### Community 42 - "SQLite Freelist Recovery"
Cohesion: 0.12
Nodes (5): compatible(), RowVersion, SqliteRecovery, getter(), WalFrame

### Community 44 - "Bodyfile Index"
Cohesion: 0.09
Nodes (10): BodyfileIndex, check_files(), window_for(), _derived_file_record(), _detection_note(), _epoch(), _estimated(), _Platform (+2 more)

### Community 45 - "FTS5 Doclists"
Cohesion: 0.12
Nodes (12): data_table_specs(), ok(), parse_leaf(), doclist(), plausible_leaf(), _poslist(), read_varint(), RecordError (+4 more)

### Community 46 - "Linux Exec UI"
Cohesion: 0.17
Nodes (23): linuxExecChecks(), linuxExecDetail(), linuxOverviewNote(), LX_BASIS, LX_CALL, LX_CLAIM, LX_SOURCE_LABEL, LX_STATUS (+15 more)

### Community 47 - "Eval Scoring"
Cohesion: 0.15
Nodes (13): execution_report(), load_jsonl(), main(), norm(), prompt_matches(), score_downloads(), score_execution(), evaluate() (+5 more)

### Community 48 - "Hermes Formats"
Cohesion: 0.15
Nodes (8): classify(), decode_preview(), parse_history(), parse_history_timestamp(), parse_log_line(), parse_log_timestamp(), preview_truncated(), HermesLogTests

### Community 49 - "Carver"
Cohesion: 0.15
Nodes (9): _messages_ok(), carve_all(), Carver, default_message_signature(), _json_string(), _log_matches(), _norm(), _row_anchors() (+1 more)

### Community 50 - "WAL Versions"
Cohesion: 0.19
Nodes (4): Wal, recovered(), RecoveryTests, run_recovery()

### Community 51 - "Windows Path & CSV"
Cohesion: 0.14
Nodes (8): is_noise_windows(), resolve_windows(), find_csvs(), _header(), LoaderTests, mt(), PathTests, write_csv()

### Community 52 - "Keyword Search"
Cohesion: 0.17
Nodes (9): find_keywords(), _Hits, _ip_ok(), _snippet(), _url_ok(), _where(), cat(), KeywordTests (+1 more)

### Community 53 - "Check Files Tests"
Cohesion: 0.29
Nodes (5): bf_entry(), call(), CheckFilesTests, ops_for(), ts()

### Community 54 - "Windows Hermes & NTFS Docs"
Cohesion: 0.11
Nodes (20): Logs, skills, memories never executed, File check against NTFS ($MFT/$J), Hermes state.db with WAL/SHM, Hermes on Windows, Hermes Windows inventory (provisional), $J 32MB ring buffer wrap, $J overwrites oldest entries, KAPE modules run by the parser (+12 more)

### Community 55 - "Conservative Attribution"
Cohesion: 0.15
Nodes (3): attribute_conservative(), validate_output(), WindowsTests

### Community 56 - "Prompt Risk"
Cohesion: 0.18
Nodes (8): _texts(), _norm(), scan_prompts(), _session_context(), _snippet(), strip_app_notes(), user_text(), AppNoteTests

### Community 57 - "Mini YAML"
Cohesion: 0.16
Nodes (6): flatten(), _scalar(), _strip_comment(), Redactor, MiniYamlTests, RedactionTests

### Community 58 - "Disk Check UI"
Cohesion: 0.20
Nodes (18): actionLink(), BEFORE_RECYCLE, DETECTION, detectionBadge(), DISK_PANEL, DISK_VERDICT, diskChecks(), diskPanel() (+10 more)

### Community 59 - "Execution Correlation UI"
Cohesion: 0.25
Nodes (19): CORR_AGENTS, CORR_LANES, CORR_VERDICT, corrAdd(), corrAgentName(), corrBucket(), corrCell(), corrCovered() (+11 more)

### Community 60 - "Parser Packaging Docs"
Cohesion: 0.12
Nodes (17): AlibiTrace.exe (PyInstaller), AlibiTrace platform (parser), Context reading with two previous prompts, Model not in git (380MB), alibitrace parse/scan/validate CLI, Parser README, Prompt-risk classifier training, Prompt-risk classifier (+9 more)

### Community 62 - "Shell UI JS"
Cohesion: 0.29
Nodes (18): caseHash(), casesTable(), caseStatus(), deleteCase(), firstLine(), followParse(), loadCase(), miniProgress() (+10 more)

### Community 64 - "Hermes Collector"
Cohesion: 0.14
Nodes (5): How to add an application, collect(), _sessions_ok(), discover_homes(), HermesHome

### Community 65 - "Windows Exec Docs"
Cohesion: 0.21
Nodes (18): extra.agent_download link, AmcacheParser, Showcase prompts for Windows artifacts, Windows execution check (Prefetch/Amcache/SRUM), AlibiTrace_Execution target, AlibiTrace_FileSystem target, MFTECmd, PECmd (+10 more)

### Community 67 - "Case1 & Attribution Docs"
Cohesion: 0.12
Nodes (17): Agent action attribution, extra.attribution_status, extra.candidate_instruction_id (inferred candidate), Case1 UAC evidence tarball, Handling: do not commit case output, Case1 results README, extra.execution_status=claimed_by_application, Prompt-injection hunt via autonomous + external trigger (+9 more)

### Community 68 - "Teacher Labelling"
Cohesion: 0.18
Nodes (4): _clip(), label(), main(), Teacher

### Community 69 - "Journal Changes"
Cohesion: 0.12
Nodes (11): _call_key(), _change_keys(), _change_kind(), annotate(), _in_window(), _journal_changes(), _journal_verdicts(), _times() (+3 more)

### Community 70 - "Gap Finding"
Cohesion: 0.22
Nodes (8): find_gaps(), _item(), _kind(), _plural(), _unmatched(), assign_ids(), GapTests, rec()

### Community 71 - "Journal Verdict Tests"
Cohesion: 0.39
Nodes (7): call(), file_tool(), JournalVerdictTests, mft_row(), ops_for(), ts(), usn_row()

### Community 73 - "Hermes Exec UAC Profile"
Cohesion: 0.12
Nodes (15): artifacts, collector, command, compress_output_file, condition, description, file_type, ignore_date_range (+7 more)

### Community 74 - "Hermes UAC Profile"
Cohesion: 0.14
Nodes (13): artifacts, collector, command, description, exclude_nologin_users, exclude_path_pattern, file_type, ignore_date_range (+5 more)

### Community 76 - "Ollama Metadata Target"
Cohesion: 0.21
Nodes (5): metadata_requests.json, build(), NoRedirect, now(), run()

### Community 77 - "FTS5 Message Recovery"
Cohesion: 0.22
Nodes (7): _note(), kdt(), krole(), ksid(), neighbours(), preceding(), parse_iso()

### Community 78 - "FTS5 Word Matching"
Cohesion: 0.18
Nodes (4): _widest_matches(), find_run(), index_words(), WordQueries

### Community 79 - "Login Records"
Cohesion: 0.27
Nodes (7): detect_order(), parse_lastlog(), parse_utmp(), passwd_users(), read_logins(), _records(), _s()

### Community 80 - "Recycle Bin & MFT Fixtures"
Cohesion: 0.21
Nodes (4): parse_i_file(), i_file(), mft_record(), RecycleBinAndIndexWordTests

### Community 82 - "Transformer Input"
Cohesion: 0.17
Nodes (4): pack_ids(), _result(), _ContextFake, ContextTests

### Community 83 - "Shipped Model Tests"
Cohesion: 0.17
Nodes (4): msg(), ShippedModelTests, _transformer(), TransformerModelTests

### Community 84 - "Ollama Docs"
Cohesion: 0.18
Nodes (12): Bounded attachment export, Ollama CLI history, correlations.jsonl unconfirmed candidates, Ollama synthetic fixture, Ollama implementation inventory, Ollama parser resource limits, Ollama logs (app/server/upgrade), Ollama model manifests (+4 more)

### Community 86 - "Linux UAC Extension Docs"
Cohesion: 0.20
Nodes (10): Dead-box collection (mount read-only), alibitrace/inputs readers (uac, rawdir, kape), Linux extension (UAC), artifacts, description, name, Live collection with UAC, Phase 1 UAC collection system_logs.yaml (+2 more)

### Community 87 - "OpenClaw Docs"
Cohesion: 0.20
Nodes (11): OpenClaw, OpenClaw initial adapter, openclaw-agent.sqlite, OpenClaw identity scoped by physical source, Legacy session JSONL, AlibiTrace_OpenClaw.mkape, Next useful work list, Unimplemented: deleted rows, zstd, cold archives (+3 more)

### Community 88 - "Progress Reporting"
Cohesion: 0.33
Nodes (5): _emit(), percent_at(), plan(), stage(), step()

### Community 90 - "LM Studio & Ollama DB Docs"
Cohesion: 0.22
Nodes (9): chat_entries linked list and chain_status, Deleted data recovery, LM Studio agent app (bionic) adapter, ng-sessions.sqlite chat database, Ollama desktop db.sqlite, Provenance values, alibitrace/sqlite engine, SQLite recovery engine (+1 more)

### Community 91 - "System Context UAC"
Cohesion: 0.22
Nodes (8): artifacts, collector, command, description, output_file, supported_os, output_directory, version

### Community 93 - "Report Writer"
Cohesion: 0.39
Nodes (5): _cell(), _count_table(), _recovery_text(), render(), write_readme()

### Community 96 - "Progress View UI"
Cohesion: 0.48
Nodes (6): detectiveSvg(), mmss(), PARSE_STAGES, parseProgress(), svgEl(), timeLeft()

### Community 98 - "DeBERTa Model Results"
Cohesion: 0.33
Nodes (6): DeBERTa-v3-base fine-tuned model, v3.0 held-out results, Instruction-override prompts missed by v3, ONNX fp16 export, Qwen3Guard-Gen-4B teacher labels, data/real_eval.jsonl real prompts

## Knowledge Gaps
- **88 isolated node(s):** `alibitrace`, `LangurTrace`, `VRAM assessment (experimental)`, `Target vs analysis workstation separation`, `UAC collection kit` (+83 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 758 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **24 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Record` connect `Model Identification` to `Windows Exec Check`, `Journal Log Parser`, `Foundation & Validation`, `Linux Exec Attribution`, `File Check Engine`, `CLI Entry`, `Attribution Basis`, `Coverage Assessment`, `Parse Context`, `Hermes Common Helpers`, `Bodyfile Index`, `Carver`, `Windows Path & CSV`, `Keyword Search`, `Check Files Tests`, `Conservative Attribution`, `Prompt Risk`, `Hermes Collector`, `Hermes State DB`, `Journal Changes`, `Gap Finding`, `Journal Verdict Tests`, `FTS5 Message Recovery`, `Recycle Bin & MFT Fixtures`, `Shipped Model Tests`?**
  _High betweenness centrality (0.072) - this node is a cross-community bridge._
- **Are the 36 inferred relationships involving `Record` (e.g. with `HermesHome` and `_note()`) actually correct?**
  _`Record` has 36 INFERRED edges - model-reasoned connections that need verification._
- **What connects `alibitrace`, `LangurTrace`, `VRAM assessment (experimental)` to the rest of the system?**
  _88 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `UI App Shell JS` be split into smaller, more focused modules?**
  _Cohesion score 0.08351648351648351 - nodes in this community are weakly interconnected._
- **Why does `run()` connect `Prompt-Response Linking` to `Windows Exec Check`, `Journal Log Parser`, `Foundation & Validation`, `Hermes Logs`, `Test Base & Run Modules`, `CLI Entry`, `Attribution Basis`, `Hermes Test Fixtures`, `Parse Context`, `Correlation`, `Eval Driver`, `Model Identification`, `Pipeline Tests`, `Ollama Tests`, `Bodyfile Index`, `Carver`, `Keyword Search`, `Conservative Attribution`, `Prompt Risk`, `Mini YAML`, `OpenClaw Tests`, `Hermes Collector`, `Gap Finding`, `LM Studio Tests`, `Progress Reporting`, `LM Studio Bionic Tests`, `Report Writer`, `Pipeline Logging Tests`?**
  _High betweenness centrality (0.048) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `run()` (e.g. with `.warn()` and `LocalTime`) actually correct?**
  _`run()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Should `Windows Exec Check` be split into smaller, more focused modules?**
  _Cohesion score 0.05694586312563841 - nodes in this community are weakly interconnected._