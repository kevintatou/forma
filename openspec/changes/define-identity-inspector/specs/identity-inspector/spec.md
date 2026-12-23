## ADDED Requirements

### Requirement: Code-derived flow visualization
<!-- requirement-id: FOR-20-001 -->
Forma SHALL visualize explicitly declared SDK composition and observed execution paths, distinguishing declared or inferred structure from actual runtime events. Forma SHALL NOT claim exhaustive static analysis of arbitrary application code.

#### Scenario: Code-derived flow visualization
- **WHEN** a dynamic conditional journey runs
- **THEN** the Inspector labels the branch actually observed and distinguishes any declared but unobserved path

### Requirement: Live journey execution
<!-- requirement-id: FOR-20-002 -->
Forma SHALL expose live available execution events for checkpoints, external calls, waiting, resumption and failures, correlated to the correct journey.

#### Scenario: Live journey execution
- **WHEN** a synthetic external authentication pauses
- **THEN** the Inspector shows the wait and checkpoint, then the matching resume or failure without holding the request open

### Requirement: Safe execution explanations
<!-- requirement-id: FOR-20-003 -->
Forma SHALL expose timing, policy decisions and claim transformations at relevant steps using safe metadata and redacted representations.

#### Scenario: Safe execution explanations
- **WHEN** a claim enrichment step is denied by policy
- **THEN** the Inspector can display the safe reason, step and elapsed time without disclosing protected claim content

### Requirement: Privacy by default
<!-- requirement-id: FOR-20-004 -->
Forma SHALL redact secrets, tokens and sensitive personal data by default in Inspector events, storage, display and export; access SHALL be restricted to authorized contexts.

#### Scenario: Privacy by default
- **WHEN** a runtime event contains a token or sensitive personal value
- **THEN** the Inspector and exported traces do not disclose the raw value

### Requirement: Safe replay and regression creation
<!-- requirement-id: FOR-20-005 -->
Forma SHALL support replay of recorded journey structure and controlled inputs using synthetic or sanitized fixtures, with real external side effects disabled; developers can derive reproducible regression tests from failures.

#### Scenario: Safe replay and regression creation
- **WHEN** a developer replays an observed failed authentication
- **THEN** the replay uses controlled fixtures, does not reissue real credentials or repeat real external actions, and can become a regression test
