## ADDED Requirements

### Requirement: Serverless component tests
<!-- requirement-id: FOR-19-001 -->
Forma SHALL enable unit tests of supported identity components without running an identity server or external service.

#### Scenario: Serverless component tests
- **WHEN** a developer tests a claims or authentication component
- **THEN** the test can exercise the typed component contract in isolation

### Requirement: Mock identity providers
<!-- requirement-id: FOR-19-002 -->
Forma SHALL offer synthetic mock providers including simulated BankID and Freja outcomes; mocks SHALL NOT satisfy real production identity verification.

#### Scenario: Mock identity providers
- **WHEN** a developer tests a mock e-ID rejection or success
- **THEN** the outcome is controlled locally and cannot authenticate a real production user

### Requirement: Complete journey tests
<!-- requirement-id: FOR-19-003 -->
Forma SHALL support tests of complete journeys including timeout, failure, suspension/resumption and explicitly permitted alternative methods.

#### Scenario: Complete journey tests
- **WHEN** an external provider times out in a required step
- **THEN** the test can assert bounded safe failure or an explicitly authorized equivalent alternative

### Requirement: Maintained security regressions
<!-- requirement-id: FOR-19-004 -->
Forma SHALL maintain a CI-runnable security regression suite for supported profiles, with independent verification where applicable.

#### Scenario: Maintained security regressions
- **WHEN** a regression permits invalid PKCE, replay or a protected claim overwrite
- **THEN** the applicable regression test fails rather than allowing a green result

### Requirement: Deterministic simulation
<!-- requirement-id: FOR-19-005 -->
Forma SHALL enable controlled clocks, synthetic identities and external responses in supported test environments; production execution SHALL NOT use test-only bypasses.

#### Scenario: Deterministic simulation
- **WHEN** a developer reruns a deterministic simulated timeout test
- **THEN** the controlled scenario reproduces the same behavior and assertions without real external calls
