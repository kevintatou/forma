use forma::{
    ClientId, ExtensionBudget, ExtensionCapabilities, ExtensionError, ExtensionStop,
    SyntheticExtension, SyntheticExtensionContext, SyntheticIdentity, execute_synthetic_extension,
};
use std::{future::pending, time::Duration};

struct Waiting;

impl SyntheticExtension for Waiting {
    async fn execute(&self, _context: SyntheticExtensionContext<'_>) -> Result<(), ExtensionError> {
        pending().await
    }
}

#[tokio::test]
async fn tokio_deadline_wakes_a_pending_extension() {
    let client = ClientId::new("web").unwrap();
    let identity = SyntheticIdentity::new("synthetic-demo").unwrap();
    let budget = ExtensionBudget::new(Duration::from_millis(100)).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        execute_synthetic_extension(
            &Waiting,
            &client,
            &identity,
            ExtensionCapabilities::none(),
            budget,
            |deadline| async move {
                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                ExtensionStop::Deadline
            },
        ),
    )
    .await
    .expect("deadline failed to wake the extension");
    assert_eq!(result, Err(ExtensionError::DeadlineExceeded));
}
